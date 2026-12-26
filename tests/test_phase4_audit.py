"""Phase 4: read-only audit/ablation exporter."""
import csv
import json
from pathlib import Path

import httpx
import pytest
import yaml
from pydantic import SecretStr

from benchmarks import audit_ablation
from catena import audit
from catena.config import Settings
from catena.dependency_graph import DependencyGraph
from catena.fuzz_core import run_fuzz
from catena.spec_parser import parse_spec
from tests import owner_auth_app

ROOT = Path(__file__).resolve().parents[1]


# ---- synthetic run directories --------------------------------------------------------------

def rec(step, op, status, pp=None, body=None, headers=None, resp=None, loc=None, ms=1.0, mutation=None):
    return {"step": step, "user": "a", "op_id": op, "method": "POST", "url": "/x", "status": status, "response": resp, "location": loc,
            "request": {"path_params": pp or {}, "query": {}, "body": body, "headers": headers or {}}, "elapsed_ms": ms,
            "mutation": mutation}


def make_run(root, name, traces, findings=(), summary=None, extra=None):
    d = root / name
    (d / "reproducers").mkdir(parents=True)
    (d / "traces.jsonl").write_text("\n".join(json.dumps(t) for t in traces) + "\n")
    (d / "findings.json").write_text(json.dumps([{"fingerprint": f, "layer": "L1", "trace_indices": [i]} for f, i in findings]))
    (d / "summary.json").write_text(json.dumps({"requests": len(traces), "timed_out": False, "budget_s": 30, **(summary or {})}))
    for rel, text in (extra or {}).items():
        (d / rel).write_text(text)
    return d


def reaching(n_extra=0, delete_status=204):
    t = [rec(1, "createUser", 201, body={"name": "alice1"}, loc="/users/alice1"),
         rec(2, "deleteUser", delete_status, pp={"username": "alice1"})]
    return t + [rec(3 + i, "getUsers", 200) for i in range(n_extra)]


# ---- naming and stages ----------------------------------------------------------------------

def test_stage_labels_and_order():
    assert [audit.stage_label(s) for s in ("", "rest", "v2", "v3", "v4", "v5", "v7")] == [
        "v1 unprefixed", "v1 /rest", "v2 global headers", "v3 op-level", "v4 regex-gap", "v5+ full/AI-assisted", "v5+ full/AI-assisted"]
    assert sorted(["v5", "v3", "", "v2", "rest", "v4"], key=audit.stage_rank) == ["", "rest", "v2", "v3", "v4", "v5"]
    m = audit.RUN_NAME.match("d4r-envirocar-45-patched-v5")
    assert (m["family"], m["mode"], m["stage"]) == ("d4r-envirocar-45", "patched", "v5")
    assert audit.RUN_NAME.match("smoke-1") is None


# ---- reachability --------------------------------------------------------------------------------

def test_reachability_requires_nonzero_correlated_and_non403():
    def probe(t):
        return audit.reachability(t, "deleteUser", "createUser")

    ok = probe(reaching())
    assert ok["probe_reached"] and ok["probe_status"] == {"204": 1} and ok["probe_correlated"] == 1
    assert not probe(reaching(delete_status=403))["probe_reached"]  # rejected
    zero = [rec(1, "deleteUser", 405, pp={"username": "0"})]
    assert probe(zero) == {**probe(zero), "probe_reached": False, "probe_nonzero": 0, "probe_non403": 1}
    uncorrelated = [rec(1, "createUser", 201, body={"name": "alice1"}), rec(2, "deleteUser", 204, pp={"username": "ghost"})]
    r = probe(uncorrelated)
    assert r["probe_nonzero"] == 1 and r["probe_correlated"] == 0 and not r["probe_reached"]
    failed_create = [rec(1, "createUser", 400, body={"name": "alice1"}), rec(2, "deleteUser", 204, pp={"username": "alice1"})]
    assert not probe(failed_create)["probe_reached"]  # a 400 creation does not correlate
    assert probe(reaching(delete_status=500))["probe_reached"] and probe([rec(1, "deleteUser", None, pp={"username": "a"})])["probe_non403"] == 0


# ---- pairs, fingerprints, asymmetric budgets --------------------------------------------------------

def test_pairs_only_buggy_only_patched_and_unpaired(tmp_path):
    make_run(tmp_path, "t-buggy-v2", reaching(delete_status=500), [("aa", 1), ("bb", 0)])
    make_run(tmp_path, "t-patched-v2", reaching(), [("bb", 0), ("cc", 1)])
    make_run(tmp_path, "t-buggy-v3", reaching())
    rep = audit.build(tmp_path)
    (pair,) = rep["pairs"]
    assert (pair["only_buggy"], pair["only_patched"], pair["common"]) == (["aa"], ["cc"], 1)
    assert pair["differential_5xx_vs_2xx"] and pair["buggy_probe_status"] == {"500": 1} and pair["patched_probe_status"] == {"204": 1}
    assert not pair["asymmetric_budget"] and pair["notes"] == [] and pair["request_ratio"] == 1.0
    assert [u["run"] for u in rep["unpaired"]] == ["t-buggy-v3"] and rep["unpaired"][0]["missing"] == "patched"
    assert [r["stage_label"] for r in rep["runs"]] == ["v2 global headers", "v2 global headers", "v3 op-level"]


def test_asymmetric_budget_is_surfaced_and_request_matched_view(tmp_path):
    slow = [rec(1, "createUser", 201, body={"name": "alice1"}, loc="/users/alice1"), rec(2, "deleteUser", 500, pp={"username": "alice1"}, ms=9000),
            rec(3, "deleteUser", 500, pp={"username": "alice1"}, ms=9000)]
    make_run(tmp_path, "t-buggy-v5", slow, [("only-b", 2), ("late-b", 2), ("shared", 0)], {"timed_out": True, "duration_s": 30.0})
    fast = reaching(n_extra=7)
    make_run(tmp_path, "t-patched-v5", fast, [("shared", 0), ("p-early", 1), ("p-late", 8)])
    (pair,) = audit.build(tmp_path)["pairs"]
    assert pair["asymmetric_budget"] and pair["buggy_timed_out"] and pair["request_ratio"] == 3.0
    (note,) = pair["notes"]
    assert "asymmetric budget" in note and "hit its time budget" in note and "(3 vs 9)" in note and "deleteUser" in note and "first 3" in note
    mv = pair["request_matched"]
    assert mv["n"] == 3 and mv["only_patched"] == ["p-early"]  # p-late (record 8) is outside the first 3
    assert mv["buggy_probe"] == {"500": 2} and mv["patched_probe"] == {"204": 1}
    assert pair["only_patched_n"] == 2  # the time-budgeted view counts it, which is the distortion being flagged


def test_equal_counts_without_timeouts_are_not_flagged(tmp_path):
    make_run(tmp_path, "t-buggy", reaching(3))
    make_run(tmp_path, "t-patched", reaching(3))
    (pair,) = audit.build(tmp_path)["pairs"]
    assert not pair["asymmetric_budget"] and pair["stage_label"] == "v1 unprefixed"


# ---- secret scan -----------------------------------------------------------------------------------

SECRET = "tok-super-secret-7"


def test_secret_scan_finds_unmasked_values_without_printing_them(tmp_path):
    leaky = [rec(1, "createUser", 201, body={"name": "u1", "token": SECRET}, headers={"X-Token": SECRET, "Authorization": "Bearer abc123"},
                 resp={"token": SECRET})]
    clean = [rec(1, "createUser", 201, body={"name": "u1", "token": "<redacted>"}, headers={"X-Token": "<redacted>", "Authorization": "Bearer <redacted>"},
                 resp={"token": "<redacted>"})]
    sh = f"curl -H 'X-Token: {SECRET}' -d '{{\"token\": \"{SECRET}\"}}'\n"
    sh_ok = 'curl -H "X-Token: ${CATENA_HDR_X_TOKEN:-<redacted>}" -d \'{"token": "\'"${CATENA_BODY_TOKEN:-<redacted>}"\'"}\'\n'
    py = f"r = c.request('POST', '/u', json={{'token': '{SECRET}'}}, headers={{'X-Token': '{SECRET}'}})\n"
    py_ok = "r = c.request('POST', '/u', json={'token': os.environ.get('CATENA_BODY_TOKEN', '<redacted>')})\n"
    make_run(tmp_path, "t-buggy", leaky, extra={"reproducers/repro_a.sh": sh, "reproducers/test_a.py": py})
    make_run(tmp_path, "t-patched", clean, extra={"reproducers/repro_b.sh": sh_ok, "reproducers/test_b.py": py_ok})
    rep = audit.build(tmp_path)
    bad, good = rep["secret_scan"]["runs"]
    assert good["run"] == "t-patched" and good["total"] == 0
    assert bad["by_class"] == {"traces": 4, "reproducers": 2, "tests": 2} and bad["by_kind"]["request_body_field"] == 1
    assert bad["unmasked_not_by_design"] == 7  # the Bearer header is by design (v1 shows --token-a values)
    assert SECRET not in json.dumps(rep) and "abc123" not in json.dumps(rep)  # values are hashed, never reported
    assert all(len(lk["value_hash"]) == 8 for lk in bad["leaks"])


def test_known_secret_values_from_the_environment(tmp_path):
    make_run(tmp_path, "t-buggy", reaching(), extra={"notes.txt": f"debug dump {SECRET}\n", "reproducers/x.sh": "echo hi\n"})
    make_run(tmp_path, "t-patched", reaching())
    results = tmp_path / "res" / "m1"
    results.mkdir(parents=True)
    (results / "summary.csv").write_text(f"a,{SECRET}\n")
    tests_dir = tmp_path / "tests_x"
    tests_dir.mkdir()
    (tests_dir / "test_leak.py").write_text(f"TOKEN = '{SECRET}'\n")
    env = {"ENVIROCAR_TOKEN": SECRET, "CATENA_TOKEN_A": "ab"}
    rep = audit.build(tmp_path, tmp_path / "res", secret_env=("ENVIROCAR_TOKEN", "CATENA_TOKEN_A", "NOT_SET"), tests_dir=tests_dir, environ=env)
    scan = {r["run"]: r for r in rep["secret_scan"]["runs"]}
    assert scan["t-buggy"]["known_value_hits"] == 1 and scan["t-patched"]["known_value_hits"] == 0
    assert scan["results/m1"]["known_value_hits"] == 1 and scan["tests-dir"]["known_value_hits"] == 1
    assert rep["secret_scan"]["known_secret_env"] == ["ENVIROCAR_TOKEN"] and rep["secret_scan"]["too_short_to_scan"] == ["CATENA_TOKEN_A"]
    assert SECRET not in json.dumps(rep)


# ---- real fuzz output: masking makes the scan pass ---------------------------------------------------

def fuzz_run(root, name, delete_status, adopt):
    work = root.parent / "work"
    work.mkdir(exist_ok=True)
    spec = work / "s.yaml"
    spec.write_text(owner_auth_app.SPEC)
    s = Settings(target_url="http://svc", spec_path=str(spec), seeds=[1], runs_dir=str(root), cache_dir=str(work / "cache"),
                 custom_headers={"X-User": SecretStr("nobody"), "X-Token": SecretStr("placeholder-secret")}, correlate=True,
                 header_scope="op-level", adopt_created_auth=adopt, extra_oracles=["lifecycle"])
    g = DependencyGraph(parse_spec(yaml.safe_load(owner_auth_app.SPEC)), use_semantic=False)
    run_fuzz(s, g, mutate=False, run_id=name, transport=httpx.ASGITransport(app=owner_auth_app.create_app(delete_status=delete_status)))


def test_real_runs_adoption_masks_and_the_scan_agrees(tmp_path):
    runs = tmp_path / "runs"
    for name, status in (("e-buggy-v5", 500), ("e-patched-v5", 204)):
        fuzz_run(runs, name, status, adopt=True)
    fuzz_run(runs, "e-buggy-v2", 500, adopt=False)
    fuzz_run(runs, "e-patched-v2", 204, adopt=False)
    rep = audit.build(runs, secret_env=("NOPE",))
    scan = {r["run"]: r for r in rep["secret_scan"]["runs"]}
    assert scan["e-buggy-v5"]["total"] == 0 and scan["e-patched-v5"]["total"] == 0  # masked traces and env-based reproducers
    assert scan["e-buggy-v2"]["unmasked_not_by_design"] > 0  # without adoption the body token is traced as sent
    pairs = {p["stage"]: p for p in rep["pairs"]}
    assert pairs["v5"]["differential_5xx_vs_2xx"] and pairs["v5"]["buggy_probe_reached"] and pairs["v5"]["patched_probe_reached"]
    assert pairs["v2"]["buggy_probe_status"] != pairs["v5"]["buggy_probe_status"]  # v2: auth wall; v5: adopted credentials reach the 500
    assert {"lifecycle"} <= {f["layer"] for f in json.loads((runs / "e-buggy-v5" / "findings.json").read_text())}


# ---- read-only guarantees and outputs ----------------------------------------------------------------

def test_export_writes_only_to_a_separate_directory(tmp_path):
    runs = tmp_path / "runs"
    make_run(runs, "t-buggy", reaching())
    make_run(runs, "t-patched", reaching())
    before = audit.tree_digest(runs)
    rep = audit.build(runs)
    out = tmp_path / "out"
    audit.export(rep, out, [runs])
    assert audit.tree_digest(runs) == before
    assert {p.name for p in out.iterdir()} == {"ablation.json", "ablation_runs.csv", "ablation_pairs.csv", "secret_scan.csv"}
    rows = list(csv.DictReader((out / "ablation_runs.csv").open()))
    assert [r["mode"] for r in rows] == ["buggy", "patched"] and rows[0]["probe_reached"] == "True"
    assert json.loads((out / "ablation.json").read_text())["budget_note"].startswith("A time budget is not a request budget")
    for bad in (runs, runs / "sub", tmp_path):  # inside, equal to, or containing an input
        with pytest.raises(ValueError, match="overlaps"):
            audit.export(rep, bad, [runs])


def test_benchmark_matrices_are_listed_read_only(tmp_path):
    from catena.benchrun import load_matrix_targets, run_matrix
    res = tmp_path / "results"
    run_matrix(load_matrix_targets(ROOT / "benchmarks" / "targets.yaml"), [1, 2], 5, res / "dry-1", dry_run=True)
    before = audit.tree_digest(res)
    (tmp_path / "none").mkdir()
    rep = audit.build(tmp_path / "none", res)
    (m,) = rep["benchmark_matrices"]
    assert m["id"] == "dry-1" and m["dry_run"] and m["seeds"] == [1, 2] and m["statuses"] == {"dry_run": 9}
    assert audit.tree_digest(res) == before


def test_cli_on_synthetic_runs(tmp_path, capsys):
    runs = tmp_path / "runs"
    make_run(runs, "t-buggy-v5", reaching(delete_status=500), [("aa", 1)], {"timed_out": True})
    make_run(runs, "t-patched-v5", reaching(n_extra=6), [("bb", 1)])
    out = tmp_path / "out"
    assert audit_ablation.main(["--runs", str(runs), "--results", str(tmp_path / "nores"), "--out", str(out), "--secret-env", "NOPE"]) == 0
    text = capsys.readouterr().out
    assert "v5+ full/AI-assisted" in text and "ASYMMETRIC" in text and "5xx-vs-2xx" in text and "note:" in text
    with pytest.raises(SystemExit):  # an output inside the inputs is refused
        audit_ablation.main(["--runs", str(runs), "--out", str(runs / "audit")])
    assert not (runs / "audit").exists()


@pytest.mark.skipif(not (ROOT / "runs").is_dir(), reason="no runs/ directory")
def test_real_runs_directory_is_left_untouched(tmp_path):
    before = audit.tree_digest(ROOT / "runs")
    out = tmp_path / "out"
    rc = audit_ablation.main(["--out", str(out), "--secret-env", "NOPE"])
    assert rc == 0 and audit.tree_digest(ROOT / "runs") == before
    rep = json.loads((out / "ablation.json").read_text())
    if any(r["run"] == "d4r-envirocar-45-buggy-v5" for r in rep["runs"]):  # the recorded asymmetric pair (53 vs 104 requests)
        p = next(p for p in rep["pairs"] if p["stage"] == "v5")
        assert p["asymmetric_budget"] and (p["buggy_requests"], p["patched_requests"]) == (53, 104)
