"""Phase 3 oracles: lifecycle (enviroCar-like), consistency (restcountries-like), blocked preconditions (signal-like)."""
import json

import httpx
import yaml
from pydantic import SecretStr
from typer.testing import CliRunner

from catena.blocked import BlockedPolicy, blocked_report, classify
from catena.cli import app as cli
from catena.config import Settings
from catena.dependency_graph import DependencyGraph
from catena.fuzz_core import run_fuzz
from catena.oracles import run_oracles
from catena.oracles_ext import consistency_violations, lang_code, lifecycle, scripts
from catena.sequence_runner import TraceRecord
from catena.spec_parser import parse_spec
from tests import owner_auth_app, signal_like_app

POLICY = BlockedPolicy.build()
CONFIGURED = {"X-User": SecretStr("nobody"), "X-Token": SecretStr("placeholder-secret")}


def fuzz(tmp_path, spec_text, app, **kw):
    tmp_path.mkdir(parents=True, exist_ok=True)
    spec = tmp_path / "s.yaml"
    spec.write_text(spec_text)
    s = Settings(target_url="http://svc", spec_path=str(spec), seeds=[1], runs_dir=str(tmp_path / "runs"),
                 cache_dir=str(tmp_path / "cache"), **kw)
    g = DependencyGraph(parse_spec(yaml.safe_load(spec_text)), use_semantic=False)
    out, recs, findings = run_fuzz(s, g, mutate=False, transport=httpx.ASGITransport(app=app))
    return out, recs, findings


def by_layer(findings, layer):
    return [f for f in findings if f.layer == layer]


# ---- lifecycle: enviroCar#45 shape ----------------------------------------------------

OWNER = {"custom_headers": CONFIGURED, "correlate": True, "header_scope": "op-level", "adopt_created_auth": True}


def test_lifecycle_is_opt_in(tmp_path):
    _, _, findings = fuzz(tmp_path, owner_auth_app.SPEC, owner_auth_app.create_app(delete_status=500), **OWNER)
    assert not by_layer(findings, "lifecycle")  # v1 oracle set unchanged; plain L1 still reports the 5xx
    assert any(f.layer == "L1" for f in findings)


def test_lifecycle_500_versus_204_differential(tmp_path):
    kw = {**OWNER, "extra_oracles": ["lifecycle"]}
    out, recs, findings = fuzz(tmp_path / "buggy", owner_auth_app.SPEC, owner_auth_app.create_app(delete_status=500), **kw)
    (f,) = by_layer(findings, "lifecycle")
    assert f.evidence["sub"] == "delete_failed_5xx" and f.evidence["status"] == 500
    assert f.evidence["expect"] == {"kind": "status_in", "values": [200, 202, 204]}
    assert recs[f.trace_indices[0]].op_id == "createUser" and recs[f.trace_indices[-1]].op_id == "deleteUser"
    sh = (out / "reproducers" / f"repro_{f.fingerprint}.sh").read_text()
    assert "-X POST" in sh and "-X DELETE" in sh and "204" in sh
    _, _, fixed = fuzz(tmp_path / "patched", owner_auth_app.SPEC, owner_auth_app.create_app(delete_status=204), **kw)
    assert not by_layer(fixed, "lifecycle")  # the patched build passes the same expectation


def test_lifecycle_owner_rejected_only_with_presented_credentials(tmp_path):
    kw = {**OWNER, "extra_oracles": ["lifecycle"]}
    app = owner_auth_app.create_app(identity_header="X-Principal")  # server ignores the X-User identity we adopt
    _, _, findings = fuzz(tmp_path / "a", owner_auth_app.SPEC, app, **kw)
    (f,) = by_layer(findings, "lifecycle")
    assert f.evidence["sub"] == "owner_rejected" and f.evidence["status"] == 403
    kw["adopt_created_auth"] = False  # no adopted credentials: a rejection says nothing about ownership
    _, _, findings = fuzz(tmp_path / "b", owner_auth_app.SPEC, app, **kw)
    assert not by_layer(findings, "lifecycle")


def test_lifecycle_unit_slow_delete_and_unlinked_delete():
    ops = {o.op_id: o for o in parse_spec(yaml.safe_load(owner_auth_app.SPEC))}

    def rec(step, op_id, method, status, **kw):
        req = {"path_params": kw.pop("pp", {}), "query": {}, "body": kw.pop("body", None), "headers": {}}
        return TraceRecord(step=step, user="a", op_id=op_id, method=method, url="/u", request=req, status=status, **kw)
    create = rec(1, "createUser", "POST", 201, location="/users/alice1", body={"name": "alice1"})
    slow = rec(2, "deleteUser", "DELETE", 204, pp={"username": "alice1"}, elapsed_ms=9000)
    assert [f.evidence["sub"] for f in lifecycle([create, slow], ops, slow_ms=2000)] == ["delete_slow"]
    assert lifecycle([create, slow], ops, slow_ms=0) == []
    other = rec(2, "deleteUser", "DELETE", 500, pp={"username": "never-created"})
    assert lifecycle([create, other], ops) == []  # not a resource this trace created


# ---- consistency: restcountries#116 shape (synthetic data, no real names) ----------------------

def rec_(code, name, native, tr, langs=("xx",)):
    return {"alpha2Code": code, "name": name, "nativeName": native, "languages": [{"iso639_1": lng} for lng in langs],
            "translations": tr}


def subs(body, only=None):
    return {v["sub"] for v in consistency_violations(body, only)}


def test_script_helpers():
    assert lang_code("zh-CN") == "zh" and lang_code("fa") == "fa"
    assert set(scripts("Abc мир")) == {"LATIN", "CYRILLIC"} and set(scripts("日本語かな")) == {"HAN", "HIRAGANA"}


def test_consistent_data_has_no_violations():
    body = [rec_("AA", "Xland", "Xland", {"de": "Xland", "ru": "Иксланд", "fa": "ایکسلند", "ja": "エックス"}),
            rec_("BB", "Yland", "Yland", {"de": "Yland", "ru": "Игрекланд", "fa": "ایگرک", "ja": "ワイ"})]
    assert consistency_violations(body) == []


def test_script_mismatch_and_mixed_script():
    body = [rec_("AA", "Xland", "Xland", {"ru": "Xland", "de": "Xland", "fa": "ایکس Xland"})]
    s = consistency_violations(body)
    assert {(v["sub"], v["lang"]) for v in s} == {("script_mismatch", "ru"), ("script_mismatch", "fa")}  # also covers mixes
    assert subs(body, ["mixed_script"]) == set()
    mixed = consistency_violations([rec_("AA", "X", "X", {"zz": "Xland Иксланд", "de": "Xland"})])
    assert [v["sub"] for v in mixed] == ["mixed_script"]  # unknown language: only mixing is judged
    assert consistency_violations([rec_("AA", "X", "X", {"zz": "Иксланд", "de": "Xland"})]) == []


def test_duplicate_translation_across_records():
    body = [rec_("AA", "Xland", "Xland", {"de": "Gleich", "fr": "Xland"}), rec_("BB", "Yland", "Yland", {"de": "gleich", "fr": "Yland"})]
    (v,) = consistency_violations(body)
    assert v["sub"] == "duplicate_translation" and v["lang"] == "de" and "alpha2Code=AA" in v["detail"]
    assert consistency_violations([body[0], body[0]]) == []  # the same record twice is not a conflict


def test_orthography_mix_and_outlier():
    persian, arabic = "کیمیا", "كيمياء"  # kaf/yeh forms of the two orthographies
    assert subs([rec_("AA", "X", "X", {"fa": persian + arabic, "de": "X"})]) == {"mixed_orthography"}
    body = [rec_(f"C{n}", f"N{n}", f"N{n}", {"fa": f"{persian}{n}", "de": f"d{n}"}) for n in range(8)]
    body[3]["translations"]["fa"] = arabic + "z"
    out = [v for v in consistency_violations(body) if v["sub"] == "orthography_outlier"]
    assert [v["record"] for v in out] == ["alpha2Code=C3"]


def test_native_name_conflict_uses_declared_languages():
    body = [rec_("AA", "Xland", "Иксланд", {"ru": "Иксланд", "de": "Xland"}, langs=("ru",)),
            rec_("BB", "Yland", "Yland", {"ru": "Игрекланд", "de": "Yland"}, langs=("ru",))]
    out = consistency_violations(body)
    assert [v["sub"] for v in out] == ["native_name_conflict"] and out[0]["record"] == "alpha2Code=BB"


def test_consistency_oracle_is_opt_in_and_builds_reproducer(tmp_path):
    from fastapi import FastAPI
    app = FastAPI()
    data = [rec_("AA", "Xland", "Xland", {"ru": "Xland", "de": "Xland"}), rec_("BB", "Yland", "Yland", {"ru": "Игрек", "de": "Yland"})]

    @app.get("/all")
    def all_():
        return data
    spec = "openapi: 3.0.3\ninfo: {title: t, version: '1'}\npaths:\n  /all:\n    get:\n      operationId: getAll\n      responses: {'200': {description: ok}}\n"
    _, _, off = fuzz(tmp_path / "off", spec, app)
    assert not by_layer(off, "consistency")
    out, _, on = fuzz(tmp_path / "on", spec, app, extra_oracles=["consistency"])
    (f,) = by_layer(on, "consistency")
    assert f.evidence["sub"] == "script_mismatch" and f.evidence["examples"][0]["lang"] == "ru"
    assert f.evidence["expect"] == {"kind": "no_conflict", "subs": ["script_mismatch"]}
    py = (out / "reproducers" / f"test_{f.fingerprint}.py").read_text()
    assert "consistency_violations" in py
    compile(py, "t.py", "exec")
    assert consistency_violations(data, ["script_mismatch"])  # what the reproducer asserts is empty fails on this data


# ---- blocked: signal-cli#387 shape ---------------------------------------------------------

def test_blocked_classification():
    c = lambda st, resp, hdrs=None: classify(st, resp, hdrs, POLICY)
    assert c(412, "") == "status:412" and c(428, {}) == "status:428"
    assert c(400, {"error": "User +49 is not registered."}).startswith("pattern:")
    assert c(500, "Failed: account not linked to a device").startswith("pattern:")
    assert c(401, "", {}) == "auth_required" and c(403, "", None) == "auth_required"
    assert c(403, "", {"X-Token": "<redacted>"}) is None  # credentials were presented
    assert c(500, "NullPointerException") is None and c(200, "not registered") is None and c(None, "x") is None
    assert classify(400, "need quota zebra", {}, BlockedPolicy.build([r"quota\s+zebra"])).startswith("pattern:")
    assert BlockedPolicy.build(["("]).patterns  # a bad extra pattern is skipped, defaults stay


def test_unregistered_number_is_blocked_not_a_bug_or_a_miss(tmp_path):
    app = signal_like_app.create_app()
    out, recs, findings = fuzz(tmp_path, signal_like_app.SPEC, app)  # fallback number "0": not registered
    rep = json.loads((out / "blocked.json").read_text())
    assert rep["count"] == len(recs) and set(rep["ops"]) == {"createGroup", "deleteGroup"}
    assert rep["policy"] == "report" and any(r.startswith("pattern:") for r in rep["by_reason"])
    assert any(f.layer == "L1" for f in findings)  # report policy keeps v1 findings; they are labeled by blocked.json
    summary = json.loads((out / "summary.json").read_text())
    assert summary["blocked"]["count"] == rep["count"]
    _, _, excl = fuzz(tmp_path / "x", signal_like_app.SPEC, app, blocked_policy="exclude")
    assert not excl
    assert json.loads((tmp_path / "x" / "runs").iterdir().__next__().joinpath("blocked.json").read_text())["excluded_findings"] >= 1


def test_registered_number_unblocks_and_finds_the_real_bug(tmp_path):
    app = signal_like_app.create_app()
    out, recs, findings = fuzz(tmp_path, signal_like_app.SPEC, app, fixed_params={"number": signal_like_app.REGISTERED},
                               correlate=True, blocked_policy="exclude", extra_oracles=["lifecycle"])
    assert json.loads((out / "blocked.json").read_text())["count"] == 0
    assert all(r.request["path_params"]["number"] == signal_like_app.REGISTERED for r in recs)
    delete = next(r for r in recs if r.op_id == "deleteGroup")
    assert delete.status == 500 and delete.request["path_params"]["groupid"].startswith("group.")  # correlated id
    assert any(f.layer == "L1" and recs[f.trace_indices[-1]].op_id == "deleteGroup" for f in findings)
    _, _, patched = fuzz(tmp_path / "p", signal_like_app.SPEC, signal_like_app.create_app(delete_fixed=True),
                         fixed_params={"number": signal_like_app.REGISTERED}, correlate=True, extra_oracles=["lifecycle"])
    assert not [f for f in patched if f.layer in ("L1", "lifecycle")]


def test_auth_required_is_blocked_and_never_a_lifecycle_finding(tmp_path):
    out, _, findings = fuzz(tmp_path, owner_auth_app.SPEC, owner_auth_app.create_app(), correlate=True,
                               header_scope="op-level", extra_oracles=["lifecycle"])  # no credentials at all
    rep = json.loads((out / "blocked.json").read_text())
    assert rep["by_reason"].get("auth_required", 0) >= 1 and "deleteUser" in rep["ops"]
    assert not by_layer(findings, "lifecycle")


def test_report_helper_ignores_mutations():
    r = TraceRecord(step=1, user="a", op_id="o", method="POST", url="/x", status=412, mutation="boundary:x",
                    request={"path_params": {}, "query": {}, "body": None, "headers": {}})
    assert blocked_report([r], POLICY)["count"] == 0


# ---- CLI --------------------------------------------------------------------------------------

def test_cli_flags(tmp_path, monkeypatch):
    monkeypatch.setenv("CATENA_RUNS_DIR", str(tmp_path / "runs"))
    spec = tmp_path / "s.yaml"
    spec.write_text(signal_like_app.SPEC)
    base = ["fuzz", "--spec", str(spec), "--no-semantic", "--dry-run"]
    ok = CliRunner().invoke(cli, [*base, "--oracle", "lifecycle", "--oracle", "consistency", "--slow-ms", "2000",
                                  "--blocked-policy", "exclude", "--blocked-pattern", "zebra", "--param", "number=+49"])
    assert ok.exit_code == 0, ok.output
    for bad in (["--oracle", "nope"], ["--blocked-policy", "x"], ["--param", "novalue"]):
        assert CliRunner().invoke(cli, [*base, *bad]).exit_code != 0
    h = CliRunner().invoke(cli, ["fuzz", "--help"], env={"COLUMNS": "250"}).output
    assert all(f in h for f in ("--oracle", "--blocked-policy", "--param", "--slow-ms"))
    s = Settings()
    assert (s.extra_oracles, s.blocked_policy, s.fixed_params, s.lifecycle_slow_ms) == ([], "report", {}, 0)  # v1 defaults


def test_unknown_extra_oracle_rejected():
    import pytest
    with pytest.raises(ValueError):
        run_oracles([], {}, extra=["bogus"])
