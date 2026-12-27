"""Phase 3 benchmark matrix: normalization, matched settings, secret hygiene, and a real-process run on the demo target."""
import argparse
import csv
import importlib
import json
import re
import shlex
import socket
import sys
from pathlib import Path

import pytest
import yaml

from benchmarks import run_benchmark
from catena.benchmark import Target
from catena.benchrun import (
    COLUMNS,
    VARIANTS,
    expand,
    har_blocked,
    load_matrix_targets,
    normalize,
    run_matrix,
    target_settings,
)
from catena.blocked import BlockedPolicy

ROOT = Path(__file__).resolve().parents[1]
TARGETS = ROOT / "benchmarks" / "targets.yaml"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def demo_targets(tmp_path, port):
    cmd = f"{sys.executable} {ROOT}/benchmark/demo_buggy_api.py --mode %s --port {port}"
    p = tmp_path / "targets.yaml"
    p.write_text(yaml.safe_dump({"targets": [{
        "name": "demo-items", "bug_id": "demo-1", "spec_path": str(ROOT / "benchmark/specs/example-service/openapi.yaml"),
        "base_url": f"http://127.0.0.1:{port}", "buggy_cmd": cmd % "buggy", "patched_cmd": cmd % "patched",
        "bug_ops": ["update_item"], "ground_truth": "PUT drops the update", "settings": {"extra_oracles": ["lifecycle"]}}]}))
    return p


# ---- normalization ------------------------------------------------------------------------

@pytest.mark.parametrize(("verdict", "blocked_ops", "n", "bug_ops", "expected"), [
    ({"a": "TP", "b": "FP"}, set(), 0, [], (1, 1, 0, 0)),
    ({}, set(), 0, [], (0, 0, 1, 0)),  # nothing found, nothing blocked: a miss
    ({}, {"deleteGroup"}, 4, ["deleteGroup"], (0, 0, 0, 1)),  # bug op blocked: not a miss
    ({}, {"other"}, 4, ["deleteGroup"], (0, 0, 1, 0)),  # blocked elsewhere: the bug op was reachable
    ({}, {"x"}, 2, [], (0, 0, 0, 1)),  # no bug_ops listed: any blocked request counts
    ({"a": "TP"}, {"deleteGroup"}, 4, ["deleteGroup"], (1, 0, 0, 0)),  # found despite blocked requests
    ({"a": "FP"}, {"deleteGroup"}, 4, ["deleteGroup"], (0, 1, 0, 1)),
])
def test_normalize(verdict, blocked_ops, n, bug_ops, expected):
    r = normalize(verdict, blocked_ops, n, bug_ops)
    assert (r["tp"], r["fp"], r["fn"], r["blocked"]) == expected


def test_normalize_without_verification_is_unknown():
    assert normalize(None, {"x"}, 3, []) == {"tp": None, "fp": None, "fn": None, "blocked": None}


# ---- config handling ----------------------------------------------------------------------

def test_expand(monkeypatch):
    monkeypatch.setenv("BENCH_X", "val")
    monkeypatch.delenv("BENCH_UNSET", raising=False)
    assert expand({"a": ["${BENCH_X}-${BENCH_UNSET:-d}"], "n": 3}) == {"a": ["val-d"], "n": 3}
    with pytest.raises(KeyError):
        expand("${BENCH_UNSET}")


def test_shipped_targets_cover_the_three_cases(monkeypatch):
    monkeypatch.delenv("DEFECTS4REST", raising=False)
    ts = load_matrix_targets(TARGETS)
    assert [t.bug_id for t in ts] == ["envirocar-45", "restcountries-116", "signal-387"]
    assert all("defects4rest checkout" in t.buggy_cmd and "--patched" in t.patched_cmd and t.ground_truth for t in ts)
    assert all("~" not in t.spec_path and "${" not in t.spec_path for t in ts)
    assert load_matrix_targets(TARGETS, "signal-387")[0].settings["fixed_params"]["number"].startswith("${SIGNAL_NUMBER")
    assert "consistency" in ts[1].settings["extra_oracles"] and "lifecycle" in ts[0].settings["extra_oracles"]


def test_variant_settings_are_matched_and_secret(tmp_path, monkeypatch):
    monkeypatch.setenv("ENVIROCAR_TOKEN", "bench-secret-token")
    monkeypatch.setenv("ENVIROCAR_USER", "bench-user")
    t = load_matrix_targets(TARGETS, "envirocar-45")[0]
    rules, ai = (target_settings(t, [4, 5], tmp_path, v) for v in ("catena-rules", "catena-ai"))
    assert (rules.seeds, rules.target_url, rules.header_scope, rules.extra_oracles) == (ai.seeds, ai.target_url, ai.header_scope, ai.extra_oracles)
    assert not (rules.slm_enabled or rules.advisor_enabled) and ai.slm_enabled and ai.advisor_enabled
    assert rules.runs_dir != ai.runs_dir and rules.cache_dir != ai.cache_dir  # no shared repair cache between variants
    assert rules.custom_headers["X-Token"].get_secret_value() == "bench-secret-token"
    assert "bench-secret-token" not in repr(rules) and "bench-secret-token" not in rules.model_dump_json()


# ---- matrix -------------------------------------------------------------------------------

def test_dry_run_outputs_and_manifest(tmp_path, monkeypatch):
    monkeypatch.setenv("ENVIROCAR_TOKEN", "bench-secret-token")
    monkeypatch.delenv("ENVIROCAR_USER", raising=False)  # a dry run never needs the secrets
    out = tmp_path / "o"
    s = run_matrix(load_matrix_targets(TARGETS), [1, 2], 5, out, dry_run=True)
    rows = list(csv.DictReader((out / "summary.csv").open()))
    assert len(rows) == 3 * len(VARIANTS) and set(rows[0]) == set(COLUMNS)
    assert {r["status"] for r in rows} == {"dry_run"} and {r["seeds"] for r in rows} == {"1 2"} and {r["budget_s"] for r in rows} == {"5"}
    m = json.loads((out / "summary.json").read_text())["manifest"]
    assert m["seeds"] == [1, 2] and m["variants"] == list(VARIANTS) and m["python"]
    assert "bench-secret-token" not in (out / "summary.json").read_text() + (out / "summary.csv").read_text()
    assert s["totals"]["catena-rules"]["tp"] is None


def test_unknown_variant_and_cell_errors_are_contained(tmp_path):
    with pytest.raises(ValueError):
        run_matrix([], [1], 1, tmp_path, ["nope"])
    t = Target(name="x", bug_id="x-1", spec_path=str(tmp_path / "missing.yaml"), base_url="http://127.0.0.1:9", buggy_cmd="true", patched_cmd="true")
    s = run_matrix([t], [1], 1, tmp_path / "o", ["catena-rules"])
    (row,) = s["rows"]
    assert row["status"] == "error" and row["tp"] is None and row["fn"] is None  # an error is never counted as a miss


def test_ai_variant_is_skipped_without_endpoint(tmp_path, monkeypatch):
    monkeypatch.delenv("CATENA_SLM_BASE_URL", raising=False)
    monkeypatch.delenv("CATENA_SLM_MODEL", raising=False)
    t = load_matrix_targets(demo_targets(tmp_path, free_port()))[0]
    s = run_matrix([t], [1], 5, tmp_path / "o", ["catena-ai"])
    (row,) = s["rows"]
    assert row["status"] == "skipped" and row["fn"] is None and "LLM" in row["note"]


def test_real_processes_demo_target_rules_only(tmp_path, monkeypatch):
    monkeypatch.delenv("CATENA_SLM_BASE_URL", raising=False)
    t = demo_targets(tmp_path, free_port())
    rc = run_benchmark.main(["--targets", str(t), "--variants", "catena-rules", "--seeds", "1,2,3", "--budget", "60", "--out", str(tmp_path / "o")])
    assert rc == 0
    (row,) = json.loads((tmp_path / "o" / "summary.json").read_text())["rows"]
    assert row["status"] == "ok" and row["variant"] == "catena-rules"
    assert row["tp"] >= 1 and row["fn"] == 0 and row["blocked"] == 0  # the stale-PUT bug is a verified TP
    assert row["requests"] > 0 and row["blocked_requests"] == 0 and row["advisor_calls"] is None
    assert next(csv.DictReader((tmp_path / "o" / "summary.csv").open()))["tp"] == str(row["tp"])


def test_cli_dry_run(tmp_path, capsys):
    assert run_benchmark.main(["--dry-run", "--out", str(tmp_path / "o"), "--bug-id", "signal-387", "--variants", "catena-rules"]) == 0
    assert "catena-rules" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        run_benchmark.main(["--dry-run", "--bug-id", "nope", "--out", str(tmp_path / "p")])


def test_har_blocked_matches_catena_semantics():
    hdr = lambda *names: [{"name": n, "value": "v"} for n in ("Accept", "User-Agent", *names)]
    entries = [{"status": 403, "resp": "", "req_headers": hdr()},  # nothing credential-like sent
               {"status": 403, "resp": "", "req_headers": hdr("X-Token")},  # credentials sent: a real rejection
               {"status": 500, "resp": "User +1 is not registered.", "req_headers": hdr("X-Token")},
               {"status": 500, "resp": "NullPointerException", "req_headers": hdr()},
               {"status": 200, "resp": "not registered", "req_headers": hdr()}]
    got = har_blocked(entries, BlockedPolicy.build(), {"x-token"})
    assert [entries.index(e) for e in got] == [0, 2]


def test_real_processes_schemathesis_normalizes_to_a_miss(tmp_path):
    t = demo_targets(tmp_path, free_port())
    run_benchmark.main(["--targets", str(t), "--variants", "schemathesis", "--seeds", "1", "--budget", "30", "--out", str(tmp_path / "o")])
    (row,) = json.loads((tmp_path / "o" / "summary.json").read_text())["rows"]
    assert row["variant"] == "schemathesis" and row["status"] in ("ok", "timeout") and row["requests"] > 0
    assert (row["tp"], row["fn"], row["blocked"]) == (0, 1, 0)  # only 5xx are oracles for it; the stale PUT is not one


# ---- targets.yaml: teardown syntax, fail-fast secrets, spec paths ----------------------------

def checkout_commands(t):
    """(deploy, teardown) `defects4rest checkout ...` argument lists found in a target's buggy/patched commands."""
    out = []
    for cmd in (t.buggy_cmd, t.patched_cmd):
        found = re.findall(r"defects4rest (checkout [^\";&']+)", cmd)
        out.append([shlex.split(x) for x in found])
    return out


def checkout_parser():
    """Same grammar as defects4rest/cli.py: a version flag is required, --clean/--stop/--no-deploy are mutually exclusive."""
    p = argparse.ArgumentParser(prog="checkout", exit_on_error=False)
    p.add_argument("checkout")
    p.add_argument("-p", required=True)
    p.add_argument("-i", type=int, required=True)
    v = p.add_mutually_exclusive_group(required=True)
    v.add_argument("--buggy", action="store_true")
    v.add_argument("--patched", type=int, nargs="?", const=1)
    d = p.add_mutually_exclusive_group()
    d.add_argument("--no-deploy", action="store_true")
    d.add_argument("--stop", action="store_true")
    d.add_argument("--clean", action="store_true")
    return p


def test_teardown_uses_clean_with_a_version_flag(monkeypatch):
    monkeypatch.delenv("DEFECTS4REST", raising=False)
    parser = checkout_parser()
    for t in load_matrix_targets(TARGETS):
        for mode, cmds in zip(("--buggy", "--patched"), checkout_commands(t), strict=True):
            assert len(cmds) == 2, t.bug_id
            teardown, deploy = cmds  # the trap is written first, the deploy second
            a_td, a_dp = parser.parse_args(teardown), parser.parse_args(deploy)
            assert a_td.clean and not a_td.stop and getattr(a_td, mode[2:]) and a_td.p == a_dp.p and a_td.i == a_dp.i
            assert not a_dp.clean and getattr(a_dp, mode[2:])
        assert "--stop" not in t.buggy_cmd + t.patched_cmd
    with pytest.raises(argparse.ArgumentError):
        parser.parse_args(["checkout", "-p", "x", "-i", "1", "--clean"])  # the old bare form is invalid


@pytest.mark.skipif(not (Path.home() / "benchmarks/Defects4REST/defects4rest/cli.py").exists(), reason="Defects4REST checkout not present")
def test_teardown_commands_parse_with_the_real_defects4rest_cli(monkeypatch):
    from unittest import mock
    root = str(Path.home() / "benchmarks/Defects4REST")
    monkeypatch.syspath_prepend(root)
    for _ in range(30):  # the CLI imports heavy deployment deps that are irrelevant for argument parsing
        try:
            cli = importlib.import_module("defects4rest.cli")
            break
        except ModuleNotFoundError as e:
            monkeypatch.setitem(sys.modules, e.name, mock.MagicMock())
    else:
        pytest.skip("defects4rest.cli not importable")
    calls = []
    monkeypatch.setattr(cli.checkout, "run", lambda **kw: calls.append(kw))
    monkeypatch.delenv("DEFECTS4REST", raising=False)
    for t in load_matrix_targets(TARGETS):
        for cmds in checkout_commands(t):
            for args in cmds:
                monkeypatch.setattr(sys, "argv", ["defects4rest", *args])
                cli.main()
    assert [c["action"] for c in calls] == ["clean", "deploy"] * 6 and all(c["buggy"] or c["patched"] for c in calls)


def test_enviroCar_headers_fail_fast_without_secrets(tmp_path, monkeypatch):
    monkeypatch.delenv("ENVIROCAR_USER", raising=False)
    monkeypatch.delenv("ENVIROCAR_TOKEN", raising=False)
    t = load_matrix_targets(TARGETS, "envirocar-45")[0]
    with pytest.raises(KeyError, match="set ENVIROCAR_USER"):
        target_settings(t, [1], tmp_path, "catena-rules")
    monkeypatch.setenv("ENVIROCAR_USER", "u")
    with pytest.raises(KeyError, match="set ENVIROCAR_TOKEN"):
        target_settings(t, [1], tmp_path, "catena-rules")
    monkeypatch.setenv("ENVIROCAR_TOKEN", "")  # empty counts as unset, like the shell's :?
    with pytest.raises(KeyError, match="set ENVIROCAR_TOKEN"):
        target_settings(t, [1], tmp_path, "catena-rules")
    assert "placeholder" not in TARGETS.read_text() and ":-nobody" not in TARGETS.read_text()


def test_shipped_spec_paths_exist_when_defects4rest_is_present(monkeypatch):
    monkeypatch.delenv("DEFECTS4REST", raising=False)
    root = Path.home() / "benchmarks/Defects4REST"
    if not root.exists():
        pytest.skip("Defects4REST checkout not present")
    for t in load_matrix_targets(TARGETS):
        assert Path(t.spec_path).is_file(), t.spec_path
        assert Path(t.spec_path).parent.name.endswith("#" + t.bug_id.rsplit("-", 1)[1])


def test_expand_shell_semantics(monkeypatch):
    monkeypatch.setenv("E_SET", "v")
    monkeypatch.setenv("E_EMPTY", "")
    monkeypatch.delenv("E_UNSET", raising=False)
    assert expand("${E_SET:?m}|${E_UNSET:-d}|${E_EMPTY:-d}|${E_EMPTY}") == "v|d|d|"
    with pytest.raises(KeyError, match="custom message"):
        expand("${E_EMPTY:?custom message}")
    with pytest.raises(KeyError, match="E_UNSET"):
        expand("${E_UNSET:?}")
