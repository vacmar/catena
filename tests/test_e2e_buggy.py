import importlib.util
import json
import socket
import subprocess
import sys
from pathlib import Path

import httpx
from typer.testing import CliRunner

from catena.benchmark import Target, pytest_check, run_checks, verdicts
from catena.cli import app as cli
from catena.config import Settings
from catena.dependency_graph import DependencyGraph
from catena.error_repair import RepairEngine, http_slm
from catena.fuzz_core import run_fuzz
from catena.spec_parser import Operation, parse_file

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "benchmark" / "demo_buggy_api.py"
SPEC = ROOT / "benchmark" / "specs" / "example-service" / "openapi.yaml"


def demo_app(mode):
    spec = importlib.util.spec_from_file_location("demo_buggy_api", DEMO)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m.create_app(mode)


def fuzz(tmp_path, mode, tokens=None):
    s = Settings(target_url="http://demo", spec_path=str(SPEC), seeds=[1, 2, 3],
                 runs_dir=str(tmp_path / "runs"), cache_dir=str(tmp_path / "cache"))
    g = DependencyGraph(parse_file(SPEC), use_semantic=False)
    return run_fuzz(s, g, tokens=tokens, transport=httpx.ASGITransport(app=demo_app(mode)))


def stale(findings):
    return [f for f in findings if f.layer == "L3" and f.evidence["sub"] == "update_read"]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_buggy_found_patched_clean(tmp_path):
    _, _, bad = fuzz(tmp_path / "b", "buggy")
    _, _, good = fuzz(tmp_path / "p", "patched")
    f = stale(bad)[0]
    assert f.evidence["mismatch"]["name"] == {"written": "a-upd", "read": "a"}
    assert not stale(good)


def test_reproducers_and_replay_verdict(tmp_path):
    out, _, findings = fuzz(tmp_path, "buggy")
    fp = stale(findings)[0].fingerprint
    sh, py = out / "reproducers" / f"repro_{fp}.sh", out / "reproducers" / f"test_{fp}.py"
    assert subprocess.run(["bash", "-n", str(sh)]).returncode == 0
    assert "curl -sS -X PUT" in sh.read_text()

    port = free_port()
    cmd = lambda mode: f"{sys.executable} {DEMO} --mode {mode} --port {port}"
    t = Target(name="demo", bug_id="demo-1", spec_path=str(SPEC), base_url=f"http://127.0.0.1:{port}",
               buggy_cmd=cmd("buggy"), patched_cmd=cmd("patched"))
    res = run_checks(t, {fp: pytest_check(py)})
    assert res == {"buggy": {fp: "fail"}, "patched": {fp: "pass"}}
    assert verdicts(res) == {fp: "TP"}


def test_token_swap_fires_with_both_tokens(tmp_path):
    _, recs, _ = fuzz(tmp_path / "two", "patched", tokens={"a": "ta", "b": "tb"})
    swapped = [r for r in recs if r.mutation == "cross_user_token"]
    assert swapped and all(r.request["headers"]["Authorization"] == "Bearer tb" for r in swapped)
    assert all(r.request["headers"].get("Authorization") == "Bearer ta" for r in recs if r.mutation is None)
    _, recs1, _ = fuzz(tmp_path / "one", "patched", tokens={"a": "ta"})
    assert not [r for r in recs1 if r.mutation == "cross_user_token"]


def test_cli_token_flags(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr("catena.fuzz_core.run_fuzz", lambda s, g, **kw: seen.append(kw["tokens"]) or (tmp_path, [], []))
    base = ["fuzz", "--spec", str(SPEC), "--no-semantic"]
    r = CliRunner()
    assert r.invoke(cli, base + ["--token-a", "ta", "--token-b", "tb"]).exit_code == 0
    assert r.invoke(cli, base + ["--token-a", "ta"]).exit_code == 0
    assert r.invoke(cli, base).exit_code == 0
    assert seen == [{"a": "ta", "b": "tb"}, {"a": "ta"}, None]


OP = lambda i: Operation(op_id=i, method="POST", path="/x", request_schema={"type": "object", "properties": {}})


def test_slm_endpoint_budget_cap(tmp_path):
    calls = []
    s = Settings(cache_dir=str(tmp_path), slm_enabled=True, slm_max_retries=2, slm_endpoint_budget=3)
    e = RepairEngine(s, lambda p: calls.append(p) or "not json")
    assert e.repair(OP("a"), {}, 400, {"error": "one"}) is None and len(calls) == 2
    assert e.repair(OP("a"), {}, 400, {"error": "two"}) is None and len(calls) == 3  # 1 left
    assert e.repair(OP("a"), {}, 400, {"error": "three"}) is None and len(calls) == 3  # exhausted
    assert e.repair(OP("b"), {}, 400, {"error": "one"}) is None and len(calls) == 5  # separate budget
    assert e.spent == {"a": 3, "b": 2}


def test_http_slm_backend_and_wiring(tmp_path, monkeypatch):
    seen = {}

    def handler(req: httpx.Request) -> httpx.Response:
        seen["url"], seen["body"], seen["auth"] = str(req.url), json.loads(req.content), req.headers.get("authorization")
        return httpx.Response(200, json={"choices": [{"message": {"content": '{"unit": "kg"}'}}]})

    slm = http_slm("http://ollama:11434/v1/", "llama3", "k", transport=httpx.MockTransport(handler))
    e = RepairEngine(Settings(cache_dir=str(tmp_path), slm_enabled=True), slm)
    assert e.repair(OP("a"), {"a": 1}, 400, {"error": "x"}) == {"a": 1, "unit": "kg"}
    assert seen["url"] == "http://ollama:11434/v1/chat/completions" and seen["auth"] == "Bearer k"
    assert seen["body"]["model"] == "llama3" and seen["body"]["response_format"] == {"type": "json_object"}

    monkeypatch.setenv("CATENA_SLM_BASE_URL", "http://localhost:11434/v1")
    monkeypatch.setenv("CATENA_SLM_MODEL", "llama3")
    assert RepairEngine(Settings(slm_enabled=True)).slm is not None
    assert RepairEngine(Settings(slm_enabled=False)).slm is None  # rules-only default
    assert RepairEngine(Settings(slm_enabled=False)).repair(OP("a"), {}, 400, {"error": "x"}) is None
