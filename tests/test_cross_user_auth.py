import json
import socket
import sys
from pathlib import Path

import httpx
from typer.testing import CliRunner

from catena.benchmark import running
from catena.cli import app as cli
from catena.config import Settings
from catena.dependency_graph import DependencyGraph
from catena.fuzz_core import run_fuzz
from catena.oracles import auth_cross_user
from catena.sequence_runner import TraceRecord
from catena.spec_parser import parse_file
from tests.multiuser_app import create_app

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "benchmark" / "specs" / "example-service" / "openapi.yaml"
APP = ROOT / "tests" / "multiuser_app.py"
TOKENS = {"a": "ta", "b": "tb"}


def fuzz(tmp_path, enforce, tokens=TOKENS):
    s = Settings(target_url="http://svc", spec_path=str(SPEC), seeds=[1], runs_dir=str(tmp_path / "runs"),
                 cache_dir=str(tmp_path / "cache"))
    g = DependencyGraph(parse_file(SPEC), use_semantic=False)
    return run_fuzz(s, g, tokens=tokens, transport=httpx.ASGITransport(app=create_app(enforce)))


def swapped(recs):
    return [r for r in recs if r.mutation == "cross_user_token"]


def auth_findings(findings):
    return [f for f in findings if f.layer == "auth"]


def unauthorized(recs):
    """Cross-user requests the server accepted. There is no oracle for this yet, so it is read from the trace."""
    return [r for r in swapped(recs) if r.status is not None and 200 <= r.status < 300]


def test_swap_uses_user_b_token_and_unenforced_access_succeeds(tmp_path):
    out, recs, findings = fuzz(tmp_path, enforce=False)
    assert all(r.request["headers"]["Authorization"] == "Bearer ta" for r in recs if r.mutation is None)
    sw = swapped(recs)
    assert sw and all(r.request["headers"]["Authorization"] == "Bearer tb" for r in sw)
    bad = unauthorized(recs)
    assert bad and bad[0].method == "DELETE" and bad[0].status == 204  # bob deleted alice's item

    (f,) = auth_findings(findings)
    assert (f.severity, f.evidence["sub"], f.evidence["op_id"]) == ("high", "cross_user_access", "delete_item")
    assert f.trace_indices == [recs.index(bad[0])]
    sh = (out / "reproducers" / f"repro_{f.fingerprint}.sh").read_text()  # reproducer replays the swap
    assert "Bearer tb" in sh and "-X DELETE" in sh and "-X POST" in sh
    assert "Bearer tb" in (out / "reproducers" / f"test_{f.fingerprint}.py").read_text()
    _, _, again = fuzz(tmp_path / "again", enforce=False)
    assert auth_findings(again)[0].fingerprint == f.fingerprint  # stable across runs


def test_enforced_owner_rejects_swapped_token(tmp_path):
    out, recs, findings = fuzz(tmp_path, enforce=True)
    sw = swapped(recs)
    assert sw and {r.status for r in sw} == {403}
    assert not unauthorized(recs) and not auth_findings(findings)
    assert not [r for r in recs if r.mutation is None and r.status in (401, 403)]  # the owner is never blocked


def test_single_token_never_swaps(tmp_path):
    _, recs, findings = fuzz(tmp_path, enforce=False, tokens={"a": "ta"})
    assert not swapped(recs) and not auth_findings(findings)


def rec(status, mutation, op_id="get_item"):
    return TraceRecord(step=1, user="a", op_id=op_id, method="GET", url="/items/1", status=status, mutation=mutation,
                       request={"path_params": {}, "query": {}, "body": None, "headers": {}})


def test_oracle_only_flags_accepted_swaps():
    ops = {}
    flagged = lambda r: [f.fingerprint for f in auth_cross_user([r], ops)]
    assert flagged(rec(200, "cross_user_token")) and flagged(rec(204, "cross_user_token"))
    assert not flagged(rec(403, "cross_user_token")) and not flagged(rec(401, "cross_user_token"))
    assert not flagged(rec(404, "cross_user_token")) and not flagged(rec(None, "cross_user_token"))
    assert not flagged(rec(200, None)) and not flagged(rec(200, "boundary:name"))
    assert flagged(rec(200, "cross_user_token")) == flagged(rec(201, "cross_user_token"))  # per op_id, not status
    assert flagged(rec(200, "cross_user_token")) != flagged(rec(200, "cross_user_token", op_id="delete_item"))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_cli_flags_trigger_swap_against_live_server(tmp_path, monkeypatch):
    monkeypatch.setenv("CATENA_RUNS_DIR", str(tmp_path / "runs"))
    monkeypatch.setenv("CATENA_CACHE_DIR", str(tmp_path / "cache"))
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    with running(f"{sys.executable} {APP} --port {port}", base):
        r = CliRunner().invoke(cli, ["fuzz", "--spec", str(SPEC), "--target", base, "--no-semantic", "--seeds", "1",
                                     "--token-a", "ta", "--token-b", "tb"])
    assert r.exit_code == 0, r.output
    (run_dir,) = (tmp_path / "runs").iterdir()
    recs = [json.loads(l) for l in (run_dir / "traces.jsonl").read_text().splitlines()]
    sw = [x for x in recs if x["mutation"] == "cross_user_token"]
    assert sw and all(x["request"]["headers"]["Authorization"] == "Bearer tb" for x in sw)
    assert any(200 <= x["status"] < 300 for x in sw)  # server accepted bob's token on alice's item
    found = json.loads((run_dir / "findings.json").read_text())
    assert [(f["layer"], f["evidence"]["sub"]) for f in found if f["layer"] == "auth"] == [("auth", "cross_user_access")]
