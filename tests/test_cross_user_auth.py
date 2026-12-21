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
    return run_fuzz(s, g, tokens=tokens, transport=httpx.ASGITransport(app=create_app(enforce)))[1]


def swapped(recs):
    return [r for r in recs if r.mutation == "cross_user_token"]


def unauthorized(recs):
    """Cross-user requests the server accepted. There is no oracle for this yet, so it is read from the trace."""
    return [r for r in swapped(recs) if r.status is not None and 200 <= r.status < 300]


def test_swap_uses_user_b_token_and_unenforced_access_succeeds(tmp_path):
    recs = fuzz(tmp_path, enforce=False)
    assert all(r.request["headers"]["Authorization"] == "Bearer ta" for r in recs if r.mutation is None)
    sw = swapped(recs)
    assert sw and all(r.request["headers"]["Authorization"] == "Bearer tb" for r in sw)
    bad = unauthorized(recs)
    assert bad and bad[0].method == "DELETE" and bad[0].status == 204  # bob deleted alice's item


def test_enforced_owner_rejects_swapped_token(tmp_path):
    recs = fuzz(tmp_path, enforce=True)
    sw = swapped(recs)
    assert sw and {r.status for r in sw} == {403}
    assert not unauthorized(recs)
    assert not [r for r in recs if r.mutation is None and r.status in (401, 403)]  # the owner is never blocked


def test_single_token_never_swaps(tmp_path):
    assert not swapped(fuzz(tmp_path, enforce=False, tokens={"a": "ta"}))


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
