import socket
import sys
import time
from pathlib import Path

from fastapi.testclient import TestClient

from catena.benchmark import running
from catena.server import create_app

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "benchmark" / "demo_buggy_api.py"
SPEC = ROOT / "benchmark" / "specs" / "example-service" / "openapi.yaml"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_complete(c, run_id, timeout=90):
    end = time.time() + timeout
    while time.time() < end:
        r = next(r for r in c.get("/runs").json() if r["run_id"] == run_id)
        if r["complete"]:
            return r
        time.sleep(0.5)
    raise AssertionError("run did not complete")


def test_start_run_end_to_end(tmp_path):
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    c = TestClient(create_app(tmp_path))
    with running(f"{sys.executable} {DEMO} --mode buggy --port {port}", base):
        r = c.post("/runs", json={"target_url": base, "spec_path": str(SPEC), "seeds": [1], "budget_s": 60})
        assert r.status_code == 201
        run_id = r.json()["run_id"]
        info = wait_complete(c, run_id)
    assert info["summary"]["seeds"] == [1] and info["summary"]["stopped"] is False
    assert len(c.get(f"/runs/{run_id}/graph").json()["nodes"]) == 4
    fs = [f for f in c.get(f"/runs/{run_id}/findings").json() if f["evidence"].get("sub") == "update_read"]
    assert fs
    rp = c.get(f"/runs/{run_id}/findings/{fs[0]['fingerprint']}/repro").json()
    assert "curl -sS" in rp["curl"] and "def test_repro_" in rp["pytest"]
    assert c.get(f"/runs/{run_id}/findings/..%2fx/repro").status_code == 404
    assert c.get(f"/runs/{run_id}/replay").json() == {}


def test_start_validation(tmp_path):
    c = TestClient(create_app(tmp_path))
    ok = {"target_url": "http://x", "spec_path": str(SPEC)}
    assert c.post("/runs", json={**ok, "target_url": "file:///etc/passwd"}).status_code == 422
    assert c.post("/runs", json={**ok, "spec_path": "/nope.yaml"}).status_code == 422
    assert c.post("/runs", json={**ok, "seeds": []}).status_code == 422
    assert c.post("/runs", json={**ok, "budget_s": 0}).status_code == 422
    assert list(tmp_path.iterdir()) == []  # nothing spawned or created


def test_stop_run(tmp_path):
    srv = socket.socket()  # accepts connections, never answers: the run blocks until stopped
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    base = f"http://127.0.0.1:{srv.getsockname()[1]}"
    try:
        c = TestClient(create_app(tmp_path))
        run_id = c.post("/runs", json={"target_url": base, "spec_path": str(SPEC), "budget_s": 120}).json()["run_id"]
        assert next(r for r in c.get("/runs").json() if r["run_id"] == run_id)["running"]
        assert c.post(f"/runs/{run_id}/stop").json() == {"run_id": run_id, "running": False}
        info = next(r for r in c.get("/runs").json() if r["run_id"] == run_id)
        assert info["complete"] and info["summary"]["stopped"] is True and not info["running"]
    finally:
        srv.close()


def test_replay_bench_and_cors(tmp_path):
    (tmp_path / "r1").mkdir()
    (tmp_path / "r1" / "replay-b1.json").write_text(
        '{"outcomes": {"buggy": {"fp1": "fail"}, "patched": {"fp1": "pass"}}, "verdicts": {"fp1": "TP"}}')
    (tmp_path / "bench-1").mkdir()
    (tmp_path / "bench-1" / "comparison.json").write_text('{"targets": []}')
    c = TestClient(create_app(tmp_path))
    # run exists but has not written graph/findings yet: 200 with empty data, not 404
    assert c.get("/runs/r1/graph").json() == {"nodes": [], "edges": []}
    assert c.get("/runs/r1/findings").json() == []
    assert c.get("/runs/missing/graph").status_code == 404 and c.get("/runs/missing/findings").status_code == 404
    assert c.get("/runs/r1/replay").json() == {"fp1": {"buggy": "fail", "patched": "pass", "verdict": "TP"}}
    assert [b["bench_id"] for b in c.get("/bench").json()] == ["bench-1"]
    assert [r["run_id"] for r in c.get("/runs").json()] == ["r1"]  # bench dirs excluded
    h = c.options("/runs", headers={"Origin": "http://localhost:3000", "Access-Control-Request-Method": "POST"}).headers
    assert h["access-control-allow-origin"] == "http://localhost:3000"
    bad = c.options("/runs", headers={"Origin": "http://evil.example", "Access-Control-Request-Method": "POST"})
    assert "access-control-allow-origin" not in bad.headers
