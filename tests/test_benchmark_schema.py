import csv
import json
import socket
import sys
import textwrap
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from catena.benchmark import (COLUMNS, METRICS, Target, call_metrics, classify, har_entries, load_targets,
                              request_check, run_bench, run_checks, verdicts)
from catena.server import create_app
from catena.spec_parser import parse_file, parse_spec
from tests.test_graph import SPEC

ROOT = Path(__file__).resolve().parents[1]


def target(tmp_path, **kw):
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps(SPEC))
    base = dict(name="svc", bug_id="b1", spec_path=str(spec), base_url="http://127.0.0.1:1",
                buggy_cmd="true", patched_cmd="true", reset_cmd="")
    return Target(**{**base, **kw})


def test_classify():
    assert classify("fail", "pass") == "TP"
    for b, p in [("pass", "pass"), ("fail", "fail"), ("pass", "fail"), ("error", "pass"), ("fail", "error")]:
        assert classify(b, p) == "FP"
    assert verdicts({"buggy": {"a": "fail", "b": "fail"}, "patched": {"a": "pass", "b": "fail"}}) == {"a": "TP", "b": "FP"}
    assert verdicts({"buggy": {"a": "fail"}}) == {}


def test_targets_template_loads():
    ts = load_targets(ROOT / "benchmark" / "targets.yaml")
    assert len(parse_file(ROOT / ts[0].spec_path)) == 4
    assert set(ts[0].model_dump()) == {"name", "bug_id", "spec_path", "base_url", "buggy_cmd", "patched_cmd", "reset_cmd"}


def test_dry_run_csv_and_json(tmp_path):
    out = tmp_path / "bench"
    comp = run_bench([target(tmp_path)], 30, [1, 2, 3], out, dry_run=True)
    rows = list(csv.DictReader(open(out / "metrics.csv")))
    assert list(rows[0]) == COLUMNS
    assert [r["tool"] for r in rows] == ["catena", "schemathesis"]
    assert all(r["status"] == "dry_run" and r["seeds"] == "1 2 3" and r["budget_s"] == "30" for r in rows)
    saved = json.loads((out / "comparison.json").read_text())
    assert saved == comp and saved["metrics"] == METRICS
    t = saved["targets"][0]
    assert set(t["catena"]) == set(METRICS) | {"status"} == set(t["schemathesis"])


def test_dry_run_missing_spec(tmp_path):
    t = target(tmp_path, spec_path=str(tmp_path / "nope.yaml"))
    assert not Path(t.spec_path).exists()
    out = tmp_path / "bench"
    run_bench([t], 10, [1], out, dry_run=True)
    rows = list(csv.DictReader(open(out / "metrics.csv")))
    assert [r["status"] for r in rows] == ["dry_run", "dry_run"] and rows[0]["op_coverage"] == ""
    assert (out / "comparison.json").exists()


def test_metrics_and_har(tmp_path):
    ops = {o.op_id: o for o in parse_spec(SPEC)}
    calls = [("create_item", 201, 0.1), ("get_item", 200, 0.2), ("get_item", 404, 0.3), (None, 500, 0.4)]
    m = call_metrics(calls, len(ops))
    assert m == {"requests": 4, "valid_2xx_rate": 0.5, "op_coverage": 0.5}
    har = {"log": {"entries": [{"startedDateTime": "2026-01-01T00:00:01+00:00",
                                "request": {"method": "GET", "url": "http://h/items/5?x=1"},
                                "response": {"status": 500}}]}}
    p = tmp_path / "har-1.json"
    p.write_text(json.dumps(har))
    e = har_entries([p], ops, "http://h", 1767225600.0)[0]  # 2026-01-01T00:00:00Z
    assert (e["op_id"], e["status"], e["t_s"], e["target"]) == ("get_item", 500, 1.0, "/items/5?x=1")


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_run_checks_tp_fp_with_real_processes(tmp_path):
    srv = tmp_path / "srv.py"
    srv.write_text(textwrap.dedent("""
        import sys
        from http.server import BaseHTTPRequestHandler, HTTPServer
        mode, port = sys.argv[1], int(sys.argv[2])
        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                code = 500 if (mode == "buggy" and self.path == "/boom") or self.path == "/always" else 200
                self.send_response(code); self.end_headers()
            def log_message(self, *a): pass
        HTTPServer(("127.0.0.1", port), H).serve_forever()
    """))
    port = _free_port()
    marker = tmp_path / "resets"
    t = target(tmp_path, base_url=f"http://127.0.0.1:{port}",
               buggy_cmd=f"{sys.executable} {srv} buggy {port}", patched_cmd=f"{sys.executable} {srv} patched {port}",
               reset_cmd=f"echo x >> {marker}")
    checks = {"fixed": request_check("GET", "/boom"), "still": request_check("GET", "/always"),
              "never": request_check("GET", "/ok")}
    out = run_checks(t, checks)
    assert out == {"buggy": {"fixed": "fail", "still": "fail", "never": "pass"},
                   "patched": {"fixed": "pass", "still": "fail", "never": "pass"}}
    assert verdicts(out) == {"fixed": "TP", "still": "FP", "never": "FP"}
    assert marker.read_text().count("x") == 6  # reset hook before every check


def test_server_endpoints_and_ws(tmp_path):
    d = tmp_path / "r1"
    d.mkdir()
    (d / "findings.json").write_text('[{"layer": "L1"}]')
    (d / "graph.json").write_text('{"nodes": [], "edges": []}')
    (d / "traces.jsonl").write_text('{"step": 1}\n{"step": 2}\n')
    (d / "summary.json").write_text('{"run_id": "r1"}')
    c = TestClient(create_app(tmp_path))
    assert [r["run_id"] for r in c.get("/runs").json()] == ["r1"]
    assert c.get("/runs/r1/findings").json() == [{"layer": "L1"}]
    assert c.get("/runs/r1/graph").json() == {"nodes": [], "edges": []}
    assert c.get("/runs/nope/findings").status_code == 404
    assert c.get("/runs/..%2f/findings").status_code == 404
    got = []
    with c.websocket_connect("/ws/runs/r1") as ws:
        with pytest.raises(WebSocketDisconnect):
            while True:
                got.append(json.loads(ws.receive_text()))
    assert got == [{"step": 1}, {"step": 2}]
