import importlib.util
import json
import subprocess

import httpx
import pytest

from catena.minimizer import export_reproducer, minimize
from catena.oracles import run_oracles
from catena.sequence_runner import TraceRecord
from catena.spec_parser import parse_spec
from tests.test_graph import SPEC

OPS = {o.op_id: o for o in parse_spec(SPEC)}
JSON = "application/json"


def rec(step, op_id, method, url, status, resp, body=None, pp=None, query=None):
    return TraceRecord(step=step, user="default", op_id=op_id, method=method, url=url,
                       request={"path_params": pp or {}, "query": query or {}, "body": body, "headers": {}},
                       status=status, response=resp, resp_content_type=JSON)


def stale_trace():
    return [
        rec(1, "create_item", "POST", "/items", 201, {"id": 8, "name": "n"}, {"name": "n"}),
        rec(2, "get_item", "GET", "/items/8", 200, {"id": 8, "name": "n"}, pp={"item_id": 8}),
        rec(3, "create_item", "POST", "/items", 201, {"id": 7, "name": "a"}, {"name": "a"}),
        rec(4, "update_item", "PUT", "/items/7", 200, {"id": 7, "name": "b"}, {"id": 0, "name": "b"}, {"item_id": 7}),
        rec(5, "get_item", "GET", "/items/7", 200, {"id": 7, "name": "a"}, pp={"item_id": 7}),  # stale
        rec(6, "get_item", "GET", "/items/8", 200, {"id": 8, "name": "n"}, pp={"item_id": 8}),
    ]


def test_stale_read_detected_and_minimized():
    recs = stale_trace()
    fs = [f for f in run_oracles(recs, OPS) if f.layer == "L3"]
    assert [(f.evidence["sub"], f.trace_indices) for f in fs] == [("update_read", [3, 4])]
    assert fs[0].evidence["mismatch"]["name"] == {"written": "b", "read": "a"}
    assert minimize(recs, fs[0], OPS) == [2, 3, 4]  # POST(7) kept as id producer


def _server(persist: bool):
    db, n = {}, [6]

    def h(req: httpx.Request) -> httpx.Response:
        if req.method == "POST":
            n[0] += 1
            db[n[0]] = json.loads(req.content)
            return httpx.Response(201, json={"id": n[0], **db[n[0]]})
        i = int(req.url.path.rsplit("/", 1)[1])
        if req.method == "PUT":
            b = json.loads(req.content)
            if persist:
                db[i] = b
            return httpx.Response(200, json={"id": i, **b})
        return httpx.Response(200, json={"id": i, **db[i]})
    return h


def test_export_curl_and_pytest(tmp_path, monkeypatch):
    recs = stale_trace()
    f = run_oracles(recs, OPS)[0]
    meta = export_reproducer(tmp_path, f, recs, OPS, "http://localhost:8000")
    sh, py = tmp_path / meta["script"], tmp_path / meta["pytest"]
    assert meta["trace_indices"] == [2, 3, 4]
    s = sh.read_text()
    assert s.count("curl -sS") == 3 and "-X PUT" in s and '"$BASE_URL/items/${ID_1}"' in s
    assert subprocess.run(["bash", "-n", str(sh)]).returncode == 0
    compile(py.read_text(), str(py), "exec")

    def load():
        spec = importlib.util.spec_from_file_location("gen", py)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        return m

    real = httpx.Client
    for persist, fails in ((False, True), (True, False)):
        monkeypatch.setattr(httpx, "Client", lambda base_url, timeout, p=persist: real(
            transport=httpx.MockTransport(_server(p)), base_url="http://t"))
        test = getattr(load(), f"test_repro_{f.fingerprint}")
        if fails:
            with pytest.raises(AssertionError):
                test()
        else:
            test()


def test_other_layers():
    crash = [rec(1, "create_item", "POST", "/items", 500, {"err": "x"}, {"name": "a"})]
    assert "L1" in [f.layer for f in run_oracles(crash, OPS)]

    bad = [rec(1, "create_item", "POST", "/items", 201, {"id": "str"}, {"name": "a"})]
    assert any(f.evidence["sub"] == "schema" for f in run_oracles(bad, OPS))
    odd = [rec(1, "get_item", "GET", "/items/1", 418, {}, pp={"item_id": 1})]
    assert any(f.evidence["sub"] == "undocumented_status" for f in run_oracles(odd, OPS))

    dr = [rec(1, "create_item", "POST", "/items", 201, {"id": 1}, {"name": "a"}),
          rec(2, "delete_item", "DELETE", "/items/1", 204, None, pp={"item_id": 1}),
          rec(3, "get_item", "GET", "/items/1", 200, {"id": 1, "name": "a"}, pp={"item_id": 1})]
    assert any(f.evidence["sub"] == "delete_read" for f in run_oracles(dr, OPS))


def test_l4_filter_ignored():
    from catena.spec_parser import Operation
    ops = {"list": Operation(op_id="list", method="GET", path="/items", query_params=["name"])}
    items = [{"id": 1, "name": "a"}, {"id": 2, "name": "b"}]
    recs = [rec(1, "list", "GET", "/items", 200, items),
            rec(2, "list", "GET", "/items", 200, items, query={"name": "a"})]
    fs = run_oracles(recs, ops)
    assert {f.evidence["sub"] for f in fs if f.layer == "L4"} == {"filter_ignored"}
