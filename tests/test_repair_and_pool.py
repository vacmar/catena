import json

import httpx
import pytest

from catena.config import Settings
from catena.dependency_graph import DependencyGraph
from catena.error_repair import RepairEngine
from catena.mutators import cross_user_headers, mutate_body, out_of_order
from catena.resource_pool import ResourcePool
from catena.sequence_runner import SequenceRunner, plan_sequences
from catena.spec_parser import parse_spec
from tests.test_graph import SPEC as BASE

BODY = {"type": "object", "properties": {"name": {"type": "string"}, "qty": {"type": "integer", "minimum": 1}},
        "required": ["name"]}
SPEC = json.loads(json.dumps(BASE))
SPEC["paths"]["/items"]["post"]["requestBody"]["content"]["application/json"]["schema"] = BODY
OPS = parse_spec(SPEC)


def server():
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append((req.method, req.url.path))
        if req.method == "POST":
            b = json.loads(req.content)
            if "qty" not in b:
                return httpx.Response(422, json={"detail": [{"loc": ["body", "qty"], "msg": "Field required", "type": "missing"}]})
            return httpx.Response(201, json={"id": 7, **b})
        if req.url.path == "/items/7":
            return httpx.Response(204 if req.method == "DELETE" else 200, json={"id": 7, "name": "a"})
        return httpx.Response(404, json={"detail": "nope"})

    return handler, seen


@pytest.mark.asyncio
async def test_chaining_and_422_repair():
    handler, seen = server()
    g = DependencyGraph(OPS, use_semantic=False)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://t") as c:
        runner = SequenceRunner(c, g, ResourcePool(), RepairEngine(Settings(cache_dir="/tmp/catena_t")))
        recs = await runner.run_sequence(["create_item", "get_item", "delete_item"])
    assert [r.status for r in recs] == [422, 201, 200, 204]
    assert recs[1].repaired and recs[1].request["body"]["qty"] == 1
    assert ("GET", "/items/7") in seen and ("DELETE", "/items/7") in seen


def test_plan_and_mutations():
    g = DependencyGraph(OPS, use_semantic=False)
    assert plan_sequences(g, [1, 2, 3])[0][0] == "create_item"
    op = g.ops["create_item"]
    names = [n for n, _ in mutate_body(op, {"name": "a", "qty": 1})]
    assert "missing:name" in names and "boundary:qty" in names and "type:name" in names
    assert ["c", "b", "a"] in out_of_order(["a", "b", "c"])


def test_pool_cross_user():
    p = ResourcePool()
    p.set_token("alice", "ta")
    p.set_token("bob", "tb")
    assert cross_user_headers(p, "alice") == {"Authorization": "Bearer tb"}
    assert ResourcePool().sample_cross_user_token("x") is None


def test_repair_rules_enum_min_uuid():
    schema = {"type": "object", "properties": {
        "kind": {"type": "string"}, "n": {"type": "integer"}, "ref": {"type": "string"}}}
    from catena.spec_parser import Operation
    op = Operation(op_id="o", method="POST", path="/x", request_schema=schema)
    e = RepairEngine(Settings(cache_dir="/tmp/catena_t"))
    err = {"detail": [{"loc": ["body", "kind"], "msg": "must be one of ['red', 'blue']"},
                      {"loc": ["body", "n"], "msg": "ensure this value is greater than or equal to 5"},
                      {"loc": ["body", "ref"], "msg": "value is not a valid uuid"}]}
    out = e.repair(op, {"kind": "x", "n": 0, "ref": "z"}, 422, err)
    assert out["kind"] == "red" and out["n"] == 5 and len(out["ref"]) == 36


def test_slm_cache_and_bounds(tmp_path):
    from catena.spec_parser import Operation
    op = Operation(op_id="o", method="POST", path="/x", request_schema={"type": "object", "properties": {}})
    calls = []

    def slm(prompt):
        calls.append(prompt)
        return '{"unit": "kg"}'

    s = Settings(cache_dir=str(tmp_path), slm_enabled=True)
    e = RepairEngine(s, slm)
    err = {"error": "bad thing"}
    assert e.repair(op, {"a": 1}, 400, err) == {"a": 1, "unit": "kg"}
    assert e.repair(op, {"a": 2}, 400, err) == {"a": 2, "unit": "kg"}
    assert len(calls) == 1  # second call served from cache
    assert RepairEngine(s, slm).repair(op, {}, 400, err) == {"unit": "kg"} and len(calls) == 1  # disk cache

    bad = RepairEngine(Settings(cache_dir=str(tmp_path / "b"), slm_enabled=True), lambda p: "not json")
    assert bad.repair(op, {}, 400, err) is None and bad.slm_calls == 2  # max_retries=2

    off = RepairEngine(Settings(cache_dir=str(tmp_path / "c")), slm)
    assert off.repair(op, {}, 400, err) is None and len(calls) == 1
