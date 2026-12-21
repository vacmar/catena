import copy
from pathlib import Path

import httpx
import yaml

from catena.config import Settings
from catena.dependency_graph import DependencyGraph
from catena.fuzz_core import run_fuzz
from catena.oracles import auth_cross_user, is_public, run_oracles
from catena.sequence_runner import TraceRecord
from catena.spec_parser import parse_file, parse_spec
from tests.multiuser_app import create_app

ROOT = Path(__file__).resolve().parents[1]
BASE_SPEC = yaml.safe_load((ROOT / "benchmark/specs/example-service/openapi.yaml").read_text())
BEARER = {"bearerAuth": {"type": "http", "scheme": "bearer"}}


def spec(global_security=None, **op_security):
    """Example CRUD spec; op_security maps operationId -> value for that operation's `security`."""
    s = copy.deepcopy(BASE_SPEC)
    s.setdefault("components", {})["securitySchemes"] = BEARER
    if global_security is not None:
        s["security"] = global_security
    for item in s["paths"].values():
        for m in ("get", "put", "delete", "post"):
            if m in item and item[m]["operationId"] in op_security:
                item[m]["security"] = op_security[item[m]["operationId"]]
    return s


def ops_of(s):
    return {o.op_id: o for o in parse_spec(s)}


def rec(op_id, status=200, mutation="cross_user_token"):
    return TraceRecord(step=1, user="a", op_id=op_id, method="GET", url="/items/1", status=status, mutation=mutation,
                       request={"path_params": {}, "query": {}, "body": None, "headers": {}})


def sev(findings):
    return [(f.evidence["op_id"], f.severity) for f in findings]


def test_security_declared_parsing():
    ops = ops_of(spec(global_security=[{"bearerAuth": []}], get_item=[], update_item=[{}]))
    assert ops["create_item"].security_declared and ops["create_item"].security == [{"bearerAuth": []}]  # inherited
    assert ops["get_item"].security_declared and ops["get_item"].security == []  # explicit public
    assert is_public(ops["get_item"]) and is_public(ops["update_item"])  # [{}] = anonymous allowed
    assert not is_public(ops["create_item"])
    none = ops_of(spec())  # no security anywhere
    assert all(not o.security_declared and not is_public(o) for o in none.values())


def test_public_route_bola_is_suppressed_when_security_aware():
    ops = ops_of(spec(global_security=[{"bearerAuth": []}], get_item=[]))
    recs = [rec("get_item"), rec("delete_item")]
    assert sev(auth_cross_user(recs, ops, security_aware=True)) == [("delete_item", "high")]  # public GET dropped
    assert sev(run_oracles(recs, ops)) == [("delete_item", "high")]  # auto-enabled: spec declares security


def test_undeclared_security_is_downgraded_when_other_ops_declare_it():
    ops = ops_of(spec(delete_item=[{"bearerAuth": []}]))  # only DELETE declares security
    assert not ops["get_item"].security_declared
    f = {x.evidence["op_id"]: x for x in run_oracles([rec("get_item"), rec("delete_item")], ops)}
    assert f["get_item"].severity == "low" and "no security" in f["get_item"].evidence["note"]
    assert f["delete_item"].severity == "high" and "note" not in f["delete_item"].evidence


def test_no_security_context_keeps_existing_behavior():
    ops = ops_of(spec(get_item=[]))  # one public op, but ...
    ops_none = ops_of(spec())        # ... and a spec with no security at all
    recs = [rec("get_item"), rec("delete_item")]
    # default / explicit security_aware=False: everything flagged high, even the public route
    assert sev(auth_cross_user(recs, ops)) == [("get_item", "high"), ("delete_item", "high")]
    assert sev(auth_cross_user(recs, ops, security_aware=False)) == [("get_item", "high"), ("delete_item", "high")]
    # auto mode with no declared security anywhere: unchanged
    assert sev(run_oracles(recs, ops_none)) == [("get_item", "high"), ("delete_item", "high")]
    # no ops context at all
    assert sev(run_oracles(recs, {})) == [("get_item", "high"), ("delete_item", "high")]
    # unknown op under security-aware mode stays high
    assert sev(auth_cross_user([rec("mystery")], ops, security_aware=True)) == [("mystery", "high")]


def test_rejected_or_non_swap_requests_never_flagged():
    ops = ops_of(spec(global_security=[{"bearerAuth": []}]))
    assert not run_oracles([rec("get_item", 403), rec("get_item", 200, mutation=None)], ops)


def fuzz(tmp_path, s, enforce=False):
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "spec.yaml"
    path.write_text(yaml.safe_dump(s))
    cfg = Settings(target_url="http://svc", spec_path=str(path), seeds=[1], runs_dir=str(tmp_path / "runs"),
                   cache_dir=str(tmp_path / "cache"))
    g = DependencyGraph(parse_file(path), use_semantic=False)
    _, recs, findings = run_fuzz(cfg, g, tokens={"a": "ta", "b": "tb"}, transport=httpx.ASGITransport(app=create_app(enforce)))
    return [f for f in findings if f.layer == "auth"]


def test_end_to_end_public_delete_suppressed_secured_delete_flagged(tmp_path):
    # the last operation of the canonical sequence (delete_item) is the one swapped
    secured = fuzz(tmp_path / "secured", spec(global_security=[{"bearerAuth": []}]))
    assert sev(secured) == [("delete_item", "high")]
    public = fuzz(tmp_path / "public", spec(global_security=[{"bearerAuth": []}], delete_item=[]))
    assert public == []
    legacy = fuzz(tmp_path / "legacy", spec())  # spec declares no security: old behavior
    assert sev(legacy) == [("delete_item", "high")]
