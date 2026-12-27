"""Regression: d4r-envirocar-45 runs got 403 on every call (identical buggy/patched traces) because
custom X-User/X-Token headers were sent to POST /users and nothing was ever correlated."""
import httpx
import pytest
import yaml
from pydantic import SecretStr
from typer.testing import CliRunner

from catena.cli import app as cli
from catena.config import Settings
from catena.dependency_graph import DependencyGraph
from catena.fuzz_core import run_fuzz
from catena.resource_pool import ResourcePool
from catena.spec_parser import Operation, parse_spec
from tests.envirocar_like_app import SPEC, create_app

ADMIN = {"X-User": SecretStr("admin"), "X-Token": SecretStr("adm-token")}


def ops():
    return {o.op_id: o for o in parse_spec(yaml.safe_load(SPEC))}


def run(tmp_path, send_location=True, **kw):
    spec = tmp_path / "s.yaml"
    spec.write_text(SPEC)
    s = Settings(target_url="http://svc", spec_path=str(spec), seeds=[1], runs_dir=str(tmp_path / "runs"),
                 cache_dir=str(tmp_path / "cache"), custom_headers=ADMIN, correlate=True, **kw)
    g = DependencyGraph(parse_spec(yaml.safe_load(SPEC)), use_semantic=False)
    app = create_app(send_location)
    _, recs, _ = run_fuzz(s, g, mutate=False, transport=httpx.ASGITransport(app=app))
    return recs, app


def of(recs, op_id):
    return [r for r in recs if r.op_id == op_id]


# ---- scoping -------------------------------------------------------------------

def test_op_level_flag_parsed():
    o = ops()
    assert not o["createUser"].security_op_level and o["createUser"].security  # inherited global default
    assert o["deleteUser"].security_op_level and o["updateUser"].security_op_level


def test_scope_selection_in_pool():
    o = ops()
    hdrs = {"a": {"X-User": "admin", "X-Token": "t"}}
    send = lambda scope, op, skip=(): bool(ResourcePool(user_headers=hdrs, header_scope=scope, header_skip_ops=set(skip)).headers_for("a", op))
    assert send("all", o["createUser"]) and not send("all", o["createUser"], skip=["createUser"])
    assert send("secured", o["createUser"])  # inherited security still counts
    assert not send("op-level", o["createUser"]) and not send("op-level", o["getUser"])
    assert send("op-level", o["deleteUser"]) and send("op-level", o["updateUser"])
    public = Operation(op_id="p", method="GET", path="/p", security=[], security_declared=True)
    anon_ok = Operation(op_id="q", method="GET", path="/q", security=[{}], security_declared=True)
    assert not send("secured", public) and not send("secured", anon_ok)


def test_default_scope_reproduces_the_403_wall(tmp_path):
    recs, _ = run(tmp_path)
    (c,) = of(recs, "createUser")
    assert c.status == 403 and c.location is None  # mismatched X-User on creation
    assert of(recs, "getUser")[0].status == 404 and not of(recs, "createUser")[0].location
    assert of(recs, "getUser")[0].request["path_params"] == {"username": "0"}  # nothing to correlate


@pytest.mark.parametrize("kw", [{"header_scope": "op-level"}, {"header_skip_ops": ["createUser", "getUser"]}])
def test_scoped_headers_let_creation_through_and_correlate(tmp_path, kw):
    recs, app = run(tmp_path, **kw)
    (c,) = of(recs, "createUser")
    assert c.status == 201 and c.request["headers"] == {}
    name = c.request["body"]["name"]
    for op_id in ("getUser", "updateUser", "deleteUser"):
        (r,) = of(recs, op_id)
        assert r.request["path_params"] == {"username": name}, op_id
        assert r.status in (200, 204), (op_id, r.status)
    assert name not in app.state.users  # DELETE reached the stored user
    assert of(recs, "deleteUser")[0].request["headers"]["X-Token"] == "<redacted>"


def test_request_body_name_used_when_server_sends_no_location_or_body(tmp_path):
    recs, _ = run(tmp_path, send_location=False, header_scope="op-level")
    (c,) = of(recs, "createUser")
    assert c.status == 201 and c.location is None and c.response in ("", None)
    assert of(recs, "deleteUser")[0].request["path_params"] == {"username": c.request["body"]["name"]}


def test_request_body_fallback_is_opt_in_and_post_only():
    o = ops()
    off = ResourcePool()
    off.record_response(o["createUser"], 201, "", request_body={"name": "bob"})
    assert not off.ids
    on = ResourcePool(correlate=True)
    on.record_response(o["updateUser"], 204, "", request_body={"name": "bob"})  # not a creation
    on.record_response(o["createUser"], 400, "", request_body={"name": "bob"})  # failed
    assert not on.ids
    on.record_response(o["createUser"], 201, "", request_body={"name": "bob"})
    assert on.lookup("username", "user") == "bob"


def test_location_wins_over_request_body():
    pool = ResourcePool(correlate=True)
    pool.record_response(ops()["createUser"], 201, "", location="/users/bob-1", request_body={"name": "bob"})
    assert pool.lookup("username", "user") == "bob-1"


# ---- CLI -------------------------------------------------------------------------

def test_cli_options_and_aliases(tmp_path, monkeypatch):
    monkeypatch.setenv("CATENA_RUNS_DIR", str(tmp_path / "runs"))
    spec = tmp_path / "s.yaml"
    spec.write_text(SPEC)
    base = ["fuzz", "--spec", str(spec), "--no-semantic", "--dry-run"]
    r = CliRunner().invoke(cli, [*base, "--header-a", "X-User: admin", "-H", "X-Token: tk", "--header-scope", "op-level",
                                 "--no-header-op", "createUser", "--correlate"])
    assert r.exit_code == 0 and "tk" not in r.output, r.output
    assert CliRunner().invoke(cli, [*base, "--header-scope", "bogus"]).exit_code != 0
    assert CliRunner().invoke(cli, [*base, "--header", "bad"]).exit_code != 0
    h = CliRunner().invoke(cli, ["fuzz", "--help"], env={"COLUMNS": "250"}).output
    for flag in ("--header-a", "--header-scope", "--no-header-op", "--correlate", "--token-a", "--token-b"):
        assert flag in h
    # v1 defaults untouched
    assert CliRunner().invoke(cli, base).exit_code == 0


def test_cli_defaults_are_v1_compatible():
    s = Settings()
    assert (s.header_scope, s.header_skip_ops, s.correlate, s.custom_headers) == ("all", [], False, {})
