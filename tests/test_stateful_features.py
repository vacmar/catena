import httpx
import pytest
import yaml
from pydantic import SecretStr
from typer.testing import CliRunner

from catena.cli import app as cli
from catena.config import Settings
from catena.dependency_graph import DependencyGraph
from catena.fuzz_core import run_fuzz
from catena.headers import REDACTED, is_sensitive, parse_header, redact_custom
from catena.resource_pool import ResourcePool, location_ref
from catena.spec_parser import Operation, parse_spec
from tests.stateful_app import API_KEY, SPEC, create_app

HEADERS = {"X-User": SecretStr("alice"), "X-Token": SecretStr(API_KEY)}


def op(path, method="POST", **kw):
    return Operation(op_id="o", method=method, path=path, path_params=[p.strip("{}") for p in path.split("/") if p.startswith("{")], **kw)


# ---- unit: pool correlation -------------------------------------------------

def test_location_ref():
    assert location_ref("http://h/api/users/bob?x=1") == ("user", "bob")
    assert location_ref("/users/a%20b") == ("user", "a b")
    assert location_ref("/users") is None and location_ref(None) is None


def test_correlation_is_off_by_default():
    pool = ResourcePool()
    pool.record_response(op("/users"), 201, {"username": "bob", "trackId": 5}, location="/users/bob")
    assert pool.lookup("username", "user") is None  # v1: Location and natural keys are ignored
    assert pool.lookup("trackId") == 5
    assert pool.lookup("trackid") is None  # v1: exact-case only


def test_location_and_body_correlation():
    pool = ResourcePool(correlate=True)
    pool.record_response(op("/users"), 201, {"ok": True}, location="http://h/users/bob")
    assert pool.resolve_refs(op("/users/{username}", "GET")) == {"username": "bob"}
    pool.record_response(op("/tracks"), 200, {"data": {"trackId": 7, "username": "carol"}})
    assert pool.lookup("trackid") == 7 and pool.lookup("track_id") == 7
    assert pool.lookup("username") == "carol"
    pool.record_response(op("/groups"), 201, {"id": 3})
    assert pool.resolve_refs(op("/groups/{groupid}", "GET")) == {"groupid": 3}


def test_non_2xx_is_ignored():
    pool = ResourcePool(correlate=True)
    pool.record_response(op("/users"), 400, {"id": 1}, location="/users/x")
    assert not pool.ids


# ---- unit: headers ------------------------------------------------------------

def test_parse_and_sensitivity():
    assert parse_header("X-Token:  abc: d") == ("X-Token", "abc: d")
    for bad in ("nocolon", ": v", "bad name: v"):
        with pytest.raises(ValueError):
            parse_header(bad)
    assert is_sensitive("X-Token") and is_sensitive("x-api-key") and not is_sensitive("X-User")
    assert is_sensitive("X-Custom", {"x-custom"})
    out = redact_custom({"X-User": "a", "X-Token": "t", "Authorization": "Bearer z"}, {"x-user", "x-token"})
    assert out == {"X-User": "a", "X-Token": REDACTED, "Authorization": "Bearer z"}


def test_spec_api_key_headers_parsed_and_scoped():
    ops = {o.op_id: o for o in parse_spec(yaml.safe_load(SPEC))}
    assert ops["create_user"].api_key_headers == ["X-Token"] and ops["health"].api_key_headers == []
    pool = ResourcePool(user_headers={"a": {"X-User": "alice", "X-Token": "k"}}, spec_api_keys={"x-token"})
    assert pool.headers_for("a", ops["create_user"]) == {"X-User": "alice", "X-Token": "k"}
    assert pool.headers_for("a", ops["health"]) == {"X-User": "alice"}  # public op never receives the apiKey
    assert pool.redact(pool.headers_for("a")) == {"X-User": "alice", "X-Token": REDACTED}


def test_settings_headers_stay_secret():
    s = Settings(custom_headers=HEADERS)
    assert API_KEY not in repr(s) and API_KEY not in s.model_dump_json()


# ---- integration --------------------------------------------------------------

def fuzz(tmp_path, **kw):
    spec = tmp_path / "spec.yaml"
    spec.write_text(SPEC)
    s = Settings(target_url="http://svc", spec_path=str(spec), seeds=[1], runs_dir=str(tmp_path / "runs"),
                 cache_dir=str(tmp_path / "cache"), **kw)
    g = DependencyGraph(parse_spec(yaml.safe_load(SPEC)), use_semantic=False)
    app = create_app()
    out, recs, findings = run_fuzz(s, g, mutate=False, transport=httpx.ASGITransport(app=app))
    return out, recs, findings, app


def by_op(recs, op_id):
    return [r for r in recs if r.op_id == op_id]


def test_correlated_run_uses_created_values(tmp_path):
    _, recs, _, _ = fuzz(tmp_path, correlate=True, custom_headers=HEADERS)
    (created,) = by_op(recs, "create_user")
    assert created.status == 201 and created.location == f"/users/{created.request['body']['username']}"
    (got,) = by_op(recs, "get_user")
    assert got.request["path_params"] == {"username": created.request["body"]["username"]} and got.status == 200
    (grp,) = by_op(recs, "get_group")
    assert grp.request["path_params"]["groupid"] != "0" and grp.status == 200


def test_default_run_falls_back_to_literal_zero(tmp_path):
    _, recs, _, _ = fuzz(tmp_path, custom_headers=HEADERS)
    assert by_op(recs, "get_user")[0].request["path_params"] == {"username": "0"}
    assert by_op(recs, "get_user")[0].status == 404


def test_custom_headers_sent_scoped_and_redacted(tmp_path):
    out, recs, _, app = fuzz(tmp_path, correlate=True, custom_headers=HEADERS)
    assert not [r for r in recs if r.status == 401]
    health = [h for h in app.state.seen if h["path"] == "/health"]
    assert health and all(h["x_token"] is None for h in health)  # public op: spec apiKey not leaked
    assert all(h["x_token"] == API_KEY and h["x_user"] == "alice" for h in app.state.seen if h["path"] != "/health")
    for r in recs:  # the secret never reaches the trace record or any file in the run dir
        assert API_KEY not in r.model_dump_json()
    assert by_op(recs, "create_user")[0].request["headers"] == {"X-User": "alice", "X-Token": REDACTED}
    assert not [p for p in out.rglob("*") if p.is_file() and API_KEY in p.read_text()]


def test_without_headers_requests_are_rejected(tmp_path):
    _, recs, _, _ = fuzz(tmp_path, correlate=True)
    assert {r.status for r in by_op(recs, "create_user")} == {401}


def test_reproducers_redact_headers_and_read_env(tmp_path):
    from catena.minimizer import export_reproducer
    from catena.oracles import Finding

    _, recs, _, _ = fuzz(tmp_path, correlate=True, custom_headers=HEADERS)
    idx = recs.index(by_op(recs, "get_user")[0])
    f = Finding(layer="status", severity="low", title="t", fingerprint="abc123", trace_indices=[idx],
                evidence={"sub": "x", "expect": {"kind": "status_lt", "value": 300}})
    ops = {o.op_id: o for o in parse_spec(yaml.safe_load(SPEC))}
    export_reproducer(tmp_path / "rep", f, recs, ops, "http://svc")
    sh = (tmp_path / "rep" / "repro_abc123.sh").read_text()
    py = (tmp_path / "rep" / "test_abc123.py").read_text()
    assert API_KEY not in sh + py
    assert "CATENA_HDR_X_TOKEN" in sh and "CATENA_HDR_X_TOKEN" in py
    assert "X-User: alice" in sh and "-X POST" in sh  # producer step kept (Location dependency)
    compile(py, "t.py", "exec")


def test_cli_flags_and_defaults(tmp_path, monkeypatch):
    monkeypatch.setenv("CATENA_RUNS_DIR", str(tmp_path / "runs"))
    monkeypatch.setenv("CATENA_CACHE_DIR", str(tmp_path / "cache"))
    spec = tmp_path / "spec.yaml"
    spec.write_text(SPEC)
    bad = CliRunner().invoke(cli, ["fuzz", "--spec", str(spec), "--no-semantic", "--dry-run", "-H", "oops"])
    assert bad.exit_code != 0
    ok = CliRunner().invoke(cli, ["fuzz", "--spec", str(spec), "--no-semantic", "--dry-run", "--correlate",
                                  "-H", "X-User: alice", "-H", f"X-Token: {API_KEY}", "--header-b", "X-User: bob"])
    assert ok.exit_code == 0 and API_KEY not in ok.output
    help_ = CliRunner().invoke(cli, ["fuzz", "--help"], env={"COLUMNS": "250"}).output
    assert "--correlate" in help_ and "--token-a" in help_


def test_cross_user_swap_uses_user_b_custom_headers(tmp_path):
    spec = tmp_path / "spec.yaml"
    spec.write_text(SPEC)
    s = Settings(target_url="http://svc", spec_path=str(spec), seeds=[1], runs_dir=str(tmp_path / "runs"),
                 cache_dir=str(tmp_path / "cache"), correlate=True, custom_headers=HEADERS,
                 custom_headers_b={"X-User": SecretStr("bob"), "X-Token": SecretStr("bob-key")})
    g = DependencyGraph(parse_spec(yaml.safe_load(SPEC)), use_semantic=False)
    _, recs, _ = run_fuzz(s, g, transport=httpx.ASGITransport(app=create_app()))
    sw = [r for r in recs if r.mutation == "cross_user_token"]
    assert sw and all(r.request["headers"]["X-User"] == "bob" for r in sw)
    assert all(r.request["headers"].get("X-Token", REDACTED) == REDACTED for r in sw)  # spec apiKey scoped per op
    assert "bob-key" not in "".join(r.model_dump_json() for r in recs)
    assert not [r for r in recs if r.mutation is None and r.status == 401]
