"""Phase 1: base-path normalization and structured (errors[]) constraint learning."""
import json
import re

import httpx
import pytest
import yaml
from pydantic import SecretStr
from typer.testing import CliRunner

from catena.base_path import resolve_base_url, server_base_paths
from catena.cli import app as cli
from catena.config import Settings
from catena.dependency_graph import DependencyGraph
from catena.error_repair import (
    RepairEngine,
    error_items,
    item_field,
    item_hints,
    repair_by_rules,
    structured_hints,
)
from catena.fuzz_core import run_fuzz
from catena.spec_parser import parse_spec
from tests.envirocar_like_app import (
    PATTERN,
    SPEC,
    create_structured_app,
)

ADMIN = {"X-User": SecretStr("admin"), "X-Token": SecretStr("adm-token")}
EXAMPLE = {"errors": [{"instance": {"pointer": "/name"}, "keyword": "pattern", "regex": PATTERN, "string": "a"}]}


def create_user_op():
    return {o.op_id: o for o in parse_spec(yaml.safe_load(SPEC))}["createUser"]


# ---- base path -----------------------------------------------------------------------

def test_server_base_paths():
    assert server_base_paths({"swagger": "2.0", "basePath": "/rest/"}) == ["/rest"]
    assert server_base_paths({"swagger": "2.0", "basePath": "/"}) == []
    spec = {"servers": [{"url": "http://localhost:8080/rest"}, {"url": "/api/v{v}", "variables": {"v": {"default": "2"}}},
                        {"url": "https://x.org"}, {"description": "no url"}]}
    assert server_base_paths(spec) == ["/rest", "/api/v2"]
    assert server_base_paths({}) == []


@pytest.mark.parametrize(("target", "mode", "servers", "paths", "expected"), [
    ("http://h:8080", "", ["/rest"], ["/users"], "http://h:8080"),  # v1: untouched
    ("http://h:8080/rest", "", ["/rest"], ["/users"], "http://h:8080/rest"),
    ("http://h:8080", "auto", ["/rest"], ["/users"], "http://h:8080/rest"),  # spec says /rest, target omits it
    ("http://h:8080/rest", "auto", ["/rest"], ["/users"], "http://h:8080/rest"),  # already there
    ("http://h:8080/rest/", "auto", [], ["/users"], "http://h:8080/rest"),
    ("http://h:8080/rest", "auto", ["/rest"], ["/rest/users", "/rest/tracks"], "http://h:8080"),  # paths carry it already
    ("http://h:8080/rest", "auto", [], ["/rest/users", "/other"], "http://h:8080/rest"),  # mixed: leave alone
    ("http://h:8080/custom", "auto", ["/rest"], ["/users"], "http://h:8080/custom"),  # explicit target path wins
    ("http://h:8080", "auto", [], ["/users"], "http://h:8080"),
    ("http://h:8080/old", "/rest", [], ["/users"], "http://h:8080/rest"),  # explicit prefix replaces target path
    ("http://h:8080", "rest/", [], ["/users"], "http://h:8080/rest"),
])
def test_resolve_base_url(target, mode, servers, paths, expected):
    assert resolve_base_url(target, mode, servers, paths) == expected


# ---- structured error parsing ---------------------------------------------------------

def test_example_error_parsed():
    (item,) = error_items(EXAMPLE)
    assert item_field(item) == "name" and item_hints(item) == {"pattern": PATTERN}
    assert structured_hints(EXAMPLE) == {"name": {"pattern": PATTERN}}


def test_other_shapes_and_keywords():
    fge_min = {"errors": [{"instance": {"pointer": "/username"}, "keyword": "minLength", "minLength": 6, "found": 1}]}
    assert structured_hints(fge_min) == {"username": {"minLength": 6}}
    ajv = [{"keyword": "maxLength", "instancePath": "/email", "params": {"limit": 20}},
           {"keyword": "pattern", "dataPath": ".name", "params": {"pattern": "^[a-z]+$"}},
           {"keyword": "format", "instancePath": "/mail", "params": {"format": "email"}}]
    assert structured_hints(ajv) == {"email": {"maxLength": 20}, "name": {"pattern": "^[a-z]+$"}, "mail": {"format": "email"}}
    assert structured_hints({"detail": [{"keyword": "enum", "pointer": "/kind", "enum": ["x", "y"]}]}) == {"kind": {"enum": ["x", "y"]}}
    assert structured_hints({"error": {"errors": EXAMPLE["errors"]}}) == {"name": {"pattern": PATTERN}}  # one level down
    merged = {"errors": EXAMPLE["errors"] + [{"instance": {"pointer": "/name"}, "keyword": "minLength", "minLength": 8}]}
    assert structured_hints(merged) == {"name": {"pattern": PATTERN, "minLength": 8}}


def test_unusable_items_are_ignored():
    bad = [{"instance": {"pointer": "/a/b"}, "keyword": "pattern", "regex": "^x$"},  # nested: not a top-level field
           {"instance": {"pointer": ""}, "keyword": "pattern", "regex": "^x$"},  # root
           {"instance": {"pointer": "/n"}, "keyword": "pattern", "regex": "("},  # invalid regex
           {"instance": {"pointer": "/n"}, "keyword": "minLength", "minLength": -1},
           {"instance": {"pointer": "/n"}, "keyword": "type"}]
    assert structured_hints({"errors": bad}) == {}
    assert structured_hints("plain text") == {} and structured_hints(None) == {} and structured_hints({"errors": ["x"]}) == {}


def test_pointer_escapes_and_case():
    assert item_field({"instance": {"pointer": "/a~1b"}, "keyword": "x"}) == "a/b"
    op = create_user_op()
    body = {"name": "a", "mail": "m@x.org", "token": "t"}
    err = {"errors": [{"instance": {"pointer": "/NAME"}, "keyword": "pattern", "regex": PATTERN}]}
    assert re.fullmatch(PATTERN, repair_by_rules(op, body, err)["name"])  # property lookup is case-insensitive


def test_repair_from_errors_array_changes_only_that_field():
    body = {"name": "a", "mail": "m@x.org", "token": "t"}
    learned: dict = {}
    fixed = repair_by_rules(create_user_op(), body, EXAMPLE, learned)
    assert re.fullmatch(PATTERN, fixed["name"]) and fixed["mail"] == "m@x.org" and fixed["token"] == "t"
    assert learned == {"name": {"pattern": PATTERN}}


def test_length_and_format_hints_synthesize():
    op = create_user_op()
    body = {"name": "a", "mail": "m", "token": "t"}
    err = {"errors": [{"instance": {"pointer": "/name"}, "keyword": "minLength", "minLength": 7},
                      {"instance": {"pointer": "/mail"}, "keyword": "format", "attribute": "email"},
                      {"instance": {"pointer": "/token"}, "keyword": "maxLength", "maxLength": 0}]}
    fixed = repair_by_rules(op, body, err)
    assert len(fixed["name"]) == 7 and fixed["mail"] == "a@example.com" and fixed["token"] == ""


def test_unsupported_regex_falls_back_safely():
    op = create_user_op()
    body = {"name": "a", "mail": "m", "token": "t"}
    lookahead = {"errors": [{"instance": {"pointer": "/name"}, "keyword": "pattern", "regex": "^(?=[a-z])[a-z]{6,}$"}]}
    assert repair_by_rules(op, body, lookahead) is None  # nothing better than "a": no change, no loop
    with_len = {"errors": [*lookahead["errors"], {"instance": {"pointer": "/name"}, "keyword": "minLength", "minLength": 6}]}
    assert repair_by_rules(op, body, with_len)["name"] == "aaaaaa"  # fallback honors the length bound


def test_engine_persists_structured_constraints():
    eng = RepairEngine(Settings(cache_dir="/nonexistent-unused"))
    op = create_user_op()
    assert eng.repair(op, {"name": "a", "mail": "m", "token": "t"}, 400, EXAMPLE)["name"]
    assert eng.learned == {"createUser": {"name": {"pattern": PATTERN}}}
    from catena.mutators import generate
    assert re.fullmatch(PATTERN, generate(eng.schema_for(op))["name"])


# ---- integration ----------------------------------------------------------------------

def prefixed_spec(prefix="", servers=None):
    spec = yaml.safe_load(SPEC)
    spec["paths"] = {prefix + p: v for p, v in spec["paths"].items()}
    if servers:
        spec["servers"] = [{"url": servers}]
    return yaml.safe_dump(spec)


def run(tmp_path, app, spec_text, target="http://svc", **kw):
    spec = tmp_path / "s.yaml"
    spec.write_text(spec_text)
    s = Settings(target_url=target, spec_path=str(spec), seeds=[1, 2, 3], runs_dir=str(tmp_path / "runs"),
                 cache_dir=str(tmp_path / "cache"), custom_headers=ADMIN, correlate=True, header_scope="op-level", **kw)
    g = DependencyGraph(parse_spec(yaml.safe_load(spec_text)), use_semantic=False)
    out, recs, _ = run_fuzz(s, g, transport=httpx.ASGITransport(app=app))
    return out, recs


def of(recs, op_id):
    return [r for r in recs if r.op_id == op_id]


def test_errors_array_learning_end_to_end(tmp_path):
    app = create_structured_app()
    out, recs = run(tmp_path, app, SPEC)
    creates = of(recs, "createUser")
    assert creates[0].status == 400 and creates[0].response["errors"][0]["keyword"] == "pattern"
    assert creates[1].status == 201 and creates[1].repaired
    name = creates[1].request["body"]["name"]
    delete = of(recs, "deleteUser")[0]
    assert re.fullmatch(PATTERN, name) and delete.request["path_params"] == {"username": name} and delete.status == 204
    # learned once, applied to every later sequence/seed: only the first create needed a repair
    plain = [r for r in creates if r.mutation is None and not r.repaired]
    assert sum(r.status == 400 for r in plain) == 1 and len(plain) > 2
    assert json.loads((out / "learned_constraints.json").read_text()) == {"createUser": {"name": {"pattern": PATTERN}}}


def test_lookahead_regex_uses_learned_min_length_fallback(tmp_path):
    app = create_structured_app(pattern="^(?=[a-z])[a-z0-9]{6,}$", min_length=6)
    _, recs = run(tmp_path, app, SPEC)
    ok = [r for r in of(recs, "createUser") if r.status == 201]
    assert ok and ok[0].request["body"]["name"] == "aaaaaa"
    assert of(recs, "deleteUser")[0].request["path_params"] == {"username": "aaaaaa"}


def test_unsupported_regex_without_length_terminates_cleanly(tmp_path):
    app = create_structured_app(pattern="^(?=[a-z])[a-z0-9]{6,}$")
    out, recs = run(tmp_path, app, SPEC)
    assert recs and not [r for r in of(recs, "createUser") if r.status == 201]
    assert len(of(recs, "createUser")) < 40  # no repair loop
    assert json.loads((out / "summary.json").read_text())["requests"] == len(recs)


def test_bare_target_with_spec_server_prefix(tmp_path):
    app = create_structured_app(prefix="/rest")
    spec = prefixed_spec(servers="http://localhost:8080/rest")  # servers has /rest, paths do not
    out, recs = run(tmp_path, app, spec, target="http://svc", base_path="auto")
    assert any(r.status == 201 for r in of(recs, "createUser"))
    assert json.loads((out / "summary.json").read_text())["base_url"] == "http://svc/rest"
    # v1 default: the same bare target misses the prefix and every call is a 404
    (tmp_path / "off").mkdir()
    _, off = run(tmp_path / "off", app, spec, target="http://svc")
    assert {r.status for r in off} == {404}


def test_target_with_prefix_and_prefixed_spec_paths_is_not_doubled(tmp_path):
    app = create_structured_app(prefix="/rest")
    out, recs = run(tmp_path, app, prefixed_spec("/rest"), target="http://svc/rest", base_path="auto")
    assert any(r.status == 201 for r in of(recs, "createUser"))
    assert json.loads((out / "summary.json").read_text())["base_url"] == "http://svc"
    assert not [p for _, p in app.state.seen if p.startswith("/rest/rest")]


def test_explicit_base_path_and_default_target_in_summary(tmp_path):
    app = create_structured_app(prefix="/rest")
    out, recs = run(tmp_path, app, SPEC, target="http://svc", base_path="/rest")
    assert any(r.status == 201 for r in of(recs, "createUser"))
    s = json.loads((out / "summary.json").read_text())
    assert s["target"] == "http://svc" and s["base_url"] == "http://svc/rest"


def test_cli_base_path_option_and_v1_default(tmp_path, monkeypatch):
    monkeypatch.setenv("CATENA_RUNS_DIR", str(tmp_path / "runs"))
    spec = tmp_path / "s.yaml"
    spec.write_text(SPEC)
    base = ["fuzz", "--spec", str(spec), "--no-semantic", "--dry-run"]
    assert CliRunner().invoke(cli, [*base, "--base-path", "auto"]).exit_code == 0
    assert "--base-path" in CliRunner().invoke(cli, ["fuzz", "--help"], env={"COLUMNS": "250"}).output
    assert Settings().base_path == ""  # v1 default
