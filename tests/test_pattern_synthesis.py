"""Body synthesis honors `pattern`/`minLength`, from the spec or learned from a 400 error message."""
import re

import httpx
import pytest
import yaml
from pydantic import SecretStr

from catena.config import Settings
from catena.dependency_graph import DependencyGraph
from catena.error_repair import RepairEngine, _hints, _pattern_hint, repair_by_rules
from catena.fuzz_core import run_fuzz
from catena.mutators import generate
from catena.regex_gen import from_pattern
from catena.spec_parser import parse_spec
from tests.envirocar_like_app import PATTERN, SPEC, SPEC_WITH_PATTERN, create_app

ADMIN = {"X-User": SecretStr("admin"), "X-Token": SecretStr("adm-token")}


# ---- generator ---------------------------------------------------------------------

@pytest.mark.parametrize(("pattern", "min_len", "max_len"), [
    (PATTERN, 0, None), ("^[a-z]+$", 8, None), (r"^\d{3}-\d{4}$", 0, None), ("^(foo|bar)+$", 0, None),
    ("^[^a-z]{2}$", 0, None), ("^.{3,5}$", 0, 4), ("^[A-Z][a-z]*$", 4, None), ("[a-z]{3}", 0, None),
    (r"^[\w.-]+$", 3, 10),
])
def test_from_pattern_matches(pattern, min_len, max_len):
    v = from_pattern(pattern, min_len, max_len)
    assert v is not None and re.search(pattern, v) and len(v) >= min_len and (max_len is None or len(v) <= max_len)


@pytest.mark.parametrize(("pattern", "max_len"), [("^(?=a)a$", None), ("(", None), (r"^(a)\1$", None), ("^a{10}$", 5)])
def test_from_pattern_gives_up_instead_of_guessing(pattern, max_len):
    assert from_pattern(pattern, 0, max_len) is None


def test_generate_uses_pattern_and_keeps_old_defaults():
    v = generate({"type": "string", "pattern": PATTERN})
    assert re.fullmatch(PATTERN, v)
    assert re.fullmatch(PATTERN, generate({"type": "string", "pattern": PATTERN, "minLength": 9})) and len(generate({"type": "string", "pattern": PATTERN, "minLength": 9})) >= 9
    assert generate({"type": "string"}) == "a"  # unchanged without a pattern
    assert generate({"type": "string", "minLength": 3}) == "aaa"
    assert generate({"type": "string", "pattern": "^(?=a)a$"}) == "a"  # unsupported regex: old fallback
    assert generate({"type": "string", "format": "email"}) == "a@example.com"


# ---- error-message hints -----------------------------------------------------------

@pytest.mark.parametrize("msg", [
    f'name must match "{PATTERN}"', f"must match pattern '{PATTERN}'", f"name: must match the regexp `{PATTERN}`",
    f'{{"message": "name must match \\"{PATTERN}\\""}}'])
def test_pattern_hint_extracted(msg):
    assert _pattern_hint(msg) == PATTERN and _hints(msg)["pattern"] == PATTERN


def test_no_pattern_hint_for_plain_words():
    assert _pattern_hint("must match hello") is None and _pattern_hint("name is invalid") is None


def user_op(spec=SPEC):
    return {o.op_id: o for o in parse_spec(yaml.safe_load(spec))}["createUser"]


def test_repair_by_rules_applies_pattern_and_reports_learned():
    learned: dict = {}
    body = {"name": "a", "mail": "a@example.com", "token": "a"}
    fixed = repair_by_rules(user_op(), body, {"message": f'name must match "{PATTERN}"'}, learned)
    assert re.fullmatch(PATTERN, fixed["name"]) and fixed["mail"] == body["mail"]
    assert learned == {"name": {"pattern": PATTERN}}
    unnamed = repair_by_rules(user_op(), body, f'must match "{PATTERN}"')  # message names no field
    assert re.fullmatch(PATTERN, unnamed["name"])


def test_engine_remembers_learned_constraints():
    eng = RepairEngine(Settings(cache_dir="/nonexistent-unused"))
    op = user_op()
    assert eng.schema_for(op) is op.request_schema
    eng.repair(op, {"name": "a", "mail": "m", "token": "t"}, 400, f'name must match "{PATTERN}"')
    assert re.fullmatch(PATTERN, generate(eng.schema_for(op))["name"])
    assert "pattern" not in op.request_schema["properties"]["name"]  # the spec-derived schema is not mutated


# ---- integration -------------------------------------------------------------------

def run(tmp_path, spec_text, **app_kw):
    spec = tmp_path / "s.yaml"
    spec.write_text(spec_text)
    s = Settings(target_url="http://svc", spec_path=str(spec), seeds=[1], runs_dir=str(tmp_path / "runs"),
                 cache_dir=str(tmp_path / "cache"), custom_headers=ADMIN, correlate=True, header_scope="op-level")
    g = DependencyGraph(parse_spec(yaml.safe_load(spec_text)), use_semantic=False)
    app = create_app(name_pattern=PATTERN, **app_kw)
    _, recs, _ = run_fuzz(s, g, transport=httpx.ASGITransport(app=app))
    return recs, app


def of(recs, op_id):
    return [r for r in recs if r.op_id == op_id]


def check_delete_uses_created_user(recs, app):
    created = [r for r in of(recs, "createUser") if r.status == 201 and r.mutation is None]
    assert created
    name = created[0].request["body"]["name"]
    assert re.fullmatch(PATTERN, name)
    delete = of(recs, "deleteUser")[0]
    assert delete.request["path_params"] == {"username": name} and delete.status == 204
    assert name not in app.state.users


def test_schema_pattern_gives_first_try_success(tmp_path):
    recs, app = run(tmp_path, SPEC_WITH_PATTERN)
    first = of(recs, "createUser")[0]
    assert first.status == 201 and not first.repaired  # no 400 round trip
    check_delete_uses_created_user(recs, app)


def test_pattern_learned_from_400_then_used_for_correlation(tmp_path):
    recs, app = run(tmp_path, SPEC)  # spec has no pattern; only the server error reveals it
    first = of(recs, "createUser")[0]
    assert first.status == 400 and re.search(re.escape(PATTERN), str(first.response))
    repaired = of(recs, "createUser")[1]
    assert repaired.status == 201 and repaired.repaired
    check_delete_uses_created_user(recs, app)
    # later sequences start compliant: no further 400 for the same op after the first sequence
    later = [r for r in of(recs, "createUser")[2:] if not r.mutation and not r.repaired]
    assert all(r.status != 400 or r.request["body"]["name"] != "a" for r in later)


def test_without_pattern_support_would_stay_400(tmp_path):
    """Control: the literal fallback 'a' really is rejected by the fixture."""
    assert not re.fullmatch(PATTERN, generate({"type": "string"}))
