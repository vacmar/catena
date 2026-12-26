"""Phase 2: created-user credential adoption, correlation across 400->201 repairs, and the bounded advisor."""
import json
import re

import httpx
import pytest
import yaml
from pydantic import SecretStr
from typer.testing import CliRunner

from catena.advisor import Advisor, ContextStore, validate_advice
from catena.cli import app as cli
from catena.config import Settings
from catena.dependency_graph import DependencyGraph
from catena.fuzz_core import run_fuzz
from catena.headers import REDACTED
from catena.resource_pool import ResourcePool, default_field
from catena.spec_parser import parse_spec
from tests.owner_auth_app import GENERATED_TOKEN, NAME_PATTERN, SPEC, create_app

CONFIGURED = {"X-User": SecretStr("nobody"), "X-Token": SecretStr("placeholder-secret")}


def ops(spec=SPEC):
    return {o.op_id: o for o in parse_spec(yaml.safe_load(spec))}


def run(tmp_path, app, adopt=True, headers=None, advisor_llm=None, advisor=False, **kw):
    spec = tmp_path / "s.yaml"
    spec.write_text(SPEC)
    s = Settings(target_url="http://svc", spec_path=str(spec), seeds=[1, 2], runs_dir=str(tmp_path / "runs"),
                 cache_dir=str(tmp_path / "cache"), custom_headers=headers or CONFIGURED, correlate=True,
                 header_scope="op-level", adopt_created_auth=adopt, advisor_enabled=advisor, **kw)
    g = DependencyGraph(parse_spec(yaml.safe_load(SPEC)), use_semantic=False)
    out, recs, findings = run_fuzz(s, g, mutate=False, transport=httpx.ASGITransport(app=app), advisor_llm=advisor_llm)
    return out, recs, findings


def of(recs, op_id):
    return [r for r in recs if r.op_id == op_id]


def all_text(out):
    return "\n".join(p.read_text() for p in sorted(out.rglob("*")) if p.is_file())


# ---- adoption: pool unit tests ---------------------------------------------------------

def test_default_field_mapping():
    f = {k: SecretStr("v") for k in ("name", "mail", "token", "password")}
    assert default_field("X-User", f) == ("name", False) and default_field("X-Token", f) == ("token", True)
    assert default_field("X-Api-Key", f) == ("token", True) and default_field("X-Principal", f) == (None, False)
    assert default_field("X-Token", {"name": SecretStr("v")}) == (None, True)


def pool(**kw):
    return ResourcePool(adopt_auth=True, header_scope="op-level",
                        user_headers={"a": {"X-User": "nobody", "X-Token": "placeholder-secret"}}, **kw)


def test_adoption_overlay_scope_and_redaction():
    o, p = ops(), pool()
    assert p.adopt(o["createUser"], 201, {"name": "alice1", "mail": "a@b.c", "token": "tok-zzzzzzzz"}, "a", 3)
    assert p.headers_for("a", o["deleteUser"]) == {"X-User": "alice1", "X-Token": "tok-zzzzzzzz"}
    assert p.headers_for("a", o["createUser"]) == {}  # op-level scope: creation never gets auth
    assert p.adopted_step_for("a", p.headers_for("a", o["deleteUser"])) == 3
    assert p.redact(p.headers_for("a", o["deleteUser"])) == {"X-User": "alice1", "X-Token": REDACTED}
    assert "tok-zzzzzzzz" in p.secret_values() and "placeholder-secret" in p.secret_values()
    assert p.mask_request_body({"name": "alice1", "token": "tok-zzzzzzzz"}) == {"name": "alice1", "token": REDACTED}
    assert p.scrub_response({"x": "tok-zzzzzzzz", "y": "ok"}) == {"x": REDACTED, "y": "ok"}


def test_adoption_is_opt_in_and_needs_a_successful_creation_with_credentials():
    o = ops()
    body = {"name": "alice1", "mail": "a@b.c", "token": "tok-zzzzzzzz"}
    off = ResourcePool(user_headers={"a": {"X-User": "nobody"}})
    assert not off.adopt(o["createUser"], 201, body, "a", 1) and not off.created
    assert off.mask_request_body(body) == body and off.scrub_response(body) == body  # v1: nothing masked
    p = pool()
    assert not p.adopt(o["createUser"], 400, body, "a", 1)  # failed creation
    assert not p.adopt(o["deleteUser"], 201, body, "a", 1)  # not a creation (path params, method)
    assert not p.adopt(o["createUser"], 201, {"name": "alice1"}, "a", 1)  # identity alone is not a credential
    assert not p.created and p.headers_for("a", o["deleteUser"]) == {"X-User": "nobody", "X-Token": "placeholder-secret"}
    assert p.adopt(o["createUser"], 201, body, "a", 2)
    assert not p.adopt(o["createUser"], 201, {"name": "x"}, "a", 3) and p.created["a"][1] == 2  # keeps the last good one


def test_adopt_map_override():
    o = ops()
    p = ResourcePool(adopt_auth=True, header_scope="all", user_headers={"a": {"X-Principal": "n", "X-Token": "s"}},
                     adopt_map={"X-Principal": "mail"})
    p.adopt(o["createUser"], 201, {"name": "alice1", "mail": "a@b.c", "token": "tok-zzzzzzzz"}, "a", 1)
    assert p.headers_for("a", o["deleteUser"]) == {"X-Principal": "a@b.c", "X-Token": "tok-zzzzzzzz"}


# ---- adoption + correlation end to end -------------------------------------------------

def test_400_to_201_to_delete_204_with_adopted_auth(tmp_path):
    app = create_app()
    out, recs, _ = run(tmp_path, app)
    creates = of(recs, "createUser")
    assert creates[0].status == 400 and creates[1].status == 201 and creates[1].repaired
    name = creates[1].request["body"]["name"]
    assert re.fullmatch(NAME_PATTERN, name)
    (delete, *_) = of(recs, "deleteUser")
    assert delete.request["path_params"] == {"username": name}  # correlated from the repaired 201, not "0"
    assert delete.status == 204 and ("DELETE", f"/users/{name}") in app.state.calls
    assert delete.request["headers"] == {"X-User": REDACTED, "X-Token": REDACTED}  # X-User is the spec's apiKey
    assert delete.adopted_step == creates[1].step
    assert creates[1].request["body"]["token"] == REDACTED  # trace copy; the wire carried the real value
    assert GENERATED_TOKEN not in all_text(out) and "placeholder-secret" not in all_text(out)
    assert json.loads((out / "summary.json").read_text())["adopt_created_auth"] is True


def test_without_adoption_the_delete_is_forbidden(tmp_path):
    _, recs, _ = run(tmp_path, create_app(), adopt=False)
    assert of(recs, "deleteUser")[0].status == 403
    assert of(recs, "createUser")[1].request["body"]["token"] == GENERATED_TOKEN  # v1: bodies are traced as sent


def test_no_location_and_empty_body_uses_repaired_request_body(tmp_path):
    _, recs, _ = run(tmp_path, create_app(send_location=False))
    ok = next(r for r in of(recs, "createUser") if r.status == 201)
    assert ok.location is None and ok.repaired
    delete = of(recs, "deleteUser")[0]
    assert delete.request["path_params"] == {"username": ok.request["body"]["name"]} and delete.status == 204


def test_echoed_credentials_are_scrubbed_from_traces(tmp_path):
    out, recs, _ = run(tmp_path, create_app(echo_token=True))
    ok = next(r for r in of(recs, "createUser") if r.status == 201)
    assert ok.response["token"] == REDACTED and ok.response["name"] == ok.request["body"]["name"]
    assert GENERATED_TOKEN not in all_text(out)


def test_buggy_delete_500_reproducer_keeps_creation_and_adopted_auth(tmp_path):
    out, recs, findings = run(tmp_path, create_app(delete_status=500))
    delete = of(recs, "deleteUser")[0]
    assert delete.status == 500 and delete.adopted_step is not None
    f = next(f for f in findings if recs[f.trace_indices[-1]].op_id == "deleteUser" and recs[f.trace_indices[-1]].status == 500)
    sh = (out / "reproducers" / f"repro_{f.fingerprint}.sh").read_text()
    py = (out / "reproducers" / f"test_{f.fingerprint}.py").read_text()
    assert "-X POST" in sh and "-X DELETE" in sh  # producing POST preserved
    assert "CATENA_BODY_TOKEN" in sh and "CATENA_BODY_TOKEN" in py  # secrets are read at replay time
    assert "CATENA_HDR_X_TOKEN" in sh and "CATENA_HDR_X_TOKEN" in py
    assert "CATENA_HDR_X_USER" in sh and "CATENA_HDR_X_USER" in py
    assert GENERATED_TOKEN not in sh + py and "placeholder-secret" not in sh + py
    compile(py, "t.py", "exec")
    assert GENERATED_TOKEN not in all_text(out)  # traces, findings, summary, learned constraints, reproducers


def test_minimizer_keeps_adopted_creation_when_ids_do_not_link(tmp_path):
    """The DELETE reaches the creation through its adopted credentials even if the path id were unrelated."""
    from catena.minimizer import close_deps

    _, recs, _ = run(tmp_path, create_app(delete_status=500))
    di = recs.index(of(recs, "deleteUser")[0])
    recs[di].request["path_params"] = {"username": "unrelated"}
    ci = next(i for i, r in enumerate(recs) if r.step == recs[di].adopted_step)
    assert ci in close_deps([di], recs)


def test_cli_flags(tmp_path, monkeypatch):
    monkeypatch.setenv("CATENA_RUNS_DIR", str(tmp_path / "runs"))
    spec = tmp_path / "s.yaml"
    spec.write_text(SPEC)
    base = ["fuzz", "--spec", str(spec), "--no-semantic", "--dry-run"]
    assert CliRunner().invoke(cli, [*base, "--adopt-created-auth", "--adopt-map", "X-User=name", "--advisor"]).exit_code == 0
    assert CliRunner().invoke(cli, [*base, "--adopt-map", "broken"]).exit_code != 0
    h = CliRunner().invoke(cli, ["fuzz", "--help"], env={"COLUMNS": "250"}).output
    assert "--adopt-created-auth" in h and "--advisor" in h and "--adopt-map" in h
    s = Settings()
    assert (s.adopt_created_auth, s.advisor_enabled, s.adopt_map) == (False, False, {})  # v1 defaults


# ---- advisor: validation ---------------------------------------------------------------

HEADERS = {"X-User", "X-Token"}
FIELDS = {"name", "mail", "token"}


def check(out, secrets=frozenset({"tok-aaaaaaaa"})):
    return validate_advice(out, ops()["createUser"], HEADERS, FIELDS, set(secrets))


def test_validate_advice_accepts_minimal_valid_answers():
    assert check({"body_patch": {"name": "valid-name-1"}}) == []
    assert check({"adopt_map": {"x-user": "name"}, "note": "ok"}) == []


@pytest.mark.parametrize("out", [
    "text", ["x"], {}, {"note": "only a note"}, {"body_patch": {"name": "x"}, "extra": 1},
    {"body_patch": {"nope": "x"}}, {"body_patch": {"name": ["x"]}}, {"body_patch": {"name": None}},
    {"body_patch": {"name": "x" * 300}}, {"body_patch": {"token": "tok-aaaaaaaa"}},  # known secret must not be re-injected
    {"body_patch": {"name": "x-tok-aaaaaaaa-y"}}, {"body_patch": {"token": 5}},  # schema type check
    {"adopt_map": {"X-Evil": "name"}}, {"adopt_map": {"X-User": "ghost"}}, {"adopt_map": {"X-User": "../x"}},
    {"adopt_map": {"X-User": 3}}, {"adopt_map": ["X-User"]}, {"body_patch": "name=x"}, {"note": "n" * 300, "body_patch": {"name": "x"}},
])
def test_validate_advice_rejects(out):
    assert check(out)


def test_validate_messages_never_echo_values():
    errs = check({"body_patch": {"token": "tok-aaaaaaaa", "name": ["tok-aaaaaaaa"]}})
    assert errs and not any("tok-aaaaaaaa" in e for e in errs)


# ---- advisor: retrieval and bounded behaviour -------------------------------------------

def test_context_store_retrieves_local_context_and_masks():
    store = ContextStore(yaml.safe_load(SPEC))
    hits = store.retrieve("forbidden: send X-User your user name and X-Token", ops()["deleteUser"], 1000)
    assert any("plain text token" in h for h in hits) and sum(map(len, hits)) <= 1000
    assert len(store.retrieve("token", ops()["createUser"], 40)) <= 1  # char budget enforced
    store.observe("createUser", 201, {"name": "alice1", "token": "tok-zzzzzzzz"}, {}, {"alice1"})
    assert store.templates["createUser"] == {"name": REDACTED, "token": REDACTED}  # secret-looking key and known value
    store.observe("createUser", 400, {}, {"message": "bad", "token": "s3"}, set())
    assert list(store.errors)[-1][2]["token"] == REDACTED


def advisor_for(answers, budget=6, attempts=2):
    calls = []

    def llm(prompt):
        calls.append(prompt)
        a = answers[min(len(calls) - 1, len(answers) - 1)]
        if isinstance(a, Exception):
            raise a
        return a if isinstance(a, str) else json.dumps(a)
    return Advisor(llm, yaml.safe_load(SPEC), budget, attempts), calls


def advise(adv, pool_=None):
    o = ops()
    return adv.advise(o["createUser"], {"name": "a", "mail": "m", "token": "t"}, 400, {"message": "user name is not acceptable"},
                      pool_ or pool(), o)


def test_advisor_falls_back_on_garbage_and_is_bounded():
    adv, calls = advisor_for(["not json", {"body_patch": {"ghost": 1}}, {"body_patch": {"name": "valid-name-1"}}], attempts=2)
    assert advise(adv) is None and len(calls) == 2 and adv.stats["errors"] == 1 and adv.stats["rejected"] == 1
    assert advise(adv) is None and len(calls) == 2  # same failure is memoized: no new LLM call
    adv2, calls2 = advisor_for([OSError("down")], attempts=5, budget=3)
    assert advise(adv2) is None and len(calls2) == 3  # per-operation budget
    adv3, _ = advisor_for([{"body_patch": {"name": "valid-name-1"}}])
    assert advise(adv3).body_patch == {"name": "valid-name-1"} and adv3.stats["accepted"] == 1


def test_advisor_prompt_never_contains_secrets_or_header_values():
    p = pool()
    o = ops()
    p.adopt(o["createUser"], 201, {"name": "alice1", "mail": "a@b.c", "token": "tok-zzzzzzzz"}, "a", 1)
    adv, calls = advisor_for([{"body_patch": {"name": "valid-name-1"}}])
    adv.advise(o["createUser"], {"name": "a", "mail": "m", "token": "tok-zzzzzzzz"}, 400,
               {"message": "bad", "token": "tok-zzzzzzzz", "echo": "placeholder-secret"}, p, o)
    prompt = calls[0]
    for secret in ("tok-zzzzzzzz", "placeholder-secret", "nobody"):
        assert secret not in prompt
    assert "X-Token" in prompt and "plain text token" in prompt  # names and spec descriptions are context


# ---- advisor: integration ---------------------------------------------------------------

def test_advisor_repairs_prose_error_deterministic_rules_cannot(tmp_path):
    app = create_app(prose_errors=True)
    llm_calls = []

    def llm(prompt):
        llm_calls.append(prompt)
        return json.dumps({"body_patch": {"name": "valid-name-1"}, "note": "name needs six chars"})
    out, recs, _ = run(tmp_path, app, advisor=True, advisor_llm=llm)
    creates = of(recs, "createUser")
    assert creates[0].status == 400 and creates[1].status == 201 and creates[1].repaired
    assert creates[1].request["body"]["name"] == "valid-name-1" and of(recs, "deleteUser")[0].status == 204
    s = json.loads((out / "summary.json").read_text())
    assert s["advisor"]["accepted"] >= 1 and s["advisor"]["calls"] == len(llm_calls)
    assert GENERATED_TOKEN not in all_text(out) and not any(GENERATED_TOKEN in p for p in llm_calls)


def test_advisor_disabled_by_default_and_without_llm(tmp_path):
    out, recs, _ = run(tmp_path, create_app(prose_errors=True), advisor=False, advisor_llm=lambda p: "{}")
    assert not [r for r in of(recs, "createUser") if r.status == 201]  # no advisor: prose error stays unrepaired
    assert json.loads((out / "summary.json").read_text())["advisor"] is None
    (tmp_path / "b").mkdir()
    _, recs2, _ = run(tmp_path / "b", create_app(prose_errors=True), advisor=True, advisor_llm=None)
    assert not [r for r in of(recs2, "createUser") if r.status == 201]  # enabled but nothing configured: skipped


def test_advisor_403_prose_hint_maps_unknown_header(tmp_path):
    app = create_app(identity_header="X-Principal")
    headers = {"X-Principal": SecretStr("nobody"), "X-Token": SecretStr("placeholder-secret")}

    def llm(prompt):
        assert "X-Principal" in prompt
        return json.dumps({"adopt_map": {"X-Principal": "name"}})
    out, recs, _ = run(tmp_path, app, headers=headers, advisor=True, advisor_llm=llm)
    deletes = of(recs, "deleteUser")
    assert deletes[0].status == 403 and deletes[1].status == 204 and deletes[1].repaired
    assert deletes[1].request["headers"]["X-Principal"] == deletes[1].request["path_params"]["username"]
    assert GENERATED_TOKEN not in all_text(out)


@pytest.mark.parametrize("bad", ["not json", json.dumps({"body_patch": {"name": "bad"}, "adopt_map": {"X-Evil": "name"}}),
                                 json.dumps({"headers": {"X-Token": "stolen"}}), json.dumps({"body_patch": {"ghost": "x"}})])
def test_invalid_advisor_output_changes_nothing_deterministic(tmp_path, bad):
    """With an advisor that only returns invalid output, the run (and every finding) equals the run without one."""
    (tmp_path / "base").mkdir()
    _, base_recs, base_findings = run(tmp_path / "base", create_app(prose_errors=True))
    out, recs, findings = run(tmp_path, create_app(prose_errors=True), advisor=True, advisor_llm=lambda p: bad)
    assert [(r.op_id, r.status) for r in recs] == [(r.op_id, r.status) for r in base_recs]
    assert [(f.fingerprint, f.evidence["expect"]) for f in findings] == [(f.fingerprint, f.evidence["expect"]) for f in base_findings]
    assert json.loads((out / "summary.json").read_text())["advisor"]["accepted"] == 0


def test_advisor_module_cannot_reach_oracles():
    import catena.advisor as m
    assert not any(n in vars(m) for n in ("run_oracles", "Finding", "export_reproducer", "minimize"))
