import logging

import pytest

from catena.config import Settings
from catena.error_repair import RepairEngine
from catena.schema_check import validate_patch
from catena.spec_parser import Operation

SCHEMA = {"type": "object", "required": ["name"], "properties": {
    "name": {"type": "string"}, "qty": {"type": "integer", "minimum": 1}, "kind": {"type": "string", "enum": ["a", "b"]}}}
ERR = {"error": "bad thing"}


def op(schema=SCHEMA):
    return Operation(op_id="o", method="POST", path="/x", request_schema=schema)


def engine(tmp_path, replies):
    calls = []
    it = iter(replies)

    def slm(prompt):
        calls.append(prompt)
        return next(it)
    return RepairEngine(Settings(cache_dir=str(tmp_path), slm_enabled=True), slm), calls


@pytest.mark.parametrize("reply", [
    '{"qty": "five"}',       # type mismatch
    '{"qty": 0}',            # below minimum
    '{"kind": "zzz"}',       # not in enum
    '{"hax": 1}',            # unknown key
    '{"name": null}',        # null for a non-nullable string
])
def test_invalid_patch_is_rejected_not_applied_or_cached(tmp_path, reply, caplog):
    e, calls = engine(tmp_path, [reply, reply])
    with caplog.at_level(logging.WARNING, logger="catena.error_repair"):
        assert e.repair(op(), {"name": "x"}, 400, ERR) is None  # falls back to rules-only result (None)
    assert len(calls) == 2 and "rejected SLM patch" in caplog.text  # bounded by slm_max_retries
    assert not list((tmp_path / "repair").glob("*.json"))  # nothing cached


def test_valid_patch_is_merged(tmp_path):
    e, _ = engine(tmp_path, ['{"qty": 3, "kind": "b"}'])
    assert e.repair(op(), {"name": "x"}, 400, ERR) == {"name": "x", "qty": 3, "kind": "b"}


def test_retry_recovers_after_invalid_reply(tmp_path):
    e, calls = engine(tmp_path, ['{"qty": "five"}', '{"qty": 5}'])
    assert e.repair(op(), {"name": "x"}, 400, ERR) == {"name": "x", "qty": 5} and len(calls) == 2


def test_invalid_cached_patch_is_ignored(tmp_path):
    e, calls = engine(tmp_path, ['{"qty": 7}'])
    e._cache_put(e._key(op(), e.err_sig(400, ERR)), {"qty": "bad"})  # e.g. a hand-edited or corrupt entry
    assert e.repair(op(), {"name": "x"}, 400, ERR) == {"name": "x", "qty": 7} and len(calls) == 1


def test_additional_properties_and_schemaless_ops():
    open_schema = {**SCHEMA, "additionalProperties": True}
    assert validate_patch(open_schema, {"hax": 1}) == []
    typed = {**SCHEMA, "additionalProperties": {"type": "integer"}}
    assert validate_patch(typed, {"hax": 1}) == [] and validate_patch(typed, {"hax": "s"}) != []
    assert validate_patch({**SCHEMA, "additionalProperties": False}, {"hax": 1}) == ["$.hax: unknown key"]
    # nothing declared to check against: accepted
    assert validate_patch(None, {"anything": 1}) == []
    assert validate_patch({"type": "object", "properties": {}}, {"anything": 1}) == []


def test_error_messages_carry_paths_not_values():
    errs = validate_patch(SCHEMA, {"qty": "secret-value", "hax": "secret-value"})
    assert errs and not any("secret-value" in m for m in errs)
