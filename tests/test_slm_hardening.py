import json
import logging
from pathlib import Path

import pytest

from catena.config import Settings
from catena.error_repair import RepairEngine
from catena.spec_parser import Operation

ERR = {"error": "bad thing"}


def op(schema=None, op_id="o"):
    return Operation(op_id=op_id, method="POST", path="/x", request_schema=schema or {"type": "object", "properties": {}})


def engine(cache_dir, calls):
    def slm(prompt):
        calls.append(prompt)
        return '{"unit": "kg"}'
    return RepairEngine(Settings(cache_dir=str(cache_dir), slm_enabled=True), slm)


@pytest.fixture(autouse=True)
def no_slm_env(monkeypatch):
    for k in ("BASE_URL", "MODEL", "API_KEY", "ENABLED"):
        monkeypatch.delenv(f"CATENA_SLM_{k}", raising=False)


def test_corrupt_cache_entry_is_a_miss_and_is_rewritten(tmp_path, caplog):
    calls = []
    assert engine(tmp_path, calls).repair(op(), {"a": 1}, 400, ERR) == {"a": 1, "unit": "kg"}
    (f,) = (tmp_path / "repair").glob("*.json")
    for junk in ("{not json", "", "[1, 2]", '"str"'):
        f.write_text(junk)
        n = len(calls)
        with caplog.at_level(logging.WARNING):
            out = engine(tmp_path, calls).repair(op(), {"a": 1}, 400, ERR)  # fresh engine reads from disk
        assert out == {"a": 1, "unit": "kg"} and len(calls) == n + 1
        assert json.loads(f.read_text()) == {"unit": "kg"}  # healed
    assert "bad SLM cache entry" in caplog.text


def test_cache_get_survives_os_errors(tmp_path, monkeypatch):
    calls = []
    e = engine(tmp_path, calls)
    e.repair(op(), {}, 400, ERR)
    key = next(iter(e._mem))
    fresh = engine(tmp_path, calls)

    def boom(self, *a, **k):
        raise PermissionError("denied")
    monkeypatch.setattr(Path, "read_text", boom)
    assert fresh._cache_get(key) is None


def test_cache_put_survives_os_errors(tmp_path, caplog):
    blocker = tmp_path / "file"
    blocker.write_text("x")  # cache dir under a regular file: mkdir/write raise OSError
    calls = []
    e = engine(blocker / "cache", calls)
    with caplog.at_level(logging.WARNING):
        assert e.repair(op(), {"a": 1}, 400, ERR) == {"a": 1, "unit": "kg"}
    assert "could not write SLM cache entry" in caplog.text
    assert e.repair(op(), {"a": 2}, 400, ERR) == {"a": 2, "unit": "kg"} and len(calls) == 1  # memory cache still works


def test_cache_does_not_leak_across_schemas_or_ops(tmp_path):
    calls = []
    e = engine(tmp_path, calls)
    s1 = {"type": "object", "properties": {"a": {"type": "string"}, "unit": {"type": "string"}}}
    s2 = {"type": "object", "properties": {"a": {"type": "integer"}, "unit": {"type": "string"}}}
    e.repair(op(s1), {}, 400, ERR)
    e.repair(op(s1), {}, 400, ERR)
    assert len(calls) == 1  # same op, schema, error: cached
    e.repair(op(s2), {}, 400, ERR)
    assert len(calls) == 2  # schema changed (new spec): not reused
    engine(tmp_path, calls).repair(op(s2), {}, 400, ERR)
    assert len(calls) == 2  # still shared on disk across engines for the same schema
    e.repair(op(s1, op_id="other"), {}, 400, ERR)
    assert len(calls) == 3


def test_warns_when_enabled_without_base_url_or_model(caplog):
    with caplog.at_level(logging.WARNING, logger="catena.error_repair"):
        RepairEngine(Settings(slm_enabled=True))
    assert "slm_base_url and slm_model" in caplog.text and "CATENA_SLM_BASE_URL / CATENA_SLM_MODEL" in caplog.text

    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="catena.error_repair"):
        e = RepairEngine(Settings(slm_enabled=True, slm_base_url="http://x/v1"))
    assert "slm_model not set" in caplog.text and "slm_base_url not set" not in caplog.text
    assert e.slm is None and e.repair(op(), {}, 400, ERR) is None  # still rules-only, no crash


def test_no_warning_when_configured_disabled_or_injected(caplog):
    with caplog.at_level(logging.WARNING, logger="catena.error_repair"):
        RepairEngine(Settings(slm_enabled=True, slm_base_url="http://x/v1", slm_model="m"))
        RepairEngine(Settings(slm_enabled=False))
        RepairEngine(Settings(slm_enabled=True), lambda p: "{}")
    assert caplog.text == ""
