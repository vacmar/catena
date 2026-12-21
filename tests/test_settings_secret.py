import json

import httpx
import pytest
from pydantic import SecretStr

from catena import error_repair
from catena.config import Settings
from catena.error_repair import RepairEngine

SECRET = "sk-very-secret-123"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for k in ("BASE_URL", "MODEL", "API_KEY", "ENABLED"):
        monkeypatch.delenv(f"CATENA_SLM_{k}", raising=False)


def test_env_var_parses_into_secretstr(monkeypatch):
    monkeypatch.setenv("CATENA_SLM_API_KEY", SECRET)
    s = Settings()
    assert isinstance(s.slm_api_key, SecretStr) and s.slm_api_key.get_secret_value() == SECRET
    assert Settings().slm_api_key is not None and Settings(slm_api_key="x").slm_api_key.get_secret_value() == "x"


def test_default_is_none():
    assert Settings().slm_api_key is None


def test_secret_is_redacted_in_repr_dump_and_json():
    s = Settings(slm_api_key=SECRET)
    for out in (repr(s), str(s), str(s.model_dump()), s.model_dump_json(), json.dumps(s.model_dump(mode="json"))):
        assert SECRET not in out
    assert s.model_dump_json().count("**********") == 1


def test_engine_sends_unwrapped_key_as_bearer(monkeypatch):
    seen = {}

    def handler(req: httpx.Request) -> httpx.Response:
        seen["auth"] = req.headers.get("authorization")
        return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}]})

    real = error_repair.http_slm
    monkeypatch.setattr(error_repair, "http_slm",
                        lambda url, model, key=None, **kw: real(url, model, key, transport=httpx.MockTransport(handler)))
    s = Settings(slm_enabled=True, slm_base_url="http://x/v1", slm_model="m", slm_api_key=SECRET)
    RepairEngine(s).slm("hi")
    assert seen["auth"] == f"Bearer {SECRET}"  # real value reaches the header, not the masked repr

    seen.clear()
    RepairEngine(Settings(slm_enabled=True, slm_base_url="http://x/v1", slm_model="m")).slm("hi")
    assert seen["auth"] is None  # no key, no header
    seen.clear()
    RepairEngine(Settings(slm_enabled=True, slm_base_url="http://x/v1", slm_model="m", slm_api_key="")).slm("hi")
    assert seen["auth"] is None  # empty key counts as unset
