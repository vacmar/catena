from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CATENA_", env_file=".env", extra="ignore")

    target_url: str = "http://localhost:8000"
    spec_path: str = "openapi.yaml"
    timeout_s: float = 10
    seeds: list[int] = [1, 2, 3]
    slm_enabled: bool = False
    slm_max_retries: int = 2  # attempts per repair call (invalid JSON -> retry)
    slm_endpoint_budget: int = 6  # total SLM calls allowed per endpoint (op_id)
    slm_base_url: str | None = None  # CATENA_SLM_BASE_URL, OpenAI-compatible (Ollama: http://localhost:11434/v1)
    slm_model: str | None = None  # CATENA_SLM_MODEL
    slm_api_key: SecretStr | None = None  # CATENA_SLM_API_KEY; redacted in repr/model_dump/JSON
    cache_dir: str = ".catena_cache"
    runs_dir: str = "runs"
