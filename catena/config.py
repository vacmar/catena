from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CATENA_", env_file=".env", extra="ignore")

    target_url: str = "http://localhost:8000"
    spec_path: str = "openapi.yaml"
    timeout_s: float = 10
    seeds: list[int] = [1, 2, 3]
    slm_enabled: bool = False
    slm_max_retries: int = 2
    cache_dir: str = ".catena_cache"
    runs_dir: str = "runs"
