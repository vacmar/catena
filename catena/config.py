from typing import Literal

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
    # Opt-in stateful features (off by default; v1 behavior unchanged)
    correlate: bool = False  # CATENA_CORRELATE: feed ids/usernames from 2xx responses/Location into later path params
    custom_headers: dict[str, SecretStr] = {}  # user A request headers, e.g. X-User / X-Token / spec apiKey; redacted in repr
    base_path: str = ""  # "" = use target_url as given (v1); "auto" = reconcile with spec servers/basePath; "/rest" = force prefix
    adopt_created_auth: bool = False  # CATENA_ADOPT_CREATED_AUTH: use credentials from a 2xx POST body for later secured ops
    adopt_map: dict[str, str] = {}  # header -> body field overrides for adoption, e.g. {"X-User": "name", "X-Token": "token"}
    advisor_enabled: bool = False  # CATENA_ADVISOR_ENABLED: schema-validated LLM/RAG advice on 400/422/403 (needs slm_base_url/model)
    advisor_budget: int = 6  # advisor calls allowed per operation
    advisor_context_chars: int = 3000  # cap on retrieved context sent in one prompt
    extra_oracles: list[str] = []  # opt-in oracles: "lifecycle", "consistency"
    lifecycle_slow_ms: int = 0  # >0: a successful delete slower than this is a finding (lifecycle oracle)
    blocked_policy: Literal["report", "exclude"] = "report"  # exclude: findings on blocked (precondition) responses are dropped
    blocked_patterns: list[str] = []  # extra regexes marking a response as a missing external prerequisite
    fixed_params: dict[str, str] = {}  # path parameter name -> value used instead of correlated/fallback values
    header_scope: Literal["all", "secured", "op-level"] = "all"  # which ops receive custom headers (see README)
    header_skip_ops: list[str] = []  # op_ids that never receive custom headers (e.g. unauthenticated createUser)
    custom_headers_b: dict[str, SecretStr] = {}  # user B headers (enables cross-user swap with them)
