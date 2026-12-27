# CATENA: codebase audit and architecture

Factual inventory of `catena/`, `benchmarks/`, `benchmark/` and `tests/` as they exist on disk. Every statement cites a
file and a symbol (`path::symbol`, with a line number where it helps). `runs/` was only read, never written.

## 0. Snapshot, method, legend

| Item | Value |
|---|---|
| Source revision | `git rev-parse --short HEAD` = `8033a8b` ("Add Phase 1-4 stateful fuzzing, oracles, benchmark runner, and audit exporter"); `git status` showed no modified tracked files |
| Interpreter / libs (`.venv`) | Python 3.12.10, typer 0.29.5, pydantic 2.14.4, httpx 0.29.0, fastapi 0.168.3, schemathesis 4.36.4, ruff 0.16.7 |
| `pyproject.toml` | `requires-python >=3.11`; console script `catena = catena.cli:app`; `[tool.setuptools] packages = ["catena"]` (so `benchmarks/` and `tests/` are not installed packages); `[tool.pytest.ini_options]` `asyncio_mode = "auto"`, `testpaths = ["tests"]`; no `[tool.ruff]` table and no `ruff.toml` in the repo or `~` |
| Not audited | `frontend/` (Next.js dashboard), `docs/architecture.md` content beyond the staleness note in section 6 |

How the facts were gathered: reading source; `ast` walks for symbols; `typer.main.get_group(catena.cli.app)` for every
CLI option, default and envvar; `catena.config.Settings.model_fields` for settings defaults; `pytest -rs` and `ruff check`
runs (section 5); and six throwaway behavioural probes (P1 to P6, listed in section 7). Probes are ad-hoc snippets, not
committed tests, and are marked "Probe" wherever they back a statement.

Status labels used throughout:

- **[Verified]** = Verified in code (read in source, and where noted exercised by a test or probe).
- **[Opt-in]** = Wired as opt-in / off by default (code path exists; default configuration does not take it).
- **[Unverified]** = Not implemented / unverified in code (absent, or only asserted by prose/config, or never exercised here).

## 1. Architecture

```
spec (OpenAPI 2.0 / 3.x)  --catena/spec_parser.py::parse_spec-->  Operation[]
        |
        v
catena/dependency_graph.py::DependencyGraph      structural edges (path/field match); runtime edges (observed
        |                                         responses); semantic edges only when use_semantic (MiniLM)
        v
catena/sequence_runner.py::plan_sequences  ->  SequenceRunner._call  (httpx, per request: build, send, adopt, trace,
        |                                       pool update, repair)        uses catena/resource_pool.py::ResourcePool
        |   400/422 -> error_repair.RepairEngine.repair (rules; optional SLM)
        |   400/422/403 -> advisor.Advisor.advise (optional, only if rules had nothing)
        v
traces.jsonl (live)  ->  catena/oracles.py::run_oracles  (L1 to L4, auth; opt-in: lifecycle, consistency)
        |                 catena/blocked.py::blocked_report (always computed)
        v
findings.json, blocked.json  ->  catena/minimizer.py::export_reproducer  ->  reproducers/repro_<fp>.sh, test_<fp>.py
        v
summary.json, learned_constraints.json (only if constraints were learned)

Outside the run: catena/benchmark.py (CLI `bench`, `replay`), catena/benchrun.py + benchmarks/run_benchmark.py
(matrix runner), catena/audit.py + benchmarks/audit_ablation.py (read-only audit), catena/server.py (API over runs/),
catena/githook.py (git hook / CI smoke).
```

The orchestration function is `catena/fuzz_core.py::run_fuzz` (line 33). It is shared by `catena fuzz`, `catena bench`,
`catena hook run` (`githook.py::smoke`) and the benchmark matrix (`benchrun.py::_catena`). **[Verified]**

Run order inside `run_fuzz` (`fuzz_core.py` lines 83 to 93): every planned sequence; `run_filters`; and, unless
`--no-mutate`, `run_mutations(seqs[0])` plus each `out_of_order(seqs[0])` variant. The whole thing is wrapped in
`asyncio.wait_for(go(), budget_s)` (line 96): `budget_s=None` means no limit; a timeout is recorded as
`timed_out` in `summary.json` and partial traces are kept. **[Verified]**

## 2. Grounded inventory

### 2.1 `catena/` modules

| Module (lines) | Responsibilities as implemented | Key symbols | Status |
|---|---|---|---|
| `__init__.py`, `__main__.py` | Version string `0.1.0`; `python -m catena` runs the Typer app. | `__version__` | [Verified] |
| `config.py` (38) | `Settings(BaseSettings)`: env prefix `CATENA_`, reads `.env`, `extra="ignore"`. Defaults in 2.3. | `Settings` | [Verified] |
| `cli.py` (202) | Typer app: `fuzz`, `bench`, `replay`, `serve`, `hook install`, `hook run`. Flags in 2.2. | `fuzz` (l.26), `bench`, `replay`, `serve`, `hook_install`, `hook_run` | [Verified] |
| `spec_parser.py` (124) | Parses OpenAPI 2.0 and 3.x (JSON by `.json` suffix, else YAML) into `Operation`. Resolves local `#/...` `$ref` only; cyclic refs become `{}`. Records op-level vs inherited `security`, header `apiKey` names (`header_api_key_schemes`). | `Operation` (l.14), `parse_spec`, `load_spec`, `_resolve` | [Verified] |
| `dependency_graph.py` (167) | Producer->consumer edges. Producers: POST ops and GET ops without path params (`_is_producer`). Edge kinds `structural`, `semantic` (cosine of `all-MiniLM-L6-v2` >= 0.65, only for unmatched path params, only if `use_semantic`), `runtime` (added from live responses). | `DependencyGraph`, `_Embedder.sim`, `MODEL_NAME`, `THRESHOLD` | [Verified]; semantic edges [Opt-in] in the matrix runner and server (both pass `use_semantic=False`/default `False`), but **on by default in `catena fuzz`** (`--semantic` default `True`) |
| `sequence_runner.py` (193) | `plan_sequences` (first order by CRUD phase `PHASE`, others seeded random topological orders, de-duplicated); `SequenceRunner.build_request/_call/_next_request/run_sequence/run_mutations/run_filters`; `TraceRecord` model. Up to `MAX_REPAIRS=3` retries per call (`range(MAX_REPAIRS + 1)`). | `TraceRecord` (16 fields), `SequenceRunner`, `MAX_REPAIRS` | [Verified] |
| `resource_pool.py` (247) | Run-scoped state: ids per resource, Bearer tokens, payloads, headers; correlation from `Location`, body ids, natural keys, POST request body (only if `correlate`); `fixed_params`; custom-header scoping (`header_scope`, `header_skip_ops`, spec apiKey scoping); created-user credential adoption; secret masking helpers. | `ResourcePool`, `location_ref`, `default_field`, `NAME_KEYS`, `CREATE_KEYS` | [Verified]; correlation/adoption [Opt-in] |
| `mutators.py` (138) | `generate` (minimal valid value; honors `enum`, formats `uuid/date/date-time/email`, `pattern` via `regex_gen`, `minLength`, `maxLength`); `mutate_body` (missing-required, boundary, type-confusion; cap 30); `out_of_order` (reversed, last-first, skip-first, repeat-last); `cross_user_headers`. | `generate`, `mutate_body`, `out_of_order`, `cross_user_headers` | [Verified] |
| `regex_gen.py` (97) | Builds a string matching a regex using `re._parser`; supports literals, classes, ranges, `\d \w \s`, groups, alternation, quantifiers, anchors; returns `None` for lookarounds/backrefs, unsatisfiable lengths and invalid regexes; result is re-checked with `re.search`. | `from_pattern`, `MAX_EXTRA=64` | [Verified] |
| `error_repair.py` (378) | 400/422 repair: structured `errors[]` parsing (`pattern`, `minLength`, `maxLength`, `format`, `enum`, `required`+`missing`; fge/networknt/ajv key names), text hints (enum/min/max/uuid/date/regex in messages), then optional SLM patch with cache. | `repair_by_rules`, `structured_hints`, `RepairEngine`, `http_slm`, `CACHE_VERSION="v2"` | [Verified]; SLM part [Opt-in] |
| `advisor.py` (176) | Optional LLM advisor with lexical local retrieval; section 3. | `Advisor`, `ContextStore`, `validate_advice`, `ADVICE_SCHEMA` | [Opt-in] |
| `headers.py` (60) | `Name: value` parsing, sensitivity regexes, header/body masking, env-var names for reproducers. | `parse_header`, `is_sensitive`, `redact_custom`, `mask_body`, `scrub`, `REDACTED="<redacted>"`, `env_name`, `body_env` | [Verified] |
| `base_path.py` (56) | `server_base_paths` (3.x `servers[].url` with variable defaults, 2.0 `basePath`); `resolve_base_url` modes `""` (v1: target as given), `auto`, explicit prefix. | `resolve_base_url` | [Verified]; [Opt-in] (`--base-path` default `""`) |
| `schema_check.py` (65) | Minimal JSON-schema subset (`type`, `enum`, `minimum`, `maximum`, `minLength`, `maxLength`, `required`, `properties`, `items`; no `pattern`, no `additionalProperties`). Used by L2 and by SLM/advisor output validation. | `validate`, `validate_patch` | [Verified] |
| `oracles.py` (266) | L1 5xx; L2 status/schema/content-type vs spec; L3 metamorphic (create-read, update-read, delete-read, PUT idempotency, GET idempotency); L4 filter consistency; `auth_cross_user`; `run_oracles` (dedups by fingerprint). | `l1_crash`, `l2_conformance`, `l3_metamorphic`, `l4_filter`, `auth_cross_user`, `run_oracles` (l.245) | [Verified] |
| `oracles_ext.py` (211) | `lifecycle` and `consistency` oracles; section 4. | `lifecycle` (l.33), `consistency`, `consistency_violations` (l.152) | [Opt-in] |
| `blocked.py` (85) | Precondition classification; section 4. | `classify`, `BlockedPolicy`, `blocked_report` | [Verified]: reporting always on; exclusion [Opt-in] |
| `minimizer.py` (198) | ddmin over trace indices, `close_deps` (adds producers by response id, token, `Location`, request-body key, `adopted_step`), reproducer export as curl script and pytest file; masked values become env-var reads. | `ddmin`, `minimize` (l.70), `close_deps`, `export_reproducer` (l.186) | [Verified] |
| `fuzz_core.py` (128) | Orchestrator; `MAX_REPROS=25` reproducers per run; writes `graph.json`, `traces.jsonl`, `findings.json`, `blocked.json`, `summary.json`, optional `learned_constraints.json`. | `run_fuzz`, `graph_dict`, `MAX_REPROS` | [Verified] |
| `benchmark.py` (269) | Older harness for `catena bench` / `catena replay`: process control (`running`, `reset`), reproducer verification (`pytest_check`, `request_check`, `run_checks`, `verdicts`, `classify`), HAR parsing (`har_entries`), two tools (`catena`, `schemathesis`). | `run_bench`, `replay`, `running` (l.62) | [Verified] |
| `benchrun.py` (243) | Phase 3 matrix: variants `catena-rules`, `catena-ai`, `schemathesis`; `${ENV}` expansion; TP/FP/FN/Blocked normalization; manifest; `summary.json` and `summary.csv`. | `run_matrix`, `normalize`, `load_matrix_targets`, `target_settings`, `expand`, `har_blocked`, `MatrixTarget` | [Verified] |
| `audit.py` (412) | Read-only audit/ablation over run dirs and matrix dirs; section 4. | `build`, `export`, `reachability`, `scan_*`, `tree_digest` | [Verified] |
| `server.py` (192) | FastAPI over `runs/`: `GET /health`, `GET /runs`, `POST /runs`, `POST /runs/{id}/stop`, `GET /runs/{id}/findings`, `GET /runs/{id}/graph`, `GET /runs/{id}/findings/{fp}/repro`, `GET /runs/{id}/replay`, `GET /bench`, WebSocket `/ws/runs/{id}`. `POST /runs` launches `python -m catena fuzz` with only spec, target, seeds, budget, run id and `--semantic/--no-semantic`; none of the Phase 1 to 4 flags (they can only arrive through inherited `CATENA_*` env vars). CORS origins from `CATENA_CORS_ORIGINS` (default `http://localhost:3000,http://127.0.0.1:3000`). | `create_app`, `StartRun`, `_terminate` | [Verified] |
| `githook.py` (133) | Change detection, `install_hook` (`pre-push` or `pre-commit`, backs up a foreign hook only with `--force`), `smoke` (static spec check, optional fuzz with `seeds=[1]` and default options, writes `GITHUB_STEP_SUMMARY`). | `install_hook`, `smoke` | [Verified] |

### 2.2 CLI flags, env vars and defaults (from `typer.main.get_group(catena.cli.app)`)

`catena fuzz` (`catena/cli.py::fuzz`). Defaults below are the Typer defaults; the value that reaches `Settings` is described
in the notes column.

| Flag | Default | Env var | Notes | Status |
|---|---|---|---|---|
| `--spec`, `--target` | none | none | override `Settings.spec_path` (`openapi.yaml`) and `target_url` (`http://localhost:8000`) | [Verified] |
| `--semantic/--no-semantic` | `True` | none | MiniLM edges; loads `sentence-transformers` on first similarity call | [Verified] |
| `--dry-run` | `False` | none | prints edges and order, runs nothing | [Verified] |
| `--mutate/--no-mutate` | `True` | none | mutation and out-of-order variants | [Verified] |
| `--seeds` | none (`Settings.seeds=[1,2,3]`) | none | comma-separated ints | [Verified] |
| `--budget` | none (no limit) | none | wall-clock seconds for the whole run | [Verified] |
| `--run-id` | none (timestamp) | none | directory under `Settings.runs_dir` | [Verified] |
| `--token-a`, `--token-b` | none | `CATENA_TOKEN_A`, `CATENA_TOKEN_B` | Bearer tokens; two tokens enable the cross-user swap | [Verified] |
| `--correlate/--no-correlate` | `False` | `CATENA_CORRELATE` | ids, usernames, `Location`, POST request-body key into later path params | [Opt-in] |
| `--header`, `--header-a`, `-H` | none | none | repeatable `Name: value` for user A, stored as `SecretStr` | [Opt-in] |
| `--header-b` | none | none | user B headers (enables the cross-user swap with them) | [Opt-in] |
| `--header-scope` | `all` | none | `all`, `secured`, `op-level`. The CLI assigns it unconditionally (`cli.py` l.65-67), so `CATENA_HEADER_SCOPE` is ignored by `catena fuzz` | [Verified] |
| `--no-header-op` | none | none | op ids that never receive custom headers; assigned unconditionally (l.93) | [Opt-in] |
| `--base-path` | `""` | none | `""` v1, `auto`, or explicit prefix; applied only when non-empty, so `CATENA_BASE_PATH` still works | [Opt-in] |
| `--adopt-created-auth/--no-adopt-created-auth` | `False` | `CATENA_ADOPT_CREATED_AUTH` | section 3.4 and `ResourcePool.adopt` | [Opt-in] |
| `--adopt-map` | none | none | `Header=field` overrides | [Opt-in] |
| `--advisor/--no-advisor` | `False` | `CATENA_ADVISOR_ENABLED` | needs `CATENA_SLM_BASE_URL` and `CATENA_SLM_MODEL`; otherwise silently no advisor (section 3.1) | [Opt-in] |
| `--oracle` | none | none | repeatable: `lifecycle`, `consistency`; unknown names raise `BadParameter` | [Opt-in] |
| `--slow-ms` | `0` | none | lifecycle slow-delete limit; `0` = off | [Opt-in] |
| `--blocked-policy` | `report` | none | `report` or `exclude`; assigned unconditionally (l.83-85), so `CATENA_BLOCKED_POLICY` is ignored by this command | [Verified] |
| `--blocked-pattern` | none | none | extra regexes; invalid ones are skipped (`BlockedPolicy.build`) | [Verified] |
| `--param` | none | none | `NAME=VALUE` path-parameter override | [Opt-in] |

Other commands: `catena bench` (`--targets benchmark/targets.yaml`, `--bug-id`, `--budget 60`, `--dry-run`, `--verify/--no-verify` default
`True`); `catena replay` (`--bug-id` required, `--mode both`, `--run`, `--targets benchmark/targets.yaml`); `catena serve` (`--host 127.0.0.1`,
`--port 8080`, `--runs-dir`); `catena hook install` (`--type pre-push`, `--repo .`, `--force`); `catena hook run` (`--spec`, `--repo .`, `--base`,
`--staged`, `--target` with env `CATENA_TARGET_URL`, `--budget 30`, `--fail-on high`). **[Verified]**

`benchmarks/run_benchmark.py` (argparse): `--targets benchmarks/targets.yaml`, `--bug-id`, `--variants` (choices `catena-rules`,
`catena-ai`, `schemathesis`; default all three), `--seeds 1,2,3`, `--budget 60`, `--out` (default
`benchmarks/results/<timestamp>`), `--no-verify`, `--dry-run`. **[Verified]**

`benchmarks/audit_ablation.py` (argparse): `--runs runs`, `--results benchmarks/results`, `--glob '*'`, `--probe-op deleteUser`,
`--create-op createUser`, `--secret-env` (default `ENVIROCAR_TOKEN CATENA_SLM_API_KEY CATENA_TOKEN_A CATENA_TOKEN_B`), `--tests-dir tests`,
`--match requests|time` (default `requests`), `--out` (default `benchmarks/audit/<timestamp>`). **[Verified]**

### 2.3 `Settings` fields (`catena/config.py::Settings`)

Environment variable for field `x` is `CATENA_X` (upper case); `.env` is also read. List and dict fields must be JSON
(Probe: `CATENA_EXTRA_ORACLES='["lifecycle"]'` parses; `CATENA_EXTRA_ORACLES=lifecycle` raises `SettingsError`).

| Field | Default | Status |
|---|---|---|
| `target_url` | `http://localhost:8000` | [Verified] |
| `spec_path` | `openapi.yaml` | [Verified] |
| `timeout_s` | `10` (httpx client timeout) | [Verified] |
| `seeds` | `[1, 2, 3]` | [Verified] |
| `slm_enabled` | `False` | [Opt-in] |
| `slm_max_retries` / `slm_endpoint_budget` | `2` / `6` | [Opt-in] |
| `slm_base_url`, `slm_model` | `None` | [Opt-in] |
| `slm_api_key` | `None`, `SecretStr` | [Verified] |
| `cache_dir` / `runs_dir` | `.catena_cache` / `runs` | [Verified] |
| `correlate` | `False` | [Opt-in] |
| `custom_headers`, `custom_headers_b` | `{}`, values `SecretStr` | [Opt-in] |
| `base_path` | `""` | [Opt-in] |
| `adopt_created_auth`, `adopt_map` | `False`, `{}` | [Opt-in] |
| `advisor_enabled`, `advisor_budget`, `advisor_context_chars` | `False`, `6`, `3000` | [Opt-in] |
| `extra_oracles`, `lifecycle_slow_ms` | `[]`, `0` | [Opt-in] |
| `blocked_policy`, `blocked_patterns` | `report`, `[]` | [Verified] (reporting always on) |
| `fixed_params` | `{}` | [Opt-in] |
| `header_scope`, `header_skip_ops` | `all`, `[]` | [Opt-in] |

`Advisor.max_attempts` (2) and `ContextStore(recent_errors=8)` are constructor defaults with no Settings field
(`fuzz_core.py` l.60 passes only `budget_per_op` and `context_chars`). **[Verified]**

### 2.4 Environment variables read or written by the code

| Variable | Where | Meaning | Status |
|---|---|---|---|
| `CATENA_<FIELD>` | `config.py` | every `Settings` field | [Verified] |
| `CATENA_TOKEN_A`, `CATENA_TOKEN_B`, `CATENA_CORRELATE`, `CATENA_ADOPT_CREATED_AUTH`, `CATENA_ADVISOR_ENABLED` | `cli.py::fuzz` `envvar=` | CLI option fallbacks | [Verified] |
| `CATENA_TARGET_URL` | `cli.py::hook_run` | target for the hook smoke check | [Verified] |
| `CATENA_RUNS_DIR` | set by `server.py` (l.110) for child runs; read through `Settings.runs_dir` | where runs are written | [Verified] |
| `CATENA_CORS_ORIGINS` | `server.py` l.62 | comma-separated CORS origins | [Verified] |
| `CATENA_SKIP` | `githook.py::SCRIPT` (installed hook script) | `1` skips the hook once | [Verified] |
| `GITHUB_STEP_SUMMARY` | `githook.py::smoke` | appends a markdown summary | [Verified] |
| `BASE_URL` | generated reproducers (`minimizer.py::_py`, `_sh`), set by `benchmark.py::pytest_check` | replay target | [Verified] |
| `CATENA_HDR_<HEADER>`, `CATENA_BODY_<FIELD>` | generated reproducers (`headers.py::env_name`, `body_env`) | replay-time values for masked headers and body fields | [Verified] |
| `CATENA_SLM_BASE_URL`, `CATENA_SLM_MODEL` | `benchrun.py::_catena` (l.124), `manifest` | gate for the `catena-ai` variant; read from `os.environ` only (not from `.env`) | [Verified] |
| `DEFECTS4REST`, `ENVIROCAR_USER`, `ENVIROCAR_TOKEN`, `SIGNAL_NUMBER` | `benchmarks/targets.yaml` via `benchrun.expand` | spec root and secrets | [Verified] (names only appear in the YAML) |
| `ENVIROCAR_TOKEN`, `CATENA_SLM_API_KEY`, `CATENA_TOKEN_A`, `CATENA_TOKEN_B` | `audit.py::DEFAULT_SECRET_ENV` | values searched for by the audit | [Verified] |

### 2.5 `benchmarks/` and `benchmark/`

| File | Content | Status |
|---|---|---|
| `benchmarks/run_benchmark.py` | argparse wrapper over `benchrun.run_matrix` | [Verified] |
| `benchmarks/audit_ablation.py` | argparse wrapper over `audit.build` / `audit.export`; prints a per-pair table | [Verified] |
| `benchmarks/targets.yaml` (46 lines) | three Defects4REST targets (enviroCar#45, restcountries#116, signal-387). Teardown traps use `--buggy --clean` / `--patched --clean`; enviroCar headers use `${VAR:?...}`; signal `fixed_params.number` defaults to `${SIGNAL_NUMBER:-+10000000000}` (a made-up number). | [Verified] as configuration; deployment commands [Unverified] (`defects4rest` is not on `PATH` here; see 4.5) |
| `benchmarks/__init__.py` | empty; lets tests import `benchmarks.*` | [Verified] |
| `benchmark/demo_buggy_api.py`, `benchmark/specs/example-service/openapi.yaml`, `benchmark/targets.yaml` | runnable demo target (`--mode buggy|patched`, PUT drops the update in buggy mode); `catena bench` default targets file | [Verified] |
| `benchmarks/results/` (on disk) | `dry-check`, `envirocar-45-smoke`, `noverify-check` (git-ignored by `.gitignore` `results/`). `envirocar-45-smoke/summary.json` has one row, status `error`, note `RuntimeError: service not ready after 60s: http://localhost:8080/rest`; `noverify-check/` contains only a `schemathesis/` directory and no `summary.json`. | [Verified] (read-only) |
| `benchmarks/audit/` (on disk) | one audit output directory (git-ignored) | [Verified] |

### 2.6 `tests/`

241 tests collected, 241 passed, 0 skipped (section 5). Fixtures are plain FastAPI apps used through `httpx.ASGITransport`,
except where a real subprocess is stated.

| File (collected tests) | Covers |
|---|---|
| `test_graph.py` (3), `test_graph_semantic.py` (2) | structural graph; MiniLM semantic edges (`pytest.skip` if the model cannot load, l.29) |
| `test_repair_and_pool.py` (5), `test_slm_hardening.py` (6), `test_slm_patch_validation.py` (10), `test_settings_secret.py` (4) | rule repair, SLM cache/budget/validation, `SecretStr` redaction and unwrapped Bearer key |
| `test_oracles_minimizer.py` (4), `test_auth_security_gating.py` (6), `test_cross_user_auth.py` (5) | oracles L1 to L4, minimizer, security-aware auth, cross-user swap (includes a live server subprocess) |
| `test_e2e_buggy.py` (6), `test_server_control.py` (4), `test_hook.py` (8), `test_benchmark_schema.py` (7) | demo bug end to end (mock SLM transport, live subprocess), server start/stop/WebSocket, git hook, `catena bench` dry run and `pytest_check`/`run_checks` with real processes |
| `test_stateful_features.py` (14), `test_header_scope_and_correlation.py` (10), `test_pattern_synthesis.py` (24) | correlation, custom headers and redaction, scoping, regex synthesis and error-message hints |
| `test_phase1_base_path_and_structured_errors.py` (27) | base-path resolution; `errors[]` parsing; learned constraints |
| `test_phase2_adopt_and_advisor.py` (43) | adoption, masking, advisor validation/retrieval/bounds (fake LLM callables only), reproducer env redaction |
| `test_phase3_oracles.py` (18), `test_phase3_benchmark.py` (23) | lifecycle, consistency (synthetic data), blocked; matrix normalization, `targets.yaml` syntax against a copy of the `defects4rest` argument grammar and, when present, the real CLI parser; real-process CATENA and Schemathesis runs on the demo target |
| `test_phase4_audit.py` (12) | audit metrics, secret scan, budget asymmetry, read-only guarantees, real `runs/` digest unchanged |
| fixtures `stateful_app.py`, `multiuser_app.py`, `envirocar_like_app.py`, `owner_auth_app.py`, `signal_like_app.py` | in-process apps; no test runs against a real enviroCar, restcountries or signal-cli-rest-api build |

No test calls a real LLM endpoint: SLM behaviour is tested with `httpx.MockTransport` (`test_e2e_buggy.py::test_http_slm_backend_and_wiring`,
`test_settings_secret.py`), advisor behaviour with Python callables (`test_phase2_adopt_and_advisor.py::advisor_for`). **[Verified]**

## 3. AI / SLM / RAG / LLM boundary audit

### 3.1 Where an LLM can be called

A model is invoked in exactly two places: `RepairEngine.repair` (`self.slm(prompt)`, `error_repair.py` l.364) and `Advisor.advise` (`self.llm(prompt)`, `advisor.py` l.164).
Unless a callable is injected, both use `catena/error_repair.py::http_slm`, an OpenAI-compatible `/chat/completions` client
(`temperature 0`, `response_format json_object`, 30 s timeout, synchronous `httpx.Client`):

1. **SLM repair**: `RepairEngine.repair` (l.339). Triggers only when status is 400 or 422, rule repair returned nothing, `Settings.slm_enabled` is true
   and `slm_base_url`+`slm_model` are set. **[Opt-in]**
2. **Advisor**: `fuzz_core.py::run_fuzz` l.51-61 builds `Advisor` only if `Settings.advisor_enabled` and an LLM callable exists
   (`advisor_llm` argument, else `http_slm(slm_base_url, slm_model, key)`). If `advisor_enabled` is true but the endpoint is not
   configured, `advisor` stays `None` with no log line and `summary.json` reports `"advisor": null` (tested by
   `test_advisor_disabled_by_default_and_without_llm`). **[Opt-in]**

`SequenceRunner._call` (`sequence_runner.py` l.135) lets the advisor act on 400, 422 and 403, only when `repair=True` (not for mutation requests), and
`_next_request` (l.143) consults it only after `RepairEngine.repair` returned `None` (always `None` for 403). At most `MAX_REPAIRS + 1 = 4`
sends per call. **[Verified]**

### 3.2 What the advisor retrieves ("RAG-like")

`advisor.py::ContextStore` is purely local and lexical. **[Verified]**

- **Spec chunks**: every `description` / `summary` string under `info`, `components`, `securityDefinitions`, `paths` of the resolved spec (`_index`).
- **Prior 2xx templates**: last 2xx request body per op, key-masked (`observe`, `mask_body`).
- **Recent errors**: ring buffer of the last 8 responses with status 400, 403 or 422, key-masked; the prompt includes the last 3.
- **Ranking**: count of shared lowercase alphanumeric tokens (3+ chars) between the error text plus op id and path, and the chunk label plus text; chunks
  clipped to 600 chars; total capped by `advisor_context_chars` (3000).
- **Not present**: no embeddings, vector index, reranker or network retrieval ([Unverified] as a capability; `ContextStore.retrieve` is token overlap only).

### 3.3 Output validation and guardrails

`advisor.py::validate_advice` (l.42) rejects the answer (and the loop tries the next attempt) unless all of the following hold. **[Verified]**

- parsed JSON is an object with keys only in `{body_patch, adopt_map, note}`; `note` is a string of at most 200 chars; at least one of `body_patch`/`adopt_map` is non-empty;
- every `body_patch` key is a property of the operation's request schema; values are scalars (no dict, list or `None`), strings at most 256 chars, and not equal to or containing
  any known secret; each value passes `schema_check.validate` against its property schema (which ignores `pattern`);
- every `adopt_map` header is in the known set (configured custom headers, spec apiKey names, existing `adopt_map` keys) and every field name matches
  `[A-Za-z0-9_.-]{1,64}` and is a property of some POST operation without path params.

Bounds: `budget_per_op` (default 6) calls per operation, `max_attempts=2` per advice, memoization of identical `(op, status, masked error)`. A parse error counts
as `errors`, a validation failure as `rejected`; both leave the deterministic path unchanged (`advise` returns `None`). The advisor never sets header
values: it can only name which body field feeds a known header. **[Verified]** (`tests/test_phase2_adopt_and_advisor.py::test_validate_advice_*`,
`test_advisor_falls_back_on_garbage_and_is_bounded`).

The SLM repair path validates differently: `schema_check.validate_patch` (unknown keys rejected unless `additionalProperties`, type/enum/range/length checks),
cached under `<cache_dir>/repair/<sha256>.json`, per-op budget `slm_endpoint_budget`, `slm_max_retries` attempts. **[Verified]**

### 3.4 Secret handling across the boundary

| Mechanism | Behaviour | Status |
|---|---|---|
| `SecretStr` in `Settings` | `slm_api_key`, `custom_headers`, `custom_headers_b` are redacted in `repr` and dumps (`test_settings_secret.py`, `test_stateful_features.py::test_settings_headers_stay_secret`). They are unwrapped at `error_repair.py` l.276, `fuzz_core.py` l.54 and l.66. After l.66 the pool holds plain strings in `ResourcePool.user_headers`. | [Verified] |
| Adopted credentials | stored as `SecretStr` in `ResourcePool.created` (l.150), unwrapped when headers are built (`adopted_headers` l.176) | [Verified], [Opt-in] |
| Trace/response masking | `mask_request_body`, `scrub_response`, and the `Authorization` scrub in `ResourcePool.redact` only run when `adopt_auth` is on (l.198, l.201, l.238). With adoption off, request bodies and responses are traced as sent. Custom header values with sensitive names (or spec apiKey names) are masked regardless (`redact`). `Authorization: Bearer ...` from `--token-a/--token-b` is not masked (existing tests assert it). | [Verified] |
| Advisor prompt | contains header **names** only; `request_body` and `error` pass through `scrub(mask_body(...), pool.secret_values())`; prior-template and error context pass through `mask_body` (and `scrub` with an empty set from `Advisor.observe`, l.136). | [Verified] |
| **Gap 1**: Bearer tokens | `ResourcePool.secret_values()` (l.186) covers sensitive custom header values and adopted credential fields only. `ResourcePool.tokens` (from `--token-a/-b` or login responses) is not in it, so protection for Bearer values inside prompts relies on key-name masking (`BODY_SECRET_RE`: `token`, `secret`, `passw`, `api[-_]?key`, `credential`). | [Verified] gap |
| **Gap 2**: SLM repair prompt is not masked | `RepairEngine.repair` l.356-358 builds the prompt from the raw `body` and `error`. Probe P2 (fake SLM callable, body `{"name": "a", "token": "tok-REALSECRET-1"}`, error echoing the token) showed the secret in the prompt string and in the merged patch. Combined with `--adopt-created-auth`, a created user's real token can reach the SLM when `slm_enabled` is on. The advisor path does not have this gap. | [Verified] gap (Probe P2) |
| SLM cache | `<cache_dir>/repair/*.json` stores LLM-produced patches verbatim after schema validation | [Verified] |

### 3.5 Is an LLM/SLM required for core fuzzing or verdicts?

No. **[Verified]**

- Defaults: `slm_enabled=False`, `advisor_enabled=False`. `run_fuzz` runs sequences, repair rules, oracles, blocked reporting and reproducer export with no LLM (the demo and
  fixture tests run this way; `benchrun.target_settings` explicitly sets both flags `False` for `catena-rules`).
- Oracle code (`oracles.py`, `oracles_ext.py`, `blocked.py`, `schema_check.py`) imports no LLM, advisor or repair module (checked import lists; `tests/test_phase2_adopt_and_advisor.py::test_advisor_module_cannot_reach_oracles`
  asserts `advisor` does not expose oracle symbols).
- TP/FP labels come from replaying reproducers on buggy and patched builds (`benchmark.py::classify`, `verdicts`), not from any model.
- What an LLM can change: the requests that get sent (a repaired body, a header mapping) and therefore which traces the oracles see. It cannot change oracle logic,
  expectation values or reproducer assertions. The `catena-ai` matrix variant sets both `slm_enabled` and `advisor_enabled` (`benchrun.py` l.101-102).
- A local ML model is in the default `catena fuzz` path: `--semantic` defaults to `True`, which calls `sentence_transformers.SentenceTransformer("all-MiniLM-L6-v2")`
  (`dependency_graph.py::_Embedder.sim`) for path params that have no structural producer. It is an embedding model, not a generative one; it may download weights at first use.
  The matrix runner, server default and hook smoke check use `use_semantic=False`.

## 4. Oracles, benchmark runner and audit pipeline

### 4.1 Core oracles (default set) **[Verified]**

`run_oracles` always runs `l1_crash` (status >= 500, expectation `status_lt 500`), `l2_conformance` (undocumented status, response schema, content type; skips mutated requests),
`l3_metamorphic` (create-read, update-read, delete-read, PUT idempotency, GET idempotency), `l4_filter`, and `auth_cross_user` (security-aware when any op declares `security`).
Findings are de-duplicated by fingerprint and sorted by `(layer, last trace index)`.

### 4.2 Lifecycle oracle (`oracles_ext.py::lifecycle`) **[Opt-in]** (`--oracle lifecycle`)

- Registers a created resource only for `POST` operations **without path parameters** that return 2xx (l.46); candidate ids come from the `Location` last segment, the response `id`,
  and request-body keys in `CREATE_KEYS`.
- A later `DELETE` whose last path parameter value, under the collection path before that parameter, equals a registered id is evaluated. 5xx gives `delete_failed_5xx`; 401/403 with
  `adopted_step` set gives `owner_rejected`; a 2xx slower than `--slow-ms` gives `delete_slow`. Expectation is `status_in [200, 202, 204]`. Layer name is `lifecycle`.
- 401/403 without adopted credentials produces nothing here (see blocked, 4.4). Mutated requests and `status=None` are skipped.
- **Limitation (Probe P3)**: for a signal-cli-style creation `POST /v1/groups/{number}` the POST has a path parameter, so nothing is registered and the oracle never fires. With
  `extra_oracles=["lifecycle"]` on `tests/signal_like_app.py` the run produced only an `L1` finding. `benchmarks/targets.yaml` still lists `lifecycle` for signal-387; there the 5xx is caught by L1.
- **Limitation (Probe P4)**: `minimizer.py::minimize` and `export_reproducer` call `run_oracles` without `extra`, so opt-in findings cannot be re-found on a subset. `minimize` returns only the finding's own indices and
  `export_reproducer` falls back to the whole prefix `range(0, max(trace_indices) + 1)` (l.190-192). On `tests/owner_auth_app.py` the L1 finding minimized to 2 curl steps while the lifecycle finding's reproducer had all 4 steps of the prefix.
  The reproducers remain replayable and keep the creating POST, but are not minimized and skip `close_deps`.

### 4.3 Consistency oracle (`oracles_ext.py::consistency`, `consistency_violations`) **[Opt-in]** (`--oracle consistency`)

Heuristic, no network, no country or language-specific values beyond a language-code to script table (`LANG_SCRIPTS`) and the Arabic/Persian letter sets (`ARABIC_ORTHO`).

- Scope: successful `GET` responses that are dict/list (`consistency`, l.200). It walks every nested object (first 2000 list items per level) and treats a dict as a translation map when it has at
  least 2 entries, all string values, and at least 70% of keys match `^[A-Za-z]{2,3}([-_][A-Za-z]{2,4})?$` (`_is_translation_map`). Any dict of short keys with string values can match.
- Sub-checks: `script_mismatch` (letters outside the language's allowed scripts), `mixed_script` (several scripts for a language not in the table), `mixed_orthography` (both Persian and Arabic variant letters in one string),
  `duplicate_translation` (same NFKC-casefolded text and language for two different record identities in the same response), `orthography_outlier` (a language with at least 5 single-variant entries where the minority variant is at most 20%),
  `native_name_conflict` (record has a `*native*` string field, declares the language, and the script sets differ).
- Severity: `low` for `duplicate_translation` and `orthography_outlier`, otherwise `medium`; one finding per (sub, op, language set). Expectation kind `no_conflict`, replayed by `from catena.oracles_ext import consistency_violations` inside the pytest reproducer (so replay needs `catena` importable; the `.sh` reproducer only prints the expectation).
- **Caveat for restcountries#116**: `ar` and `fa` both map to `{"ARABIC"}`, and the check never compares a translation with a reference value. A wrong word in the right script (the Defects4REST description) is not detectable by these rules.
  Whether any sub-check separates the buggy build from the patched build is [Unverified]; no run against a real restcountries build exists in the repository.

### 4.4 Blocked / precondition reporting (`blocked.py`) **[Verified]**, exclusion **[Opt-in]**

- Always computed in `run_fuzz` and written to `blocked.json`; `summary.json["blocked"]` carries count, reasons, policy and excluded count.
- `classify`: status in `{412, 424, 428}` gives `status:<code>`; 401/403 with an empty request-header dict gives `auth_required`; any status >= 400 whose text (string, or `json.dumps` of the body, first 4000 chars)
  matches `DEFAULT_PATTERNS` or `--blocked-pattern` gives `pattern:<regex prefix>`. Mutated requests are never blocked (`classify_record`).
- `--blocked-policy exclude` drops findings whose last trace index is a blocked record; default `report` keeps them (so an unregistered-number 500 still appears in `findings.json` and `L1` counts unless excluded).
- **Caveat (Probe P5)**: patterns are broad. `classify(404, "no such user", {"X": "y"}, policy)` returns a `pattern:` reason, so an ordinary 404 for a missing user is counted as blocked. A body of `{"error": "User not found"}` is not.
- "Headers presented" means the recorded request-header dict is non-empty; any custom header counts, not only credentials (`benchrun.har_blocked` narrows this to `Authorization` and configured header names for Schemathesis).
- In the matrix, `normalize` marks Blocked only when `tp == 0` and a blocked op is in `bug_ops` (or any blocked request if `bug_ops` is empty) (`benchrun.py` l.106-113).

### 4.5 Benchmark runner (`benchmarks/run_benchmark.py`, `catena/benchrun.py`)

Behaviour **[Verified]** unless marked:

- Cells are `target x variant`; one exception inside a cell becomes `status="error"` with `note` and empty counts (`run_matrix`, l.229). `--dry-run` writes `dry_run` rows without starting anything or expanding settings secrets.
- `catena-rules`: `Settings` from the target's `settings` mapping with `slm_enabled=False`, `advisor_enabled=False`; `catena-ai`: same plus both `True`; cache and run dirs are per variant. `catena-ai` is skipped with
  `status="skipped"` unless **`os.environ`** has both `CATENA_SLM_BASE_URL` and `CATENA_SLM_MODEL` (a `.env` file is not consulted for this check even though `Settings` reads it). Skipped rows report `None`, never FN.
- Both CATENA variants use `DependencyGraph(use_semantic=False)` and the default `mutate=True`.
- `schemathesis`: `python -m schemathesis.cli run <spec> --url <base_url> --seed <s> --workers 1 --continue-on-failure -H ... --report har`, one subprocess per seed with timeout `budget_s / len(seeds)`.
  "Matched budget" therefore means the same `budget_s`, not the same number of requests. Custom header values are passed on the command line (visible in the process list). Probe P6: the HAR file shows
  `X-Token: [Filtered]` for a header given with `-H`, so the HAR does not store that value. Findings are unique 5xx `(method, target, status)` hashes excluding blocked entries.
- Verification: `pytest_check` runs each `test_<fp>.py` in a subprocess with `BASE_URL=t.base_url`; exit 0 = pass, 1 = fail, anything else = error; `classify` calls TP only for `(buggy fail, patched pass)`, so `error` outcomes count as FP.
  Only pytest reproducers are verified (not `.sh`), and only the first `MAX_REPROS = 25` findings have reproducers. Each `run_checks` deploys buggy then patched via `running(...)`.
- Output: `summary.json` (`manifest`, `rows`, `totals`) and `summary.csv` with columns `COLUMNS`; manifest holds seeds, budget, variants, Python/catena/schemathesis versions, `git rev-parse HEAD`, spec SHA-256, header **names** only.

Caveats found:

1. **Readiness timeout.** `benchmark.py::running(cmd, base_url, ready_timeout=60)` polls `httpx.get(base_url, timeout=2)` and accepts any HTTP response; all five `running(...)` call sites (`benchmark.py` l.122, l.201, l.220; `benchrun.py` l.130, l.162) use the default 60 s, and the value is not configurable from the targets file or CLI. Observed on disk:
   `benchmarks/results/envirocar-45-smoke/summary.json` ends with `service not ready after 60s: http://localhost:8080/rest`. Service stdout and stderr go to `DEVNULL`, so the reason is not captured. Deployments that build or pull images may need longer.
2. **Teardown window.** On exit `running` sends SIGTERM to the process group, waits 10 s, then SIGKILL (`benchmark.py` l.78-85). The `targets.yaml` trap runs `defects4rest checkout ... --clean` on TERM; if that takes more than 10 s it can be killed mid-cleanup. [Unverified] for a real deployment.
3. **Deployment commands unverified.** `defects4rest` is not installed on `PATH` in this environment (`which defects4rest` found nothing). The argument syntax was checked against `~/benchmarks/Defects4REST/defects4rest/cli.py` (stubbed imports) and in `test_phase3_benchmark.py`; the containers themselves were never started.
4. **Base path vs replay (Probe P1).** `har_entries` stores the full URL path (e.g. `/rest/users/bob`), and `benchmark.py::request_check` appends it to `base_url`. For a base URL that already ends in `/rest`, the probe requested `http://localhost:8080/rest/rest/users/bob`, got 404 and returned `pass`.
   For targets with a path prefix (enviroCar `.../rest`, restcountries `.../restcountries/rest`) Schemathesis findings are therefore likely to verify as FP. Demo-target results are unaffected (no prefix).
5. **`BASE_URL` for CATENA reproducers** is `t.base_url`, not the base URL resolved by `--base-path auto` (`pytest_check` receives `t.base_url`). A target relying on `settings.base_path` would replay against the unresolved URL. [Unverified] end to end.
6. **`catena bench`** (older harness) uses `benchmark/targets.yaml` (demo only) and does not pass per-target settings; `benchmarks/run_benchmark.py` is the Phase 3 path.
7. **TP/FN scope.** TP counts any verified differential reproducer, not only one on a `bug_ops` operation; `bug_ops` only decides Blocked vs FN. FN and Blocked are single-bug-per-target semantics.
8. **Blocking LLM call.** `http_slm` uses a synchronous client inside the async run loop, so `--budget` (`asyncio.wait_for`) cannot interrupt a pending LLM call (up to its 30 s timeout).

### 4.6 Audit and ablation exporter (`benchmarks/audit_ablation.py`, `catena/audit.py`) **[Verified]**

- Discovery: directories under `--runs` that match `RUN_NAME` `^(?P<family>.+?)-(?P<mode>buggy|patched)(?:-(?P<stage>.+))?$` and contain `traces.jsonl` (`smoke-1`, `smoke-auth` are skipped). Pairs are `(family, stage)` with both modes; others are listed as `unpaired`
  (`d4r-envirocar-45-buggy-v3` has no patched twin on disk).
- Stage labels come from the directory name suffix only (`STAGES`, `stage_label`): `""` v1 unprefixed, `rest`, `v2`, `v3`, `v4`, `v5` and above as "v5+ full/AI-assisted". The label does not verify AI use: in `runs/d4r-envirocar-45-*-v5/summary.json` the `advisor` field is `null` and `adopt_created_auth` is `true`.
- Metrics per run: requests, duration, `timed_out`, findings and unique fingerprints, layer counts, whether any request headers were sent, adoption/advisor/learned-constraints markers, slowest op and its share of elapsed time, and reachability for `--probe-op`
  (`probe_reached` needs a non-`"0"` path value that equals a value created by an earlier successful `--create-op` and a status other than 401/403; 404 and 405 count as non-403).
- Pair metrics: `only_buggy`, `only_patched`, `common`; `differential_5xx_vs_2xx` (buggy probe has a 5xx and patched probe a 2xx); `asymmetric_budget` when request ratio exceeds `ASYMMETRY_RATIO = 1.25`, either run timed out, or a run has zero requests; and `request_matched` (first `N = min(len(traces))` records, using stored findings
  whose largest trace index is below `N`; it does not re-run oracles).
- Secret scan: structured scan of `traces.jsonl` (sensitive header names, secret-looking body/response keys with literal values), regex scan of `.sh` and `.py` reproducers, and an exact-value scan for environment secrets of length >= 4 across run dirs, `benchmarks/results/*` and `tests/`.
  Reports file, line, kind, key, an 8-char hash and length; never the value. `Authorization` hits are flagged `by_design`. Values shorter than 4 chars are not searched.
- Read-only: `export` raises if the output directory overlaps an input (`_overlaps`), `tree_digest` is used by tests to prove inputs are unchanged, including the real `runs/` (`test_phase4_audit.py::test_real_runs_directory_is_left_untouched`).
- Observed on the on-disk runs (this audit, output in a temp dir): stage pairs v1, v1 /rest, v2, v4 have 103/103 requests; v5 has 53 (buggy, `timed_out`) vs 104 (patched) and is flagged asymmetric; the v5 buggy probe statuses are `{500: 4}` against `{204: 5, 403: 3}`.
  The v1 to v4 `deleteUser` calls all use username `"0"`, so none reach a created user.

## 5. Test and hygiene snapshot

Commands: `.venv/bin/python -m pytest -rs -q -p no:cacheprovider` and `ruff check .` (ruff 0.16.7, no repository config, so its default rule selection applies).

**pytest**: `241 passed in ~17 s`, 0 failed, 0 errors, 0 skipped (`-rs` printed no skip lines). Conditional skips exist but did not trigger in this environment:

| Skip condition | Location | Reason it did not skip |
|---|---|---|
| MiniLM unavailable | `tests/test_graph_semantic.py` l.29 (`pytest.skip`) | model loaded |
| `~/benchmarks/Defects4REST/defects4rest/cli.py` missing | `tests/test_phase3_benchmark.py` l.215 (`skipif`), l.227, l.258 | checkout present |
| no `runs/` directory | `tests/test_phase4_audit.py` l.233 (`skipif`) | `runs/` present |

Environment-dependent tests (would be unverified elsewhere): those that start real processes or need local models/paths: `test_cross_user_auth.py::test_cli_flags_trigger_swap_against_live_server`, `test_server_control.py`, `test_benchmark_schema.py::test_run_checks_tp_fp_with_real_processes`,
`test_phase3_benchmark.py::test_real_processes_demo_target_rules_only` and `::test_real_processes_schemathesis_normalizes_to_a_miss`, `test_phase3_benchmark.py::test_teardown_commands_parse_with_the_real_defects4rest_cli`, `test_phase3_benchmark.py::test_shipped_spec_paths_exist_when_defects4rest_is_present`.

Not covered by any test (**[Unverified]**): a real LLM endpoint; a real enviroCar, restcountries or signal-cli-rest-api deployment; the `catena-ai` matrix variant executing (only its skip path); `catena serve` with Phase 1 to 4 options; the Schemathesis replay-prefix defect (Probe P1 was not turned into a test).

**ruff**: `Found 39 errors`, no new-code findings. Classification by `git blame` of each flagged line:

- 38 findings are on lines last changed before commit `8033a8b`.
- 1 finding (`catena/minimizer.py` l.8, `UP035`: import `Callable` from `collections.abc`) sits on a line edited in `8033a8b` (it added `Any` to that import); the same rule fired on that import before the edit, so it is pre-existing in substance.
- Findings in files created by Phases 1 to 4 (`advisor.py`, `audit.py`, `base_path.py`, `benchrun.py`, `blocked.py`, `headers.py`, `oracles_ext.py`, `regex_gen.py`, `benchmarks/*.py`, the new tests and fixtures): none.

Rule counts (`ruff check . --statistics`): `PLW1510` 8, `SIM115` 5, `FURB167` 5, `UP035` 4, `BLE001` 3, `I001` 3, `UP031` 2, `RUF059` 2, and one each of `ASYNC230`, `SIM102`, `B008`, `SIM117`, `UP041`, `C408`, `F841`.
By file: `catena/benchmark.py` 5, `catena/error_repair.py` 5, `tests/test_benchmark_schema.py` 5, `catena/githook.py` 3, `catena/minimizer.py` 3, `catena/server.py` 3, `tests/test_hook.py` 3, `catena/fuzz_core.py` 2, `tests/test_graph_semantic.py` 2, and one each in `benchmark/demo_buggy_api.py`, `catena/cli.py` (`B008`, `hook_run`), `catena/dependency_graph.py`, `catena/mutators.py`, `tests/test_auth_security_gating.py`, `tests/test_cross_user_auth.py`, `tests/test_e2e_buggy.py`, `tests/test_oracles_minimizer.py`.
`catena/benchrun.py` carries one `# noqa: BLE001` suppression (the blind `except Exception` in `run_matrix`, l.229), so it is not among the 39.

## 6. Claim register

| Claim | Status | Evidence |
|---|---|---|
| Defaults reproduce v1 behaviour (no correlation, no custom headers, no adoption, no advisor, no extra oracles, no base-path change) | [Verified] | `Settings` defaults (2.3); `test_phase3_oracles.py::test_cli_flags`, `test_phase2_adopt_and_advisor.py::test_cli_flags`, `test_stateful_features.py::test_cli_flags_and_defaults` |
| Blocked reporting does not change findings by default | [Verified] | `fuzz_core.py` l.111-115 (`exclude` only); `blocked.json` and `summary.json["blocked"]` are additive outputs |
| `--header-scope`, `--blocked-policy` can be set from env for `catena fuzz` | [Unverified] (they cannot) | CLI assigns both unconditionally (`cli.py` l.65-67, l.83-85) |
| Adoption masks secrets in traces | [Opt-in], [Verified] | `ResourcePool.mask_request_body` and `scrub_response` are no-ops unless `adopt_auth` |
| SLM repair redacts secrets before sending | [Unverified] (it does not) | Probe P2; `error_repair.py` l.356-358 |
| Advisor prompt never contains known secrets or header values | [Verified] for secrets in `pool.secret_values()` and key-masked fields; [Unverified] for Bearer values under non-secret keys | `advisor.py::advise`; Gap 1 |
| Advisor output is schema-validated and falls back deterministically | [Opt-in], [Verified] | `validate_advice`; `_next_request` returns `None` on rejection |
| RAG with embeddings or a vector store | [Unverified] (not implemented) | `ContextStore.retrieve` is token overlap |
| LLM required for fuzzing or verdicts | [Unverified] (it is not required) | section 3.5 |
| Lifecycle oracle covers enviroCar#45 (create then delete, 500 vs 204) | [Opt-in], [Verified] on the fixture `tests/owner_auth_app.py`; [Unverified] on a real build | `test_phase3_oracles.py::test_lifecycle_500_versus_204_differential` |
| Lifecycle oracle covers signal-cli#387 | [Unverified] (not applicable to a creation path with parameters) | Probe P3 |
| Consistency oracle detects restcountries#116 | [Unverified] | 4.3 caveat |
| Opt-in oracle findings get minimized reproducers | [Unverified] (they get the full prefix) | Probe P4 |
| "v5+ full/AI-assisted" runs used an LLM | [Unverified] | recorded `advisor: null` in v5 summaries; the label is name-based (`audit.py::stage_label`) |
| Time-budgeted comparison of v5 buggy/patched is fair | [Unverified] (flagged asymmetric: 53 vs 104 requests, buggy timed out) | `audit.py::pair_metrics`, `BUDGET_NOTE`; no request-count budget exists in `run_fuzz` |
| Schemathesis verification works for targets with a base-path prefix | [Unverified] (doubles the prefix) | Probe P1 |
| `targets.yaml` deployment commands start the three services | [Unverified] | `defects4rest` not on `PATH`; one recorded smoke run ended in `service not ready after 60s` |
| `docs/architecture.md` and `README.md` flags exist in the CLI | [Verified] | every backticked `--flag` in both files exists in the CLI or script argparse sets; `docs/architecture.md` predates and does not describe the advisor, adoption, base-path, extra oracles, blocked reporting, the matrix runner or the audit exporter (grep for `advisor` found nothing); the README does |

## 7. Probes used in this audit (not committed tests)

| ID | What was run | Result |
|---|---|---|
| P1 | `har_entries` on a one-entry HAR with URL `http://localhost:8080/rest/users/bob`, then `request_check` with `base_url="http://localhost:8080/rest"` against a stub transport | requested `http://localhost:8080/rest/rest/users/bob`, outcome `pass` |
| P2 | `RepairEngine(Settings(slm_enabled=True), slm=<recording callable>).repair(...)` with a secret in body and error | prompt contained the secret; merged patch kept it |
| P3 | `run_fuzz` on `tests/signal_like_app.py` with `extra_oracles=["lifecycle"]`, `fixed_params`, `correlate` | trace `createGroup 201, deleteGroup 500`; layers `['L1']` |
| P4 | `run_fuzz` on `tests/owner_auth_app.py` (`delete_status=500`, adoption, lifecycle) and counting `curl -sS` lines per reproducer | L1 reproducer 2 steps; lifecycle reproducer 4 steps (full prefix of 4) |
| P5 | `blocked.classify(404, "no such user", {"X": "y"}, BlockedPolicy.build())` and neighbours | pattern match for "no such user"; none for "User not found", `NullPointerException`, 403 with credentials, or 200 |
| P6 | Schemathesis run on the demo target with `-H "X-Token: <secret>"`, then reading the HAR | request header value recorded as `[Filtered]` |

## 8. Reproduce this snapshot

```
git rev-parse --short HEAD                                  # 8033a8b
.venv/bin/python -m pytest -rs -q -p no:cacheprovider       # 241 passed, no skips
ruff check . --statistics                                   # 39 findings, none in Phase 1-4 files
.venv/bin/python benchmarks/run_benchmark.py --dry-run --out /tmp/dry
.venv/bin/python benchmarks/audit_ablation.py --out /tmp/audit   # read-only over runs/ and benchmarks/results/
```
