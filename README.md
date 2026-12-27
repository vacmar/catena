# CATENA

Dependency-Aware Stateful Sequence Generation & Semantic Defect Localization

- Author: Vaaheesan S (113223031221)
- Guide: Mrs. Jayanthi A

## Quickstart

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
catena --help

# demo: fuzz a service with a known bug (details in docs/architecture.md)
python benchmark/demo_buggy_api.py --mode buggy --port 8000 &
catena fuzz --spec benchmark/specs/example-service/openapi.yaml --target http://127.0.0.1:8000 --no-semantic
```

Output goes to `runs/<run_id>/`: `traces.jsonl`, `findings.json`, `summary.json`, `graph.json`, `reproducers/`.

## Demo

![CATENA dashboard: live dependency graph, update_read finding card, CATENA vs Schemathesis charts](docs/dashboard.png)

Dashboard on the buggy demo service (`benchmark/demo_buggy_api.py`):
- Live React Flow graph of the `/items` operations (green = 2xx, amber = repaired 400/422, red = finding).
- L3 `update_read` finding card: PUT returned 200 but the next GET returned the old value, with curl/pytest reproducer and buggy vs patched replay status.
- CATENA vs Schemathesis charts: valid 2xx rate, operation coverage, verified true positives.

Steps to reproduce: [docs/architecture.md](docs/architecture.md#demo-buggy-vs-patched).

## Commands

| Command | Purpose |
|---|---|
| `catena fuzz` | Build the dependency graph, run sequences, apply oracles L1-L4, export reproducers. Options: `--seeds`, `--budget`, `--dry-run`, `--token-a` / `--token-b` (both enable the cross-user token swap), `--correlate`, `-H/--header-a`, `--header-b`, `--header-scope`, `--no-header-op` (see [Stateful runs](#stateful-runs-correlation-and-custom-headers)). |
| `catena replay --bug-id ID [--mode buggy/patched/both] [--run RUN]` | Run a run's reproducers against the buggy and patched builds. TP = fails on buggy and passes on patched, otherwise FP. |
| `catena bench [--targets FILE] [--bug-id ID] [--budget S] [--dry-run]` | Compare CATENA with Schemathesis. Writes `runs/bench-<ts>/metrics.csv` and `comparison.json`. |
| `catena serve [--host 127.0.0.1] [--port 8080]` | API and WebSocket server over `runs/`. |
| `catena hook install [--type pre-push/pre-commit] [--force]` | Install an opt-in git hook. |
| `catena hook run [--spec F] [--base REF] [--staged] [--target URL] [--fail-on high/any/never]` | Smoke check: validate changed OpenAPI specs, build the graph, optionally fuzz `--target` (or `CATENA_TARGET_URL`). |

## Stateful runs: correlation and custom headers

Both are opt-in; without the flags behavior is unchanged.

- `--correlate`: after a 2xx, ids and usernames are taken from the `Location` header (wins), the JSON body (`id`, `*Id`, `username`, `login`, ...), or, for a `POST` that returns neither, the `name`/`username` sent in the request. They fill later path parameters (`/users/{username}`) instead of `"0"`.
- `-H "Name: value"` / `--header-a` (user A) and `--header-b` (user B): custom headers such as `X-User` / `X-Token`, sent in addition to `--token-a/--token-b`. Values are `SecretStr` in settings; values of sensitive-looking headers (`token`, `key`, `secret`, `auth`, `cookie`, ...) are written as `<redacted>` to `traces.jsonl` and reproducers (reproducers read `CATENA_HDR_<NAME>` at replay time).
- **Scoping.** Many APIs reject credentials on unauthenticated creation (e.g. enviroCar answers 403 to `POST /users` when `X-User` does not match the new user), which turns every request of a run into a 403 and makes buggy and patched runs identical. Use:
  - `--header-scope all` (default): every operation, except spec apiKey headers, which only go to operations that declare them.
  - `--header-scope secured`: only operations whose effective `security` is non-empty.
  - `--header-scope op-level`: only operations with their own `security` entry. Use this when the spec's global `security` is a default that public endpoints do not honor.
  - `--no-header-op createUser` (repeatable): never send custom headers to this operation.

## Request-body synthesis and constraints

String fields with a schema `pattern` (and `minLength`/`maxLength`) get a value that matches the regex (`catena/regex_gen.py`; regexes it cannot handle, such as lookarounds, fall back to `"a"`). If the spec has no pattern, a regex quoted in a 400/422 error (e.g. `name must match "^[_A-Za-z0-9-]{6,}$"`) is used to repair the body and is remembered per operation, so later sequences start with compliant values.

## Base path and structured error learning

- `--base-path` (or `CATENA_BASE_PATH`): empty (default) uses `--target` exactly as given. `auto` reconciles it with the spec: a bare host gets the spec's `servers[].url` / `basePath` prefix (e.g. `/rest`), and a target that already ends in a prefix the spec's paths also carry is not doubled. An explicit value such as `/rest` replaces any path in `--target`. `summary.json` records the effective `base_url`.
- 400/422 bodies shaped like `{"errors":[{"instance":{"pointer":"/name"},"keyword":"pattern","regex":"^[_A-Za-z0-9-]{6,}$"}]}` are read per field (`pattern`, `minLength`, `maxLength`, `format`, `enum`; fge, networknt and ajv key names). Top-level pointers map to body fields (case-insensitive). Values come from the regex generator, falling back to the learned `minLength` when a regex is unsupported. Learned constraints apply to every later sequence and seed of the run and are written to `learned_constraints.json` in the run directory. Nested pointers (`/a/b`) are ignored.

## Created-user auth adoption and the advisor (both opt-in)

- `--adopt-created-auth` (`CATENA_ADOPT_CREATED_AUTH`): after a 2xx `POST` creation (no path params), the credentials in its request body are used for later operations that the active `--header-scope` selects. `X-User`-like headers take `username`/`name`/`login`/`email`, `X-Token`/key/secret-like headers take `token`/`password`/`secret`/...; override with `--adopt-map X-User=name`. Adoption needs at least one credential field, and the last good creation wins. The creating request itself is never authenticated by it.
- In this mode, secret-looking body fields (`token`, `password`, ...) and known secret values are masked as `<redacted>` in `traces.jsonl` (requests, responses, echoed Bearer tokens). Reproducers read them at replay time: `CATENA_BODY_<FIELD>` for body fields, `CATENA_HDR_<HEADER>` for headers, so set both when replaying. Minimization keeps the creating step through `Location`, the created key in the request body, or the adopted credentials (`adopted_step` in the trace).
- `--advisor` (`CATENA_ADVISOR_ENABLED`, uses `CATENA_SLM_BASE_URL`/`CATENA_SLM_MODEL`): when deterministic repair has nothing for a 400/422, or on a 403, an LLM is asked with retrieved local context (spec descriptions, the last masked 2xx body of the operation, recent masked errors). The answer must be a JSON object with only `body_patch` (schema properties of the operation, scalar values) and/or `adopt_map` (known header -> field of a creating POST); anything else is dropped and the run continues deterministically. The prompt never contains header values or known secrets, calls are capped per operation (`CATENA_ADVISOR_BUDGET`), and the advisor has no access to oracles, findings or reproducer assertions. `summary.json` reports `advisor` call/accept/reject counts.

## Extra oracles, blocked preconditions and the benchmark matrix

- `--oracle lifecycle` (opt-in): a resource created in the trace and then deleted must delete cleanly. A 5xx on the delete, or the creator's own adopted credentials rejected with 401/403, is a finding whose expectation is `2xx` (the 500-vs-204 differential). `--slow-ms N` also flags a successful delete slower than N ms.
- `--oracle consistency` (opt-in, heuristic): in GET responses, translation maps (`{lang: text}`) are checked for letters outside the language's script, mixed scripts, mixed Arabic/Persian letter variants, a minority orthography within one language across records, identical text for different records, and a script that differs from the record's native name for a language it declares. Nothing names a country; reproducers assert `consistency_violations(...)` is empty. Expect false positives on legitimate data and review them.
- Blocked preconditions are always reported in `blocked.json` and `summary.json` (`blocked`): 412/424/428, 401/403 with no credentials sent, and error bodies matching prerequisite phrases ("not registered", "must be linked", captcha, ...; add more with `--blocked-pattern`). `--blocked-policy exclude` also drops findings on those responses. `--param number=+49...` pins a path parameter such as a registered phone number.
- `python benchmarks/run_benchmark.py` runs `catena-rules`, `catena-ai` (needs `CATENA_SLM_BASE_URL` and `CATENA_SLM_MODEL`, else skipped) and `schemathesis` with identical seeds and per-variant budget on `benchmarks/targets.yaml` (enviroCar#45, restcountries#116, signal-cli-rest-api#387, deployed with `defects4rest checkout`). It writes `summary.json` (with a manifest: versions, commit, spec hashes, seeds, budget) and `summary.csv` with TP / FP / FN / Blocked per target and variant. TP = reproducer fails on buggy and passes on patched; FP = any other finding; Blocked = a precondition response hit a bug operation and no TP was found; FN = no TP and not Blocked. Failed or skipped cells report empty counts, never a miss.

## Git hook and CI

```bash
catena hook install                    # .git/hooks/pre-push
catena hook install --type pre-commit
catena hook run --spec openapi.yaml    # same check, run by hand
```

The installed hook runs `catena hook run`. Skip it once with `CATENA_SKIP=1`. An existing hook that is not managed by catena is kept unless you pass `--force`, which moves it to `<name>.bak`.

`.github/workflows/catena-check.yml` runs the same check on pull requests and pushes to `main`. It fuzzes only if the repo variables `CATENA_TARGET_URL` and `CATENA_START_CMD` are set. It uploads `runs/*/reproducers/` as an artifact.

## Frontend

```bash
catena serve --port 8080                     # terminal 1
cd frontend && npm install && npm run dev    # terminal 2 -> http://localhost:3000
```

Set `NEXT_PUBLIC_API_URL` if the API is not at `http://127.0.0.1:8080` (see `frontend/.env.example`). Production check: `npm run build`.

> **Localhost only.** `catena serve` has no authentication, and `POST /runs` starts `catena fuzz` subprocesses that read a spec path on the host. Keep the default `--host 127.0.0.1`. CORS allows only `http://localhost:3000` and `http://127.0.0.1:3000` (override with `CATENA_CORS_ORIGINS`). Do not expose the port without an authenticating proxy in front.

## SLM repair (optional)

Rules-only by default. To enable the fallback, point it at any OpenAI-compatible endpoint (Ollama shown):

```bash
export CATENA_SLM_ENABLED=true
export CATENA_SLM_BASE_URL=http://localhost:11434/v1
export CATENA_SLM_MODEL=llama3
```

Calls per endpoint are capped by `CATENA_SLM_ENDPOINT_BUDGET` (default 6).

## Test

```bash
pytest
cd frontend && npm run build
```

Docs: [docs/architecture.md](docs/architecture.md).
