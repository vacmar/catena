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
| `catena fuzz` | Build the dependency graph, run sequences, apply oracles L1-L4, export reproducers. Options: `--seeds`, `--budget`, `--dry-run`, `--token-a` / `--token-b` (both enable the cross-user token swap). |
| `catena replay --bug-id ID [--mode buggy/patched/both] [--run RUN]` | Run a run's reproducers against the buggy and patched builds. TP = fails on buggy and passes on patched, otherwise FP. |
| `catena bench [--targets FILE] [--bug-id ID] [--budget S] [--dry-run]` | Compare CATENA with Schemathesis. Writes `runs/bench-<ts>/metrics.csv` and `comparison.json`. |
| `catena serve [--host 127.0.0.1] [--port 8080]` | API and WebSocket server over `runs/`. |
| `catena hook install [--type pre-push/pre-commit] [--force]` | Install an opt-in git hook. |
| `catena hook run [--spec F] [--base REF] [--staged] [--target URL] [--fail-on high/any/never]` | Smoke check: validate changed OpenAPI specs, build the graph, optionally fuzz `--target` (or `CATENA_TARGET_URL`). |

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
