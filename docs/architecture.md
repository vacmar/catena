# Architecture

## Pipeline

```
OpenAPI spec (2.0 / 3.x, JSON/YAML)
   |  spec_parser            -> Operation(op_id, method, path, params, schemas, security)
   v
dependency_graph             producer -> consumer edges
   |  structural (path/field match), semantic (MiniLM cosine >= 0.65), runtime (observed responses)
   v
sequence_runner  <-- resource_pool (ids, tokens, payloads, headers)
   |  plan_sequences: first = create,update,read,delete; others = seeded random topological orders
   |  mutators:     boundary, type confusion, missing required, out-of-order, cross-user token swap
   |  error_repair: 400/422 -> rules -> optional SLM (cached, per-endpoint budget) -> retry
   v
traces.jsonl  (one TraceRecord per request, written live)
   |
   v
oracles
   L1  5xx crash
   L2  status / schema / content-type vs spec
   L3  metamorphic CRUD: create-read, update-read, delete-read, idempotency
   L4  filtered vs unfiltered query consistency
   auth  cross-user token accepted (2xx) -> BOLA/IDOR, needs --token-a and --token-b
   |
   v
findings.json  (severity, layer, fingerprint, evidence, trace_indices)
   |
   v
minimizer: delta-debug the trace to the smallest subset (plus the requests that produced its ids/tokens)
   |
   v
reproducers/repro_<fp>.sh (curl)      reproducers/test_<fp>.py (pytest)
```

## Replay and verification

```
reproducers/test_<fp>.py
   |
   |  catena replay --bug-id X        for mode in (buggy, patched):
   |                                    reset_cmd -> start <mode>_cmd -> pytest -> stop
   v
fails on buggy AND passes on patched  -> TP (verified bug)
anything else                         -> FP
```

`catena bench` applies this to CATENA findings. For Schemathesis it takes the 5xx responses from its HAR report and re-sends each request to both builds. Metrics: `valid_2xx_rate`, `op_coverage`, `verified_tp`, `time_to_first_bug_s`, `false_positive_rate`, `repairs_cached`.

## Serving

```
frontend (Next.js :3000) --HTTP/WS--> catena serve (FastAPI :8080) --reads--> runs/<id>/
                                          POST /runs            spawns `catena fuzz`
                                          POST /runs/{id}/stop  sends SIGINT (partial results kept)
```

Endpoints: `GET /runs`, `POST /runs`, `POST /runs/{id}/stop`, `GET /runs/{id}/findings`, `/graph`, `/replay`, `GET /runs/{id}/findings/{fp}/repro`, `GET /bench`, `WS /ws/runs/{id}`.

## Demo: buggy vs patched

`benchmark/demo_buggy_api.py` is a CRUD `/items` service. In `buggy` mode, `PUT /items/{id}` returns 200 with the new value but does not store it. `patched` mode stores it. `benchmark/targets.yaml` already has a `demo-1` entry for it.

```bash
source .venv/bin/activate

# 1. start the buggy build and fuzz it
python benchmark/demo_buggy_api.py --mode buggy --port 8000 &
catena fuzz --spec benchmark/specs/example-service/openapi.yaml \
            --target http://127.0.0.1:8000 --no-semantic
# -> L3 update_read finding; reproducers in runs/<run_id>/reproducers/
kill %1

# 2. verify against both builds (starts and stops each build itself)
catena replay --bug-id demo-1 --run <run_id>
# -> <fingerprint>  {'buggy': 'fail', 'patched': 'pass'}  TP

# 3. optional: benchmark against Schemathesis
catena bench --budget 30

# 4. view it in the UI
catena serve &                                 # API on 127.0.0.1:8080
(cd frontend && npm install && npm run dev)    # http://localhost:3000
```

The demo service keeps its state in memory. Replay starts a fresh process for each mode, so no state carries over between buggy and patched.
