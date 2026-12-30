# CATENA: code vs. claims risk review (skeptical reviewer pass)

Read-only inputs: `docs/CODEBASE_AUDIT_AND_ARCHITECTURE.md` (audited at `8033a8b`; `git log` HEAD now `868a727`, a docs-only commit), `benchmarks/targets.yaml` (46 lines, 3 targets), `benchmarks/audit/20261226-213213/` (`ablation.json`, `ablation_pairs.csv`, `ablation_runs.csv`, `secret_scan.csv`), and, to check the audit's numbers, `runs/d4r-envirocar-45-*` (read, never written).
Nothing in this review was re-executed against a server. Where a statement is my inference from trace order, it says so.

Class legend: **B** = blocker before the initial mentor paper (threatens validity or security). **S** = fix during the 3-month sprint. **L** = acceptable as an explicit limitation / threat to validity.

## 1. Defect and caveat register

### 1.1 The eight items you named

| ID | Item | Evidence (file::symbol, number) | Class | Why |
|---|---|---|---|---|
| D1 | Legacy SLM repair prompt is unmasked | `catena/error_repair.py::RepairEngine.repair` l.356-358 builds the prompt from raw `body` and `error`. Probe P2: secret `tok-REALSECRET-1` appeared in the prompt string and in the merged patch. With `--adopt-created-auth` a created user's token can reach the SLM when `slm_enabled` is true. The advisor path (`advisor.py::advise`) does mask. | **B** | The paper's central boundary is "bounded, opt-in model; secrets never cross". One of the two LLM call sites violates it. Fix is small (reuse `headers.scrub`/`mask_body` and `ResourcePool.secret_values()`), so the blocker is cheap to clear. Until then, the SLM path must be off in every reported run, or removed from the claim. |
| D2 | `/rest` double prefix in Schemathesis replay | `catena/benchmark.py::har_entries` keeps the full URL path; `request_check` appends it to `base_url`. Probe P1: `http://localhost:8080/rest/rest/users/bob`, 404, outcome `pass`. Affects `enviroCar-server#45` (`base_url` ends `/rest`) and `restcountries#116` (`/restcountries/rest`) in `benchmarks/targets.yaml`. | **B** | The baseline column (Schemathesis TP/FP) on two of three targets cannot be trusted. Note: the audit says these "likely verify as FP". By `benchmark.py::classify` (TP only for buggy-fail and patched-pass) a pass/pass result is neither TP nor FP by that rule's wording. What is certain is that the replay never reaches the endpoint. Direction of bias is unverified, so the claim must not be made until fixed and a test added. |
| D3 | Lifecycle oracle path-param blind spot | `catena/oracles_ext.py::lifecycle` l.46 registers only `POST` without path params. Probe P3: on `tests/signal_like_app.py` (`POST /v1/groups/{number}`) only an `L1` finding appeared. `benchmarks/targets.yaml` still lists `extra_oracles: [lifecycle]` for `signal-cli-rest-api#387`. | **S**, and **L** until fixed | Not a validity threat if the paper says the signal result comes from L1, not from lifecycle. Drop `lifecycle` from the signal entry or footnote it so a reader does not infer coverage. |
| D4 | Extra-oracle reproducers are not minimized | `catena/minimizer.py::minimize` l.70 and `export_reproducer` l.186-192 call `run_oracles` without `extra`. Probe P4: L1 reproducer 2 steps, lifecycle reproducer 4 steps (full prefix). | **S**, **L** meanwhile | Any "reproducer length" metric must be reported for core oracles only. Replayability is unaffected. |
| D5 | Over-broad blocked patterns | `catena/blocked.py::DEFAULT_PATTERNS`. Probe P5: `classify(404, "no such user", {"X": "y"}, ...)` returns a `pattern:` reason, while `{"error": "User not found"}` does not. Under `--blocked-policy exclude` findings can be dropped. `benchrun.py::normalize` marks Blocked only when `tp == 0` and a blocked op is in `bug_ops` (l.106-113). | **S** (freeze before evaluation) | Patterns must be frozen and listed in the paper before the evaluation run. Tuning them after seeing the signal result would be circular. Use `report` policy for headline numbers. |
| D6 | Hardcoded 60 s readiness | `catena/benchmark.py::running(..., ready_timeout=60)`; five call sites (`benchmark.py` l.122, l.201, l.220; `benchrun.py` l.130, l.162) use the default. `benchmarks/results/envirocar-45-smoke/summary.json`: status `error`, `service not ready after 60s: http://localhost:8080/rest`. Service output goes to `DEVNULL`. Readiness also accepts any HTTP response (`httpx.get` without a status check). | **S** (week 1) | This is why no real-target matrix row exists on disk. Not a validity threat by itself; it is the reason the evaluation has no verified TP yet. |
| D7 | Hardcoded 10 s teardown, then SIGKILL | `catena/benchmark.py::running` `finally`: SIGTERM to the process group, `p.wait(10)`, then SIGKILL. The `targets.yaml` trap runs `defects4rest checkout ... --clean` on TERM. Status of a real deployment: [Unverified] in the audit. | **S**, tied to D13 | If `--clean` is killed mid-way, server state survives into the next run. That is one candidate cause of the 409 collision (section 2.5). Cause not verified. |
| D8 | CLI ignores some env overrides | `catena/cli.py::fuzz` assigns `header_scope` (l.65-67), `blocked_policy` (l.83-85) and `header_skip_ops` (l.93) unconditionally, so `CATENA_HEADER_SCOPE` and `CATENA_BLOCKED_POLICY` have no effect on `catena fuzz`. | **S** (small), **L** meanwhile | Risk is reproducibility: a run configured by env var silently uses the CLI default. The matrix runner builds `Settings` directly (`benchrun.py::target_settings`), so benchmark numbers are not affected. |
| D9 | `v5` directory label says "full/AI-assisted" | `catena/audit.py::STAGES`/`stage_label` derive the label from the directory suffix only. `runs/d4r-envirocar-45-{buggy,patched}-v5/summary.json`: `"advisor": null`, `"adopt_created_auth": true`, `learned_constraints` true. `ablation_runs.csv` prints `v5+ full/AI-assisted`. | **B** (wording) | No LLM ran in v5. Calling it "AI-assisted" in the paper would be false. v5 is rules-only plus adoption, correlation and learned constraints. Rename the label (S) and never cite it as an AI result (B). |

### 1.2 Other defects and caveats the audit lists (completeness)

| ID | Item | Evidence | Class |
|---|---|---|---|
| D10 | Bearer tokens not in `secret_values()` | `catena/resource_pool.py::ResourcePool.secret_values` (l.186) excludes `ResourcePool.tokens`; protection relies on key names (`BODY_SECRET_RE`). Advisor claim is [Unverified] for Bearer values under non-secret keys. | **S**; **B** only if the paper claims the advisor boundary is complete |
| D11 | Trace and response masking only when adoption is on | `ResourcePool.mask_request_body`, `scrub_response`, `redact` act only if `adopt_auth` (l.198, l.201, l.238). `Authorization: Bearer` from `--token-a/-b` is traced unmasked by design. | **S**; **L** |
| D12 | Secret-scan result is vacuous for known values | `ablation.json`: `"known_secret_env": []`, `"too_short_to_scan": []`. The exact-value scan had no secrets to search for, so `known_value_hits = 0` in every row of `secret_scan.csv` proves nothing. The structured scan found 19 `unmasked_not_by_design` items in `d4r-envirocar-45-buggy` (15 trace `request_body_field` `token`, 4 script fields; value lengths 1 or 5, so likely generated placeholders, not verified). The v5 runs show 0 (masked). | **B** for any "no secret leaked" sentence; rerun the audit with `ENVIROCAR_TOKEN` etc. exported (**S**, one command) |
| D13 | No server-state reset between runs | `benchmarks/targets.yaml` enviroCar `reset_cmd: ""`. See section 2.5. | **B** for the enviroCar result; **S** to fix |
| D14 | Time budget, not request budget | `catena/fuzz_core.py::run_fuzz` wraps in `asyncio.wait_for(go(), budget_s)`; `audit.py::ASYMMETRY_RATIO = 1.25`. v5 pair: 53 vs 104 requests (ratio 1.96). README states "identical seeds and per-variant budget", which is time, not requests. Schemathesis gets `budget_s / len(seeds)` per seed. | **B** for any buggy-vs-patched or tool-vs-tool count; **S** (add a request cap) |
| D15 | Deployment commands never run for real | `benchmarks/targets.yaml` header: "not exercised by the unit tests". `defects4rest` not on `PATH` in the audit. No test runs against a real enviroCar, restcountries or signal build. Smoke manifest `git_commit` is `4126eb2`, older than `8033a8b`. | **B** until one full matrix row exists |
| D16 | `catena-ai` never executed | Only the skip path is tested (`benchrun.py` checks `os.environ`, not `.env`). | **B** for any LLM-advisor result claim; **S** |
| D17 | Reproducer env/base-url mismatch | `benchmark.py::pytest_check` passes `t.base_url`, not the `--base-path auto` result. [Unverified] end to end. | **S** |
| D18 | `error` outcomes count as FP | `benchmark.py::classify`; `pytest_check` exit codes other than 0/1 are `error`. Only pytest reproducers verified, only the first `MAX_REPROS = 25`. | **S**; report error rate separately |
| D19 | TP is not tied to `bug_ops` | Any verified differential reproducer is TP; `bug_ops` only separates Blocked from FN (`benchrun.py::normalize`). A differential on an unrelated operation counts. | **S** (restrict TP to `bug_ops`, or report both) |
| D20 | Consistency oracle is a heuristic | `catena/oracles_ext.py::consistency`, `_is_translation_map` (>= 2 entries, >= 70% of keys match a language-code regex), `LANG_SCRIPTS` has `ar` and `fa` both as `{"ARABIC"}`; no reference value is compared. | **L**; see section 3 |
| D21 | Semantic embeddings in the default `catena fuzz` path | `--semantic` default `True` loads `all-MiniLM-L6-v2` (`dependency_graph.py::_Embedder.sim`); matrix runner and hook use `use_semantic=False`. | **S** (default off) or state it; the phrase "deterministic engine" needs this qualified |
| D22 | Blocking synchronous LLM call | `error_repair.py::http_slm` is a sync `httpx.Client` in the async loop; `--budget` cannot interrupt a pending call (30 s timeout). | **L**, or **S** if the advisor is evaluated |
| D23 | Schemathesis secrets on the command line | `-H "X-Token: ..."` visible in the process list; the HAR stores `[Filtered]` (Probe P6). | **L** (local machine only) |
| D24 | Single-bug-per-target semantics | FN and Blocked defined per target (`benchrun.py::normalize`). | **L** |
| D25 | `docs/architecture.md` is stale | No mention of advisor, adoption, base path, extra oracles, blocked, matrix runner, audit. | **S** (docs) |
| D26 | Lint | `ruff check .`: 39 findings, none in Phase 1-4 files. | **L** |
| D27 | Server cannot pass Phase 1-4 flags | `catena/server.py` `POST /runs` forwards only spec, target, seeds, budget, run id, `--semantic`. | **L** (out of paper scope) |

## 2. `enviroCar-server#45` evidence: what a reviewer will challenge

Numbers are from `benchmarks/audit/20261226-213213/ablation_pairs.csv` and `ablation_runs.csv`, cross-checked against `runs/d4r-envirocar-45-*/traces.jsonl` and `summary.json`.

| Stage (dir suffix) | Probe `deleteUser` buggy / patched | Requests buggy / patched | Findings buggy / patched |
|---|---|---|---|
| v1 unprefixed (`http://localhost:8080`) | `{405: 8}` / `{405: 8}` | 103 / 103 | 13 / 13 |
| v1 `/rest` (`-rest`) | `{400: 8}` / `{400: 8}` | 103 / 103 | 12 / 12 |
| v2 global headers | `{403: 8}` / `{403: 8}` | 103 / 103 | 11 / 11 |
| v3 op-level | `{403: 8}` / none on disk | 103 / none | 10 / none |
| v4 regex-gap | `{403: 8}` / `{403: 8}` | 103 / 103 | 10 / 10 |
| v5 (adopt, correlate, learned constraints) | `{500: 4}` / `{204: 5, 403: 3}` | 53 (timed out at 30.028 s) / 104 | 16 / 24 |

### 2.1 The v1 to v4 chain shows reachability, not detection
- In v1 to v4 every `deleteUser` call uses username `"0"` (`CODEBASE_AUDIT_AND_ARCHITECTURE.md` 4.6). Buggy and patched give identical statuses at every stage, so these stages could not have found #45 regardless of configuration. `probe_reached` is `False` for all of them (`ablation_runs.csv`).
- Each stage changes several things at once (v2 headers, v3 header scope, v4 a regex fix, v5 adoption + correlation + learned constraints). It is a development history, not a factorial ablation. A reviewer will reject "each component contributes" from it. Say "progressive unblocking" and do not attribute effects to single features.
- Each stage is one run per mode (n = 1), 0.23 to 0.75 s for v1 to v4. v3 has no patched twin (`unpaired` in `ablation.json`). Stage labels come from directory names, not from recorded settings.

### 2.2 The v5 differential rests on probe status counts, not verified reproducers
- `differential_5xx_vs_2xx: True` is computed in `catena/audit.py::pair_metrics` from the sets of probe statuses. It is not a replay verdict. The only `benchmarks/results/` row for this target (`envirocar-45-smoke/summary.json`) ended in `error` (D6). No TP has been produced by the Phase 3 verifier on enviroCar.
- The reproducer `reproducers/repro_c5d162d1dfc4.sh` and `test_c5d162d1dfc4.py` exist (`trace_indices [1, 12]`, finding `L1`, `deleteUser` 500), but no recorded replay result exists on disk.
- The four 500s are the same call (`DELETE /users/aaaaaa`, adopted credentials) at trace steps 12, 22, 36, 51. They are four samples of one defect, and the buggy run holds exactly one L1 fingerprint (`by_layer: {"L1": 1}`). "4 vs 8 probe calls" is not an effect size.
- Latency: 8696, 5888, 5106, 5034 ms. `targets.yaml` ground truth says "~9 s". Only the first call matches. Do not quote "~9 s" as measured.

### 2.3 The 53 vs 104 asymmetry is a budget artifact
- Buggy `timed_out: true`, `duration_s: 30.028`, budget 30.0; patched finished in 3.093 s. `slowest_op_share` for buggy is 0.919 (`deleteUser`).
- The slowness is a property of the bug, so a time budget penalizes exactly the build with the defect. Findings 16 vs 24 and `only_patched_n = 10` therefore reflect fewer requests, not lower coverage of the tool.
- `request_matched` (first 53 records) still shows 9 patched-only and 2 buggy-only fingerprints, 14 common. Those differences are build behaviour (a successful delete enables `delete_read` and 403-after-delete findings), so finding-set difference cannot be used as TP/FP/FN. Only the oracle-level differential on the target operation is meaningful.
- Fix before any claim: equal request counts per seed (D14) and run more than one seed per build independently.

### 2.4 High-severity patched findings are probably state artifacts
- Patched v5 has three `high` L3 findings `delete_read` (`getUserFriends` fp `fd3ea22a3cb9`, `getUser` `66a293811c3e`, `getUserTracks` `48b7108bcc05`), expecting 404/410 but seeing 200.
- Trace order for `66a293811c3e` is steps [12, 31]: `deleteUser` 204 at 12, then `createUser` 201 (`aaaaaa`) at step 23, then `getUser` at 31. My inference: the user was re-created by the later sequence, so the 200 is the new user. This is consistent with a false positive from reusing one username across sequences. Not replayed. The oracle must be checked against re-creation, or usernames made unique per sequence.
- Any paper statement "CATENA reports N high-severity findings on the patched build" would be an own-goal until this is resolved.

### 2.5 The `409 Conflict` collision
- Fixed name: every `createUser` in v5 uses `"aaaaaa"`. Buggy v5: `createUser` returns 409 at steps 23, 33, 40 (the 500 on delete left the user in place). Patched v5: 409 at steps 33 and 66.
- The v5 run summaries list seeds `[1, 2, 3]`; the sequences share one server and one username.
- Single-seed re-runs (`runs/d4r-envirocar-45-{buggy,patched}-check`, seeds `[1]`, 78 requests each, written 21:44 and 21:55 on 2026-12-26, after the v5 runs at 19:15 and 19:25 and after the audit at 21:32): the buggy check run gets `createUser` 409 at step 1 and every `deleteUser` (steps 12, 25, 27, 51, 62, 75) returns 403. It has no 500 and 11 findings, all L2. The patched check run gets 204 at 12, 25, 51, 75 and 403 at 27, 62; 24 findings (L2 19, L3 5).
- Reading: the same buggy build, run again, did not reproduce #45 because the earlier run left `aaaaaa` on the server and no credentials could be adopted. The cause (leaked server state) is my inference from run order and the 409 at step 1; the server state itself is not recorded. The audit directory predates these runs, so they are not in `ablation_*.csv`.
- A reviewer will say: "bug reproduction depends on prior server state; results are not independent runs". `reset_cmd` is empty for enviroCar in `benchmarks/targets.yaml`, and the audit's pairing does not check for it. Needed: per-run unique usernames and a verified reset (or fresh deploy) between runs, with the 409 count reported per run.

### 2.6 Smaller points a reviewer can use
- `any_request_headers` and `adopt_created_auth` differ between stages, so v5 differs from v4 by more than one switch (see 2.1).
- The smoke manifest records `git_commit` `4126eb2` and `llm_configured: false`; the later runs have no matrix manifest at all, so versions and spec hash are not recorded for the v1 to v5 runs.
- `ablation.json` `runs_dir` is an absolute local path; the evidence is not reproducible by someone else without the Defects4REST checkout and the secrets (`ENVIROCAR_USER`, `ENVIROCAR_TOKEN`).

## 3. Honest framing of the other two targets

### 3.1 `restcountries#116`: a heuristic, not a demonstrated detection
Facts: ground truth in `benchmarks/targets.yaml` is "GET /v2/all returns a wrong Arabic-script translation for one country (data defect; needs the consistency oracle)". `catena/oracles_ext.py::consistency` checks script membership and orthography consistency; it never compares a translation with a reference. A wrong word in the right script is undetectable by these rules (audit 4.3). Whether any sub-check separates buggy from patched is [Unverified]; no real run exists. `base_url` has a prefix (`/restcountries/rest`), so D2 applies to the Schemathesis column.

Recommended wording:
- Call it "a heuristic consistency check, evaluated as an exploratory case", not a bug-finding result. Use "wrong data defect, outside the status-code oracle class".
- Freeze the oracle (thresholds `2` entries, `70%` key match, `5` single-variant entries / `20%` minority, sub-check list) before the first real run, and say it was designed after reading the bug description. Otherwise the design is circular.
- Report all three outcomes as pre-declared: (a) a fingerprint present on buggy and absent on patched = detection, with the reproducer; (b) findings on both builds = noise, report the count as FP risk; (c) none = a miss (FN). Do not move a miss to Blocked.
- Do not put it in a headline detection-rate denominator with the status-code bugs. List separately.

### 3.2 `signal-cli-rest-api#387`: blocked by an external prerequisite
Facts: ground truth says `DELETE /v1/groups/{number}/{groupid}` returns 500 for a registered number, and without a registered number every call is Blocked. `fixed_params.number` defaults to `${SIGNAL_NUMBER:-+10000000000}`, a made-up number (audit 2.5). The lifecycle oracle cannot register the creation (D3). Blocked patterns are broad (D5). Under the default `report` policy a 500 from an unregistered number still appears in `findings.json`.

Recommended wording:
- Say "not evaluable without a registered Signal number" and report status `Blocked`, which the matrix defines as a precondition response on a bug operation with no TP (`benchrun.py::normalize`). Do not present Blocked as success or as a miss, and keep it out of the detection-rate denominator, with its count shown next to it.
- If a number is registered later, run it as an ordinary target with the number recorded by name only (never the value). Detection would then come from L1, not lifecycle.
- State that the TP rule needs the buggy/patched replay, so no TP can exist while every call is blocked.
- Remove `lifecycle` from the signal entry, or footnote D3.
- Avoid the phrase "CATENA handles preconditions". It only classifies and reports them.

## 4. Gate list before the title and evaluation plan are locked

Must clear (blockers): D1 (or SLM off and not claimed), D2 plus a test, D9 wording, D12 rerun with secrets exported, D13/state isolation, D14 request cap, D15 at least one verified matrix row on enviroCar (TP from replay, not from probe status), plus section 2.4's re-creation check.
Fix in the sprint: D3, D4, D5 (freeze), D6, D7, D8, D10, D11, D17 to D19, D21, D25.
State as limitations: D20 (heuristic oracle), D22 to D24, D26, D27, and the single-bug-per-target scope.

Not checked: I did not run any server, the `defects4rest` CLI, the tests, or the replay; section 2.4 and the cause in 2.5 are inferences from trace order and file times.
