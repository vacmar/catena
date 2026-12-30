# First fix plan: four blockers before the next live benchmark pass

Source: `docs/CODEBASE_AUDIT_AND_ARCHITECTURE.md` (revision `8033a8b`, 241 tests passing). Symbols and line numbers were re-checked against the working tree. **Planning only: no code has been changed.**

## Order and PR split

Four independent PRs, no shared files except `catena/benchmark.py` (PR 2 and PR 4 touch different functions; merge in any order, rebase the second).

| PR | Blocker | Risk | Files touched |
|---|---|---|---|
| A | Prompt secret masking | Low | `error_repair.py`, `resource_pool.py`, `advisor.py`, `fuzz_core.py` |
| B | `/rest` double prefix in replay | Low | `benchmark.py` |
| C | Env vars for `--header-scope`, `--blocked-policy` | Very low | `cli.py` |
| D | Readiness timeout and teardown grace | Medium (touches 5 call sites) | `benchmark.py`, `benchrun.py`, `benchmarks/run_benchmark.py`, `cli.py`, `benchmarks/targets.yaml` |

Baseline before every PR: `.venv/bin/python -m pytest -q -p no:cacheprovider` must show `241 passed`, and `ruff check .` must not exceed 39 findings.

---

## PR A. Mask secrets in LLM prompts (RepairEngine and Bearer tokens)

**Problem.** `RepairEngine.repair` puts the raw `body` and `error` into the SLM prompt (Probe P2). `ResourcePool.secret_values()` ignores `ResourcePool.tokens` (from `--token-a/--token-b`), so a Bearer value under a non-secret key is not scrubbed from advisor prompts either (Gap 1).

**Design (surgical).**

1. Do not change `secret_values()`. It feeds `redact`, `mask_request_body` and `scrub_response`, and existing tests assert that `Authorization: Bearer ...` stays visible in traces.
2. Add `ResourcePool.prompt_secrets()`: returns `secret_values()` plus every value in `self.tokens`, keeping only length >= 4 (same rule as today).
3. `RepairEngine` gets an optional hook: `self.secrets: Callable[[], set[str]] = lambda: set()`.
4. In `RepairEngine.repair`, build the prompt from `scrub(mask_body(body), secrets)` and `scrub(mask_body(error), secrets)` (`scrub`, `mask_body` are in `catena/headers.py`). Compute `secrets` once per call.
5. Safety net: after `validate_patch`, drop any patch key whose value equals `REDACTED` or contains a secret, so a model that echoes `<redacted>` cannot overwrite a real field. Without this, `merged = {**body, **patch}` could write the placeholder.
6. `fuzz_core.run_fuzz`: after `pool` is built (around l.74, where `repair = RepairEngine(s)`), set `repair.secrets = pool.prompt_secrets`. It is a callable so later adopted credentials are included.
7. `advisor.py::Advisor.advise` (l.140): replace `pool.secret_values()` with `pool.prompt_secrets()`.

**Files and symbols.**

| File | Symbol | Change |
|---|---|---|
| `catena/resource_pool.py` | `ResourcePool.prompt_secrets` (new, next to `secret_values` l.186) | tokens plus known secrets |
| `catena/error_repair.py` | `RepairEngine.__init__`, `RepairEngine.repair` (prompt built near l.356) | `secrets` hook, scrubbed prompt, drop placeholder patch values |
| `catena/advisor.py` | `Advisor.advise` (l.140) | use `prompt_secrets()` |
| `catena/fuzz_core.py` | `run_fuzz` (l.74) | wire `repair.secrets` |

**Tests to add** (in `tests/test_repair_and_pool.py` and `tests/test_phase2_adopt_and_advisor.py`; the latter already has the `advisor_for` helper):

1. `test_slm_prompt_masks_sensitive_body_key`: recording `slm` callable; body `{"name": "a", "token": "tok-REALSECRET-1"}`, error echoing it. Assert `"tok-REALSECRET-1" not in prompt`. This is Probe P2 turned into a test.
2. `test_slm_prompt_masks_bearer_token_under_neutral_key`: `engine.secrets = lambda: {"bearer-xyz-123"}`; body `{"note": "bearer-xyz-123"}`; assert absent from prompt.
3. `test_slm_patch_placeholder_not_applied`: fake SLM returns `{"token": "<redacted>"}`; assert `repair()` returns `None` or a body whose `token` is still the original.
4. `test_prompt_secrets_include_cli_tokens`: `pool.set_token("a", "tokenAAAA")`; assert in `prompt_secrets()`, and **not** in `secret_values()` (guards trace behaviour).
5. `test_advisor_prompt_masks_bearer_token`: pool with token, error body echoing it under key `detail`; assert absent from the prompt the fake LLM receives.
6. `test_repair_without_secrets_hook_unchanged`: default engine (no hook) still returns identical patches for the existing rule and SLM tests (regression).
7. End-to-end: `run_fuzz` with `tokens={"a": "tokenAAAA"}`, `slm_enabled=True`, a fake `slm` transport that records prompts; assert no prompt contains `tokenAAAA`.

**Verification commands.**

```
.venv/bin/python -m pytest tests/test_repair_and_pool.py tests/test_phase2_adopt_and_advisor.py tests/test_slm_hardening.py tests/test_slm_patch_validation.py tests/test_settings_secret.py tests/test_cross_user_auth.py -q -p no:cacheprovider
.venv/bin/python -m pytest -q -p no:cacheprovider
ruff check catena/error_repair.py catena/resource_pool.py catena/advisor.py catena/fuzz_core.py
.venv/bin/python benchmarks/audit_ablation.py --out "$KIROCREW_SCRATCH/audit"   # existing secret scan stays clean
```

**Acceptance.** Test 1 fails on `main` and passes on the PR. `test_settings_secret.py` and the cross-user tests (which assert the Bearer header is visible in traces) still pass unchanged.

---

## PR B. `/rest` double prefix in Schemathesis replay

**Problem (Probe P1).** `har_entries` stores `target = u.path + query`, which is the full path (`/rest/users/bob`). `request_check` does `base_url.rstrip("/") + path`. With `base_url=http://localhost:8080/rest` the replay hits `/rest/rest/users/bob`, gets 404 and returns `pass`, so the finding is scored FP.

**Design.** Fix only the join, not the stored target. `_op_matcher` already assumes full paths, and the `st-<sha1>` fingerprint hashes `e["target"]`, so changing `har_entries` would change fingerprints and the existing `test_metrics_and_har` expectations.

Add `join_url(base_url, target) -> str` in `catena/benchmark.py`:

- `prefix = urlparse(base_url).path.rstrip("/")`
- if `prefix` and `target == prefix` or `target` starts with `prefix + "/"` or `prefix + "?"`: return `scheme://netloc` + `target`
- else: return `base_url.rstrip("/") + target`

`request_check` calls `join_url`. Edge case to document in the docstring: a spec whose paths themselves begin with the same segment as the base path (for example base `/rest`, op `/rest/x`) is ambiguous. The HAR URL always contains the full path, so this branch only triggers on a real double prefix; the risk is accepted.

**Files and symbols.** `catena/benchmark.py::request_check` (l.104-114), new `join_url`.

**Tests to add** (`tests/test_benchmark_schema.py`):

1. `test_join_url_no_double_prefix`: parametrized, `("http://h:8080/rest", "/rest/users/bob") -> "http://h:8080/rest/users/bob"`; `("http://h:8080/rest", "/rest?x=1")`; `("http://h:8080/rest/", "/rest/users")`; `("http://h:8080", "/users")` -> `http://h:8080/users`; `("http://h/restcountries/rest", "/restcountries/rest/v2/all")`.
2. `test_join_url_keeps_prefixless_paths`: `("http://h:8080/rest", "/users")` -> `http://h:8080/rest/users` (relative targets still get the prefix).
3. `test_request_check_hits_single_prefix`: `httpx.MockTransport` (monkeypatch `httpx.request` or `httpx.Client`) records the URL; `base_url="http://localhost:8080/rest"`, path `/rest/users/bob`; assert recorded URL has exactly one `/rest`. This is Probe P1 as a test.
4. `test_request_check_5xx_still_fails`: the stub returns 500; assert `"fail"`.
5. Regression: existing `test_metrics_and_har` and `test_run_checks_tp_fp_with_real_processes` unchanged.

**Verification commands.**

```
.venv/bin/python -m pytest tests/test_benchmark_schema.py tests/test_phase3_benchmark.py -q -p no:cacheprovider
.venv/bin/python -m pytest -q -p no:cacheprovider
ruff check catena/benchmark.py
```

**Acceptance.** Test 3 fails on `main` (recorded URL contains `/rest/rest`). Demo target (no prefix) results unchanged.

---

## PR C. Honor `CATENA_HEADER_SCOPE` and `CATENA_BLOCKED_POLICY` in `catena fuzz`

**Problem.** `cli.py::fuzz` defaults `--header-scope` to `"all"` and `--blocked-policy` to `"report"`, then assigns them unconditionally (`s.header_scope = header_scope`, `s.blocked_policy = blocked_policy`). That overwrites values `Settings()` already read from `CATENA_HEADER_SCOPE` / `CATENA_BLOCKED_POLICY` (and `.env`). `--base-path` already avoids this with `if base_path:`.

**Design.** Make both options default to `None`; validate and assign only when not `None`. The help text states the real default, and the env var gets named in help.

```
header_scope: Annotated[str | None, typer.Option("--header-scope", help="... (default: all, or CATENA_HEADER_SCOPE)")] = None
blocked_policy: Annotated[str | None, typer.Option("--blocked-policy", help="... (default: report, or CATENA_BLOCKED_POLICY)")] = None
...
if header_scope is not None:
    if header_scope not in ("all", "secured", "op-level"): raise typer.BadParameter(...)
    s.header_scope = header_scope
if blocked_policy is not None:
    if blocked_policy not in ("report", "exclude"): raise typer.BadParameter(...)
    s.blocked_policy = blocked_policy
```

Do not use Typer `envvar=` for these two: `Settings` is the single source of truth (it also reads `.env`), and `envvar=` would bypass `.env`. Flag still wins over env. Environment precedence for the other two list options (`--no-header-op`, l.93 `s.header_skip_ops = list(no_header_op or [])`) has the same bug; out of scope for this PR, but note it in the PR body (one-line follow-up: `if no_header_op:`). I recommend including that one-line fix only if the reviewer agrees, since the request named two options.

**Files and symbols.** `catena/cli.py::fuzz` (parameters l.~38-48; assignments l.65-67 and l.83-85).

**Tests to add** (`tests/test_phase3_oracles.py` next to `test_cli_flags`, or new `tests/test_cli_env.py`):

Use `CliRunner`, `--dry-run` is not enough because `_settings` is local to the command, so monkeypatch `catena.fuzz_core.run_fuzz` with a stub that captures `s` and returns `(tmp_path, [], [])` (adapt to what `fuzz` prints after the call), and invoke without `--dry-run` against a tmp spec.

1. `test_env_header_scope_respected`: `monkeypatch.setenv("CATENA_HEADER_SCOPE", "secured")`; no flag; captured `s.header_scope == "secured"`.
2. `test_flag_overrides_env_header_scope`: env `secured`, flag `--header-scope op-level`; captured `op-level`.
3. `test_env_blocked_policy_respected`: env `exclude`; captured `exclude`.
4. `test_flag_overrides_env_blocked_policy`: env `exclude`, flag `--blocked-policy report`; captured `report`.
5. `test_defaults_unchanged`: no env, no flags; `all` and `report`.
6. `test_invalid_values_still_rejected`: `--header-scope x` and `--blocked-policy x` exit non-zero. For an invalid **env** value, `Settings()` raises a pydantic `ValidationError` at construction; assert non-zero exit and that the message names the variable.
7. Existing `test_cli_flags` assertions (including help text containing `--blocked-policy`) must pass.

**Verification commands.**

```
.venv/bin/python -m pytest tests/test_phase3_oracles.py tests/test_header_scope_and_correlation.py tests/test_cross_user_auth.py tests/test_phase2_adopt_and_advisor.py -q -p no:cacheprovider
CATENA_HEADER_SCOPE=secured CATENA_BLOCKED_POLICY=exclude .venv/bin/python -m catena fuzz --spec benchmark/specs/example-service/openapi.yaml --no-semantic --dry-run   # exits 0
CATENA_HEADER_SCOPE=bogus .venv/bin/python -m catena fuzz --spec benchmark/specs/example-service/openapi.yaml --no-semantic --dry-run   # exits non-zero
.venv/bin/python -m pytest -q -p no:cacheprovider
ruff check catena/cli.py   # B008 at hook_run is pre-existing
```

**Acceptance.** Tests 1 and 3 fail on `main`, pass on the PR.

---

## PR D. Configurable readiness timeout and longer teardown grace

**Problem.** `benchmark.py::running(cmd, base_url, ready_timeout=60)` is called with the default at five sites (`benchmark.py` l.122, l.201, l.220; `benchrun.py` l.130, l.162). The recorded smoke run failed with `service not ready after 60s`. Teardown is `SIGTERM`, `p.wait(10)`, `SIGKILL`; the `targets.yaml` trap runs `defects4rest ... --clean` and can be killed mid-cleanup, leaving containers behind for the next run.

**Design.**

1. `running(cmd, base_url, ready_timeout=60.0, grace_s=45.0)`; new default grace 45 s (over 4x the old limit). Replace `p.wait(10)` with `p.wait(grace_s)`.
2. After `SIGKILL`, call `p.wait(5)` once so the shell is reaped (avoids zombies between cells).
3. Include the grace value in the "killed after grace" case: `log.warning("teardown exceeded %ss, sent SIGKILL: %s", grace_s, cmd)` so mid-cleanup kills are visible. (Use `logging.getLogger(__name__)`; add it if the module has none.)
4. Add to `Target` (`benchmark.py` l.36): `ready_timeout_s: float = 60.0`, `teardown_grace_s: float = 45.0`. `MatrixTarget` inherits them, so `benchmarks/targets.yaml` can set them per target (enviroCar needs the longest).
5. All five call sites pass `t.ready_timeout_s, t.teardown_grace_s`.
6. CLI overrides, applied with `t.model_copy(update=...)` so a flag beats the YAML value:
   - `benchmarks/run_benchmark.py`: `--ready-timeout SEC`, `--teardown-grace SEC` -> `benchrun.run_matrix(..., ready_timeout=None, teardown_grace=None)`.
   - `catena bench` (`cli.py`) and `benchmark.run_bench`: same two options.
   - `catena replay` goes through `benchmark.replay`, which uses `running` at l.122; it reads the Target fields only (no new flag).
7. Env fallback for unattended runs: `CATENA_BENCH_READY_TIMEOUT` and `CATENA_BENCH_TEARDOWN_GRACE`, read once in a helper `_override(value, env_name, default)`. Precedence: flag > env > target YAML > built-in default. Reject values <= 0 with a clear error.
8. `benchmarks/targets.yaml`: set `ready_timeout_s: 300` and `teardown_grace_s: 90` for the three Defects4REST targets (image pulls and builds). These numbers are a starting guess; confirm with one real smoke run and record the observed deploy time in the PR.
9. Improve the error message: `service not ready after {n}s: {base_url}` stays (tests may match it) and append the hint `(raise --ready-timeout or set ready_timeout_s on the target)`.
10. Out of scope here: service stdout/stderr go to `DEVNULL`, which is why the reason for the 60 s failure is unknown. Recommend a follow-up that writes them to `<out>/logs/<bug_id>-<mode>.log`. Without it the next failure is still opaque; flag this in the PR body.

**Files and symbols.**

| File | Symbol | Change |
|---|---|---|
| `catena/benchmark.py` | `Target`, `running`, `run_checks` (l.122), `_catena` (l.201), `_schemathesis` (l.220), `run_bench` | fields, params, pass-through, overrides |
| `catena/benchrun.py` | `_catena` (l.130), `_schemathesis` (l.162), `run_matrix` | pass-through, overrides |
| `benchmarks/run_benchmark.py` | argparse | two flags |
| `catena/cli.py` | `bench` | two options |
| `benchmarks/targets.yaml` | each target | two keys |

**Tests to add** (`tests/test_benchmark_schema.py` and `tests/test_phase3_benchmark.py`; use small real subprocesses as the existing tests do):

1. `test_running_ready_timeout_param`: command `sleep 30`, unreachable `http://127.0.0.1:<free port>`, `ready_timeout=1`; assert `RuntimeError` mentioning `1`s, in under about 5 s.
2. `test_running_waits_longer_than_default_when_configured`: a server that binds after a 2 s delay; with `ready_timeout=10` it succeeds. (Keeps the test fast; do not test 60 s.)
3. `test_running_teardown_grace_allows_slow_cleanup`: `sh -c 'trap "sleep 3; echo done > MARKER" TERM; while :; do sleep 0.2; done'` with a ready server omitted (use a tiny local HTTP server started in the same command). With `grace_s=10` the marker exists after exit. This fails with the old fixed 10 s only if the sleep exceeds 10 s, so use `grace_s=1` as the negative case: marker missing (SIGKILL) and a warning logged.
4. `test_running_sigkill_reaps_process`: after the negative case, `os.killpg` on the group raises `ProcessLookupError` (no leftover).
5. `test_target_defaults_and_yaml_override`: `Target` defaults are 60 and 45; `load_matrix_targets` on a YAML with `ready_timeout_s: 300` yields 300.
6. `test_cli_override_precedence`: flag beats env beats YAML (call the helper directly; pure function, no processes).
7. `test_invalid_timeout_rejected`: `0` and `-1` raise.
8. `test_run_benchmark_dry_run_accepts_flags`: `benchmarks/run_benchmark.py --dry-run --ready-timeout 120 --teardown-grace 60` exits 0 (existing dry-run tests show the pattern).
9. Regression: existing real-process tests (`test_run_checks_tp_fp_with_real_processes`, `test_real_processes_demo_target_rules_only`) pass without edits.

**Verification commands.**

```
.venv/bin/python -m pytest tests/test_benchmark_schema.py tests/test_phase3_benchmark.py -q -p no:cacheprovider
.venv/bin/python -m pytest -q -p no:cacheprovider
.venv/bin/python benchmarks/run_benchmark.py --dry-run --ready-timeout 300 --teardown-grace 90 --out "$KIROCREW_SCRATCH/dry"
.venv/bin/python -m catena bench --dry-run --ready-timeout 120 --teardown-grace 60
ruff check catena/benchmark.py catena/benchrun.py catena/cli.py benchmarks/run_benchmark.py
# live (needs defects4rest on PATH and ENVIROCAR_USER / ENVIROCAR_TOKEN set); this is the real proof:
.venv/bin/python benchmarks/run_benchmark.py --bug-id envirocar-45 --variants catena-rules --seeds 1 --budget 60 --ready-timeout 300 --teardown-grace 90 --out benchmarks/results/envirocar-45-smoke2
docker ps -a   # nothing left from the buggy/patched containers after the run
```

**Acceptance.** No leftover containers or processes after a full cell; a slow deploy no longer yields `service not ready after 60s`; `summary.json` row for the live smoke is `ok` or fails with a different, informative error.

---

## Shared checks before the live benchmark pass

```
git switch -c fix/<short-name>        # one branch per PR; push the feature branch explicitly
.venv/bin/python -m pytest -q -p no:cacheprovider      # 241 + new tests, 0 failed
ruff check . --statistics                              # no more than 39 findings
.venv/bin/python benchmarks/run_benchmark.py --dry-run --out "$KIROCREW_SCRATCH/dry"
```

After A to D merge, repeat the audit's section 8 snapshot and update claim-register rows: "`--header-scope`, `--blocked-policy` can be set from env", "SLM repair redacts secrets before sending", "Schemathesis verification works for targets with a base-path prefix" move from [Unverified] to [Verified].

## Open points (assumptions made)

- Grace default 45 s and target values 300 s / 90 s are estimates, not measured.
- PR A keeps `Authorization` visible in traces on purpose, since existing tests assert it. If the paper requires masked traces, that is a separate, test-changing PR.
- PR C leaves `--no-header-op` env behavior as is unless you ask for the one-line fix.
