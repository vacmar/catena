# CATENA: research decision report

Prepared 2026-12-30 at the end of the 1-day sprint. Inputs read: `docs/CODEBASE_AUDIT_AND_ARCHITECTURE.md` (revision `8033a8b`), `docs/research/01_literature_and_baselines.md`, `docs/research/02_code_vs_claims_risks.md`. For the roadmap I also looked at the header of `docs/research/04_first_fix_plan.md` (PR split A to D). No code, `runs/` or existing doc was changed. This file is the only output.

Tags are inherited from doc 01: **[P]** published result in a paper doc 01 read; **[D]** tool documentation; **[A]** audit fact about CATENA; **[H]** our hypothesis, untested; **[I]** inference. I did not read any new paper today. Every external fact below is taken from doc 01 or doc 02, with the depth limits doc 01 section 0 states (for example Defects4REST was skimmed, EvoMaster's TOSEM and black-box papers were not read). "No source found" means absent from what doc 01 read. It never means "does not exist".

---

## 0. Decision in one page

- **Chosen direction:** deterministic recovery from structured validation errors in stateful REST testing (Candidate 1). Score 26 of 30, against 19 and 19 for the other two.
- **Title:** *CATENA: Deterministic Recovery from Structured Validation Errors in Stateful REST API Testing, with an Opt-in Bounded Advisor.*
- **Core claim to test [H]:** when an API rejects a request with a machine-readable validator report (keyword, field, expected value), parsing that report and re-synthesising the value recovers from the rejection in fewer requests, and reaches deeper stateful operations, than status-only retry, with no model call and no secret leaving the process.
- **Why this one:** doc 01 found no source that parses validator output as a feedback channel (gap 2, matrix row C8 = None), and documents a 24 h failure on a one-character constraint [P, Kim et al. ISSTA 2022 §4.3]. The experiment is cheap, controllable and does not depend on slow benchmark deployments.
- **What the direction does not rest on:** header scoping, base-path resolution, created-credential reuse and the Blocked classification. Doc 01 shows Schemathesis documents most of these [D]. They stay as engineering, not contributions.
- **Biggest risk:** the effect may be small if few real APIs return structured errors. A prevalence gate (RQ1, week 4) kills or reshapes the paper before the expensive runs.
- **Second biggest risk:** the three Defects4REST targets in `benchmarks/targets.yaml` barely exercise the parser (section 2.3). Bug-finding evidence must come from more targets than we have today.
- **Blockers to clear first:** D1, D2, D9, D12, D13, D14, D15 from doc 02 section 4. Week 1 to 3 of the roadmap clear them.

---

## PART 1: Candidate research contributions

Three candidates. Each was filtered with the rule "reject ideas that merely combine existing mechanisms". Rejected ideas are listed after the candidates.

### Candidate 1. Structured validation feedback as a deterministic recovery channel

**Exact problem.** A stateful REST sequence stops making progress when an operation keeps returning 400/422 because a field violates a constraint that the spec omits or states only in prose. Later operations that need the resource never run, so bugs behind them are never reached.

**Existing solutions.**
- Status-class feedback only: RESTler, MoRest, ARAT-RL, AutoRestTest reward or pruning [P, doc 01 §2.4].
- Natural-language feedback through a fine-tuned model: LlamaRestTest sends parameter description and server message to two Llama3-8B models after repeated 4xx. Removing server-response analysis cut coverage by 4.4 to 6.3 points (Table 7, §4.6) [P]. RESTifAI retries with the error message in the prompt [P].
- Spec-text mining before sending: RESTGPT, NLPtoREST [P].
- Schemathesis only emits a `validation_mismatch` warning when most generated data is rejected [D].
- Kim et al. record tools failing a simple "@" email constraint in 1 h and 24 h runs and suggest server messages as a hint source (§4.4, §4.5) [P].

**Remaining limitation.** No source in doc 01 reads machine-readable validator output (`errors[]` with `keyword`, path, expected value) deterministically [I]. Status-only methods ignore why a request was rejected. Model methods cost latency and money, can be wrong, and their prompts carry response text (doc 01 gap 5). Nobody compared the deterministic and model routes [I].

**Proposed CATENA contribution.**
1. A validator-report parser that maps keyword outputs (`pattern`, `minLength`, `maxLength`, `enum`, `required`, `type`, `minimum`/`maximum`, `format`) to per-operation, per-field constraints. Existing: `error_repair.py`, `regex_gen.py`, `learned_constraints.json` [A].
2. A value synthesiser that satisfies a stored constraint set, including regex-pattern strings.
3. A constraint store that persists across sequences and transfers to the same field name on other operations. (Transfer is new work, not in the code today. Only per-run learned constraints exist [A].)
4. A formal recovery metric and an event log: every 4xx is logged as (op, field, keyword parsed or not, retries to first 2xx or give-up). This is the evidence the paper needs.

The contribution is the channel and its measurement, not "regex plus retry". If the evaluation shows no gain over status-only retry, there is no paper.

**Technical feasibility.** High. Parser, regex synthesiser, retry bound (`MAX_REPAIRS + 1 = 4` sends) and fixture tests exist [A]. Missing: other validator formats, transfer across operations, an off-switch for the ablation, the event log. Tested on fixtures only; no real-target run [A].

**Experimental proof required.**
- RQ1 prevalence: share of 4xx responses on real APIs that carry a parseable constraint.
- Recovery rate at k retries and requests-to-first-2xx against: parser off (status-only retry), Schemathesis, and an SLM arm.
- Downstream effect: number of operations reached with 2xx, sequence depth, and verified differential reproducers.
- Zero model calls in the rules arm, counted from logs.

**Novelty risk.** Medium. The absence claim rests on papers and docs, not on tool source. Doc 01 §6 item 3 requires checking RESTler, EvoMaster, Schemathesis and AutoRestTest code before writing "no tool does X". Unread: EvoMaster TOSEM and black-box papers, RestTestGen, RESTest, ARTE, DeepREST, RESTSpecIT [doc 01 §0]. A learning-from-rejection mechanism may exist there. The wording must stay "we found no".

**Suitability for 3 months.** High. About 6 weeks of engineering, 4 weeks of experiments, 2 weeks of writing.

### Candidate 2. Request-matched, state-isolated differential verification of buggy/patched pairs

**Exact problem.** Comparing a tool's behaviour on a buggy and a patched build is biased when (a) the budget is wall-clock and the buggy build is slower, and (b) server state left by one run changes the next run.

**Existing solutions.**
- Time budgets are standard: 1 h (ARAT-RL, Zhang and Arcuri, Defects4REST), 8 h (MoRest) [P]. LogiAgent uses 1,000 requests and 1 h across tools [P].
- Godefroid et al. diff logs across API versions and assume deterministic generation and responses (§2.6) [P].
- Defects4REST judged detection by reading logs, not by differential replay (§4.3.2); 3 of 30 defects found [P].

**Remaining limitation.** No source found that equalises request counts between buggy and patched builds or controls server state per run [I]. Our own data show the problem: v5 enviroCar pair 53 vs 104 requests, buggy timed out [A, doc 02 §2.3]; the single-seed re-run of the buggy build did not reproduce #45 and returned 409 at step 1, probably due to leaked state [doc 02 §2.5, inference from trace order].

**Proposed CATENA contribution.** An evaluation protocol: request cap per seed, fresh deploy or verified reset per run, unique resource names per sequence, TP only when a reproducer fails on buggy and passes on patched, Blocked reported apart (H7, H8) [A]. Show on Defects4REST targets how the protocol changes verdicts compared with time-matched runs.

**Technical feasibility.** Medium. Needs working deployments of many Defects4REST builds. None has run end to end yet [A, D15]. The 60 s readiness timeout already blocked the one smoke run [A].

**Experimental proof required.** Same tools, same targets, run twice (time-matched, request-matched); show verdict flips; per-run 409 counts; number of defects whose detection changes.

**Novelty risk.** High for a methods paper. It is a protocol. It overlaps with Defects4REST's own open problem and with differential testing [P]. Reviewers may call it "good practice". Effect size on real targets is unknown.

**Suitability for 3 months.** Medium. Depends on deploying many builds. Most value is as the evaluation method for Candidate 1.

### Candidate 3. Secret- and verdict-isolated model assistance, measured by canary leakage

**Exact problem.** LLM-assisted fuzzers send request and response text to a model. Responses are attacker-influenced and requests may hold credentials. Some designs also let the model judge responses.

**Existing solutions.**
- Verdict isolation by construction (oracle is a 5xx count): AutoRestTest, LlamaRestTest [P]. LLM as oracle: LogiAgent (33.81% of 349 reported issues were false positives, §4.2.2) and RESTifAI [P].
- Secrets: Schemathesis sanitises output but writes response bodies verbatim [D]. RESTler omits tokens from network logs [D]. RESTifAI invites credentials into the prompt (§3) [P]. No described redaction found in AutoRestTest, LlamaRestTest, LogiAgent (keyword search) [I]. No leak test in any paper read [I].

**Remaining limitation.** Nobody states secrecy of prompts as a requirement or measures leakage [I].

**Proposed CATENA contribution.** An advisor whose input is value-scrubbed and key-masked and whose output is a typed object (field names validated against the spec, scalar values, no header values, no oracle expectations) [A, `advisor.py::validate_advice`]. Evaluate with planted canary secrets and injected instructions in server responses. Compare repair gain with an unrestricted model.

**Technical feasibility.** Medium. Today's code breaks the claim: SLM repair prompt unmasked (D1), Bearer tokens absent from `secret_values()` (D10), `catena-ai` never executed (D16) [A, doc 02]. These are fixable in days. Canary harness needs a recording stub endpoint.

**Experimental proof required.** Canary leak count = 0 across all channels (prompt, cache, trace, reproducer, report) with adversarial placement; prompt-injection attempts do not change verdicts or leak; repair gain within a margin of the unrestricted baseline.

**Novelty risk.** Medium to high. Isolation by construction exists in two papers [P]. A zero-leak result shows only the absence of observed leaks under tested placements, not a guarantee. A paper that is mostly "we masked prompts" may read as engineering.

**Suitability for 3 months.** Medium. Needs a paid or local model, and results depend on model quality.

### Ideas rejected

| Idea | Why rejected |
|---|---|
| Per-operation header scoping (H1) | Schemathesis documents per-operation headers and auth classes [D]. At most a measured effect, not a contribution. |
| `--base-path auto` (H2) | Small, plausible, one documented bug class [P, Zhang and Arcuri §5.1]. Engineering. |
| Created-credential adoption with masked reproducers (H4) | Schemathesis sign-up and AutoRestTest header agent partly cover it [D, P]. Secrecy claim is unsafe until D10, D11, D12 are closed. |
| Blocked vs finding (H6) | Weak; the patterns are broad (D5) and no study supports a claim. |
| Lifecycle and consistency oracles | Heuristics; lifecycle blind to path-param creation (D3); consistency cannot see a wrong word in the right script (D20). One target each. |
| "Rules plus SLM plus advisor plus adoption plus oracles" as one system | This is the combination the brief rejects. |

---

## PART 2: Selection

Scores are 1 to 5, my judgement, unweighted. Reasons in the table.

| Criterion | C1 structured-error recovery | C2 matched differential protocol | C3 isolated advisor |
|---|---|---|---|
| 1. Research defensibility | **4**. A hypothesis with a clear ablation (parser on/off). Absence claim needs source checks. | **4**. Protocol is sound; claim is an effect measure. | **3**. Zero-leak is a negative claim; only shows absence under tested placements. |
| 2. Technical novelty potential | **4**. No source found for deterministic parsing of validator output (row C8). | **2**. Close to Godefroid ISSTA'20 and Defects4REST's open problem. | **3**. Framing is new in what I read; mechanism is masking plus schema validation. |
| 3. Practical importance | **4**. Documented 24 h stall on a simple constraint; deeper reach unlocks stateful bugs. | **4**. Fair comparison on benchmarks matters. | **4**. Real concern for CI use of fuzzers with credentials. |
| 4. 3-month feasibility | **5**. Parser, synthesiser exist; experiments run in minutes on a controlled zoo. | **3**. Needs many working deployments; none works yet. | **3**. Needs a model, harness, and D1/D10 fixes first. |
| 5. Convincing experiments | **5**. Controlled targets with known hidden constraints, many seeds, fast runs, paired ablation. | **3**. Verdict flips may be few; real targets are slow. | **3**. Leak counts are binary; gain depends on model. |
| 6. Conference paper fit | **4**. Clear technique + measurement. Needs prevalence evidence to avoid "only works on toy APIs". | **3**. Better as a section of a paper. | **3**. Fits a security-flavoured or industry track better. |
| **Total** | **26** | **19** | **19** |

**Decision: Candidate 1.** Candidate 2 becomes the evaluation protocol (request-matched, fresh-state runs), not a contribution. Candidate 3 becomes the bounded-advisor boundary: an opt-in arm for responses without structured errors, and a threat-model section with a small canary test. Neither is claimed as a novelty. This keeps the CATENA architecture the brief asks for without selling a combination.

### 2.1 What would change the decision (kill and pivot criteria)

| Signal | When known | Action |
|---|---|---|
| Fewer than about 20% of 4xx responses on real targets carry a parseable constraint (RQ1) | Week 4 | Pivot to Candidate 3, with the advisor as primary technique and the parser as the baseline arm. |
| Reading the unread papers or tool source shows an existing deterministic validator-error parser | Weeks 2 to 4 | Reposition as a measurement study of the channel (rules vs status-only vs model), still publishable but weaker. |
| Parser gain over status-only is not statistically distinguishable on the zoo (pilot, week 8) | Week 8 | Stop tuning. Report as negative result or pivot to Candidate 2 as the main contribution. |

### 2.2 Why not weights

Criteria are not weighted. With any weights that put novelty or feasibility above 1.0 relative to the rest, C1 still wins; with weights that put practical importance far above all else the three tie at criterion 3 and C1 still leads on feasibility and experiment quality. I did not run a formal sensitivity analysis.

### 2.3 Honest fit with the three current targets

| Target | Does the parser matter? | Evidence |
|---|---|---|
| enviroCar-server#45 | Partly. The 500 on `deleteUser` needs a created user; v5 reached it through adoption, correlation and learned constraints together [A, doc 02 §2.1]. The individual effect of the parser is unknown. | Run is n = 1 and each stage changes several settings. |
| restcountries#116 | No. A wrong data value; needs a consistency heuristic [doc 02 §3.1]. | No real run exists. |
| signal-cli-rest-api#387 | No. Blocked without a registered number [doc 02 §3.2]. | No real run exists. |

Consequence: bug detection on Defects4REST is a secondary claim. The primary claim (recovery and depth) needs targets other than these three.

---

## PART 3: CATENA, finalised

### 3.1 Title

**CATENA: Deterministic Recovery from Structured Validation Errors in Stateful REST API Testing, with an Opt-in Bounded Advisor**

Short form: CATENA. The name is kept; the evidence does not call for a change. (If a reviewer reads "chain of resources", it still fits stateful sequences.)

### 3.2 Problem statement

Stateful REST fuzzers must produce valid request bodies before deeper operations become reachable. When a server rejects a body, most published tools learn only the status class [P]. Many servers also return the reason in machine-readable form, naming the violated keyword, the field and the expected value. In what we read, no tool uses that report as a first-class feedback channel [I]. The cost, documented elsewhere, is long stalls on simple constraints [P, Kim et al. §4.3] and low reach into deep operations [P, Defects4REST L2]. Model-based repair has been proposed for the same gap [P] but adds latency, error and a route for secrets into prompts. We study how far a deterministic parser gets, and what a bounded model adds on top.

### 3.3 Objectives and research questions

**Objectives.**
- O1. Build and release a deterministic validator-report parser and constraint store inside CATENA.
- O2. Measure its effect on recovery, reach and bug detection under a request-matched, fresh-state protocol.
- O3. Define and test an opt-in advisor boundary that never sees known secrets and never touches verdicts.

**Research questions.**

| RQ | Question | Primary metric | Decision it drives |
|---|---|---|---|
| RQ1 | How common are machine-readable validation reports on real APIs? | Share of 4xx per target with a parseable keyword, by framework | Go/no-go (week 4) |
| RQ2 | Does parsing them recover from rejections faster than status-only retry, Schemathesis and a model repair arm? | recovery@k (k = 1, 2, 3), requests to first 2xx per operation | Core claim |
| RQ3 | Does faster recovery reach deeper operations and find more verified defects? | 2xx-operation coverage, max sequence depth, TP under buggy-fail/patched-pass | Secondary claim |
| RQ4 | On unstructured errors, what does the opt-in advisor add, and does the boundary hold? | extra recovery@k over rules; canary leaks; verdict changes | Boundary claim |
| RQ5 | Does request-matched, fresh-state evaluation change conclusions compared with time-matched runs? | verdict flips; 409 rate per run | Validity of the method |

### 3.4 Proposed contributions (claims we intend to support, each [H] until shown)

1. A deterministic channel from validator reports to constraints and values, with a persisted constraint store (new transfer step). Evidence: RQ2.
2. An empirical prevalence and recovery study across validator frameworks and real targets. Evidence: RQ1, RQ2.
3. An evaluation protocol for buggy/patched differential testing with request caps, fresh state and replay-verified TP. Evidence: RQ3, RQ5. Presented as method, not as a novelty claim over Godefroid et al.
4. A boundary specification for opt-in model help (typed output, secret scrub, oracle separation) with a canary and injection test. Evidence: RQ4. Presented as engineering with a measured result, not as a guarantee.
5. Released artifact: code, the validator zoo, configs and seeds.

Not claimed: first tool to parse errors, first to isolate verdicts, first to redact secrets, any security guarantee.

### 3.5 Core architecture

Deterministic engine (always on):

```
spec -> Operation[] -> DependencyGraph (structural + runtime edges; semantic edges OFF in evaluation)
     -> SequenceRunner -> request -> response
          |-- 4xx with structured body -> ErrorParser -> ConstraintStore -> ValueSynth -> retry (<= MAX_REPAIRS)
          |-- recovery event log (op, field, keyword, retries, outcome)
     -> traces.jsonl -> oracles (L1 to L4, auth; opt-in extras) -> findings
     -> minimizer -> reproducers (env refs, no literal secrets) -> replay on buggy/patched -> TP/FP/FN/Blocked
```

Opt-in bounded advisor (off by default, off in the headline arm):

```
only when: rules returned nothing AND status in {400, 403, 422} AND advisor enabled AND endpoint set
input  : scrub(mask_body(request_body, error), prompt_secrets())  + local lexical spec chunks
output : JSON {body_patch, adopt_map, note}; validate_advice() or discard
bounds : budget_per_op, max_attempts, memoisation; failure => deterministic path unchanged
```

Boundary invariants to enforce and test:

| ID | Invariant | Status today |
|---|---|---|
| I1 | No known secret value appears in any model input. | Broken for SLM repair (D1) and for Bearer values under non-secret keys (D10) [A]. Fix in week 1. |
| I2 | Model output is typed. It cannot set header values, oracle expectations or verdicts. | Verified for the advisor; SLM repair path validates by `validate_patch` instead [A]. |
| I3 | Oracle modules import no model code. | Verified by import lists and a test [A]. |
| I4 | Reproducers carry env-var references, not secret values. | Verified on scanned runs but the known-value scan was vacuous (D12) [doc 02]. Re-run. |
| I5 | Removing the model never changes a verdict rule, only which requests are sent. | Verified by design [A]. |

"Deterministic engine" needs one qualification: `--semantic` defaults to on and loads MiniLM embeddings (D21). Evaluation arms set it off and the paper says so.

### 3.6 Threat model

**Assets.** Credentials from `--token-a/-b`, `custom_headers`, `slm_api_key`, and credentials adopted from created users; created-user secrets in response bodies; spec text (may contain examples).

**Adversaries and capabilities.**

| Adversary | Can | Goal |
|---|---|---|
| T1. Model provider or log reader (honest-but-curious) | Read every prompt, completion and cache entry sent to the endpoint | Learn target credentials or data |
| T2. Target server or a response author | Control response text, including text engineered to steer a model | Make the advisor leak a secret, change a verdict or hide a finding |
| T3. Artifact reader | Read traces, reports, reproducers, SLM cache, HAR files | Recover secrets from published or shared outputs |

**Secret-leakage boundary.** Secrets stay inside the CATENA process and the HTTP calls to the target. A secret may not cross into: model input (T1), model output that the engine would obey as a header value or oracle expectation (T2), or any file in the run directory (T3).

**Mechanisms.** (1) Value scrub against the set of known secrets, length >= 4 [A]. (2) Key-name masking by `BODY_SECRET_RE`. (3) Typed advisor output, no header values [A]. (4) Fixed response budget and no free text reaching the engine. (5) Reproducers use env references.

**Residual and out of scope.**
- Unknown secrets under non-secret key names are not caught by value scrub. Key masking is a heuristic. This is why the claim is "no known secret" (I1).
- The target sees its own credentials by design.
- Secrets passed on a Schemathesis command line are visible in the local process list (D23). Local host compromise is out of scope.
- Server-generated values that the engine does not know to be secret (an unmarked session id) may reach prompts.
- Spec descriptions go into the advisor context. A secret embedded in the spec is out of scope.
- No claim about model memorisation, side channels or cost-based denial of service.

**Evidence to produce.** Canary secrets planted in: a `--token` value, a custom header, an adopted credential field, a body field with an innocuous name, an error message echoing a secret, and a spec example. Run the advisor and SLM arms against a recording stub. Scan prompts, completions, cache, traces, reports, reproducers and HAR. Plus T2 test cases: injected instructions in error text that ask for header values or "mark as pass". Report counts and every placement that leaked.

### 3.7 Evaluation methodology

**Targets, three tiers.**

| Tier | What | Purpose | Selection rule (fix before running) |
|---|---|---|---|
| Z. Validator zoo (we build) | The same spec implemented on 5 to 6 frameworks with the same hidden constraints not in the spec. Proposed frameworks: FastAPI/pydantic, Spring with Bean Validation, Express with a JSON-schema validator, Django REST framework, ASP.NET, plus one service that returns only a bare status. | Controlled ground truth for RQ2. Includes seeded faults behind constraints for RQ3 (artificial; reported separately). | We choose the frameworks before pilots, list them in the repo. |
| D. Defects4REST | 110 replicable defects in 12 projects [P, doc 01 §2.5]. | RQ3 on real defects with a buggy/patched pair. | Every defect deployable with the documented CLI and with a 4xx/5xx symptom. Report the full table of included, excluded and why. |
| P. Public APIs | Open-source services from existing benchmark sets. Candidates to check, not yet verified for availability or licence: the Web Fuzzing Commons dataset (56 APIs [P]), the services used by Kim et al. ISSTA 2022 (20 services [P]). EvoMaster's benchmark corpus is a candidate I did not verify. | RQ1 prevalence, RQ2 on real servers. | Predeclared list; no dropping a target after seeing results. |

**Baselines.**
- B1. CATENA with the parser off (status-only retry). The ablation that matters.
- B2. CATENA rules (headline).
- B3. CATENA rules plus advisor (opt-in arm) and a separate SLM-repair arm, both with D1/D10 fixed.
- B4. Schemathesis, version pinned (4.36.4 was installed [A]; check the current docs version), with auth and base URL configured fairly, and D2 fixed.
- B5. AutoRestTest and LlamaRestTest, the two model-based tools most similar to B3. Defects4REST reports that AutoRestTest crashed on 6 of 11 APIs [P]. Time-box setup; report crashes and exclusions explicitly.
- B6 (stretch). RESTler or EvoMaster on the zoo.

**Protocol.**
- Budget in requests (cap per seed), with a generous wall-clock safety limit. Report both. Same cap for all tools; tools without a request cap are cut off by counting requests at a proxy.
- At least 10 seeds per cell. Fresh deploy or verified reset per run. Unique resource names per sequence. Record the 409 count per run.
- Freeze the Blocked patterns and the oracle thresholds before the evaluation run (D5, D20).
- Report the whole result set: TP, FP, FN, Blocked, `error` outcomes (D18), never merge Blocked into success.
- TP counted only for reproducers on a `bug_ops` operation, and also reported unrestricted (D19).
- Manual check of a random sample of TP and FP, with the checker named and the sample size stated.
- Statistics: per-seed paired comparisons with a rank test and an effect size (A12). Intervals in every table. No claim from n = 1 (the v5 data are n = 1).
- Proposed thresholds, to be fixed in the repo before pilot data: RQ2 passes if rules beat B1 by at least 10 percentage points of recovery@3 on at least half the structured-error targets, with the A12 interval excluding 0.5. The 10 points is my proposal, not a standard.

**Metrics.**

| Metric | Meaning |
|---|---|
| recovery@k | share of rejected operations that reach 2xx within k retries |
| requests-to-2xx | requests spent per operation until the first 2xx |
| 2xx-op coverage, max depth | operations with a 2xx; longest executed producer chain |
| TP/FP/FN/Blocked/error | replay-verified, per target |
| model calls and tokens, wall time | cost of arms |
| canary leaks, verdict changes under injection | boundary evidence |
| 409 per run, verdict flips | protocol validity (RQ5) |

### 3.8 Explicit limitations (to print in the paper)

1. The parser only helps when the server returns structured reports. RQ1 quantifies this; it may be small.
2. Recovery is not detection. Faster 2xx is a means; only RQ3 links it to bugs, and our three Defects4REST targets barely exercise it (section 2.3).
3. The zoo's hidden constraints are authored by us. They test the mechanism, not natural prevalence. Seeded faults are artificial.
4. The absence-of-prior-art statement rests on the papers and docs read (doc 01 §0). It is not a code audit of other tools.
5. Defects4REST has a small set of deployable defects; single-bug-per-target semantics (D24).
6. The advisor boundary is a measured result under tested placements, not a proof. Unknown secrets under innocuous key names can pass value scrub.
7. Opt-in oracle findings are not minimised (D4). Consistency oracle is a heuristic (D20); lifecycle misses path-param creation (D3). Neither is in the headline claim.
8. Model results depend on the endpoint and temperature; report the model name and version.
9. `http_slm` is a blocking call that `--budget` cannot interrupt (D22); the request-count cap must account for it.
10. Local-only secrets on command lines (D23) and a stale `docs/architecture.md` (D25).

---

## PART 4: 3-month roadmap (13 weeks)

Order: smallest high-value fixes first, because every later number depends on them. Baseline before every PR: `241 passed` and no more than 39 `ruff` findings [doc 04]. Weeks assume one main developer; weeks 9 to 12 include experiment compute time.

| Week | Work | Output and exit test |
|---|---|---|
| **1** | Four small PRs per `04_first_fix_plan.md`: **A** mask SLM repair prompt and add Bearer values via `prompt_secrets()` (D1, D10) with a test that fails on P2; **B** strip the base path in Schemathesis replay (D2) with a test from P1; **C** honour `CATENA_HEADER_SCOPE`, `CATENA_BLOCKED_POLICY` in `catena fuzz` (D8); **D** configurable readiness timeout and teardown grace across the five `running()` call sites, capture service output to a log file, and check HTTP status in readiness (D6, D7). Also rename the `v5+ full/AI-assisted` label (D9). | Tests green; P1 and P2 turned into tests. No claim yet about secrecy. |
| **2** | State isolation and fair budgets: unique resource names per sequence (fixes the `aaaaaa` reuse), per-run server reset or fresh deploy with a check, record 409 count in `summary.json` (D13); request cap `--max-requests` in `run_fuzz` and matrix, with the Schemathesis arm counted at a proxy (D14); report `error` separately (D18); tie TP to `bug_ops` plus an unrestricted column (D19). Re-run the secret audit with the secrets exported (D12). | One command reproduces a clean enviroCar buggy run twice with the same result or an explicit 409 report. |
| **3** | Make Defects4REST deploy: install the CLI, run enviroCar buggy and patched through the matrix, produce the first replay-verified row (D15). Check the patched `delete_read` findings for username re-creation (doc 02 §2.4). Drop `lifecycle` from the signal entry or footnote it (D3). Start literature closure: read EvoMaster TOSEM and black-box papers, RestTestGen, the three downloaded-but-unread LLM papers; read Schemathesis and AutoRestTest source around 4xx handling (doc 01 §6 item 4). | First TP/FP/FN row from replay. Literature notes appended as a new doc (do not edit doc 01). |
| **4** | Instrument recovery: event log per 4xx (op, field, keyword, parsed or not, retries, outcome); add `--no-error-parse` (B1 arm); prevalence scanner that runs the 4xx probes against any target and tallies parseable keywords. **Gate RQ1**: run on the first targets (enviroCar, restcountries, signal plus any zoo prototype). Apply section 2.1 criteria. Check the real error formats of the 12 Defects4REST projects. | Gate decision recorded in the repo. Go: continue. No-go: pivot to Candidate 3 (weeks 5 to 8 re-plan). |
| **5** | Build the validator zoo (3 frameworks first, then 6): one spec, hidden constraints, a bare-status variant, seeded faults behind constraints, a container per framework, a reset endpoint. | `docker compose up` brings up all; a test checks each rejects the hidden constraint. |
| **6** | Parser extension driven by RQ1 results: formats seen in the zoo and the real targets; problem-details bodies if present (IETF RFC 7807/9457, not re-checked today); constraint store that persists and transfers to the same field on other operations; unit tests per keyword. Default `--semantic` off for evaluation (D21). | Parser tests per format; transfer test. |
| **7** | Baseline harness: Schemathesis with fair auth and base URL; request-count proxy; AutoRestTest and LlamaRestTest setup, time-boxed to the week (log crashes, record versions); matrix runner support for the new arms; freeze Blocked patterns and oracle thresholds in the repo (D5, D20). | All arms run on one zoo target; arm list frozen. |
| **8** | Pilot on a split of the zoo (RQ2). Tune only on the pilot split. Write the pre-registered thresholds and metrics into the repo, then lock. **Gate**: if gain is not distinguishable, stop tuning and apply section 2.1. | Locked config file and commit hash. |
| **9** | Advisor boundary: `catena-ai` run for the first time with a recording stub and a real endpoint (D16: fix the `os.environ` check, test the path); canary harness (planted secrets, six placements, scan all artifacts); injection cases; async or interruptible LLM call (D22). | Leak table and verdict-change table. |
| **10** | Main evaluation: zoo, Defects4REST (all deployable defects), public APIs; at least 10 seeds; all arms. Archive raw outputs and manifests (versions, spec hash, git commit). | Raw results; no tuning after this point. |
| **11** | Analysis: RQ1 to RQ5 tables, intervals and effect sizes; time-matched vs request-matched rerun on a subset for RQ5; manual validation of a TP/FP sample; failure analysis per target. | Result tables and a list of every excluded target with the reason. |
| **12** | Paper draft: introduction, background, design, evaluation, threats, limitations from section 3.8. Replication package: scripts, zoo, pinned versions, checksums. Update `docs/architecture.md` (D25). | Full draft; artifact builds on a clean machine. |
| **13** | Buffer: reruns for failures found in review, final novelty check against new arXiv postings, internal review, submission format. Defer D4 (minimisation of extra oracles), D23, D26, D27 unless a result depends on them. | Submission candidate. |

**Dependencies that can stall the plan.**
- Defects4REST deployments (week 3). If more than half of the targets cannot be deployed within a week, evaluate on the zoo and public tier and report Defects4REST as a case study.
- Access to a model endpoint for weeks 9 to 10. Fallback: a local quantised model, with the model named.
- Time to set up AutoRestTest and LlamaRestTest (week 7). Fallback: report them as not run, with the reason.

**Not on the roadmap, deliberately.** Header-scope ablation, base-path coverage counts, adoption benchmarking. They can be one-paragraph engineering notes using data already collected. No new feature work outside the parser, the constraint store, the event log and the evaluation harness.

---

## Open items for the PI

1. Approve the go/no-go rule at week 4 (section 2.1) and the proposed 10-point threshold (section 3.7) before any pilot data exist.
2. Confirm the zoo framework list.
3. Decide whether Candidate 3 is the pivot or only a section, if RQ1 fails.

**Not checked in this report:** I ran no code, server or test; I did not re-verify any number in docs 01 or 02 against source; availability and licences of the public API sets are unverified; the 26/19/19 scores are my judgement, not a measurement.
