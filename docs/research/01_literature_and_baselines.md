# CATENA: literature investigation and baseline comparison

Prepared 2026-12-30 as a one-day literature pass for the CATENA initial paper (stateful API fuzzing and semantic recovery testing).
Scope rule followed: nothing under `runs/`, no source code, and no existing doc was modified. This file is the only output.

Tags used for every claim:

- **[P]** published result or statement in a paper I read (section/table cited).
- **[D]** statement in current tool documentation (a web page, not peer reviewed; it describes the version live on the fetch date, 2026-12-30).
- **[A]** fact about CATENA taken from `docs/CODEBASE_AUDIT_AND_ARCHITECTURE.md` (the audit, revision `8033a8b`).
- **[H]** our hypothesis. Not supported by any source here. Must be tested by our experiments before it goes in the paper as a claim.
- **[I]** my inference from a source. Reasonable, but nobody wrote it.

---

## 0. Access log: what I actually read

Full text was fetched as PDF and extracted to text, then read by section and keyword search. "Skimmed" means I read the sections that bear on the five gaps, not the whole paper. Page images were checked only for Table 2 of the Web Fuzzing Commons paper.

| Work | Version read | Depth | Publication status (verified how) |
|---|---|---|---|
| RESTler, Atlidakis et al., "REST-ler: Automatic Intelligent REST API Fuzzing" | arXiv 1806.09739 v1 (2018-06-26) | Skimmed (§3, §3.3, §4.2) | ICSE 2019, DOI 10.1109/ICSE.2019.00083 (DOI taken from reference lists of AutoRestTest and Schemathesis papers). **The ICSE camera-ready was not read; the arXiv v1 may differ.** |
| RESTler security checkers, "Checking Security Properties of Cloud Service REST APIs" | Author PDF from Godefroid's site | Skimmed (§II to §III, §VI) | ICST 2020 ([IEEE Xplore 9159084](https://ieeexplore.ieee.org/document/9159084), MS Research page lists "revised version published in ICST'2020"). Whether the author PDF equals the final version is unverified. |
| Pythia, Atlidakis et al. | arXiv 2005.11498 | Keyword search only | Venue **not verified**. Not used for any matrix cell. |
| Differential regression testing, Godefroid, Lehmann, Polishchuk | Author PDF | Skimmed (§2.6, §3, §4.5, §4.7) | ISSTA 2020, [ACM 10.1145/3395363.3397374](https://dl.acm.org/doi/10.1145/3395363.3397374) (URL from search result). |
| EvoMaster, Arcuri, "RESTful API Automated Test Case Generation" | arXiv 1901.01538 v1 (header says QRS 2017) | Keyword search only | QRS 2017 per arXiv journal-ref. **The TOSEM 2019 journal paper and the EvoMaster black-box paper were not accessed.** EvoMaster claims below rest on its docs [D] and on third-party studies. |
| EvoMaster docs, `docs/auth.md` | master branch, fetched 2026-12-30 | Full | [D] |
| Schemathesis, Hatfield-Dodds and Dygalo, "Deriving Semantics-Aware Fuzzers from Web API Schemas" | arXiv 2112.10328 v1 (9 pages) | Skimmed (§1.3, §1.4, §2.1, §2.4, §3, §4) | ICSE 2022 Companion, [ACM 10.1145/3510454.3528637](https://dl.acm.org/doi/10.1145/3510454.3528637). **I read the arXiv v1, not the ACM version.** Do not assume the section numbers match. |
| Schemathesis docs: auth guide, stateful explanation, configuration reference, object-level authorization guide | "stable" docs, fetched 2026-12-30 | Full (auth, stateful), partial (config, OLA) | [D]. The repo's installed version is 4.36.4 [A]. Which docs version corresponds to 4.36.4 is not checked. |
| MoRest, Liu et al. | arXiv 2204.12148 v1 | Skimmed (§1, §3.3, §4.1, §4.3, §4.5) | ICSE 2022 (arXiv journal-ref). |
| ARAT-RL, Kim, Sinha, Orso | arXiv 2309.04583 v1 | Skimmed (§III-B, §III-C, §IV, §IV-F) | ASE 2023 per [IBM Research page](https://research.ibm.com/publications/adaptive-rest-api-testing-with-reinforcement-learning); arXiv list note says "to be published in ASE 2023". |
| Kim et al., "Automated Test Generation for REST APIs: No Time to Rest Yet" | arXiv 2204.08348 | Skimmed (§4.3, §4.4, §4.5) | ISSTA 2022 (journal-ref). |
| Zhang and Arcuri, "Open Problems in Fuzzing RESTful APIs: A Comparison of Tools" | arXiv 2205.05325 | Skimmed (§4.2, §5.1, §5.2) | arXiv only as far as I could verify. A journal version may exist; **not checked**. |
| NLPtoREST, Kim et al., "Enhancing REST API Testing with NLP Techniques" | NSF PAR copy | Skimmed (§3.4) | ISSTA 2023 (IBM Research and NSF PAR pages). |
| RESTGPT, Kim et al. | arXiv 2312.00894 v2 | Abstract and results table only | ICSE-NIER 2024 (arXiv comment). |
| AutoRestTest, Stennett et al. | arXiv 2411.07098 v2 | Skimmed (§II, §III-D, §III-E, §IV) | ICSE 2025 (arXiv comment). |
| AutoRestTest tool paper | arXiv 2501.08600 | Full (4 pages) | ICSE 2025 Demonstration track (arXiv comment). |
| LlamaRestTest, Kim et al. | arXiv 2501.08598 v2 | Skimmed (§3.4, §4.1, §4.6) | Proc. ACM Softw. Eng. 2(FSE), article FSE022, July 2025 (page footer in the PDF). |
| LogiAgent, Zhang et al. | arXiv 2503.15079 v1 | Skimmed (§4.1, §4.2, §5.1) | **Venue not verified.** arXiv comment is empty. Treat as preprint. |
| RESTifAI, Kogler et al. | arXiv 2512.08706 | Full (4 pages) | ICSE 2026 Demonstration track, "accepted" per arXiv comment. Short paper. |
| Web Fuzzing Commons (WFC), Sahin et al. | arXiv 2509.01612 (arXiv API shows last update 2026-11-24) | Skimmed (§3.1, Table 2) | Preprint. Table 2 data were collected December 2025 per the paper text. |
| Defects4REST, Mehta, Katkhede, Motwani | ICSE 2026 camera-ready PDF from the [replication package](https://github.com/ANSWER-OSU/Defects4REST-ReplicationPackage) | Skimmed (abstract, §1, §4.3, §5) | ICSE 2026 research track, DOI 10.1145/3744916.3787787 (printed in the PDF), [ICSE 2026 page](https://conf.researchr.org/details/icse-2026/icse-2026-research-track/259/Defects4REST-A-Benchmark-of-Real-World-Defects-to-Enable-Controlled-Testing-and-Debu). Artifact: [Zenodo 10.5281/zenodo.17607138](https://doi.org/10.5281/zenodo.17607138). |
| Defects4REST repo (local checkout `~/benchmarks/Defects4REST`) | commit `265db11`, v1.0.0 README | README only | Dataset/tooling. |
| RESTler docs (`Authentication.md`, `SettingsFile.md`) | main branch | Partial | [D] |

**Not read or not accessed.** Treat as unknown:

- EvoMaster TOSEM 2019, the EvoMaster black-box paper and the white-box "taint analysis" papers.
- RestTestGen (ICST 2020), RESTest, RestCT, ARTE, bBOXRT, MINER, DeepREST (downloaded, not read), RESTSpecIT (downloaded, not read), the LLM test-amplification paper (downloaded, not read).
- APIRL, KAT, MASTEST, EmRest, WuppieFuzz, CATS, RAFT, ASTRA (names appear only in WFC Table 2).
- The generic LLM-privacy preprint [LLM-Redactor, arXiv 2604.12064](https://arxiv.org/abs/2604.12064) was seen as a search snippet only. Not used for any claim.

No source I found studies secret redaction or telemetry safety in REST fuzzers as a research question. Section 3 (direction 7) reflects that.

---

## 1. What CATENA claims today (so each claim can be checked against the literature)

From the audit [A], these are the design points that the literature must be compared against:

| ID | CATENA design point | Audit status |
|---|---|---|
| H1 | Custom header scoping: `--header-scope all/secured/op-level`, `--no-header-op`, spec `apiKey` scoping (`resource_pool.py`) | Opt-in, verified |
| H2 | Base path resolution `--base-path auto` from `servers[].url` / `basePath` (`base_path.py`) | Opt-in, verified |
| H3 | Deterministic parsing of structured validation errors (`errors[]` with `pattern`, `minLength`, `enum`, `required`) plus regex string synthesis (`regex_gen.py`), learned constraints saved | Verified |
| H4 | Adopting credentials from a created user and reusing them in later steps, masked in traces, replaced by env vars in reproducers | Opt-in, verified |
| H5 | Optional LLM "advisor" that can only name body fields and cannot set header values; oracle code does not import LLM code | Opt-in, verified |
| H6 | "Blocked" classification of precondition failures, kept separate from findings | Verified |
| H7 | Audit that flags asymmetric request budgets between buggy and patched runs | Verified |
| H8 | TP only when a reproducer fails on buggy and passes on patched | Verified |

Known weaknesses the paper must not hide [A]:

- The SLM repair prompt is not masked. A secret in a body or error reached the prompt in probe P2.
- `ResourcePool.secret_values()` excludes Bearer tokens from `--token-a/-b`.
- Body and response masking only runs when adoption is on.
- The lifecycle oracle cannot register creation paths that have path parameters (signal-cli).
- The consistency oracle cannot detect a wrong word in the right script (restcountries).
- Opt-in oracle findings are not minimized.
- The v5 enviroCar pair is asymmetric: 53 requests (buggy, timed out) against 104 (patched).
- No test calls a real LLM or a real Defects4REST deployment, and no committed result shows `catena-ai` running.
- The audit's "v5+ full/AI-assisted" label is name-based. The recorded `advisor` field is `null` in those runs.

---

## 2. Part 1: literature review by direction

### 2.1 Stateful REST fuzzing and dependency inference

- **RESTler.** Infers producer-consumer dependencies between request types from the Swagger spec and builds request sequences. It uses response feedback to prune invalid sequences. [P] RESTler arXiv v1 §3.1 and §4.2: without dynamic feedback it generated more than 4,600 tests in 1,750 s for about 150 covered lines on a simple API; with feedback the state space shrank (§4.2, Fig. 5). Its bug oracle in that paper is HTTP 500 only (§3.3). [P]
- **MoRest.** Builds a RESTful-service Property Graph (RPG) and updates it from execution feedback (§3.3). Success is judged by 5xx responses (§4.1). Time budget 8 h per technique, 5 repetitions (§4.5). [P]
- **ARAT-RL.** Q-learning over operations and parameters. Reward comes from status class only: 2xx gives -1, 4xx or 500 gives +1 (§III-B, Algorithm 3). Values come from five sources including regex-driven random generation via `rstr` and Gestalt string matching of request and response keys (§III-C). [P]
- **AutoRestTest.** Multi-agent RL plus a semantic property dependency graph (SPDG). Rewards: +2 for 5xx, +1 for 4xx except 401/405, -1 for 2xx, -3 for 401, -10 for 405 for the operation agent (§III-D). [P] The header agent only "supplies basic token authentication headers" using account-related operations, and the authors state it is not described in the research paper (tool paper, §2 and footnote 1). [P]
- **Schemathesis.** Sequences depend on OpenAPI links. The paper says links "are often omitted" and lists learning links from traffic as future work (§1.4 footnote 6, §4). [P] Current docs add automatic schema analysis, links learned from `Location` headers and body URLs, and regex extraction in links. [D]
- **Empirical limits.** Across ten tools on 20 services, Kim et al. find dependency detection weak: tools "either do not account for such dependencies or use a simple heuristic" (§4.3). [P]

### 2.2 Schema-guided and property-based testing

- **Schemathesis** derives generators and checks from the schema using Hypothesis. §1.3 lists properties checked, including wrong headers, negative testing and information leaks from unauthorized requests. It reports 1.4x to 4.5x more unique defects than the second-best fuzzer per target on 16 services (abstract, §3.2). [P] Table 3 lists independent GitHub issues found with it (§2.4). [P]
- **Zhang and Arcuri** compare seven fuzzers on 19 APIs and then analyse logs and code (§4.2, §5). Fuzzers crash on invalid schemas, support non-JSON bodies unevenly, and RESTler produced `//` in URLs when `basePath` is `/` (§5.1, Fig. 1). [P]
- **Kim et al. ISSTA 2022** attribute low coverage to value generation, spec/implementation mismatch and weak dependency detection (§4.3). [P]
- **WFC** (preprint) proposes a declarative auth format, a fault catalogue and a 56-API dataset. [P]

### 2.3 Auth and credential propagation, header scoping

- **RESTler** supports token auth through a module, a file or a command, refreshed on an interval. Its token values are omitted from network logs, and the docs advise checking the logs yourself. [D] Its user-namespace checker replays the last valid request with a different user's token (ICST §III-A and §III-B). [P] The docs say the namespace checker is off by default. [D]
- **EvoMaster**: static headers via `--header0..2`; declarative login flows since 2.1.0; WFC auth since 4.0.0. The docs say it cannot register new users on the fly. [D]
- **Schemathesis**: static headers, scheme-aware auth (`[auth.openapi.*]`), dynamic login with refresh, per-operation header overrides (`[[operations]]`), selective auth classes, automatic sign-up when the schema declares sign-up and login operations, and a two-user object-level authorization mode. [D] The auth guide says sign-up only runs under `schemathesis run`, and that `auth.openapi.*` is global-level only. [D]
- **Survey**: WFC Table 2 lists 24 fuzzers with static/dynamic auth support. From the page image: static+dynamic = DeepREST, EvoMaster, MINER, RESTler, RestTestGen, Schemathesis, VoAPI2, WuppieFuzz; static only = APIF, APIRL, AutoRestTest, OpenAPI-Fuzzer, RestCT, RESTest; no support listed = ARAT-RL, ASTRA, bBOXRT, EmRest, KAT, LlamaRestTest, LogiAgent, Morest, Nautilus, RAFT. [P] (The authors say the table comes from papers and documentation, not from running the tools.)
- **Defects4REST L3** (§4.3.2): "Schemathesis/AutoRestTest attach API keys to all requests; RESTler and EvoMaster require explicit 401 specifications", and no tool emulated multiple users (D28, D14). [P] Tool versions are not stated in the text I read.

### 2.4 Response-driven repair and input-constraint synthesis

- **Status-code only**: RESTler (invalid sequence pruning), ARAT-RL (§III-B), MoRest (§3.3), AutoRestTest reward (§III-D).
- **Natural-language messages**: LlamaRestTest §3.4 triggers on repeated 4xx and sends "parameter description and server response message" to two fine-tuned Llama3-8B models (IPD and example-value). Removing server-response analysis cut coverage by 4.4 to 6.3 points (Table 7, §4.6). [P] RESTifAI retries value generation "incorporating the error message" (§3). [P]
- **Spec text mining**: RESTGPT and NLPtoREST extract rules from descriptions. NLPtoREST validates rules dynamically against a deployed API, and says it does not count 5xx as success because a server error "might ... hide a subsequent 4XX response" (§3.4.2). [P] RESTGPT reports precision 97% on its rule benchmark (abstract). [P]
- **Open problem stated by others**: Kim et al. ISSTA 2022 §4.4: tools wasted time on an email check that needed "@" and failed in 1 h and 24 h runs, and §4.5 proposes using server messages as a hint source. [P] Zhang and Arcuri §5.2 suggest reusing a 2xx-valid object from another endpoint when many calls return 400. [P]
- **Regex generation from schema**: Schemathesis via `hypothesis-jsonschema` handles regex including a "Python-incompatible regex" class (§2.2). [P] ARAT-RL uses `rstr` for patterns. [P] AutoRestTest passes pattern constraints into LLM prompts (§III-D3). [P]
- **Gap in what I read**: no paper parses the machine-readable validator output (`errors[]` with keyword, path and expected value) as a first-class feedback channel. [I] Schemathesis docs only emit a `validation_mismatch` warning when most generated data is rejected. [D]

### 2.5 Semantic recovery, idempotency, differential testing, Defects4REST

- **Differential regression testing** (ISSTA 2020) compares RESTler network logs across API versions and also across spec versions. Challenges named: abstracting minor differences (Date, ETag, request-ids, random ids), request order, non-determinism (§3.2 to §3.4). The cost analysis assumes "a fixed deterministic test-generation algorithm ... and ... deterministic service responses" (§2.6). Found 14 regressions across 17 Azure networking API versions (abstract). [P]
- **Security checkers** (ICST 2020) explicitly leave out request idempotence checking (§VI). [P] They do treat `409 Conflict` as evidence of a leaked resource (§III-A, resource-leak rule and §V example). [P]
- **Defects4REST** (ICSE 2026): 607 defects from 50 projects, 6 types and 13 sub-types; 110 replicable defects in 12 projects shipped as buggy/patched deployments (§1). Four tools (EvoMaster, Schemathesis, RESTler, AutoRestTest) ran 5 seeds x 1 h on 30 sampled defects from 11 projects. They found 3 of 30 (10%) (Table 8, §4.3.2). Detection was judged by reading logs for an invocation of the triggering endpoint with an error "that matched or closely resembled" the bug. A defect counted as found if any seed hit it (§4.3.2). [P] This is not a differential buggy-versus-patched oracle. [I]
  - Nine limitations are listed (L1 to L9): semantic correctness (8 of 18 undetected), stateless testing, auth gaps, infrastructure, incomplete specs, business logic (D17 idempotency violation), integration, external dependencies, time-dependent. [P]
  - Table 8 marks AutoRestTest and EvoMaster crashes (✠): "AutoRestTest crashed on 6 of the 11 APIs" (§4.3.2). [P]
  - **CATENA targets in Table 8**: enviroCar-server#45 is D15 (potentially detectable by S, R, A; not by E). signal-cli-rest-api-387 is D20 (no tool; L8 external dependency: registered phone numbers). restcountries#116 is **not** in the 30-defect sample, so no published tool result exists for it. [P]
- **LogiAgent** targets "logical" faults with an LLM-generated oracle. 349 reported issues, 234 (66.19%) confirmed by manual review, 115 (33.81%) false positives (§4.2.2). [P]

### 2.6 Bounded, opt-in LLM/SLM help versus deterministic oracles

| Work | What the model does | What decides a bug | Evidence |
|---|---|---|---|
| RESTGPT | Extracts rules and example values from spec text | Not applicable (spec enhancer, used with other tools) | abstract [P] |
| AutoRestTest | Generates parameter values (GPT-3.5 Turbo, temperature 0.8) | 5xx count with de-duplication by response message (§IV-A) | §III-D3, §IV-A [P] |
| LlamaRestTest | Infers inter-parameter dependencies and values from descriptions and server messages; local quantized 8B models | 500 count (§4.5) | §3.4, §4.5 [P] |
| LogiAgent | Generates scenarios, executes, **and validates responses with an LLM oracle** | LLM verdict, then manual check | §4.1 to §4.2 [P] |
| RESTifAI | LLM produces happy paths, negative values and oracles | LLM-defined expectations (4xx for invalid values) | §3 [P] |

- The ablations show model help matters: AutoRestTest without LLM drops coverage by 10.9 points, 12.8 and 12.5 depending on metric (§IV-D). [P]
- No paper I read frames "AI never decides a verdict" as a design requirement. In AutoRestTest and LlamaRestTest the property holds because the oracle is just status 5xx. [I]

### 2.7 Secret redaction and safe telemetry/reproducer export

- RESTler: token omission from network logs, with a warning to verify. [D]
- Schemathesis: key-based sanitization covering headers, query, URL credentials, body fields and the reproduction command. Names of the schema's `apiKey` schemes are also treated as sensitive. Response bodies are written verbatim, and the docs say to treat failure output and reports as sensitive. [D]
- EvoMaster generated tests call the login endpoint instead of hardcoding cookies, so they survive expiry (WFC §3.1, Fig. 2). [P] The WFC auth file itself holds literal values, so the docs suggest generating it from environment variables. [D]
- RESTler paper figures show `PRIVATE-TOKEN: [FILTERED]` in sample logs (§4.5 listings). [P] This is a display in the paper, not a described feature. [I]
- I found no peer-reviewed evaluation of leakage in fuzzer logs, HAR files or exported reproducers. [I] A secret scan of our own artifacts exists [A], which is evidence about CATENA, not about other tools.

---

## 3. Part 2: the five gaps, investigated

Each gap is stated as a question, answered from sources, then scored: what is established, what is not, and what we may claim.

### Gap 1. Base-path drift and op-level versus global header scoping

**Base-path drift**

- RESTler built URLs with `//` when `basePath` was `/`. Servers built on Express answered 404, Spring Boot accepted it (Zhang and Arcuri §5.1, Fig. 1). [P]
- Kim et al. and others note spec/implementation mismatch as a cause of "incomplete, invalid, or even no requests" (§4.3). [P]
- Schemathesis has a diagnostic: warning `base_url_mismatch` when every response is 404 and `--url` omits the path declared in the schema. [D] That is detection, not correction. [I]
- Schemathesis has a `base-url` and `servers.variables` setting. [D]
- I did not find a paper that resolves or probes candidate prefixes automatically. [I] That is absence in what I read, not proof of absence.

**Header scoping**

- Schemathesis: global `headers`, per-operation overrides merged with global ones, auth classes that apply or skip by path, method or tag, and scheme-aware auth. [D] It also skips or alters the Authorization header on some requests on purpose to test rejection (FAQ pointer in auth guide). [D]
- Defects4REST L3 reports the opposite for the versions they ran: API keys attached to all requests. [P] Version not stated. The two statements cannot be reconciled from what I read. [I]
- EvoMaster black-box: headers from `--header0..2` are global; the WFC format supports named users. [D]
- RESTler: tokens apply to all requests of an "application" (docs describe `ApiTokenTag` lines per app). [D]
- No peer-reviewed study compares global versus spec-security-scoped header sending and its effect on findings. [I]

**What we may claim:** a documented problem (base-path) and a gap in published evaluation of scoping effects. **We may not claim** that existing tools cannot scope headers per operation. Schemathesis docs say they can.
**[H]** Per-operation scoping from spec `security` and skip lists changes which 401/403 results count as "blocked" versus findings.

### Gap 2. Structured validation errors versus ad-hoc mutation

- Status-only feedback: RESTler, MoRest, ARAT-RL, AutoRestTest (§2.4 above). [P]
- Natural-language feedback through a model: LlamaRestTest (best evidence: Table 7), RESTifAI. [P]
- Deterministic parsing of machine-readable validator output (`errors[]` with keyword and expected value): no source found. [I]
- Mutation in published tools is blind to the reason of rejection: Kim ISSTA 2022 §4.3 describes tools failing a one-character constraint ("@") for 24 h. [P]
- RESTGPT/NLPtoREST get the constraint from spec text before sending, not from the rejection. NLPtoREST's dynamic check does use 2xx/4xx outcomes to prune rules (§3.4.2). [P]

**What we may claim:** published tools rely on status class, spec text or a language model, and a 24 h failure on a simple constraint is documented.
**[H]** Parsing validator keywords (`pattern`, `minLength`, `enum`, `required`) recovers from a 4xx deterministically in one or two retries, with no model call, on APIs that return structured errors. Needs a measurement: how many Defects4REST targets return `errors[]` at all. The audit shows the parser is tested on fixtures only [A].

### Gap 3. Keeping created identities across steps without leaking secrets

- Created-account use exists: Schemathesis sign-up and login [D]; AutoRestTest header agent [P, tool paper footnote]; EvoMaster says it cannot [D]; RESTler needs a token script [D].
- Defects4REST L2 says EvoMaster and AutoRestTest "cannot follow deep multi-step workflows requiring state propagation" and lists D14 (multi-user push subscriptions) as missed. [P]
- Leak handling is by sanitization of output (Schemathesis [D]) or token omission from logs (RESTler [D]). Both rely on key names or token matching. Schemathesis states response bodies are not redacted. [D]
- Whether a created user's token can leave via a reproducer or an LLM prompt is not studied in the sources read. [I]

**What we may claim:** identity creation and reuse exists in at least one mature tool, so it is not new by itself.
**[H]** Adoption by arbitrary response field (`--adopt-map`) combined with env-var reproducers gives replayable reproducers with no literal secret. The audit's secret scan [A] is the only evidence so far, and its gaps (Bearer tokens, SLM prompt) must be closed before we claim this.

### Gap 4. Asymmetric request budgets and state collisions in differential runs

- Budgets in the literature are wall-clock: 1 h per run (ARAT-RL §IV, Zhang and Arcuri §4.2, Defects4REST §4.3.2, WFC), 8 h (MoRest §4.5). [P]
- Zhang and Arcuri note some fuzzers have no global time budget and had to be looped to 1 h (§4.2). [P]
- LogiAgent runs baselines under both 1,000 requests and 1 h (§4.1.2). [P] This is the only request-matched comparison I found, and it is across tools, not across buggy and patched builds.
- Differential regression testing does not match budgets. It diffs logs from deterministic generation and warns that its cost analysis holds only under determinism (§2.6). [P]
- Defects4REST tool runs have crashes (AutoRestTest on 6 of 11 APIs), so per-tool effort differs silently (§4.3.2). [P]
- `409 Conflict`: RESTler's checkers use 409 as a bug signal for leaked resources (ICST §III-A). [P] NLPtoREST notes a 5xx can hide a later 4xx (§3.4.2), the reverse of our concern. [P] **No source describes a 409 masking a downstream 500, or how to avoid it in a buggy-versus-patched run.** [I]
- Our audit contains one asymmetric pair (53 versus 104 requests, buggy timed out, probe statuses `{500: 4}` against `{204: 5, 403: 3}`) [A]. It records no 409. A 409 case is a hypothesis until we observe one.

**What we may claim:** time-matched budgets are standard, request-matched comparison is rare, differential testing assumes determinism.
**[H]** Under a time budget, a buggy build that is slower or that times out yields fewer requests and fewer chances to reach the bug. Request-matched truncation (the audit's `request_matched`) and fresh state per run reduce this. **[H]** Resource-creating calls on a dirty state return 409, which shifts later calls off the path that reaches the 500. Both need runs.

### Gap 5. Do LLM-assisted fuzzers keep the model away from verdicts and secrets?

**Verdicts**

- Isolated by construction: AutoRestTest and LlamaRestTest. Verdict is a 5xx count. [P]
- Not isolated: LogiAgent (LLM validates responses; 33.81% of reports false, §4.2.2) and RESTifAI (LLM-defined oracles; the authors say there is no universal method to check oracle correctness, §5). [P]

**Secrets**

- LlamaRestTest puts server response messages into the prompt without any described filtering (§3.4). Its models are local, so text does not leave the machine. [P] [I]
- RESTifAI says users can add "authentication credentials" in natural language to the LLM prompt (§3). [P]
- AutoRestTest uses GPT-3.5 Turbo (§III-D3 footnote). I found no description of what request or response content reaches it. A keyword search for secret/privacy/credential in the sections I read found nothing. [P] [I]
- LogiAgent: same keyword search, no hits. [I]
- No paper reports a leak test. [I]

**What we may claim:** the field splits into models that only produce inputs and models that judge responses, and none of the papers read states a secrecy requirement for prompts.
**[H]** An advisor that returns only field names, validated against the spec, with deterministic oracles and masked prompts, gives the same repair gain with a smaller trust surface. The audit's own SLM repair path breaks this today [A], so the claim applies to the advisor path only.

---

## 4. Part 3: comparative matrix

Classes: **Full** = Fully addressed. **Partial** = Partially addressed. **Eval-lim** = Evaluated but limited. **None** = Not addressed. **Insuff** = Insufficient evidence.

"Not addressed" means: not described in the sources I read. It does not mean the code lacks it. Tool code was not inspected.

### 4.1 By capability (field-level verdict)

| # | Capability | Verdict | Evidence (source, section/table) | Why this class |
|---|---|---|---|---|
| C1 | Spec-derived dependency inference | Partial | RESTler §3.1; MoRest §3.1; AutoRestTest SPDG §III; Schemathesis docs [D]; Kim ISSTA'22 §4.3 says tools use "weak heuristics" | Present everywhere; evaluated as weak |
| C2 | Stateful multi-step sequences | Partial | RESTler §3.1; MoRest §3.2; Defects4REST L2 (EvoMaster, AutoRestTest cannot follow deep workflows) | Strong in RESTler/MoRest, reported missing elsewhere |
| C3 | Per-operation versus global header scoping | Partial | Schemathesis auth guide [D] (`[[operations]]`, `apply_to`); Defects4REST L3 says keys attached to all requests | Exists in docs; no peer-reviewed evaluation; one benchmark paper contradicts |
| C4 | Base-path drift handling | Partial | Zhang and Arcuri §5.1 Fig. 1; Schemathesis `base_url_mismatch` [D] | Diagnosis only in sources read |
| C5 | Dynamic auth with refresh | Full (mature tools); None (most prototypes) | RESTler auth docs [D]; EvoMaster auth.md [D]; Schemathesis [D]; WFC Table 2 | 8 of 24 tools have static+dynamic; 10 list no support |
| C6 | Created-credential reuse in a sequence | Partial | Schemathesis sign-up [D]; AutoRestTest tool paper §2 fn.1; EvoMaster auth.md says it cannot | Exists in two tools; no published evaluation |
| C7 | Multi-identity / cross-user checks | Partial | RESTler ICST §III-A, §III-B; Schemathesis OLA guide [D]; Defects4REST L3 | Checkers exist; D14, D28 were still missed |
| C8 | Deterministic parse of structured validation errors | None | Absent in all papers read; Schemathesis `validation_mismatch` is a warning [D] | No source |
| C9 | Natural-language error feedback via model | Partial | LlamaRestTest §3.4, Table 7; RESTifAI §3 | One ablation shows 4.4 to 6.3 points; not compared with deterministic parsing |
| C10 | Regex/pattern-aware value synthesis from spec | Full for declared patterns; None for undeclared | ARAT-RL §III-C (`rstr`); Schemathesis §2.2; Kim ISSTA'22 §4.3 ("@" example) | Declared constraints handled; hidden ones documented as a wall |
| C11 | Differential testing across versions | Partial | Godefroid ISSTA'20 §2 to §4 (versions of one service); Defects4REST (pairs exist, no differential oracle used, §4.3.2) | Method exists for API versions; not for buggy/patched benchmark replay with verified reproducers |
| C12 | Idempotency / semantic oracles | Eval-lim | RESTler ICST §VI excludes idempotence; Defects4REST L1, L6 (D17 missed); LogiAgent §4.2.2 (33.81% FP) | Evaluated, mostly missed or noisy |
| C13 | Request-matched budgets | Partial | LogiAgent §4.1.2 (1,000 requests and 1 h); others time-only (Zhang and Arcuri §4.2; Defects4REST §4.3.2) | One cross-tool example; none for buggy versus patched |
| C14 | State collisions (409 masking 500) in differential runs | Insuff | RESTler ICST treats 409 as a leak signal; NLPtoREST §3.4.2 notes 5xx hiding 4xx | No source on our case; tool code not inspected |
| C15 | Secret redaction in logs and reproducers | Partial | RESTler docs [D]; Schemathesis sanitization [D] (bodies verbatim) | Documented, no peer-reviewed leak evaluation |
| C16 | LLM isolated from verdicts | Partial | AutoRestTest §IV-A, LlamaRestTest §4.5 (isolated); LogiAgent §4.2, RESTifAI §3 (not) | Varies by design; never stated as a requirement |
| C17 | LLM isolated from secret values | None | No redaction described in AutoRestTest, LlamaRestTest, LogiAgent (keyword search); RESTifAI §3 invites credentials into the prompt | No source claims it |

### 4.2 By tool (only cells with evidence; blank = not examined)

| Capability | RESTler | EvoMaster | Schemathesis | MoRest | ARAT-RL | AutoRestTest | LlamaRestTest | LogiAgent | RESTifAI | Defects4REST |
|---|---|---|---|---|---|---|---|---|---|---|
| C2 stateful | Full | Eval-lim (L2) | Partial (needs links) | Full | | Eval-lim (L2) | | | | measures only |
| C3 header scoping | | Insuff | Partial [D] | | | Eval-lim (L3) | | | | reports L3 |
| C4 base path | Eval-lim (`//`) | | Partial (warning) [D] | | | | | | | |
| C5 dynamic auth | Full [D] | Full [D] | Full [D] | None (WFC T2) | None (WFC T2) | Partial (static) | None (WFC T2) | None (WFC T2) | Insuff | |
| C6 created identity | | None [D] | Partial [D] | | | Partial (tool paper) | | | | |
| C7 cross-user | Partial (checker off by default [D]) | Eval-lim (L3) | Partial [D] | | | | | | | |
| C8 structured errors | None | Insuff | None | None | None | None | None | None | None | |
| C9 NL error feedback | None | | None | None | None | None | Partial | Insuff | Partial | |
| C11 differential | Partial (ISSTA'20) | | | | | | | | | Eval-lim |
| C13 request-matched | | | | | | | | Partial | | |
| C15 redaction | Partial [D] | Insuff | Partial [D] | | | | | | | |
| C16 verdict isolation | | | | | | Partial (isolated) | Partial (isolated) | None | None | |
| C17 secret isolation | | | | | | None | None | None | None | |

"Insuff" in the EvoMaster column reflects that I did not read its journal or black-box papers.

---

## 5. Where CATENA stands, as hypotheses to test

| Hypothesis | Prior art found | Novelty status | Test needed |
|---|---|---|---|
| H1 op-level header scoping changes finding quality | Schemathesis `[[operations]]` [D] | Not novel as a feature. Possibly novel as a measured effect | Ablation `all` versus `secured` versus `op-level` on enviroCar#45 and one other target |
| H2 `--base-path auto` | Diagnostic warning only [D]; RESTler `//` bug [P] | Plausible contribution, small | Count how many Defects4REST specs need it; show failure without it |
| H3 structured error repair | None found | Strongest candidate | Rate of 4xx recovery per retry, compared with status-only retry and with an SLM |
| H4 adopted credentials with masked, replayable reproducers | Schemathesis sign-up [D]; AutoRestTest header agent | Partly covered | Show replay on a clean machine with no secrets in files; fix audit gaps first |
| H5 advisor boundary, oracles isolated from AI | Isolation by construction in two papers; none states it as a goal | Framing contribution | Measure with and without advisor on the same request count; verify `catena-ai` actually runs (no committed run) |
| H6 blocked versus finding | RESTler/Schemathesis warn on all-401 [D]; no classification study found | Weak | Show false-positive reduction on a target with a precondition (signal-387 number) |
| H7 request-matched audit of buggy/patched pairs | LogiAgent dual setting (cross-tool) | Plausible | Re-run the v5 pair with a request budget and compare verdicts |
| H8 differential reproducer TP | Godefroid ISSTA'20 diffs logs; Defects4REST judges by reading logs | Plausible, close to Defects4REST's open problem | Run on Defects4REST targets with at least one tool baseline on the same targets |

Evidence about CATENA itself is thin [A]: 241 passing tests on fixtures, no committed run against a real Defects4REST deployment passing readiness, one recorded smoke run failed (`service not ready after 60s`). The paper can describe a design and a method. Effectiveness claims need the three-month experiment phase.

---

## 6. Plan for the next ten days (paper), based on the above

1. Position the paper on three claims that survive this review: deterministic structured-error repair (H3), the audit-based request-matched buggy/patched comparison (H7, H8), and an AI boundary that keeps oracles and secrets apart (H5). Present H1, H2, H4 as engineering contributions, not as gaps.
2. Cite Defects4REST Table 8 and L1 to L9 as the motivation. State plainly that 3 of 30 were found and that restcountries#116 was not in that sample.
3. Before writing "no existing tool does X" for any capability, check the tool's source and its latest docs. The sources here are papers and docs, not code. EvoMaster, RESTler, Schemathesis and AutoRestTest are all open source.
4. Read next, in order: EvoMaster TOSEM 2019 and the black-box paper (EvoMaster is the strongest baseline for Defects4REST D22); RestTestGen ICST 2020; the Defects4REST replication package for the RQ3 configs (tool versions, auth setup); ACM version of the Schemathesis paper; the three downloaded-but-unread LLM papers (DeepREST, RESTSpecIT, test amplification).
5. Close the audit's known leaks (SLM prompt masking, Bearer in `secret_values()`) before writing any secrecy claim.

---

## 7. Sources

Papers (all fetched 2026-12-30):

- RESTler: [arXiv 1806.09739](https://arxiv.org/abs/1806.09739) (ICSE 2019, DOI 10.1109/ICSE.2019.00083).
- Checking Security Properties of Cloud Service REST APIs: [IEEE Xplore 9159084](https://ieeexplore.ieee.org/document/9159084); author PDF from [Godefroid's site](https://patricegodefroid.github.io/public_psfiles/icst2020.pdf).
- Differential Regression Testing for REST APIs: [ACM 10.1145/3395363.3397374](https://dl.acm.org/doi/10.1145/3395363.3397374); [author PDF](https://patricegodefroid.github.io/public_psfiles/issta2020.pdf).
- Pythia: [arXiv 2005.11498](https://arxiv.org/abs/2005.11498) (venue not verified).
- EvoMaster (QRS 2017): [arXiv 1901.01538](https://arxiv.org/abs/1901.01538).
- Schemathesis: [arXiv 2112.10328](https://arxiv.org/abs/2112.10328); [ACM 10.1145/3510454.3528637](https://dl.acm.org/doi/10.1145/3510454.3528637).
- MoRest: [arXiv 2204.12148](https://arxiv.org/abs/2204.12148).
- ARAT-RL: [arXiv 2309.04583](https://arxiv.org/abs/2309.04583).
- Kim et al., No Time to Rest Yet: [arXiv 2204.08348](https://arxiv.org/abs/2204.08348).
- Zhang and Arcuri, Open Problems: [arXiv 2205.05325](https://arxiv.org/abs/2205.05325).
- NLPtoREST: [NSF PAR 10468358](https://par.nsf.gov/servlets/purl/10468358).
- RESTGPT: [arXiv 2312.00894](https://arxiv.org/abs/2312.00894).
- AutoRestTest: [arXiv 2411.07098](https://arxiv.org/abs/2411.07098); tool paper [arXiv 2501.08600](https://arxiv.org/abs/2501.08600).
- LlamaRestTest: [arXiv 2501.08598](https://arxiv.org/abs/2501.08598).
- LogiAgent: [arXiv 2503.15079](https://arxiv.org/abs/2503.15079).
- RESTifAI: [arXiv 2512.08706](https://arxiv.org/abs/2512.08706).
- Web Fuzzing Commons: [arXiv 2509.01612](https://arxiv.org/abs/2509.01612).
- Defects4REST: [ICSE 2026 page](https://conf.researchr.org/details/icse-2026/icse-2026-research-track/259/Defects4REST-A-Benchmark-of-Real-World-Defects-to-Enable-Controlled-Testing-and-Debu), [replication package](https://github.com/ANSWER-OSU/Defects4REST-ReplicationPackage), [Zenodo](https://doi.org/10.5281/zenodo.17607138), [benchmark repo](https://github.com/ANSWER-OSU/Defects4REST).

Documentation:

- Schemathesis [auth guide](https://schemathesis.readthedocs.io/en/stable/guides/auth/), [stateful explanation](https://schemathesis.readthedocs.io/en/stable/explanations/stateful/), [configuration reference](https://schemathesis.readthedocs.io/en/stable/reference/configuration/), [object-level authorization](https://schemathesis.readthedocs.io/en/stable/guides/object-level-authorization/).
- EvoMaster [auth.md](https://raw.githubusercontent.com/WebFuzzing/EvoMaster/master/docs/auth.md).
- RESTler [Authentication.md](https://raw.githubusercontent.com/microsoft/restler-fuzzer/main/docs/user-guide/Authentication.md), [SettingsFile.md](https://github.com/microsoft/restler-fuzzer/blob/main/docs/user-guide/SettingsFile.md).

Internal: `docs/CODEBASE_AUDIT_AND_ARCHITECTURE.md` (revision `8033a8b`).
