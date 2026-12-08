# Agentic software factory, repository and verification policy

Revision 0.1 design baseline. This is the target development system for Reid, informed by the research references in [research](research.md). The baseline was delivered before implementation. Current runnable commands and local verification are documented in [the repository README](../../README.md); the full factory, CI/release gates and `xtask` interfaces below remain planned unless explicitly listed there.

## 1. Constitution and knowledge discovery

The constitution is short and binding: preserve evidence; distinguish observation from inference; make unsupported behavior explicit; bound untrusted computation; keep runtime offline; prefer deep components with narrow interfaces; test invariant violations rather than only happy paths; and require independent evidence before completion. These principles map to INV-01 through INV-12 in [contracts](contracts.md).

Repository knowledge must be discoverable without loading the whole repository. Root `AGENTS.md` indexes component instructions and the spec catalog; each component's instruction file names allowed dependencies, canonical contracts, relevant fixtures and required commands. A machine-readable catalog maps feature IDs to owner, spec revision, implementation paths, acceptance tests, dependencies and support tuples. Agents start with task packet + component instructions + referenced spec sections, not arbitrary repository-wide ingestion.

The current `contracts.md` is the canonical feature baseline. At M0, when splitting into per-feature specifications becomes useful, do it in one reviewed change that updates links/catalog and replaces the old bodies with references. Do not maintain competing copies of acceptance criteria. Every spec has an immutable ID and revision; renaming a file does not change its identity.

Knowledge types: ontology defines domain terms; ADRs record decision and reconsideration triggers; contracts define behavior; plans decompose already defined behavior; tests prove parts of the contract; limitations document what is not supported. Tests do not implicitly redefine a spec, and a model's explanation does not establish an external fact.

Core ontology:

| Term | Precise meaning |
|---|---|
| Source | Immutable selected file/byte sequence with digest and length |
| Evidence set | Ordered roles and digests of sources plus capture metadata; not a running machine |
| Layer | Named address domain and validated mapping/reader semantics |
| Address space | Translation context, including root/profile and kernel/user role |
| Layout | Validated field/type definitions bound to a bundle identity |
| Observation | A method's interpretation of specific bytes in one evidence set |
| Entity | Adjudicated grouping of observations; not identified by PID alone |
| Coverage | What a method could and did examine, including stop reasons |
| Finding | Versioned rule's supported condition with evidence and alternative explanations |
| Support tuple | Exact target/configuration/capability combination qualified by tests |
| Verification evidence | Tool-produced result bound to exact code/spec/input digests |

## 2. Proposed repository structure

Create paths when they have content and an implementing task; the tree is a design, not an instruction to create empty directories now.

```text
reid/
  README.md                       # product scope, status, quick entry points
  AGENTS.md                       # constitution, spec discovery, verification rules
  LICENSE                         # selected after license review
  SECURITY.md                     # reporting and supported security versions
  CONTRIBUTING.md                 # contributor and fixture privacy rules
  CODEOWNERS                      # human component/spec/security reviewers
  Cargo.toml                      # workspace and shared dependency constraints
  Cargo.lock                      # committed application dependency resolution
  rust-toolchain.toml             # exact compiler/components
  rustfmt.toml                    # formatter policy only if defaults insufficient
  deny.toml                       # licenses/advisories/sources/dependency policy
  crates/
    reid-model/src/                # addresses, records, statuses, error/IPC types
    reid-memory/src/               # source access, maps, bounded physical reads
    reid-translate/src/            # pure x86 and later ARM translation
    reid-symbols/src/              # type graph validation, bundle import/index
    reid-core/src/
      formats/                    # raw, LiME, qualified crash subsets
      objects/                    # lazy typed decoding and traversal helpers
      discovery/                  # candidates, roots, capability planning
      scan/                       # bounded sequential scanning
      adapter.rs                  # adapter/plan contracts; no concrete OS offsets
    reid-os/src/
      linux/                      # Linux semantics and extractors
      windows/                    # Windows semantics and extractors
      macos/                      # macOS semantics and extractors
    reid-worker/src/               # sandboxed protocol entry and task executor
    reid-case/src/                 # writer, migrations, export, verification
    reid-cli/src/                  # supervisor and public CLI
    reid-symbol-tool/src/          # explicit offline import/preparation utilities
  specs/
    catalog.toml                  # IDs -> owner, contract, tests, support references
    features/F01-evidence.md       # per-feature specs after reviewed extraction
    contracts/                    # versioned public/interface schemas
    support/                      # qualified target tuples and capabilities
    ontology.md                   # shared forensic vocabulary
  docs/
    design/                       # this baseline architecture package
    adr/                          # ADRs extracted from baseline when accepted
    operations/                   # intake, isolation, recovery, backup, bundle SOPs
    limitations.md                # current limitations, not aspirational coverage
    debt.md                       # owner, impact, trigger and test coverage per debt item
  factory/
    task.schema.json              # task packet schema
    evidence.schema.json          # verifier output schema
    agents/                       # role boundaries and task handoff instructions
    policy.toml                   # budgets, protected paths, review requirements
  tests/
    unit/                         # cross-component unit fixtures if needed
    integration/                  # full library/case behavior
    cli/                          # real CLI processes and exit/status behavior
    contracts/                    # wire compatibility and interface conformance
    differential/                 # pinned external-tool comparison and adjudications
    regression/                   # minimized named failures
    security/                     # sandbox, malformed protocol, permission denial
    fixtures/
      synthetic/                  # tiny deterministic redistributable byte fixtures
      manifests/                  # digests, ground truth, rights, generation metadata
      workloads/                  # deterministic controlled VM workloads
      expected/                   # reviewed semantic assertions, not entire raw dumps
  fuzz/                           # cargo-fuzz targets and minimized public corpora
  benches/                        # walker/read/scan and end-to-end benchmark drivers
  verification/
    architecture.toml             # allowed crate dependencies and protected boundaries
    properties/                   # bounded formal models/assertions where useful
    release-policy.toml           # required gates/tuples and waiver policy
  xtask/src/                      # portable verification/fixture/evidence orchestration
  .github/workflows/              # reference CI implementation, if GitHub is selected
    pr.yml                        # untrusted, no private fixtures or signing secrets
    trusted-qualification.yml     # approved inputs, isolated fixture access
    scheduled.yml                 # fuzz/advisory/extended regression
    release.yml                   # tagged build/attestation/signing/publish controls
  .gitignore                      # cases, dumps, local symbols, secrets, artifacts
```

Module ownership follows architecture §5. Public Rust surfaces are exported at crate roots; OS-private layouts remain under each OS module. `pub(crate)` is the default for implementation details. Do not create separate abstraction crates for every extractor, database table, or error enum. Local `AGENTS.md` files are added only where component rules differ; they cannot override global invariants.

Large/private images live in a protected external fixture store, not Git or public CI caches. The repository holds content digests, access classification, allowed use, expected assertions and reproducible generation instructions. Symbols with redistribution restrictions are operator-provided through explicit paths. A release must remain testable even when private fixtures cannot be published: public synthetic vectors cover contracts while trusted qualification supplies additional real-world evidence.

## 3. Agent roles and handoff contracts

Roles describe responsibilities, not a mandatory permanent fleet. One human or agent can fill several roles for a small task; implementation and final verification must remain separate trust steps. Use parallel agents only for independent bounded work whose integration cost is justified. This design task itself did not require agent delegation.

| Role | Allowed output / responsibility | Boundary and completion condition |
|---|---|---|
| Architect | Contracts, dependency decisions, ADR proposals | Cannot silently expand scope or implement security-boundary changes; human architecture review required |
| Research | Source-backed fact ledger, symbol/format feasibility | Distinguish verified/assumed; downloaded material untrusted; never claims unsupported target compatibility |
| Planner | Dependency-aware task packets and cost estimates | Cannot change acceptance or create implementation tasks with unresolved critical prerequisites |
| Implementer | Narrow code change in allowlisted paths | No protected-spec/test-policy changes, credentials, production cases or unrelated dependencies; delivers patch and local evidence |
| Test engineer | Independent properties, adversarial fixtures and expected assertions | Acceptance changes require review; cannot merely snapshot current implementation as truth |
| Security reviewer | Threat/control assessment and exploitability evidence on synthetic data | May block boundary changes; no external deployment or offensive live operations |
| Performance engineer | Reproducible profiles and comparative raw samples | Cannot omit correctness checks to improve benchmark score |
| Code reviewer | Bug/maintainability and contract assessment | Independent of author; explicit findings with reproducible conditions |
| Verifier | Clean-checkout build/tests, gate report and output digests | Cannot edit production code, specs or expected data in the verification run |
| Documentation | Updated limitations, operations and usage | Cannot advertise an unqualified support tuple or completed future feature |

Minimum handoff packet: task ID, feature/spec/ADR revisions, exact base commit, objective, non-goals, dependencies and completed evidence, permitted/forbidden paths, required input/source digests, output schema/interface, acceptance test IDs, commands, resource/time/token budget if applicable, escalation conditions and reviewer. Completion packet includes diff commit, files changed, dependency changes, commands/exit codes, evidence digests, remaining limitations and any deviation. Handoffs lacking required fields fail admission.

Work ownership: one active owner per file set; isolated Git worktrees/branches per implementation task; shared schema changes precede consumers. Parallel tasks touching a public interface serialize through a reviewed contract change. Integration order follows the task DAG. A passing branch is reverified after merge/rebase; verification for an old head never authorizes a new one.

Recommended bounded execution: maximum three implement→verify repair attempts, each under a task-specific deadline and resource ceiling. Repeated same failure twice requires testing the shared premise; third unresolved failure blocks the task for human diagnosis. Retry allowance is not permission to weaken checks. A context-exhausted agent leaves a structured checkpoint with exact state/commit/logs, then a new worker resumes only after checking those artifacts.

## 4. Factory execution loop and containment

```mermaid
flowchart TD
  R[Requirements and explicit scope] --> SP[Reviewed feature specification]
  SP --> AD[Validate contracts and ADRs]
  AD --> PL[Dependency-aware bounded tasks]
  PL --> IM[Isolated implementation]
  IM --> LV[Local deterministic verification]
  LV --> IV[Independent clean-checkout verification]
  IV --> RE[Code / security / performance review as applicable]
  RE --> HM[Human integration decision]
  HM --> MG[Integrate and rerun affected gates]
  MG --> KN[Update support, limitations, docs and evidence]
  KN --> R
  LV -->|failure, within budget| IM
  IV -->|failure, within budget| IM
  LV -->|budget exhausted or spec ambiguity| ES[Escalate with evidence]
  IV -->|budget exhausted or spec ambiguity| ES
```

Machine states: `proposed → specified → ready → implementing → verifying → reviewed → integrated`; failures lead to `repairing` with bounded counter or `blocked`. Only the orchestrator/verifier records verified status, never the implementer's text. Protected paths include specs, expected fixtures, release policy, CI workflows, dependency allowlists, sandbox code and verifier code; legitimate edits require a separate reviewed task or explicit expanded task authorization.

Contain common agent failures:

| Failure | Deterministic containment |
|---|---|
| Hallucinated APIs | Compile against pinned dependencies; inspect documented API; no undeclared runtime download |
| Architectural drift | Cargo dependency allowlist and prohibited import checks in `xtask architecture` |
| Unnecessary dependency | Lockfile/manifest diff gate; owner approves new dependency and feature flags |
| Incomplete implementation | Feature-to-test catalog, no skipped required tests, acceptance evidence on exact head |
| Fabricated test results | Verifier generates logs/exit status itself in clean checkout; content-addressed evidence |
| Test weakening | Protected paths, separate review of expectation edits; compare acceptance manifest against base |
| Conflicting edits | Disjoint worktrees/path ownership; final merged-head revalidation |
| Prompt injection | Treat external content as data; no actual evidence bytes in model context; no instruction execution from fixtures |
| Scope expansion | Path/diff and dependency review; tasks blocked when new requirements appear |
| Unbounded repair | Three-attempt limit, wall/resource budgets, explicit escalation packet |
| Credential abuse | Agent jobs have no signing/deployment secrets; release authority separated |

Human review is mandatory for architecture/contract/security boundary changes, new significant dependencies, fixture/acceptance changes, unresolved differential discrepancies, destructive operations, migrations, external deployments and releases. Routine code can proceed under an approved task; approval is not required per reversible edit. Agents cannot merge their own changes, change branch protection, grant themselves secrets or waive gates. Any automation exception must have an owner, narrow scope, expiry and independent evidence.

## 5. Deterministic verification framework

Proposed portable orchestrator: Rust `xtask`. These commands are **planned interfaces**, not commands verified in this design-only repository:

```text
cargo fmt --all -- --check
cargo check --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo run --locked -p xtask -- contracts
cargo run --locked -p xtask -- architecture
cargo run --locked -p xtask -- verify --tier pr --evidence-dir artifacts/verification
cargo run --locked -p xtask -- qualify --support specs/support/SELECTED.toml
cargo run --locked -p xtask -- determinism --fixture SELECTED --threads 1,4
cargo run --locked -p xtask -- crash-recovery --fixture SELECTED
cargo run --locked -p xtask -- sandbox --host current
cargo run --locked -p xtask -- fuzz-smoke --seconds-per-target 60
cargo run --locked -p xtask -- benchmark --suite reference --repetitions 5
cargo run --locked -p xtask -- release-check --manifest SELECTED
```

Toolchain/dependencies are pre-fetched in a separate trusted supply step; isolated verification adds Cargo offline mode and OS network denial. Pin ancillary tools (`cargo-deny`, audit tooling, fuzz compiler/runtime, schema validators, SBOM generator) with their digests. The orchestrator must invoke tools directly with argument arrays, not shell-build commands from fixture content. Do not use `--all-features` blindly when mutually exclusive sandbox/platform configurations exist; run an explicit feature matrix.

Verification evidence schema requires task/feature/spec IDs, exact source tree/commit digest, dirty-tree assessment, tool versions and compiler flags, OS/CPU, dependency lock digest, fixture/symbol/config digests, command argument arrays, start/end times, exit code, stdout/stderr artifact digests, assertions/pass/fail/skip counts, resource measurements, failure summaries and reviewer disposition. A verifier outside agent write permissions emits/signs the summary in CI. A JSON file supplied by the implementer alone is not authoritative. Private logs have classified retention/access; public reports contain no memory bytes.

### Component verification matrix

| Component | Invariants and boundary/failure cases | Methods and measurable completion |
|---|---|---|
| Source/range reader | Checked extents; EOF, sparse zeros, unavailable gaps, truncation, 64-bit offsets, overlapping ranges, concurrent reads | Property test generated maps against independent byte oracle; every seeded malformed case rejects correctly; all INV-01/03 checks pass |
| Format parsers | Header sizes/endian/counts; inclusive-end overflow, unsupported versions, corrupt compression | Grammar/mutation fuzzing and format golden vectors; zero reproducible panic/UB/unbounded allocation within configured bounds |
| Translation | Canonical VA, offset preservation, leaf alignment, ancestor permissions, root isolation, missing PTEs | Generated trees with separate oracle, known manual vectors, cached/uncached equivalence; all supported leaf/mode cases covered |
| Symbols/objects | Pointer versus by-value recursion, unions/bitfields, flexible arrays, wrong identity, malicious aliases | Schema/property/fuzz tests; missing required capability blocks decode; target layouts cross-checked against controlled compiler output |
| Discovery | False banners, decoy executable, multiple roots, wrong slide, conflicting metadata | Positive/negative context corpus; no candidate qualifies on a single incidental signature |
| Processes | Cycles, PID reuse, threads, residue, namespace, partial strings | Workload assertions on named objects/fields, structural corruption mutations, differential adjudication; no false active status on residual fixtures |
| Modules | Load/unload, missing headers, overlapping mappings, shared cache, kernel-only capture | Known module mapping assertions and explicit unavailable cases; complete and partial method statuses verified |
| Endpoints | IPv4/v6 order, UDP absence of state, shared owner, namespaces, acquisition race | Controlled sockets and ownership assertions; all required supported families/protocols covered, no guessed TCP state |
| Anomaly rules | Required evidence, benign JIT, smear, duplicate methods, partial views | Labeled positives/negatives, metamorphic evidence removal, reviewed expected rule outputs; zero unsupported categorical malware claims |
| Scheduler/IPC | Backpressure, cancellation, shared budgets, worker panic, invalid frame/sequence, writer stall | Stress and fault injection; queue and RSS limits upheld; no deadlocks/orphans on tested scenarios |
| Case/export | Atomic checkpoint, duplicate batch, disk full, kill during export, major schema mismatch | Crash-at-boundary tests and restore; references resolve; deterministic semantic export across threads/hosts |
| Sandbox/extensions | File/network/child access denial, handle inheritance, output flood, counterfeit provenance | Real per-host deny tests; no strict support entry if controls fail |

Keep oracles independent: generated page trees have a simple declarative VA→PA model; don't call the walker to compute its expected answer. A fixture assertion captures one known controlled process/socket/module, not the uncontrolled host's entire task list. Differential testing compares normalized observations and flags unexplained differences; either implementation may be wrong. Expected differences such as unsupported methods are reviewed records with reasons, not blanket ignore lists.

Fuzzing: initial targets are raw-map/LiME/crash parsers, JSON/ISF import, object traversal, translation profile/PTE decoder and IPC. PR smoke jobs are short; scheduled jobs run at least 8 CPU-hours across the selected targets, keeping minimized regressions in the public corpus only when non-sensitive. Time spent fuzzing is evidence of effort, not a proof of absence of defects. Reproduced crashes and safety violations block release until fixed or the affected capability is removed from the release scope through reviewed policy.

Property testing: choose a Rust property framework during M0; seed and serialize failing cases; at least 1,000 generated cases per relevant property in PR tier and 100,000 in scheduled tier, adjustable after measured runtime review. Test counters matter less than independent domains and shrinking quality. Run Rust interpreter/sanitizer tooling where supported, especially for dependencies/unsafe boundaries; portability constraints are explicit skips requiring alternate coverage, never silently green gates.

Formal methods are scoped: use Kani or a comparable bounded checker, after tool feasibility review, for interval arithmetic, bitfield extraction and reduced page-entry decoding. Prove checked half-open interval operations cannot wrap and accepted leaf offsets preserve bounds under the stated bit-width model. Do not claim these proofs establish correctness of discovery or OS reconstruction. Add a small model checker for the batch/checkpoint state machine only if crash testing reveals gaps or concurrency complexity grows; TLA+/Lean is not a prerequisite merely for appearance.

Coverage is supporting evidence: require branch coverage of safety-critical handwritten interval/PTE validation logic with each uncovered branch reviewed; no universal percentage replaces semantic assertions. Snapshot tests are appropriate for schemas/plans/canonical output, not as the sole proof of forensic accuracy. Test-only fixture dependencies do not become runtime dependencies.

## 6. Integration quality gates

Every PR: formatting, build/type checking, lint, unit/property tests, schema/contract validation, architecture dependencies, public synthetic integration, determinism smoke, relevant security regressions, dependency/advisory/license checks, secret scan, and required owner review. Modified feature acceptance checks must run; skipped mandatory tests fail. Known test flakes are failures to diagnose, not agent-authorized exemptions.

Security-sensitive parser/walker/sandbox changes additionally require fuzz smoke and relevant adversarial tests; OS adapter changes require trusted qualification for affected exact tuples before merge or before activating that tuple. Performance-sensitive changes require benchmark comparison on a stable runner. Documentation-only changes run link/catalog/diagram source checks; building an absent engine is not a documentation requirement.

Release gates: all required public and trusted feature tests, full host/target matrix, long fuzz and regression jobs, crash/recovery, sandbox denial, deterministic exports across host/thread count, benchmark budgets, advisory/license/SBOM review, operations rehearsal, schema compatibility/migration tests and human release signoff. No unresolved critical/high vulnerability without a documented affected-capability removal and requalification; an “accepted” parser memory-safety flaw is not sufficient.

The spec catalog's traceability checker fails if a mandatory feature has no acceptance IDs, a support entry lacks fixtures, a required test was skipped, an implemented requirement has no evidence, or a task claims evidence for a different head. Requirements that cannot be fully automated require named human review with reason and evidence; they are not represented as test passes.

## 7. CI/CD and release engineering

Reference CI is GitHub Actions if that host is selected; the same gate definitions work with another runner. Pin actions and external containers by immutable digest/commit. PR CI runs on disposable least-privilege runners without secrets/private fixtures; fork code never runs through a privileged event with repository credentials. Trusted fixture jobs run only after approved code review in dedicated offline workers with ephemeral access and no unrelated network, then destroy case-derived outputs under policy.

Build a native matrix for Windows/Linux x86-64 and macOS x86-64/ARM64 hosts when supported runners exist; running the host ARM64 binary against an x86-64 image is a portability test, not ARM64 target qualification. Pin minimum OS versions at M0 based on runner availability, sandbox support and dependencies. Cross compilation supplements but does not replace native execution tests. No support claim for a runner that was unavailable or skipped.

Release artifacts: versioned executable/library archives, checksums, detached release signatures, SPDX SBOM, build provenance, schema docs, support manifests, known limitations and fixture qualification summary. Tooling versions and lockfile remain reproducible offline through an audited dependency mirror/vendor bundle. Reproducible unsigned payloads are compared from two clean builds; timestamps, paths and nondeterministic archive metadata are controlled. Platform signing/notarization may add nondeterministic envelopes; verify/sign those separately without claiming byte-identical signed packages.

Release flow: approved tag → clean hermetic build → independent qualification → compare payloads → attest/sign with separate release identity → human publish decision → immutable release. No agent has direct signing keys or publication permission by default. Promote the already verified payload; do not rebuild after approval without repeating evidence.

Schema SemVer is separate from CLI/core version. Major output changes require a new schema, migration/reader policy and fixtures. Bundles/rules/adapters have their own content identities. Retain at least the previous supported schema reader during a documented transition; precise duration is a product decision in M0. Migrating a case is explicit with backup, validation and rollback instructions. Runtime never self-updates.

Rollback: withdraw/revoke the affected release/support entry, preserve existing case history, publish affected-version guidance, and install the prior compatible archive. Never silently replace an image, symbol pack, rule result or historical finding. A security incident response identifies potentially affected analyses and gives reproducible rerun instructions.

## 8. Operational and engineering metrics

Track meaningful outcomes: acceptance pass rate by support tuple, unsupported-feature rate, unexplained differential discrepancies, regression escape count, time to reproduce/fix, benchmark resource changes, fixture availability, bounded-repair success rate, independent-verifier rejection rate and human review burden. Avoid LOC, number of agents, tokens consumed or PR count as product quality goals.

For each release retain verifier manifests and source/input identities for the support lifetime; sensitive intermediate evidence follows the operator's policy and is never uploaded automatically. A proposed 90-day CI log retention and indefinite small signed release manifests are defaults for review, not authority to retain private data. Cost limits bound agents and CI jobs; a budget exhaustion returns blocked/incomplete, not a fabricated success.
