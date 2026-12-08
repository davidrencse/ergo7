# Dependency-aware roadmap, risks and readiness

Revision 0.1 design baseline. This is the target implementation sequence; current progress is tracked in [the implementation scope](../implementation/m1.md). Feature contracts are in [contracts](contracts.md), boundaries in [architecture](architecture.md), and proposed verification command semantics in [factory](factory.md). No calendar delivery date is asserted: capture/symbol access and domain-expert availability dominate uncertainty.

## 1. Milestones

```mermaid
flowchart LR
  M0[M0 Baseline and feasibility] --> M1[M1 One Linux process end to end]
  M1 --> M2[M2 Reader and translation hardening]
  M2 --> M3[M3 Linux feature coverage]
  M2 --> M4[M4 Windows qualification]
  M2 --> M5A[M5a macOS capture and symbols]
  M3 --> M5[M5 Three-OS feature baseline]
  M5A --> M5
  M4 --> M6[M6 Production hardening and v1]
  M5 --> M6
  M6 --> M7[M7 Demand-driven extensions]
```

The diagram permits independent OS work only after shared contracts stabilize. It does not require parallel coding agents. Prefer one small integration stream when shared interfaces or reviewers are constrained.

### M0 — Establish the baseline and test assets

**Objective:** Turn design assumptions into reviewed, executable implementation prerequisites without building the whole engine.

**Components/features:** Specifications, ADRs, support manifests, fixture store and harness plan; F13 preparation.

**Tasks:** Resolve D01–D07 below; select exact host/target tuples; obtain one Linux capture with known RAM map/root and matching debug data; secure Windows/macOS captures and symbol rights; pin architectural/format documentation revisions; define ISF importer subset; approve mandatory record schema and test assertions. Design the sandbox denial probe and execute it only when implementation is authorized. Assign owners and record fixture access classification. Extract per-feature docs only if it improves discovery.

**Dependencies:** This design; human technical/security owners; lawful fixture and symbol access. **Risks:** No usable macOS fixture; insufficient Windows network types; unsupported host sandbox path; license constraints.

**Deliverables:** Accepted/revised ADRs, exact tuple candidates with source digests, controlled-workload ground-truth assertions, test vectors, isolation feasibility plan, dependency/license shortlist and a bounded M1 task packet.

**Acceptance:** Every mandatory initial feature has an owner/spec/test method; initial Linux inputs are readable and matching; macOS and Windows feasibility blockers are explicitly owned with a decision path; no universal support claim; no ambiguous schema behavior blocking M1. Modern Apple Silicon requirement is resolved or v1 compatibility remains unapproved.

**Verification methods:** Human review of source/license provenance and known fixture contents; documentation links/catalog check; after authorization, minimal independent sandbox probes on target hosts. M0 does not claim runtime test passes before probes exist.

**Definition of done:** Baseline architecture/contracts/roadmap/verification policy established and reviewed; M1 admission inputs complete; unresolved later-target risks tracked without being silently accepted. If mandatory modern macOS support has no credible path, revise product scope with the owner before major implementation spending.

### M1 — Smallest verifiable end-to-end engine

**Objective:** For one controlled Linux x86-64 raw image, output one known process with evidence from file bytes through translation to exported fields.

**Components/features:** Narrow F01/F02/F03/F04/F05/F06/F10/F11/F13 slices; model, positioned reader, explicit raw map, four-level walker, minimal imported symbol subset, Linux list traversal, minimal case writer and CLI.

**Tasks:** Establish pinned Cargo workspace; implement checked addresses/intervals; read-only source identity; explicit root/profile input; typed process PID/name decode; bounded list traversal; JSONL + manifest export; single-worker cancellation; synthetic translation oracle; CLI test against controlled fixture. Use an approved local isolated execution environment; full portable sandbox qualification arrives in M6. Mark developer-only environments accordingly.

**Dependencies:** M0 inputs and approved task packet. **Risks:** Bootstrap circularity, incorrect symbols, assumptions about raw physical offsets.

**Deliverables:** One command yielding traceable process records; minimized synthetic vectors; fixture assertions; actual verification logs; documented unsupported capabilities.

**Acceptance:** Known process PID/name matches independent workload assertion; every field resolves to source spans and PTE/layout dependencies; absent pages remain unknown; original source hash unchanged; wrong layout/root fails; corrupt list stops under budget; no claimed module/network/macOS support.

**Verification methods:** Build/format/lint/unit tests; `xtask verify --tier pr`; `xtask qualify` for the single selected tuple; export verification; manual independent walk of one source-backed field. Commands are implemented during this milestone, not presumed present now.

**Definition of done:** Independent verifier reproduces the complete single-tuple vertical slice at the exact integration commit; no claim of production readiness.

### M2 — Harden evidence and translation foundations

**Objective:** Make reader, map, type and translation behavior robust under malicious/corrupt input before multiplying OS extractors.

**Components/features:** Complete baseline F01–F04, F10/F11 infrastructure; LiME support; optional qualified ELF physical-core convention only if justified.

**Tasks:** Partial-read semantics; map property tests; PTE reserved-bit/large-page/effective-permission rules; immutable/cache key discipline; type graph/bitfield validation; fuzz targets; bounded thread pool and IPC; transactional batch/checkpoints; deterministic external-sort export; repeated-source and wrong-root tests. Implement source protection policy and strict versus relaxed status.

**Dependencies:** M1 proof and independent translation vectors. **Risks:** Hidden zero-fill; type recursion/expansion bombs; cache contamination; resource limits relying only on cooperative checks.

**Deliverables:** Reader/walker conformance suite; minimized fuzz corpus; case crash-recovery tests; exact error/exit behavior; measured resource accounting.

**Acceptance:** All supported leaf sizes and boundary modes have positive/negative vectors; cold/cache equivalence passes; no panic or unbounded allocation for seeded failures; committed-prefix recovery passes; wrong-fingerprint reuse rejects; unavailable spans never become successful exact reads.

**Verification methods:** `xtask contracts`, `architecture`, `determinism`, `crash-recovery`, fuzz smoke and longer scheduled runs; bounded arithmetic/bitfield proof if chosen tool is feasible. Test source-mutation and cache corruption explicitly.

**Definition of done:** Independent review approves foundations and no unresolved safety-critical defect remains in supported parsing/translation paths. Other OS work may now reuse these boundaries.

### M3 — Complete the first OS feature set

**Objective:** Qualify all mandatory features for a small set of exact Linux x86-64 captures.

**Components/features:** Full Linux F05–F09 plus F13, using F01–F04/F10/F11.

**Tasks:** Bounded discovery; process/thread/namespace model; kernel modules and per-process ELF mappings; TCP/UDP IPv4/IPv6 endpoints and FD ownership; initial structural rules; capability manifest; controlled benign/JIT/listener/load-unload workloads; acquisition-smear and residual-object cases; independent tool comparison.

**Dependencies:** M2 and matching debug packages/layout metadata. **Risks:** Different VMA implementations/configurations, missing protocol globals, namespaces and misleading residual scans.

**Deliverables:** Linux support entries, exact acceptance assertions, rule descriptions, unresolved-difference records, performance baseline and user limitations.

**Acceptance:** Every required Linux process/module/endpoint fixture assertion passes; unavailable ownership is explicit; no malicious label from JIT/missing comparison alone; supported methods/rules have complete evaluation statuses; all differential differences adjudicated.

**Verification methods:** Trusted `xtask qualify`; rule positive/negative and metamorphic suite; canonical exports across thread counts; reference benchmark with raw repetitions.

**Definition of done:** Linux technical preview with exact support manifest and evidence. No implication of Windows or macOS parity.

### M4 — Windows qualification

**Objective:** Establish the same artifact contracts for pinned Windows x86-64 builds and selected dump variants.

**Components/features:** Windows F02/F04/F05–F09/F13; existing shared runtime.

**Tasks:** Parse selected complete/kernel crash formats; validate PDB identity and required field capabilities; bootstrap kernel roots/base; processes and kernel/user modules; qualified TCP/IP structures; active/residual distinction; KPTI root handling; kernel-only missing-page tests; controlled socket/process/module fixtures.

**Dependencies:** M2, exact Windows symbols/captures, and an OS reviewer. Can proceed alongside M3 only with stable shared contracts and independent ownership. **Risks:** Public-symbol gaps, layout drift, omitted user pages, software PTEs outside baseline support.

**Deliverables:** Exact Windows support entries; format revision tests; network layout feasibility evidence; positive/negative reconstruction corpus and limitations.

**Acceptance:** All required Windows feature assertions pass on each advertised tuple; kernel-only dumps mark unavailable user artifacts; mismatched PDB refuses; pool candidates are not blindly labeled live; unsupported dump revisions and nonresident pages remain explicit.

**Verification methods:** Trusted `xtask qualify`, format fuzzing, KPTI/root cache-isolation tests, fixture state comparisons and export verification.

**Definition of done:** Windows/Linux preview; no support entry activated without all its mandatory feature gates. If network layout is unavailable, that tuple cannot count as the full-feature Windows release target.

### M5a — macOS feasibility gate

**Objective:** Prevent expensive implementation against unavailable evidence or symbols.

**Tasks:** Demonstrate an authorized readable full memory capture, exact architecture and RAM-map convention, matching kernel debug/type data, usable address translation parameters and required process/module/socket structures. Confirm kernel-collection interpretation and pointer policy. For Apple Silicon, additionally establish ARM64 walker configuration and pointer/tag semantics with independent vectors.

**Dependencies:** M0 scope decision; M2 foundation; appropriate hardware/VM and OS expertise. **Deliverable:** A reproducible feasibility record bound to actual input identities.

**Acceptance/verification:** Independently decode at least one known process and one socket field from source bytes, validate one translation walk, and identify which mandatory artifacts have sufficient layouts. A banner and a converter success are insufficient.

**Definition of done:** Credible supported macOS tuple and tests, or an explicit blocked-product decision requiring scope review. Failure never authorizes dropping macOS while calling v1 complete.

### M5 — Three-OS feature baseline

**Objective:** Implement macOS mandatory artifact semantics and make three-OS behavior consistent.

**Components/features:** macOS F05–F09/F13; shared cross-OS semantic schema and limits.

**Tasks:** Implement exact process/task traversal, module/kernel-collection and user image methods, endpoint/owner methods, slide and pointer handling; add lifecycle/corruption/benign tests; validate shared fields/time semantics; compare captured-state assertions, not OS-specific raw record counts.

**Dependencies:** M3 and M5a; Windows M4 must also finish before the product is a three-OS candidate. **Risks:** Capture gaps, missing user pages, kernel/debug changes, accidental extrapolation to Apple Silicon.

**Deliverables:** macOS support entries and fixture evidence; three-family conformance report; explicit historical versus contemporary target scope.

**Acceptance:** All mandatory macOS artifact/rule tests pass for selected tuples; no fabricated independently loaded kext records from inseparable collection data; unsupported ARM64 configurations refuse; all three families export the same schema and uncertainty semantics.

**Verification methods:** Trusted `xtask qualify` for macOS and cross-OS contract suite; source-backed manual sample review; corruption/partiality tests.

**Definition of done:** Three-OS baseline candidate ready for production qualification, with modern-macOS scope resolved and truthful support statements.

### M6 — Production hardening and v1

**Objective:** Qualify the promised runtime behavior, security, resource limits and release process across supported hosts.

**Components/features:** Hardened F10/F11/F13 and all mandatory features; third-party F12 is not required.

**Tasks:** Native host matrix; sandbox denial and private-handle tests; resource/backpressure/cancellation stress; mutation/identity protection; fuzz campaigns; case backup/restore and migration rehearsal; deterministic cross-host output; 16/64/256 GiB performance qualification and 1 TiB sparse stress; dependency/SBOM/provenance and release-signing pipeline; operator SOP exercises; external security/domain review proportional to release exposure.

**Dependencies:** M3/M4/M5 acceptance and no unresolved release-critical decisions. **Risks:** Platform sandbox limits, CI fixture leakage, signing/build reproducibility, noisy performance targets.

**Deliverables:** Signed versioned packages, exact support/limitations, SBOM/provenance, independent qualification report, operations runbooks and incident response plan.

**Acceptance:** Every production checklist item below passes; all required tuples and hosts tested without skips; supported workload budgets met or revised with reviewed measured evidence; strict offline/read-only controls demonstrated; reproducible unsigned payload; successful case restore/verification.

**Verification methods:** Full `xtask release-check` plus release policy suite; independent clean build; human OS/security/release review. Cannot waive a failed mandatory feature by changing test names or counting an unsupported tuple as passed.

**Definition of done:** Human release authority promotes the exact verified artifact; product claims match qualified evidence and no runtime implementation debt blocks a mandatory invariant.

### M7 — Demand-driven expansion

**Objective:** Add only justified capabilities after core correctness is stable.

**Candidates:** ARM64 targets if not already mandatory, x86-64 five-level, pagefile/swap or compression store, more crash/VM formats, native symbol conversion, restricted F12 extensions, read-only Python API, multi-image comparisons and optional signature scanning.

**Dependencies:** Each capability gets a feature revision, ADR, threat model, fixtures and budgets; parser/isolation changes repeat M2/M6 gates. **Risks:** Compatibility multiplication and hidden input assumptions.

**Acceptance/verification/done:** Same contract and release gates as core; new support entries only after exact tests. A roadmap listing is not an implementation commitment or a promise of arbitrary encrypted-memory recovery.

## 2. Risk register

Likelihood/impact: L low, M medium, H high, assessed before mitigations. Residual risk acknowledges limits after planned controls, not an accepted exemption from mandatory behavior.

| ID | Risk | Likelihood / impact | Mitigation / owner | Residual risk |
|---|---|---|---|---|
| R01 | OS structures drift across builds/configurations | H/H | Exact capability manifests and fixture qualification; OS owners | New builds remain unsupported until evaluated |
| R02 | Matching symbols unavailable/incomplete | H/H | Offline preparation, required-field checks, pinned source packages; symbols owner | Some captures cannot be analyzed structurally |
| R03 | Modern macOS capture or debug path infeasible | H/H | M0 scope and M5a feasibility gate before large investment; architect/macOS owner | May block contemporary macOS product requirement |
| R04 | Acquisition smear appears malicious | H/H | Coverage/lifecycle evidence, benign fixtures, alternative explanations; forensic reviewer | Capture-time truth may remain unknowable |
| R05 | Malformed dump/symbol exploits host or exhausts resources | M/H | Safe checked parsers, process isolation, fuzzing, global OS limits; security owner | Sandbox/kernel/dependency flaws remain possible |
| R06 | Silent translation error contaminates all artifacts | M/H | Independent generated/manual vectors, strict feature profiles, root-isolated caches; core owner | Unsupported hardware features must reject |
| R07 | Windows endpoint layouts absent or changed | H/H | Required type-capability feasibility at M0/M4; Windows owner | Some builds cannot provide full network coverage |
| R08 | Symbol/rule/framework redistribution incompatible | M/H | Dependency/source/terms review, no assumed copied code, operator bundles; release owner | Legal review may restrict packaging; no legal assurance claimed |
| R09 | Fixture privacy or secrets leak through CI/agents | M/H | Synthetic public corpus, classified external store, secretless PR jobs, no live cases in prompts; security owner | Trusted-lab operations still need oversight |
| R10 | Image mutates despite read-only handle | M/H | Protected snapshot/copy and identity checks; operator/core owner | Privileged host compromise is outside assurance |
| R11 | Large random I/O/provenance/output overwhelms resources | H/M | Batched reads, cache budget, external sort, caps, hardware benchmarks; performance owner | Slow devices and pathological captures take longer/produce partial output |
| R12 | Host-specific sandbox is unavailable or weak | M/H | M0 deny probes, strict refusal or documented VM path; security owner | Reduced host matrix or VM operational burden |
| R13 | Agent changes tests/specs to get green | M/H | Protected acceptance paths, separate review, clean verifier and head-bound evidence; factory owner | Human review can still miss semantic errors |
| R14 | Agent false API, fabricated evidence, scope drift | H/M | Compile pinned APIs, task allowlists, verifier-generated logs, bounded retries; factory owner | Subtle domain errors need expert review |
| R15 | Concurrent changes invalidate shared contracts | M/M | Contract-first task DAG, one path owner, merged-head verification; integration owner | Integration throughput may decrease |
| R16 | False-positive/negative anomaly claims | H/H | Narrow structural language, labeled per-corpus metrics, no categorical malware score; detection owner | Novel/benign patterns and anti-forensics remain ambiguous |
| R17 | Case corruption or incompatible migration | M/H | Atomic batches, fault injection, backups and explicit versioned migration; output owner | Storage hardware/fsync guarantees can fail |
| R18 | Dependencies/toolchain compromised or obsolete | M/H | Pins, mirrors, advisory review, SBOM, provenance, separate signing; release owner | Upstream compromise may evade available checks |
| R19 | Underestimated maintenance/team capacity | H/H | One tuple first; narrow support promises; recurring fixture/release ownership; project owner | Three OS families require sustained specialist investment |
| R20 | Differential tools agree on the same wrong assumption | M/H | Independent workload truth, manual samples, explicit evidence oracle; test owner | Controlled fixtures cannot span all real systems |

Highest-impact dependency chain: usable capture → exact symbols/config → correct translation → valid structure → correct interpretation → qualified output. More anomaly rules cannot compensate for failure earlier in this chain.

## 3. Open decisions and default resolutions

| ID | Unresolved question | Proposed default / decision deadline |
|---|---|---|
| D01 | Does “mac” require contemporary Apple Silicon? | Do not assume it does not. Architect/project owner resolves at M0; if yes, ARM64 and modern capture become v1 blockers |
| D02 | Exact OS builds, format revisions and host minimums? | Select one reproducible fixture per family first; expand only with test evidence, at M0 |
| D03 | License and redistribution rights? | Propose Apache-2.0 OR MIT engine; keep restricted symbols external pending review, at M0 before reuse |
| D04 | Evidence-protection and worker sandbox on each host? | Protected local copy/snapshot plus qualified restricted worker; VM path if necessary, prove before strict production support |
| D05 | Corpus access, annotation owner and retention? | Public synthetic + private controlled VM captures, no public real-case dumps; assign at M0 |
| D06 | Team capacity and useful first market? | 3–5 experienced engineers assumed, Linux first for controlled fixtures; revise scope if insufficient before broad adapter work |
| D07 | Initial ISF subset, schema and converter versions? | Import narrow validated layout subset; choose exact versions against fixtures in M0/M1 |
| D08 | Need legacy 32-bit or big-endian targets? | Excluded until explicit requirement, separate ADR/tests |
| D09 | Required integrations or remote batch processing? | Local CLI/library only; add external scheduling without changing core if demanded |
| D10 | Performance SLOs and archival support duration? | Use architecture's proposed hardware budgets; measure at M3 and fix thresholds before M6; decide schema/security support duration before release |

These questions do not prevent producing the design. They prevent claiming a specific release scope or schedule without evidence. None authorizes automatically weakening Windows/Linux/macOS feature requirements.

## 4. Production-readiness checklist

- [ ] All mandatory F01–F11 and F13 contracts implemented for the advertised support tuples; F12 explicitly optional.
- [ ] At least one full-feature Windows, Linux and macOS tuple qualified; macOS architecture/era matches the resolved product scope.
- [ ] Exact host/target distinction in CLI help, support manifests and release notes; no untested “all versions” language.
- [ ] Independent translation vectors, missing-page semantics, wrong-symbol and false-discovery tests pass.
- [ ] Processes, modules and TCP/UDP IPv4/IPv6 endpoints have source-backed controlled assertions per tuple.
- [ ] Lifecycle, residual candidates, coverage and unknown/conflicting fields survive export accurately.
- [ ] Rules have explicit prerequisites, benign negatives and evidence-linked findings; no unsupported malware certainty.
- [ ] Read-only evidence, protected-source policy, network/child/write denial and private case permissions demonstrated per supported strict host path.
- [ ] Parser/type/IPC fuzz and regression suites complete; no unresolved supported-path safety defect.
- [ ] Global resource/output/deadline limits, backpressure, cancellation and worker failure behavior verified.
- [ ] Atomic commits/checkpoints, exact-match resume, interrupted export, disk-full handling and backup restore pass.
- [ ] Canonical exports identical across supported host/thread configurations for the same semantic inputs.
- [ ] Named hardware benchmarks and raw samples published; workload budgets verified and limitations documented.
- [ ] Schemas, compatibility policy and migration backup/rollback tested; previous case history preserved.
- [ ] Dependency/license/advisory review, SBOM, reproducible payload and authenticated release provenance complete.
- [ ] Public CI cannot access private fixtures/signing secrets; trusted qualification is independently recorded.
- [ ] Operations intake/bundle/isolation/recovery/deletion and incident runbooks exercised by someone other than their author.
- [ ] Human architecture/security/forensic/release reviews complete; release promotes exact verified artifact.

## 5. Definition of done and current design status

**A task is done** when its exact scope is implemented in permitted paths; acceptance assertions and affected regression/security/resource gates pass on the exact integration head; independent verifier evidence exists; required review is complete; limitations/docs/catalog are updated; and no undeclared behavior or dependency remains. A chat statement, plausible output or old-head green CI is insufficient.

**A milestone is done** when every dependency and acceptance condition is satisfied, its deliverables are reviewable and independently reproducible, known gaps are explicitly classified, and remaining gaps do not violate that milestone's promised scope.

**The product is done for a release** when the readiness checklist and release policy pass for all advertised tuples, the signed/attested payload is the tested one, operations/rollback are usable, and mandatory OS/feature scope is fulfilled. Unsupported modern targets remain explicit; a future roadmap entry cannot satisfy a current release requirement.

**This architecture deliverable** establishes requirements, feature contracts, component boundaries, data/interface schemas, security/performance/reliability policies, research citations, proposed repository/factory structure, verification gates, milestones, risks and unresolved decisions. It supports M0 review and narrow M1 implementation. At design delivery no implementation had begun; subsequent progress is recorded separately. The baseline does not establish hardware/capture feasibility, runtime benchmarks, sandbox effectiveness or production support.
