# Feature specifications, interfaces and data contracts

Revision 0.1. These are authoritative proposed contracts, not implemented APIs. Shared invariants apply to every feature. Components and non-functional requirements are in [architecture](architecture.md); test gates and command semantics are in [factory](factory.md).

## 1. Feature hierarchy and dependencies

Core runtime: F01 evidence intake → F02 physical parsing → F03 translation; F04 symbols and F05 discovery bind interpretation; F06 processes, F07 modules and F08 endpoints reconstruct artifacts; F09 anomalies compares observations; F10 case/export and F11 execution apply throughout. F13 compatibility qualification gates all advertised support. F12 third-party extensions is optional and follows the hardened core.

```mermaid
flowchart LR
  F01[F01 Evidence] --> F02[F02 Formats]
  F02 --> F03[F03 Translation]
  F02 --> F05[F05 Discovery]
  F04[F04 Symbols] --> F05
  F03 --> F05
  F05 --> F06[F06 Processes]
  F05 --> F07[F07 Modules]
  F06 --> F07
  F05 --> F08[F08 Endpoints]
  F06 --> F08
  F06 --> F09[F09 Anomalies]
  F07 --> F09
  F08 --> F09
  F10[F10 Case and export] --> F11[F11 Execution]
  F11 --> F01
  F11 --> F09
  F13[F13 Qualification] -. gates .-> F05
  F13 -. gates .-> F09
  F11 --> F12[F12 Optional extensions]
```

Edges mean prerequisite capability, not crate imports. Kernel module enumeration can run without process enumeration; the F06→F07 edge applies to user modules only. Protocol-table endpoints may be found without process ownership; F06→F08 applies to owner resolution. F11 execution is cross-cutting and does not require F09 to start.

Priority: P0 = first verifiable core; P1 = mandatory three-OS product; P2 = optional after production foundation. Feature applicability is checked per tuple and requested method; the engine must not fabricate a universally executable plan.

### Shared invariants

- **INV-01:** Source evidence handles are read-only; target bytes never become host pointers or executable code.
- **INV-02:** Physical addresses, virtual addresses and file offsets have distinct types and namespaces; all interval arithmetic is checked.
- **INV-03:** A read returns an exact partition into available spans and unavailable spans, or a typed operational error. Missing bytes never become zero bytes.
- **INV-04:** Known forensic field values have evidence references; derived values also name a versioned derivation and dependencies. Uncertainty propagates through dependent computations.
- **INV-05:** Symbol identity, translation configuration and adapter revision are frozen per run; overrides are explicit inputs, not hidden fixes.
- **INV-06:** Every traversal, decode, scan, frame and output is bounded by validated limits and observes cancellation.
- **INV-07:** Enumeration completeness and field validity are separate. An empty result with incomplete coverage cannot assert absence.
- **INV-08:** Completed runs have deterministic canonical semantic output for identical immutable inputs and semantic configuration. Operational interruption can change which task partitions commit; each equivalent completed partition must still reproduce identically.
- **INV-09:** No feature contacts the network, opens target-supplied paths, or downloads symbols during analysis.
- **INV-10:** Failed tasks, conflicting observations and unsupported methods remain visible in final output; no rule declares maliciousness solely from uncertainty.
- **INV-11:** Case commits and checkpoints are atomic; reuse requires exact fingerprint equality.
- **INV-12:** Verification policy and acceptance data cannot be weakened by an implementation task to manufacture a pass.

## 2. Feature specifications

Each feature's testing requirements are mandatory when implemented. A feature is done only after its stated acceptance criteria and applicable global gates pass on qualified tuples. No generic numerical accuracy target replaces per-fixture expected observations.

### F01 — Evidence intake and identity (P0)

**Purpose/requirements:** Safely admit one or more local image files and capture metadata; verify stable immutable source identity before interpretation. Assign SHA-256 identities and retain original path only in protected operational metadata.

**Inputs/outputs:** Caller-selected paths, expected digest if supplied, source-role and mapping declarations → `EvidenceSet`, identity/protection assessment and intake diagnostics. Sidecars are explicit selected inputs, not automatically opened names embedded in a dump.

**Preconditions:** Supported host, permissions, budget, protected snapshot/copy for strict mode. **Postconditions:** Stable read-only handles; lengths/digests and protection recorded; mismatching expected digest aborts before analysis. **Invariants:** INV-01/02/05/09.

**Edges:** Empty files, multiple sources, >4 GiB offsets, sparse files, short reads, replacement/truncation, symlinks/reparse points, path encodings, duplicate sources, files changed after hashing. Resolve paths once, inspect resulting file identity and reject special devices/pipes for baseline offline mode.

**Acceptance:** Attempts to write via any inherited evidence handle fail; expected-digest mismatch rejects; strict source mutation tests fail closed; an ordinary zero-filled range remains distinguishable from an omitted capture range; original digest unchanged after a successful run.

**Tests/dependencies:** Synthetic files and protected-copy integration, truncation/mutation fault injection, per-host handle tests. Depends on F11 policy and F10 run manifest; does not depend on OS knowledge.

### F02 — Image parsing and physical map (P0 raw; P1 LiME/crash subset)

**Purpose/requirements:** Identify only supported format revisions and map valid physical extents without trusting header arithmetic. Baseline raw format requires a physical-map declaration; convenience padded mode is an explicit recorded choice. Implement LiME ranges and selected Windows crash formats incrementally. ELF physical-core support is optional after its capture convention is specified.

**Inputs/outputs:** `EvidenceSet`, format hint and explicit raw map → validated immutable `LayerManifest`, `PhysicalReader`, unavailable ranges, parser revision and format diagnosis.

**Preconditions:** Identified sources. **Postconditions:** Nonoverlapping half-open physical ranges, each bounded by a valid source slice, with holes retained. **Invariants:** INV-02/03/06.

**Edges:** Truncated headers, malicious range counts, inclusive-end overflow, contradictory hints/magic, segments beyond EOF, overlapping ranges, format endian mismatch, unsupported compression, minidump mistaken for kernel RAM.

**Acceptance:** Generated maps round-trip all available bytes exactly; every malformed range rejects without panic/oversized allocation; LiME boundaries and missing intervals read correctly; unsupported Windows dump revision returns its specific classification. No generic fallback to raw on an unrecognized crash header.

**Tests/dependencies:** Property generators for range maps, header fuzzing, handcrafted boundary fixtures and legally obtained real captures. Depends F01. Each new format requires a source revision and adapter-specific golden vector.

### F03 — Virtual-to-physical translation (P0 four-level x86-64)

**Purpose/requirements:** Walk target page tables with checked architectural rules; return mappings, permissions, leaf sizes and evidence. Implement hardware translation independently of OS nonresident-page resolution.

**Inputs/outputs:** Physical reader, immutable `TranslationProfile`, root and VA range → mapped extents or typed faults, with ordered walk dependencies.

**Preconditions:** Supported CPU feature profile and valid root candidate. **Postconditions:** Each mapped output preserves page offset and references every page-table decision; range splits obey leaf boundaries. **Invariants:** INV-02/03/04/05/06.

**Edges:** Canonical boundary VAs, PCID root bits, large pages, reserved bits, missing table bytes, non-present entries, arithmetic overflow, KPTI contexts, cache collisions across roots, configured physical-width differences.

**Acceptance:** Exact expected PA and effective permissions for all generated/reference vectors; all invalid modes fault; repeated translations under different roots never share incorrect entries; non-present PTE never reads invented data; cached and uncached results are semantically identical.

**Tests/dependencies:** Architectural vector tests, metamorphic page-offset properties, property testing of generated valid trees, fuzzed PTEs; independent reviewer computes selected walks by hand. Depends F02; no symbols or OS structs needed. ARM64/5-level requires new profile qualification, not edits to existing expected answers.

### F04 — Offline symbols and typed layouts (P0 narrow import; P1 production bundles)

**Purpose/requirements:** Import a documented subset of existing ISF data into a validated immutable internal type graph; bind a bundle to exact target identity and required adapter capabilities. Support scalar, enum, struct, union, array, pointer, typedef and bitfield nodes with explicit size/endian rules. Reject unsupported constructs needed by a requested feature.

**Inputs/outputs:** Explicit local bundle paths, trust policy, expected target identity → `SymbolIndex`, capability report and normalized digest. Original bundle digest and converter version retained separately.

**Preconditions:** Bounded bundle size/decompression, permitted signature policy. **Postconditions:** All referenced type IDs resolve; by-value recursion and out-of-bounds fixed fields reject; pointer recursion is permitted; required offsets and global symbols validated. **Invariants:** INV-04/05/06/09.

**Edges:** Wrong GUID/age/build/banner/UUID; identical version text with different build; missing field; overlapping unions; recursive pointers; type alias cycles; bitfield crossing unit boundary; billion-element arrays; malicious compressed symbols. A banner is only one identity signal; record which stronger signals were available.

**Acceptance:** Wrong-identity bundles cannot authorize decoding; missing capabilities disable dependent methods explicitly; import deterministically yields the same normalized type digest; no code evaluation, remote lookups or unchecked allocation; fixture fields match known layouts.

**Tests/dependencies:** Schema/property/fuzz tests, wrong-bundle fixtures, converter conformance, signature/revocation tests. Independent of F03 for import; binding combines F05 observations. Optional native conversion is a separate tool and test target.

### F05 — OS/kernel discovery and capability planning (P0 explicit hints; P1 bounded autodetection)

**Purpose/requirements:** Discover candidate OS identity, kernel base/slide, translation roots and adapter; validate their relationship; admit only methods with satisfied requirements. Return multiple candidates when ambiguity remains.

**Inputs/outputs:** Physical map, symbol indices, optional explicit root/profile, bounded probes → `CandidateSet`, validated `KernelContext`, frozen plan or `ambiguous/unsupported` failure.

**Preconditions:** Readable evidence and supported walker where required. **Postconditions:** Selected context includes corroborating reads and rejected alternatives; every task lists prerequisites and gaps. **Invariants:** INV-04/05/06/10.

**Edges:** Embedded decoy banner/PE image, multiple kernels/VM remnants, incorrect root that maps a few plausible bytes, wrong KASLR slide, missing bootstrap symbol, conflicting dump metadata. Require independently specified validation checks, not a generic “confidence >0.9.”

**Acceptance:** A lone signature cannot qualify a context; planted false candidates reject; multiple valid contexts do not get silently merged; explicit overrides still undergo structural checks; missing symbols yields an actionable capability report without network access.

**Tests/dependencies:** Adversarial false-candidate fixtures, known-root fixtures, ambiguity tests and plan snapshots. Depends F02/03/04. M1 may require explicit identity/root and defer full autodetection.

### F06 — Process reconstruction and reconciliation (P0 Linux list; P1 three OS)

**Purpose/requirements:** Enumerate supported process structures; retain threads, lifecycle state and enumeration method; reconcile secondary views when available. A scan result is a candidate until validated.

**Inputs/outputs:** Kernel context, process layout capabilities and traversal budgets → process observations, parent/thread relations, roots and coverage.

**Preconditions:** Validated OS process bootstrap. **Postconditions:** PIDs are namespaced attributes, not unique identifiers; reused objects and residual records stay distinguishable; uncertain owners/parents remain unresolved. **Invariants:** INV-04/06/07/10.

**Edges:** Broken/cyclic lists, partial process names, exited tasks, duplicate PID, idle/kernel processes, threads with shared address spaces, cross-view mismatch due to smear, absent user address root, Linux namespaces.

**Acceptance:** Ground-truth fixture processes appear with correct known fields; unknown fields have reasons; corruption stops within node/read budget and records truncation; no merging by PID alone; residual objects are not labeled active solely because their fields look plausible.

**Tests/dependencies:** Controlled process/thread creation captures, PID reuse fixtures, list mutation and cross-view tests, differential diagnosis. Depends F05 plus relevant symbols. Counts alone are insufficient validation.

### F07 — Loaded kernel and user module identification (P1)

**Purpose/requirements:** Enumerate qualified kernel modules and per-process image mappings/loader entries; retain mapping kind, namespace and loader-view provenance. File-backed mappings do not automatically imply currently loaded executable modules.

**Inputs/outputs:** Kernel context and optionally process observations/roots → module observations, mappings, process relationships and method coverage.

**Preconditions:** Kernel/module layout capability; user module enumeration additionally requires readable process mappings/loader structures. **Postconditions:** Addresses and extents checked; separate kernel/user/collection membership and inferred image candidates. **Invariants:** INV-02/04/07.

**Edges:** Unlinked loader entry, missing headers, overlapping mappings, unloaded residue, shared libraries at multiple bases, Windows user pages omitted, Linux non-ELF mappings, macOS kernel collections/dyld caches.

**Acceptance:** Expected bases/names and role match controlled fixtures; missing user pages do not yield an empty successful list; corrupted image sizes cannot trigger huge reads; loader/list differences are retained rather than normalized away.

**Tests/dependencies:** Load/unload fixture pairs, stripped/missing headers, large extents, process-root isolation and benign shared-cache cases. Depends F05; user modules depend F06. Executable signatures use vetted parsing primitives under bounded reads.

### F08 — Open network endpoint extraction (P1)

**Purpose/requirements:** Extract available TCP/UDP IPv4/IPv6 endpoint structures and separately establish ownership and lifecycle. Describe captured state, not current reachability or packet history. Include bound/listening endpoints even without a remote address.

**Inputs/outputs:** Kernel context, qualified protocol layouts and optionally process FD/handle relationships → endpoint observations, owner relations, namespace and coverage.

**Preconditions:** Required OS/network type and bootstrap capabilities. **Postconditions:** Port/network byte order decoded correctly; TCP state remains protocol-specific; UDP remote peer may be unset; residual pool candidates are flagged. **Invariants:** INV-04/07/10.

**Edges:** IPv6 scopes/mapped addresses, port zero, shared sockets/multiple owners, kernel sockets, process exit/reuse, namespaces, missing remote peer, ambiguous byte order, unsupported Windows network build.

**Acceptance:** Controlled listeners, connections and UDP binds match exact tuples and ownership evidence where available; unknown state is not “established”; incomplete owner resolution does not discard an otherwise validated socket; closing during capture is not treated as a parser error or proof of hiding.

**Tests/dependencies:** Fixture workload with known sockets, independently recorded capture-time state and deliberate acquisition races; endian unit tests, malformed PCB/FD cycles. Depends F05; ownership uses F06. A feature without matching layouts is unsupported for that tuple.

### F09 — Explainable memory anomaly detection (P1)

**Purpose/requirements:** Evaluate deterministic structural rules only on sufficient data; emit evidence, preconditions, alternative explanations, severity and limitations. Initial rules: validated process cross-view discrepancy; private executable mapping; module/image disagreement; list-link integrity violation. No ML score or probabilistic confidence in v1.

**Inputs/outputs:** Immutable observations, per-method coverage and versioned rule pack → findings and rule evaluation statuses (`evaluated`, `not_evaluated`, `partial`).

**Preconditions:** Each rule declares needed capabilities and acceptable coverage. **Postconditions:** All findings cite specific observations/evidence and rule revision; unsupported input produces `not_evaluated`. **Invariants:** INV-04/07/08/10.

**Edges:** Benign JIT/RWX mappings, acquisition smear, freed objects, missing comparison view, hotpatching, duplicate findings, corrupt image header, incomplete page ranges.

**Acceptance:** All seeded semantic conditions trigger expected findings; benign fixtures have adjudicated expected findings and explanations; missing pages alone cannot create a hidden-process finding; repeated runs and thread counts yield identical semantic findings. Precision/recall is published per labeled corpus with denominator and uncertainty, never generalized to all malware.

**Tests/dependencies:** Positive/negative regression corpus, metamorphic removal of required evidence suppresses the claim and changes evaluation status, rule snapshot review. Depends F06/07/08 as declared by each rule; not every rule depends on all three.

### F10 — Case persistence and portable export (P0)

**Purpose/requirements:** Persist observations, provenance, task state and checkpoints transactionally; export canonical versioned JSONL and a manifest; verify exported artifacts independently.

**Inputs/outputs:** Validated bounded batches → committed case, stable export records, digests and verification report. Query interface is local read-only case access, not arbitrary SQL from untrusted images.

**Preconditions:** Private case directory, supported local filesystem, schema version and disk reserve. **Postconditions:** No checkpoint advances beyond committed records; no complete marker before final validation; source memory bytes omitted by default. **Invariants:** INV-04/08/11.

**Edges:** Disk full, failed fsync, process kill, corrupted DB, duplicate batch, unknown schema, interrupted export, migration failure, replayed record IDs.

**Acceptance:** Kill/fault at every transaction/export boundary leaves a recoverable committed prefix; replay does not duplicate observations; semantic export is identical across scheduling order and host; unsupported major schema refuses; verifier detects modified records or missing dependencies.

**Tests/dependencies:** Transaction fault injection, backup/restore, deterministic exports, migration compatibility tests. Depends only on model contracts and storage; usable by M1.

### F11 — Bounded planning, execution and recovery (P0 basic; P1 hardened)

**Purpose/requirements:** Enforce offline isolation, validated configuration, task admission, budgets, cancellation, safe failure, explicit status and exact-match task reuse. Supervise worker and single writer.

**Inputs/outputs:** Frozen run request, selected local handles and limits → plan, progress, records, terminal status and exit code.

**Preconditions:** Strict sandbox qualified or dedicated VM path; supported protocol. **Postconditions:** No orphan worker, unbounded queue, silent weakened policy, or false `Complete`; persisted status matches task outcomes. **Invariants:** INV-06/07/09/10/11.

**Edges:** Worker crash, malformed frames, writer stall, exhausted memory/disk, deadline during a long list, multiple cancels, stale checkpoint, unsupported sandbox, blocked kernel I/O.

**Acceptance:** Network/write/child-process denial tests pass; nominal cancellation and force termination meet published budget; all limit hits remain visible; resume rejects changed image/layout/config/binary semantics; zero CPU-spin when downstream has no credits.

**Tests/dependencies:** Per-host sandbox tests, concurrency stress, deadlock/credit tests, injected worker termination and fake protocol frames. Depends F10; supplies execution framework to F01 onward.

### F12 — Restricted extensions (P2, optional)

**Purpose/requirements:** Add extractors/rules without native code in the trusted process. Default disabled; not needed for built-in OS support. Initially only separately launched reviewed processes implementing protocol v1.

**Inputs/outputs:** Allowlisted extension manifest, limited read capability and selected immutable observations → validated candidate records and extension-specific coverage.

**Preconditions:** Extension digest allowlisted, strict isolation passing, budgets and granted operations explicit. **Postconditions:** Extension output tagged as external and revalidated; no arbitrary source handle, filesystem/network access or writes to the case. **Invariants:** INV-01/06/09/10/12.

**Edges:** Malicious frames, protocol mismatch, unavailable requested capability, read amplification, output flood, crash, counterfeit built-in provenance.

**Acceptance:** Escape/denial tests pass on every advertised host; supervisor issues evidence tokens for actual read responses and rejects invented tokens; invalid output cannot become a trusted built-in record; crash affects only extension coverage. Claiming causal provenance remains weaker than built-in audited code and is labeled accordingly.

**Tests/dependencies:** Adversarial extension harness and budget tests. Depends F11/F10 and hardened read protocol. If this cannot be safely qualified, omit third-party execution and retain compile-time reviewed adapters.

### F13 — Compatibility manifests and qualification (P0 fixture identity; P1 release gating)

**Purpose/requirements:** Make support claims executable and narrow. Every advertised tuple names required fixture evidence, symbol identities, features, known gaps, host tests and adapter revisions.

**Inputs/outputs:** Candidate support entry plus evidence → validated support manifest or rejection report.

**Preconditions:** Licensed accessible fixtures with independent ground truth; feature acceptance tests exist. **Postconditions:** Missing fixture, unsupported field or failing mandatory gate blocks that support entry; all three OS families required for a v1 product claim. **Invariants:** INV-05/07/12.

**Edges:** Same human-readable version with different kernel, lost symbol package, revoked bundle, obsolete capture tool, host support mistaken for target support, skipped private tests on untrusted PR.

**Acceptance:** CLI reports exact declared coverage; unqualified nearby identities are unsupported; release gate fails if any required tuple is skipped; ground-truth discrepancies are resolved by evidence rather than changing expected output in the same implementation task.

**Tests/dependencies:** Manifest schema lint, test-reference completeness and clean-run release qualification. Applies to every feature; maintained with OS adapter specs.

## 3. Internal interfaces

These are Reid-owned interface sketches. Implementation may adjust syntax without changing behavior; semantic changes require spec review. Public wire formats and CLI contracts are versioned independently of Rust APIs.

```rust
// All IDs/newtypes and results belong to reid-model.
trait PhysicalRead: Send + Sync {
    fn read(&self, range: PhysicalRange, budget: &ReadBudget)
        -> Result<ReadReport, OperationalError>;
}
trait VirtualTranslate: Send + Sync {
    fn translate(&self, space: AddressSpaceId, va: VirtualAddress,
                 budget: &ReadBudget) -> Result<TranslationOutcome, OperationalError>;
}
trait SymbolLookup: Send + Sync {
    fn layout(&self, type_id: TypeId) -> Result<ValidatedLayoutRef, SymbolError>;
    fn capabilities(&self) -> &CapabilitySet;
}
trait OsAdapter: Send + Sync {
    fn requirements(&self, request: &FeatureRequest) -> RequirementSet;
    fn validate(&self, candidate: &KernelCandidate, ctx: &DecodeContext)
        -> Result<KernelContext, ValidationFailure>;
    fn plan(&self, ctx: &KernelContext, request: &FeatureRequest) -> ExtractionPlan;
    fn execute(&self, task: &Task, ctx: &DecodeContext, sink: &mut dyn RecordSink)
        -> TaskOutcome;
}
trait RecordSink {
    fn emit(&mut self, batch: ValidatedBatch) -> Result<CommitAck, SinkError>;
}
```

`ReadBudget` carries session cancellation/deadline and atomic shared counters; a nested read debits the same global budget, not a fresh allowance. `ReadReport` owns bounded bytes and span metadata; callbacks cannot retain unlimited borrowed cache pages. `TranslationOutcome` is either `Mapped` with PA/leaf/effective permissions/walk refs or `Unavailable` with a target-memory reason. Invalid target memory is data, not a host operational exception. Host I/O failure is an `OperationalError`; both paths carry evidence gathered before failure.

`DecodeContext` contains immutable layer registry, symbol index, validated kernel/address-space contexts and budget handles; no mutable global config. `ExtractionPlan` is a DAG of stable task IDs, required capabilities, estimated cost, output record kinds and limits. Tasks receive only required handles. A sink can block for credit but must observe cancellation; reentrant engine calls from the sink are prohibited.

Reader `read_exact` is a convenience that succeeds only when every byte is available; failure includes unavailable subranges. Scanner interfaces accept byte chunks, absolute layer address and explicitly valid spans. A signature cannot bridge an unavailable gap. Scan overlap is `max_pattern_length - 1` only for fixed-length bounded patterns; unbounded patterns are not supported by the baseline scanner.

## 4. Data model and wire schema v1

### Encoding rules

- UTF-8 JSONL, one object per line; duplicate JSON keys rejected. Schema is `reid.record/1`. Output limits include line length, nesting, string lengths, array cardinality and cumulative bytes.
- Addresses and byte offsets are lowercase `0x` hex strings without unnecessary leading zeros; 64-bit counts/lengths are decimal strings to avoid JavaScript precision loss. Bounded enums and small versions are JSON integers/strings as defined.
- IDs/digests are `sha256:` plus 64 lowercase hex characters. Proposed production canonical JSON uses UTF-8 without a BOM; object keys sort by Unicode scalar value; arrays retain their declared order; no insignificant whitespace is emitted. Numbers are bounded integers encoded in shortest decimal form, with zero encoded as `0`; floats, negative zero, duplicate keys and unpaired surrogates reject. Strings escape quotation marks and backslashes, use `\b`, `\f`, `\n`, `\r`, `\t` for those controls and lowercase `\u00xx` for other U+0000–U+001F controls, and emit other scalars directly. Do not escape `/` or normalize Unicode. JSONL records sort by `(kind,id)` and end with exactly one LF each. Binary evidence is represented through schema-defined byte encodings, never silently decoded or normalized. Hash framing is UTF-8 domain/version bytes, a zero byte, an unsigned 64-bit big-endian canonical-payload byte length, then canonical JSON bytes without the JSONL LF. Each record kind must register its exact domain/version before activation. Cross-language golden vectors are required before production schema activation; existing experimental serializers are not claimed to implement this proposed profile.
- Optional forensic fields use `Field<T>`, not bare null. `known` requires `value` and nonempty evidence/derivation refs; `unknown` requires reason; `invalid` includes failed validation; `conflict` includes alternatives and their individual evidence. Reason codes include `not_captured`, `unmapped`, `nonresident`, `unsupported`, `budget`, `decode_error`, `not_applicable`. Known empty strings are permitted; absence is not a known empty string.
- Numeric confidence is omitted until empirically calibrated. Validation observations are structured checks (`check_id`, `passed/failed/unavailable`, evidence refs), not probabilities. Severity is `informational/low/medium/high`, an analyst triage priority, not a proof of compromise.

### Common envelope

Every observation has required `{schema, kind, id, evidence_set_id, analysis_fingerprint, adapter_id, adapter_revision, method_id, source_object, validation, attributes, evidence_refs, derivation_refs, limitations}`. `source_object` is `{layer_id,address,layout_digest}` or an explicitly labeled synthetic derivation with inputs. `attributes` is a kind-specific object defined below. Collection arrays are sorted and deduplicated only when order is semantically irrelevant; page walks preserve their order.

Observation identity hashes evidence set + kind + namespace/address-space + source object + method + available lifecycle discriminator. Two methods produce separate observations linked by an adjudicated `same_entity` relation; they are never forcibly collapsed. When lifecycle discrimination is unavailable, identity names an observation of that location in this capture, not a persistent cross-capture entity.

### Required record kinds

| Kind | Required payload fields and semantics |
|---|---|
| `process` | Field-wrapped `pid`, `pid_namespace`, `parent_pid`, `name`, `command_line`, `creation_time`, `exit_time`, `lifecycle`; explicit `role` process/thread/kernel/unknown; `address_space_refs`; parent/thread relationships emitted separately. `lifecycle` values active/residual/exited/unknown require method evidence |
| `module` | Field-wrapped `name`, `path`, `base`, `size`, `image_identity`, `load_state`; `scope` kernel/user/collection/candidate; `owner_refs`, `mapping_refs`; path is target data only |
| `mapping` | Address space, half-open VA interval, Field-wrapped permissions/backing-kind/file-identity, module/process observation references; missing metadata does not erase a valid interval |
| `endpoint` | Field-wrapped protocol, family, local address/port, remote address/port, protocol state, lifecycle, network namespace and IPv6 scope; `owner_refs` may be empty only with owner-resolution status. Addresses use normalized textual form plus raw bytes digest; ports 0..65535 |
| `relationship` | Typed directed relation (`parent_of`, `thread_of`, `owns`, `maps`, `same_entity_candidate`, `same_entity`), source/target IDs, validation, derivation and evidence refs. Unknown endpoint identity stays unresolved instead of fabricating a node |
| `finding` | Rule ID/revision/digest, severity, deterministic title/code, subject observation refs, condition/check results, evidence/derivation refs, alternative explanations, required-coverage snapshot and limitations |
| `rule_evaluation` | Rule identity, scope, evaluated/not_evaluated/partial, required inputs and missing prerequisites, finding refs; includes rules with no findings |
| `coverage` | Task/method/scope, complete/partial/unsupported/failed/cancelled; requested and examined ranges or explicit `enumeration` scope; missing intervals or traversal stop condition; counts of known candidates, rejected candidates and unreadable records; limits hit. No invented percent of all artifacts |
| `evidence_span` | Evidence-set/source ID, layer/address/length, backing file offset/length where available, available/unavailable status and reason, optional bounded-range byte digest; mapping/walk dependency refs |
| `derivation` | Algorithm ID/revision, canonical parameters, ordered or set-valued input refs declared by algorithm, output refs, limitations; DAG must be acyclic |

Fields carrying time preserve `{raw, encoding, epoch, unit, decoded_utc, resolution, timezone_assumption}` under the Field wrapper; invalid conversion does not replace raw bytes. Capture start/end supplied by the operator is separate from kernel timestamps. Do not invent nanosecond precision for a coarse clock. Process `parent_pid` does not itself establish a parent identity if PID reuse cannot be excluded.

Evidence references for a decoded value include its data span, layout bundle, translation context and page-table decisions, linked through derivations to source offsets. Deduplicate repeated table/layout dependencies by stable ID. An unavailable span has no fabricated byte digest. A source-file digest identifies content but is not evidence that acquisition was atomic or that a supplier was trustworthy.

### Example partial field

```json
{
  "state": "unknown",
  "reason": "not_captured",
  "evidence_refs": ["sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
  "limitations": ["User address-space page absent from kernel-only capture"]
}
```

The digest above is an illustrative token, not a reference to actual evidence. Production exporters reject unresolved references.

### Symbol bundle contract

`bundle.json` declares schema version, target OS/arch/endian/pointer width; exact identity signals; normalized type/symbol digests; original file digests; converter name/version/config; required files with sizes/digests; capability set; terms/source metadata; signature metadata and known limitations. Layouts include explicit scalar encodings, member offsets/sizes, array bounds and pointer normalization policy references. Global addresses are tagged `absolute` or `kernel_relative`; applying a slide twice is an error.

Bundle validation permits recursion through pointers, rejects unbounded by-value graphs, validates bitfield placement/storage size and does not require non-overlap inside unions. Baseline imported ISF subset and supported schema versions must be documented in M0. Extra fields may be ignored only if declared non-semantic by that schema; a required unsupported layout construct blocks the affected capability. Decompressed input defaults: 256 MiB compressed bundle cap, 1 GiB expanded bytes, type depth 128, with stricter memory budget enforced; limits can be explicitly raised and recorded.

### Run manifest

Required fields: schema version; unique operational run ID; semantic analysis fingerprint; evidence-set identity; acquisition metadata supplied/unknown; source protection assessment; source/mapping/symbol/rule/adapter digests; binary/toolchain/build identity; frozen semantic configuration; host/isolation operational envelope; requested/admitted/unsupported tasks; budgets; committed batch/checkpoint IDs; terminal status; coverage/error summary; semantic export digest; creation/completion times; parent run/reused tasks; sensitive-diagnostic policy and schema migration history.

`analysis_fingerprint` hashes all semantically relevant inputs including normalized map, translation profile, binary algorithm version, selected methods/rules and resource limits that can alter output. Host wall clock, execution duration, file paths and random run ID stay in the operational envelope. Two completed runs must yield identical semantic observations. A deadline, cancellation, worker crash or host-dependent failure can change an interrupted run's committed subset; such runs are operationally partial/failed/cancelled, not an exception that permits nondeterministic interpretation of equivalent completed partitions. Work-budget truncation must use stable partition/record ordering rather than thread completion order.

## 5. Persistence and lifecycle contract

Logical tables: `schema_version`, `runs`, `sources`, `bundles`, `tasks`, `batches`, `observations`, `evidence_spans`, `derivations`, `relationships`, `coverage`, `checkpoints`, `exports`. Primary keys are stable record IDs except operational run/batch keys. `observations` contains canonical payload plus indexed kind, source location, process/namespace and task foreign keys. Kind-specific query views expose common fields. No graph database or full-text index is initially required.

All reference rows must resolve before a batch is declared complete, either within the transaction or to committed rows. A streaming batch may stage unresolved references in bounded transient memory but cannot export them as valid. Referencing a previous run requires a declared reuse relation and identical semantic fingerprint, not arbitrary case-to-case joins. Read-only verification checks payload hashes, references, schema, coverage and export manifest.

State flow: operator provides protected source → identify → parse/bind → immutable observations → transactional case → canonical export → operator archive → explicit case deletion. Source retention is independent from result retention. Binary artifacts carved from memory are future opt-in exports with byte caps and generated filenames; never automatically executable.

## 6. CLI and IPC contract

Proposed CLI:

```text
reid doctor --case-root CASE
reid inspect --image IMAGE --format FORMAT --map MAP
reid symbols import --bundle BUNDLE --store STORE
reid plan --image IMAGE --symbols STORE --profile PROFILE --features processes,modules,endpoints,anomalies
reid analyze --image IMAGE --symbols STORE --profile PROFILE --case CASE --features processes,modules,endpoints,anomalies
reid resume --case CASE --run RUN_ID
reid export --case CASE --run RUN_ID --format jsonl --output OUTPUT
reid verify --case CASE --run RUN_ID
```

These are proposed production command contracts, not the current experimental CLI contract. Experimental `analyze`, `inspect` and `verify` commands exist with narrower behavior documented in the README; production planning/resume interfaces and strict execution remain unimplemented. `--profile` selects a validated local profile and can specify raw mapping, root and target identity; it does not bypass validation. `plan` may need bounded reads/hash/discovery and reports this cost. `inspect` never implies full reconstruction. Default production analyze strict isolation, offline mode and private outputs cannot be silently disabled through environment variables. `resume` creates a new linked attempt; it does not modify prior terminal records.

Config precedence: built-in defaults < explicit versioned config < CLI flags. Only a documented allowlist of environment variables is accepted for non-semantic locations; ambient `_NT_SYMBOL_PATH`, proxy variables and global plugin directories do not affect runtime analysis. Unknown keys/enums reject. Canonical effective config is printed by plan and stored. Logs go to stderr; structured result streams go to a file or stdout when explicitly selected; diagnostics must not corrupt JSONL.

Exit codes: `0` all requested tasks completed; `2` partial useful results or requested unsupported tasks; `3` invalid configuration/input/unsupported entire plan before useful output; `4` integrity/isolation failure; `5` internal/I/O/storage failure; `6` resource budget/deadline hit; `130` operator cancellation. When several causes occur, integrity/isolation > storage/internal > resource > cancellation > partial; persist all causes. `Complete` cannot accompany nonzero status; immutable-source failure never accompanies trusted complete results.

IPC v1: fixed magic/version + little-endian u32 byte length + JSON message payload; max 4 MiB frame and 32 MiB queued bytes. Handshake negotiates compatible major version and limits before any evidence access. Message kinds: `hello`, `plan`, `execute`, `record_batch`, `commit_ack`, `credit`, `progress`, `cancel`, `task_done`, `error`, `run_done`. Each has run/session/task identity and monotonic per-stream sequence number; length, enum and record-reference checks precede admission. Handles transfer out of band using OS mechanisms. No target strings enter executable arguments or shell interpolation. Progress messages are bounded and droppable; records/status are acknowledged or explicitly failed.

## 7. Error and validation contract

Error classes: `Configuration`, `UnsupportedFormat`, `MalformedInput`, `IdentityMismatch`, `AmbiguousContext`, `UnavailableMemory`, `UnsupportedCapability`, `InvalidLayout`, `BudgetExceeded`, `Cancelled`, `TransientIo`, `StorageFailure`, `IsolationFailure`, `ProtocolViolation`, `InternalInvariant`. Each error has stable code, scope/task, safe message, optional layer/range, evidence refs, retryability and propagation policy. Sensitive strings are separate opt-in details.

Unavailable memory propagates to dependent fields/rules. Unsupported capability blocks the relevant task and marks final partiality if requested. Wrong identity, isolation failure and source mutation are run-fatal. Malformed data may invalidate one candidate but systemic malformed headers reject the layer; adapters must specify which. Budget exhaustion stops affected task or global job according to the exceeded limit. Internal invariant failures stop that worker and retain committed results; catching a panic is containment, not successful analysis.

Field validity checks and candidate validation are deterministic and versioned. A failed check cannot be ignored because another tool returned a plausible value. A contract revision requires a recorded reason and reviewed acceptance changes before integration.
