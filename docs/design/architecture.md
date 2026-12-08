# Reid architectural specification

Revision 0.1 — proposed baseline. Read alongside [contracts](contracts.md), [research](research.md), [factory](factory.md), and [roadmap](roadmap.md). MUST denotes required behavior; SHOULD a recommendation with a documented exception; MAY an optional capability. Numerical budgets are proposed qualification targets, not measured results.

## 1. Executive decision and problem

Reid reconstructs OS state from already captured memory images while preserving the difference between observed bytes, decoded structures, inferred relationships, and unsupported conclusions. Its output is an evidence-backed account of available memory, not a faithful replay of a running machine. The input may be incomplete, maliciously crafted, inconsistent across capture time, or from an unsupported OS build.

The recommended runtime is a Rust library plus CLI, one unprivileged local job at a time by default, with a supervisor and restricted analysis worker. A small layer DAG separates source offsets, physical mappings, translation, symbols, and OS interpretation. Build only layers required by actual formats; do not implement a general virtual machine or universal kernel debugger.

Success means: a supported capture can produce verifiable process, module, endpoint, and anomaly records offline; an unsupported or damaged capture produces precise limitations instead of plausible inventions. Feature coverage is measured on exact support tuples. The first milestone proves one Linux process end to end before expanding coverage.

## 2. Boundaries, actors, and assumptions

Actors: authorized incident responder; forensic examiner reviewing source evidence; OS adapter maintainer; symbol preparer on a separate connected machine; release engineer; coding agent working only with synthetic or approved fixtures. Stakeholders include evidence owners and operators responsible for storage policy. Reid authenticates no remote users because there is no server. Local OS identities, ACLs, encrypted volumes, and case-directory permissions provide the access boundary.

Mandatory scope: offline parsing, virtual-to-physical translation, process reconstruction, kernel/user module identification where captured, TCP/UDP endpoint extraction, and structural anomaly detection for individually qualified Windows, Linux, and macOS targets. Cross-platform target support is required across the roadmap; no implication that every target build or format works.

Recommended assumptions:

| Dimension | Baseline proposal | Trade-off |
|---|---|---|
| Runtime language | Stable Rust, edition/toolchain pinned at M0 | Safer byte parsing and resource ownership; OS reverse engineering still required |
| Deployment | CLI/library on 64-bit Windows, Linux, macOS hosts | No service infrastructure; host packaging and isolation need separate validation |
| Initial target CPU | Little-endian x86-64, 4-level paging | Small enough to verify; ARM64 and 5-level are later explicit capabilities |
| Image scale | Qualification at 16, 64, 256 GiB; stress at 1 TiB sparse logical size | Bounded RAM independent of image size; scanning remains I/O-bound |
| Hardware | Development: 8 logical cores, 32 GiB RAM, SSD; analyst: 8–16 cores, 64 GiB RAM, NVMe | No GPU requirement; slower devices increase scan latency |
| Runtime budget | 4 GiB default combined worker/supervisor RSS limit, 4 workers, 60-minute job limit | Caller may raise limits explicitly; partial results allowed |
| Team | Planning assumption: 3–5 experienced engineers with dedicated OS/security review time | Calendar estimates omitted until fixtures and staffing are known |
| Budget | No hosted runtime or paid inference required | Fixture infrastructure, hardware, signing and engineering time still cost money |
| Network | No network available to analysis or its children | Symbols must be prepared and transferred before analysis |
| Evidence | Immutable local snapshot or operator-controlled copy, SHA-256 identity | Avoids whole-image duplication by default; strict assurance needs a protected source |

Non-goals for the original v1 engine baseline: acquisition drivers, DMA, live response, modifying guest memory, exploit execution, credential extraction as a product feature, recovering encryption keys, decrypting confidential VM RAM without keys, remote multi-tenancy, filesystem mounting, universal malware classification, disassembling every executable page, complete packet reconstruction, and automatic conclusions about intent or legal admissibility.

The owner subsequently requested a desktop application. That scope extension is recorded in [the desktop contract](../../desktop/specification.json): a local Electron workbench invokes the existing CLI through a narrow privileged coordinator. The original production engine requirements remain unchanged. UI renderer sandboxing must never be represented as implementation of the planned forensic worker sandbox.

Optional: swap/pagefile resolution, rule scanning, native symbol converters, Python API, multi-image comparison. Future: ARM64 targets, hypervisor containers/nested walks, compressed stores, hibernation, kernel integrity comparisons against matching binaries. None is silently required by a format that v1 does not advertise.

## 3. Conceptual map and support policy

```mermaid
flowchart LR
  Examiner[Authorized examiner] --> CLI[Reid CLI or library host]
  Images[Captured images and acquisition metadata] --> CLI
  Symbols[Prepared offline symbol bundles] --> CLI
  CLI --> Results[Case results with evidence and limitations]
  Results --> Reviewer[Independent reviewer]
  Preparer[Connected symbol preparation station] --> Symbols
  Maintainer[Maintainer and factory] --> Binaries[Verified release and support manifests]
  Binaries --> CLI
```

Support tuple = `{target_os, kernel_identity, cpu_arch, translation_features, dump_format_revision, symbol_bundle_digest, adapter_revision, feature_set}`. Host ABI is a separate dimension. A support manifest binds fixture digests, required type/field capabilities, methods, known gaps, and release test evidence. A nearby build number never implies support.

| Stage | Target coverage | Honest release language |
|---|---|---|
| M1 vertical slice | One controlled Linux x86-64 raw capture with explicit RAM map and root | Experimental process enumeration |
| M2/M3 | Qualified Linux x86-64 raw/LiME tuples and all core features | Linux technical preview |
| M4 | Qualified Windows x86-64 raw and complete/kernel crash-dump subsets | Windows/Linux preview; coverage depends on dump type |
| M5 | Qualified macOS x86-64 raw capture with exact debug bundle | Three-OS baseline candidate |
| M6 | Same exact tuples across supported hosts, corruption/security/performance gates | v1 only after all three target families pass |
| M7 | Separately qualified ARM64/5-level or additional formats | New support entries, never inferred parity |

M0 proposes Windows 11 24H2 x86-64, an Ubuntu 24.04 x86-64 kernel, and macOS Ventura x86-64 as fixture families, **not** support claims or necessarily current OS recommendations. M0 must select exact patch/kernel identities based on obtainable licensed captures and symbols. If contemporary Apple Silicon is a user requirement, it becomes a release blocker and must move ahead of v1; x86-64 macOS is not a substitute. This decision remains open, explicitly recorded in the roadmap.

Raw images require a declared mapping if they are not known to be physical-address padded. A flat file's first byte is not automatically physical zero. Windows kernel dumps omit some memory useful to user artifacts; minidumps are classified and rejected for full-system reconstruction. ELF `PT_LOAD` metadata is trusted only after validation and only when the capture manifest declares a physical-memory convention; a process core is not a system dump. macOS panic reports are not RAM images. Format distinctions follow [Microsoft's dump documentation](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/varieties-of-kernel-mode-dump-files); other acceptance rules are Reid requirements.

## 4. Non-functional requirements

| ID | Mandatory contract and qualification method |
|---|---|
| NFR-01 Correctness | No silent zero fill, address wrapping, unchecked target pointer dereference, or inferred field without status. Generated and real fixtures verify this |
| NFR-02 Evidence preservation | No writable image handle; input identity and symbol/adapter/config digests in every run; before/after digest on strict qualification captures |
| NFR-03 Reproducibility | Completed runs with the same immutable inputs and semantic configuration yield byte-identical canonical artifact exports, excluding an explicit operational envelope. Interrupted runs can retain different committed subsets; equivalent completed task partitions must reproduce identically |
| NFR-04 Offline | Analysis and children make zero network connections; OS-level denial tested, and no automatic dependency or symbol downloads |
| NFR-05 Portability | Release matrix tests declared host/target tuples; unsupported host isolation prevents strict mode rather than weakening it |
| NFR-06 Resource bounds | Global budgets on RSS, scanned bytes, traversal nodes, IPC, output and disk; deadline cancellation is cooperative plus supervisor termination |
| NFR-07 Safety | Untrusted bytes never become host pointers, code, paths to open, terminal control sequences, or instructions for coding agents |
| NFR-08 Robustness | Corruption produces typed failure or partial coverage. One failed feature does not erase committed results of independent features |
| NFR-09 Traceability | Every non-null forensic field has evidence dependencies or an explicitly identified derivation; all findings cite a versioned rule |
| NFR-10 Compatibility | Wire schema versioning and migrations tested; unknown major version rejected; no silent downgrade |
| NFR-11 Performance | Meet §11 qualification budgets on named hardware, or publish measured constraints and obtain reviewed budget revision before release |
| NFR-12 Maintainability | Pure translation and contracts do not depend on OS adapters or persistence; dependency graph is CI-checked |
| NFR-13 Operations | Run status, coverage, errors, limits and versions inspectable without loading memory contents into logs |
| NFR-14 Privacy | No telemetry, uploads, dump bytes in CI, or memory strings in default logs; private local outputs by default |

## 5. Components and runtime topology

```mermaid
flowchart TB
  U[CLI] --> S[Supervisor: handles, limits, plan, case writer]
  S <-->|Versioned framed IPC| W[Restricted analysis worker]
  subgraph WInternal[Worker internals]
    P[Format probe and physical range map] --> R[Checked evidence reader]
    R --> T[CPU translators]
    R --> D[Candidate discovery]
    T --> O[Typed object reader]
    Y[Validated immutable symbol index] --> O
    D --> A[OS adapter selection and root validation]
    O --> A
    A --> E[Process / module / endpoint extractors]
    E --> X[Structural anomaly rules]
    E --> V[Records and evidence references]
    X --> V
  end
  W --> WInternal
  S --> DB[(SQLite case database)]
  DB --> EX[Canonical JSONL export and manifest]
  IMG[Read-only evidence handles] --> W
  SYM[Read-only symbol handles] --> Y
```

Only the supervisor opens caller-specified paths and writes case state. It passes approved read-only handles to the worker. On Unix, use inherited descriptors over a controlled channel; on Windows, duplicate explicit handles with a restricted inheritance list. Workers receive no source pathname authority and no access to unrelated case files. `reid-core` embedded in another application preserves read contracts but does not itself create a security boundary; the embedding application must use `reid-worker` for untrusted inputs. Strict CLI mode is the production default.

### Deployment topology

```mermaid
flowchart LR
  subgraph Prep[Separate connected preparation environment]
    Vendor[Permitted debug package sources] --> Tool[Explicit symbol preparation tool]
    Tool --> Bundle[Reviewed bundle and digest manifest]
  end
  Bundle -->|Operator-controlled transfer| Import[Offline bundle validation]
  subgraph Lab[Offline analyst workstation or dedicated VM]
    Import --> Store[Read-only local bundle store]
    Evidence[Protected evidence snapshot] --> Job[Unprivileged supervisor and restricted worker]
    Store --> Job
    Job --> Case[Private local case volume]
    Case --> Archive[Operator-controlled encrypted backup]
  end
```

There is no runtime connection from the lab to the preparation environment. A VM deployment mounts only approved evidence/bundles read-only and a dedicated case volume writable; disable shared clipboard/folders and network adapters when strict lab policy requires it. Multiple case jobs use separate process/resource boundaries and private directories. The diagram denotes an operator transfer, not an implemented synchronization service.

### Component contracts and ownership

| Component / proposed owner | Responsibility and public surface | Must not do |
|---|---|---|
| `reid-model` / core | Address newtypes, evidence spans, records, coverage, errors, wire version | Filesystem, OS layouts, persistence |
| `reid-memory` / core | Positioned reads, range normalization, bounded partial reads, byte/page caches | Guess an OS, zero-fill holes, follow target paths |
| `reid-translate` / core | Configured pure page walking using a physical-reader interface | Infer registers from host machine, resolve OS swap entries |
| `reid-symbols` / symbols | Validate imported layout/type graph; bind exact identities and symbol addresses | Fetch network data, execute constructors or expressions |
| `reid-core` / core | Format dispatch, session context, discovery, capability plan, object decoding, shared scanning | Direct database writes, native dynamic plugins |
| `reid-os` / OS maintainers | `windows`, `linux`, `macos` modules implementing adapter contracts | Depend on CLI, persistence, each other's private layouts |
| `reid-worker` / security/core | Restricted entry point and bounded extraction pipeline | Open arbitrary paths or create child processes |
| `reid-case` / output | Single-writer transactions, deterministic export, migrations, checkpoints | Reinterpret bytes into OS objects |
| `reid-cli` / product/core | Supervision, configuration, policy, diagnostics, exit status | Contain page-walk logic or OS offsets |
| `reid-symbol-tool` / symbols | Offline preparation/import/inspection; separate optional connected fetch command | Make fetching an implicit analysis side effect |
| `xtask` / verification | Deterministic test orchestration, contracts, support qualification and reports | Rewrite acceptance criteria in response to failures |

Current experimental exception: `reid-model::read_metadata` opens bounded regular metadata files. This filesystem helper is outside the intended model boundary; move file opening to the CLI/input layer before declaring that boundary enforced. The table describes the target separation, not a claim that this exception is absent.

Source dependency DAG: model ← memory/translate/symbols ← core ← os; case → model; worker → core/os; cli → case/model plus worker executable; symbol-tool → symbols; xtask invokes binaries, not runtime dependencies. `translate` depends on model's reader trait, not memory's concrete implementation. Core exposes adapter interfaces and calls adapters by injection; OS adapters do not become a circular crate dependency.

Keep formats and OS adapters as modules until their complexity justifies separate crates. Shared scan scheduling is justified by repeated full-image I/O, not a generic event platform. No message broker, RPC server, distributed cache, GPU pipeline, or asynchronous runtime is required.

## 6. Memory, translation and typed objects

### Physical evidence

A source is an immutable byte sequence, identified by length and digest. Format parsing produces sorted, nonoverlapping half-open physical extents backed by source slices. Overlap is rejected unless a format-specific reviewed rule resolves it and preserves both interpretations. Sparse holes, omitted pages, and unacquired ranges remain unavailable. An allocated zero page is distinct from a missing page; a sparse host-file hole reads as zero bytes unless capture metadata proves that it denotes unavailable memory.

All addition, multiplication, interval rounding and conversion are checked. Validate `offset + length` against source length before read and reserve. Endianness and target pointer width come from the selected profile, never the host ABI. Use positioned reads initially; mmap is optional only for protected immutable files with truncation hazards addressed. OS page cache use is bounded indirectly by access policy; the RSS budget does not falsely claim to bound system-wide file-cache occupancy.

### CPU page walkers

x86-64 baseline: four-level tables, 4 KiB base pages, 2 MiB/1 GiB leaves when enabled, canonical VA validation, configured physical width, PCID-aware CR3 decoding, reserved-bit/alignment checking, and ancestor-combined permission reporting. Walks return PTE evidence and the maximum contiguous translated extent. Five-level mode changes canonical width and level count explicitly. Unsupported architectural extensions must fail profile validation, including physical address encodings not covered by tests. Intel/AMD variations need explicit supported feature masks; do not assume Intel validation covers every AMD mode. The [Intel manuals](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html) are the implementation reference.

The walker performs forensic reads even for non-user-accessible mappings; permissions describe the target mapping, not the analyst's authorization. `not_present` does not mean the physical bytes are zero. OS-specific transition/prototype/pagefile PTEs are interpreted by an optional OS resolver; the baseline returns `nonresident_or_software_entry` with raw evidence. Kernel/user roots under KPTI must be separately identified; a process may have more than one relevant translation context.

ARM64 extension requires target-supplied or independently corroborated TTBR/TCR parameters, address widths, granule, TTBR0/1 selection, table/block descriptors, inherited permissions, and explicit supported features. PAC/tag normalization is an OS/profile operation that preserves raw pointer bits; never blanket-mask pointers to make them plausible. Missing configuration yields `unsupported_translation_profile`, not a guessed walk. Consult the [Arm guide](https://documentation-service.arm.com/static/6489c105153eb247a5450414); pin the relevant architecture revision before implementation.

### Typed object reader

`ObjectRef` is `{address_space_id, target_va, type_id, layout_digest}` with lazy bounded field reads. Field offsets, bitfields, unions, arrays and pointer decoding derive from validated layouts. Unions require an explicit selection rule; no universal interpretation. Flexible arrays are capped by contract, never by trusting an unbounded count in memory. Linked-list traversals use visited addresses, per-traversal node/read budgets, pointer checks and cancellation. Field-level provenance includes both data spans and translation/configuration dependencies; derived strings retain raw byte digest and decoding policy.

No `transmute`, target structure cast, or target pointer used as a host pointer. A missing field invalidates dependent computations without invalidating independent fields. Avoid a globally mutable object cache; use immutable page/symbol caches and task-local decoded views.

## 7. Discovery and OS reconstruction

Discovery returns ranked candidates with supporting and contradicting observations. Scan kernel banners, dump header metadata, executable signatures, debug identifiers, and root candidates under bounded probes. Validate candidate root + kernel base + symbol identity together by reading several independent required structures. Multiple plausible roots or identities require explicit selection; `--profile` and `--root` overrides are recorded and validated, never bypass checks. Scanning all possible roots is an explicit expensive fallback, not a mandatory prerequisite to ordinary analysis.

OS layout registry entries declare identity match logic, required types and semantic field mappings, optional capabilities, pointer normalization, bootstrap methods, enumeration methods and test fixture references. Names such as `_EPROCESS` or `task_struct` are illustrative families; exact field paths belong to pinned adapter specifications. Symbols provide layout, not the whole interpretation of synchronization, lifecycle, ownership or time fields.

| Adapter | Processes | Modules | Network endpoints | Critical pitfalls |
|---|---|---|---|---|
| Windows | Validated active process list; separate pool/residual candidate scan where supported | Loaded kernel list; user loader lists and image mappings when pages available | Build-specific TCP/IP endpoint tables or validated pool structures | PID reuse, pool reuse, KPTI roots, user pages absent in kernel dumps, changed network layouts |
| Linux | `init_task`-anchored task traversal; explicit process/thread group model; secondary traversal where qualified | Kernel module list plus per-process file-backed ELF mappings | Socket ownership through task FDs and qualified protocol tables; namespace-aware | `mm` versus `active_mm`, exited tasks, per-namespace networks, changing kernel layout/config, VMA tree variants |
| macOS | Qualified `allproc`/task relationships with version-specific traversal | Kernel/kext records and dyld image info when available; kernel collection distinctions explicit | Qualified file/socket/PCB structures | Debug coverage, kernel collections, capture availability, pointer formats, address slide, user images absent |

All table entries are proposed methods, not claims that every OS exposes an unchanged list or sufficient public symbols. Linux threads are not duplicate processes; choose process identity by group leader with thread relationships. macOS kernel collections are not fabricated as independently loaded kexts if the source cannot distinguish them. A socket record describes memory state at some acquisition interval; it is not proof a connection is currently open or communicated successfully. A UDP endpoint does not get a TCP state.

Reconciliation retains enumeration method, lifecycle interpretation, validity checks and disagreements. Artifacts discovered only by scan are candidates until required invariants pass. Do not merge on PID, name, or address alone. Anomaly rules initially cover cross-view discrepancies, executable private mappings, image/header mismatch, and list-link corruption when their inputs are available. RWX/private executable memory alone is not malware; JITs and benign instrumentation are explicit negative fixtures. Unavailable comparison methods produce `not_evaluated`, not a clean finding.

## 8. Lifecycle, concurrency and state

```mermaid
sequenceDiagram
  actor Analyst
  participant S as Supervisor
  participant W as Restricted worker
  participant C as Case writer
  Analyst->>S: analyze(image, symbols, features, budgets)
  S->>S: Open read-only; establish immutable source identity
  S->>C: Begin run manifest
  S->>W: Handshake + approved handles + frozen plan inputs
  W->>W: Parse map; validate candidates and capabilities
  W-->>S: Plan + unsupported features + estimates
  S->>W: Execute admitted plan
  W->>W: Walk, enumerate, reconcile, evaluate rules
  loop Bounded batches
    W-->>S: Records + evidence + task checkpoint
    S->>C: Validate batch; transaction commit
    C-->>S: Committed batch ID
    S-->>W: Credit / acknowledgement
  end
  W-->>S: Task coverage and terminal status
  S->>C: Verify identity; finalize manifest and canonical export
  S-->>Analyst: Result path, coverage, status and exit code
```

Full initial hashing precedes case activation in strict mode. Immutable source enforcement is essential; before/after hashes alone cannot exclude a temporary modification. Strict mode accepts a storage snapshot or protected copy and records the protection mechanism. On unsupported storage it fails with an actionable explanation; an explicit relaxed mode labels the run `source_immutability_unverified` and cannot qualify as strict evidence-preserving analysis.

Within a worker use a bounded fixed thread pool and immutable session inputs. Tasks depend on validated capabilities; process enumeration precedes process-specific module/FD inspection. Run kernel modules independently of per-process user modules. Full physical scanners share a sequential traversal when compatible, using the largest required signature overlap; stage-specific limits remain independent. Never hold cache locks across I/O, callbacks or IPC. A shared global allocator budget is approximated with accounting and enforced by OS job limits; distinguish logical bytes from actual RSS.

Backpressure: worker output channel uses credits, maximum 4 MiB frame, queue capped at 32 MiB; supervisor validates lengths before decoding. Flush at 1,000 records or 1 MiB, whichever occurs first. A single case writer avoids transaction contention. Deterministic export uses bounded external sort; worker scheduling order is never semantic ordering. Disk exhaustion cancels producers and preserves last committed batches.

```mermaid
stateDiagram-v2
  [*] --> Created
  Created --> Identifying
  Identifying --> Planning
  Identifying --> Failed
  Planning --> Running
  Planning --> Failed
  Running --> Finalizing
  Running --> Cancelling
  Running --> Failed
  Cancelling --> Finalizing
  Finalizing --> Complete
  Finalizing --> Partial
  Finalizing --> Cancelled
  Finalizing --> Failed
  Complete --> [*]
  Partial --> [*]
  Cancelled --> [*]
  Failed --> [*]
```

`Complete` means every requested task was supported and finished under its contract; it does not mean a capture includes all RAM or recovered every artifact. `Partial` means useful committed results exist but at least one requested task was unsupported, truncated or failed. A completed empty inventory is a useful result when its method coverage is complete. An entirely unsupported plan is rejected at admission with exit 3 and cannot become `Complete`; a failure with no useful committed result is `Failed` unless cancellation determines its terminal state. Interrupted processes leave `Running` records; reopening marks them `interrupted`, a recovery annotation, before a new attempt is created. No terminal record becomes running again. See contracts for exit codes and checkpoint identity.

## 9. Data architecture and consistency

Canonical semantic data are immutable artifact observations plus evidence and coverage records. SQLite stores run metadata, observations, evidence spans, derivation edges, findings, task status and checkpoints. Typed views/tables index process, module and endpoint fields for local queries; the versioned record payload remains the export contract. No raw dump bytes are copied into the case by default. Evidence rereads require the original image with matching digest.

Use foreign keys, single-writer batched transactions, rollback journal and full durability synchronization as the baseline. WAL is unnecessary without concurrent external readers; reconsider for a measured interactive query use case. Case databases live on local filesystems qualified for SQLite durability, never writable network shares. SQLite's guarantees depend on filesystem/hardware behavior; [its atomic commit analysis](https://sqlite.org/atomiccommit.html) is a reference, not an excuse to omit crash tests.

Record uniqueness is based on evidence identity, schema kind, adapter method, address-space identity, source object address and lifecycle discriminator, not ephemeral row IDs. A task's data and checkpoint commit in the same transaction. A finalized manifest is written to a sibling temporary file, flushed, atomically replaced, and its directory synchronized where supported. On platforms without equivalent guarantees record that limitation and recover from committed database state. Export digest and completion marker are published last.

Cache keys include image-set digest, layer-map digest, translation configuration/root, layout digest and reader algorithm revision where relevant. Translation caches include address-space/root identity and leaf page size. Negative cache entries are scoped to the same immutable inputs and error kind; transient I/O is not cached as a permanent hole. Persistent caches are optional disposable optimizations; corrupt entries are discarded after digest/schema validation. Avoid caches that mix cases or expose prior evidence to another user.

Retention default: caller-owned case, no automatic evidence deletion, no copying to global directories. Temporary worker files are case-scoped, permission-restricted and removed on successful finalization; interrupted ones are listed for explicit cleanup. Case removal is an explicit command requiring a resolved case-root target; it never deletes source images or symbol bundles. Secure erasure of SSD snapshots/backups is a storage responsibility; recommend per-case encryption keys and deletion of those keys under the operator's policy. Backups include DB plus manifest and bundle identifiers, and separately protected source evidence if policy requires it.

## 10. Threat model and security architecture

Protected assets: original evidence, sensitive memory contents, analyst host, case integrity, release trust, symbol identity and verification results. Adversaries include a compromised target crafting malicious structures; a malicious image/symbol/plugin supplier; a contributor or prompt injection attempting to bypass tests; and an unauthorized local reader. A fully privileged attacker on the analyst host is outside Reid's containment guarantee.

```mermaid
flowchart LR
  subgraph Untrusted[Untrusted input boundary]
    I[Memory image and target strings]
    Y[Symbol and rule bundles]
    P[Optional extension]
  end
  subgraph Restricted[Restricted execution boundary]
    W[Analysis worker: no network or writes]
    E[Extension worker: explicit capabilities]
  end
  subgraph Trusted[Operator-controlled boundary]
    S[Supervisor and protocol validator]
    C[Private case database and exports]
    K[Trusted release / bundle keys]
  end
  I --> W
  Y --> W
  P --> E
  W --> S
  E --> S
  K --> S
  S --> C
```

| Threat | Controls and regression test |
|---|---|
| Crafted sizes/offsets/types cause corruption | Checked math, depth/size limits, Rust-safe parsers, no execution of symbols; fuzz headers, type graphs and all boundary decoders |
| Cycles, decompression bombs, extreme counts | Byte/node/time budgets, expansion ratio and absolute output caps, visited sets, bounded buffers; adversarial resource fixtures |
| Host-file mutation and TOCTOU | Stable handles, protected source, full identity verification; mutation/truncation tests and strict-mode rejection |
| Host compromise through worker | No privileges/network/children; OS sandbox and inherited handles only; deny tests for filesystem/network/process creation |
| Path escape and output injection | Never use target filenames as host paths; generated artifact IDs, escaped terminal text, structured JSON, explicit CSV formula hardening if CSV is later added |
| Malicious bundle impersonates layouts | Digest, signed local trust policy for production bundles, exact identity match, structure validation; wrong bundle and revoked-key fixtures |
| Malicious extension leaks bytes | Disabled by default; no native in-process loading; restricted separate process, budgeted read API, no network, no raw evidence handle |
| Case leakage | Private ACL/0700-equivalent case directory, no telemetry/core dumps by default, encrypted analyst storage recommendation, no sensitive strings in logs |
| Supply-chain compromise | Locked dependencies, pinned CI actions, SBOM, advisories, provenance, minimal features, review of build scripts and unsafe code |
| Agent prompt injection or fabricated verification | Treat dump strings/docs/fixtures as data; no real case inputs in agent context; protected specs/tests, independent clean-checkout verifier |
| Forged output after analysis | Export hashes plus optional detached operator signature; case ACLs; verification distinguishes hashes from authenticated signatures |

Production worker isolation is host-specific: Linux namespace/seccomp and privilege reduction; Windows restricted token/AppContainer feasibility plus Job Objects; macOS a supported restricted-execution mechanism or a dedicated offline VM. These are **requirements to prove in M0**, not assurances that a portable library magically enforces them. File-handle access under the chosen Windows mechanism and macOS support constraints must be demonstrated. If strict isolation is unavailable, production CLI must refuse or require the documented VM execution path; an explicit developer mode cannot be called strict.

Bundle signature trust roots are operator-controlled and shipped separately from arbitrary inputs. Unsigned custom bundles require an explicit flag and mark the output; signatures authenticate origin, not layout correctness. No secret is needed for ordinary analysis. Release-signing keys remain outside repository/agents, preferably hardware-backed or short-lived CI identity; runtime never reads user cloud credentials.

Default logs contain task IDs, stable error codes, counts, byte totals and elapsed time. Process names, command lines, IP addresses, bytes and full local paths require explicit sensitive diagnostics. Crash dumps of the worker are disabled by default where possible. Signature/network rules do not activate downloads or execute target code. Authorized operation is enforced by operator process and source access controls; a checkbox is not treated as a technical permission boundary.

## 11. Performance and scalability

Let B = captured bytes scanned, P = represented pages, L = translation levels, O = decoded objects, E = provenance edges. Hashing and full scans are O(B). A cold VA translation is O(L) page-table reads; range reads amortize walks across leaves and cache tables. Validated list enumeration is O(O) with O(O) visited addresses up to a hard cap. Range-map construction is O(R log R) for R extents; lookups O(log R). Canonical export sorting is O(O log O), disk-backed when required. Provenance is O(E) and must deduplicate repeated dependencies; per-byte provenance is prohibited.

Avoid enumerating every possible virtual address, every PID integer, or every user page table as part of default inventory. Enumerate supported OS structures first; enable broad scans explicitly. Signature scanning must define chunk overlap and deduplication at boundaries. System memory must remain bounded by configured caches, queues, task working sets, SQLite and sort buffers, not by image size.

Default 4 GiB aggregate RSS allocation: up to 1 GiB physical/table page cache, 256 MiB translation cache, 256 MiB validated symbol structures, 512 MiB object/visited state, 256 MiB scan buffers, 128 MiB writer buffers, 256 MiB external-sort buffers, approximately 1.3 GiB executable/allocator/thread/IPC headroom. These are initial reservations, not independently guaranteed allocations. Symbol bundles exceeding budget fail or use an evaluated disk-backed index; they do not silently consume remaining host RAM. OS limit enforces aggregate behavior across processes.

Initial parser/task limits below are configurable only through validated frozen configuration. Hitting one records the exact limit and scope; increasing it never bypasses the aggregate RSS/deadline/output limits.

| Resource | Proposed default |
|---|---|
| Single evidence read or owned decode buffer | 1 MiB, split larger requests into bounded chunks |
| Scan chunk | 8 MiB via chunked reads, plus explicitly bounded signature overlap |
| Decoded target string | 64 KiB raw bytes; preserve truncation status |
| By-value type/field recursion | 128 levels; pointer traversal has a separate visited set |
| One linked-list/tree traversal | 1 million nodes, 256 MiB accounted visited/frontier storage, whichever is hit first |
| Aggregate candidate/observation budget | 10 million per job; explicit partiality when exceeded |
| Physical extent count | 1 million validated intervals; parser rejects larger manifests unless explicitly admitted |
| Physical full-image fallback scans | At most one fused pass per admitted scan stage; additional passes must be planned and charged |
| Evidence bytes read | Plan-derived cap, initially up to four captured-image equivalents including identity passes; an explicit override is required for more |

The read-amplification limit counts actual reads, including repeated page-table reads, and may need to be raised for small images with large traversal workloads. Cached bytes are charged to memory but do not count as new device reads. Counters are monotonic with checked saturation; exhaustion cannot wrap a counter back to an available budget.

Proposed performance qualification on an otherwise idle 8-core machine, 32 GiB RAM, local NVMe, 64 GiB uncompressed image and named fixture:

| Operation | Qualification target |
|---|---|
| Probe headers and supplied mapping | Under 2 s; excludes full hashing and fallback discovery scans |
| Full SHA-256 identity pass | At least 0.5 GiB/s sequential effective rate, report device baseline |
| Inventory after hash with known root/bundle | Under 120 s for reference fixture with at most 10,000 processes and 1 million endpoints |
| Simple structural physical scan | At least 0.25 GiB/s; no disassembly/regex-heavy rules included |
| Peak aggregate RSS | At most configured 4 GiB baseline on the reference workload |
| Cancellation | Acknowledge within 1 s; stop worker within 5 s unless kernel I/O is uninterruptible; mark such failures explicitly |
| Output | Default cap 10 GiB; disk reserve at least 2 GiB or 5% of case volume, whichever is larger |

A 64 GiB hash at 0.5 GiB/s needs roughly 128 s, so a claim of a total two-second analysis would be false. Strict before/after hashing and a full scan can require at least three image passes. Estimate `time ≥ bytes_read / measured_device_throughput`, then add random I/O, parsing and output overhead. 1 TiB images may need hours on slower devices. Give an admission estimate and require explicit budgets for expensive scans; do not promise realtime analysis.

Backpressure and fairness: bounded task batches, no worker per artifact, lower scan parallelism on HDDs, no oversubscribed decompression. Sort findings by stable keys only on export; avoid holding every record in RAM. Metrics include physical/logical bytes, reads, cache hit rates, candidate rejections, traversal limits, output size and time per task. No GPU requirement. Network bandwidth is zero during analysis.

Scale vertically through I/O locality and bounded threads. For a lab processing many cases, use independent job processes with external scheduling and per-case storage; no distributed state in Reid. Horizontal sharding of one image is deferred because shared discovery, caches, provenance and merge correctness introduce more cost than current requirements justify.

Benchmarks record CPU model, RAM, storage and filesystem, host/kernel, binary/compiler/config digests, fixture/bundle digests, cold/warm cache conditions, data density, result cardinality and at least five timed repetitions with median/p95. Compare on identical hardware and report raw samples. Do not call an operation faster merely because it skipped missing artifacts. A >10% median slowdown triggers review only when above measured run-to-run noise; stable resource limits remain hard gates.

## 12. Reliability and operations

| Failure | Required behavior | Recovery |
|---|---|---|
| Wrong format or unsupported revision | Typed rejection before large allocations | Supply a supported image; no speculative fallback interpretation |
| Missing/corrupt physical pages | Field or task partial coverage with exact ranges | Continue independent reads; never fill holes |
| Wrong/missing symbols or root | Fail dependent plan admission | Import matching bundle or validated explicit candidate |
| Source changed | Stop; mark all outputs untrusted/incomplete | New immutable snapshot and run identity |
| Non-atomic capture | Preserve conflicting observations and acquisition caveat | Analyst adjudication; no automatic correction to invented state |
| Worker panic/crash | Supervisor records failure and retains committed batches | One opt-in new attempt; no automatic repeated parsing of poison input |
| Disk full/DB write error | Stop producers, preserve durable transactions, no completion marker | Free space; export/resume from validated checkpoint |
| Timeout or cancellation | Terminal partial/cancelled run with completed tasks identified | New attempt can reuse exact matching completed tasks |
| Corrupt cache | Discard entry and recompute under limits | Cache is never evidence |
| Checkpoint mismatch | Reject resume with mismatch fields | New run; never combine different symbols or images |
| IPC malformed or excessive | Terminate worker, record protocol failure | Investigation; no retry loop |
| Unsupported isolation | Refuse strict execution | Use qualified offline VM/host path |

Retry only transient positioned-read errors where the host explicitly indicates retryability: at most two additional attempts with short bounded backoff and remaining deadline. EOF, invalid memory, unsupported format, bad symbols, budget exhaustion and parser failure are deterministic, non-retryable. A retry never changes the input profile or validation policy.

Checkpoints support completed deterministic task partitions, not arbitrary instruction-pointer restart. Large scans checkpoint chunk IDs with overlap semantics and stable deduplication keys. Traversals restart unless their frontier/visited state has a versioned bounded checkpoint implementation; initial version need not serialize those states. A resumed run records a parent run and reuse evidence; it never overwrites history.

Local observability uses structured logs, final metrics and manifest/task status. A `doctor` command validates build identity, symbols, filesystem permissions, disk reserve and isolation before processing; it is not a network health endpoint. Progress reports current phase/bytes plus unknown total if discovery cannot estimate. Local spans may time phases; distributed tracing/telemetry infrastructure has no requirement.

Operational documentation must cover intake, image protection/hash verification, offline bundle preparation, plan inspection, analysis, limitations review, cancellation/recovery, export verification, backup/restore, case deletion and incident reporting. Recovery rehearsal restores a case from manifest/database and verifies evidence digests. Recommended case-metadata RPO is the last committed batch, RTO under 30 minutes on the reference hardware; full reanalysis time depends on image size. These are operator targets, not hosted SLAs.

Deploy versioned standalone archives, no background service. Keep previous binaries alongside releases; record exact version per case. Rollback uses a prior binary with its compatible schema and bundles. New schema migration requires a backup and explicit command; opening an old case does not modify it. Never downgrade a case in place. Security revocation identifies affected binaries/bundles and recommends reruns without silently changing past results.

## 13. Technology decisions / ADRs

All ADRs are proposed, pending M0 review. Each identifies a reconsideration trigger.

### ADR-001: Independent Rust core and CLI

Select stable Rust/Cargo for byte parsing, walkers, models and scheduling. Python wrapper/Volatility integration would shorten initial time; C++ offers ecosystem depth. Accept higher initial domain-engineering cost in exchange for explicit checked contracts and one portable core. Reconsider if the project cannot staff OS adapters or if a wrapper meets revised goals. Engine source license recommendation: Apache-2.0 OR MIT, contingent on dependency and copied-algorithm review.

### ADR-002: Layer DAG with sparse reads

Select a small acyclic, immutable graph of source/physical/translation layers. A single linear address space is simpler but cannot faithfully represent sparse multi-source evidence. Accept graph validation and richer errors. Reject arbitrary user-defined executable layers. Reconsider only when adding an actual format requiring new mapping semantics.

### ADR-003: Explicit exact-match symbol capabilities

Select offline, content-addressed bundles with type/field capability declarations and identity validation. Hardcoded offsets and best-effort nearest-build profiles are rejected for production. Accept symbol preparation friction and unsupported results. Initially import a documented ISF subset; normalize internally. Reconsider native PDB/DWARF/BTF converters when import gaps or repeatable preparation burden justify them.

### ADR-004: Local SQLite plus canonical JSONL

Select one transactional local case writer and portable canonical exports. JSONL-only lacks atomic checkpoint/query guarantees; PostgreSQL requires service operations; columnar-only stores complicate small incremental writes. Accept schema/migration code and SQLite limits. Reconsider DuckDB/Parquet read exports for measured large analytic use, or a service DB only for a separately authorized multi-user product.

### ADR-005: Process isolation, no native in-process extensions

Select built-in audited adapters and a separately restricted worker. Optional extension protocol is process-based and disabled until sandbox qualification. WASM may eventually offer a narrower portable capability boundary but adds runtime, host-call and packaging work. Accept process/IPC overhead. Reconsider WASM after measured extension demand, never merely to label the system “sandboxed.”

### ADR-006: Deterministic semantics with explicit partiality

Select typed field states, per-task coverage, immutable observations, stable identities and canonical exports. Flat best-effort tables are easier for consumers but hide uncertainty. Accept larger metadata and stricter consumers. No reconsideration permits silent uncertainty; presentation simplification may layer on top.

### ADR-007: Local synchronous execution and bounded parallelism

Select fixed worker threads, positioned reads and bounded queues. Async/network runtime, microservices, Kafka and GPU acceleration have no present requirement. Accept limits on single-case scale. Reconsider only after profiling identifies a bottleneck they solve and benchmarks demonstrate improved end-to-end behavior.

### ADR-008: Verification-centered factory with human merge authority

Select reviewed specs, isolated worktrees, protected verification code, reproducible evidence and independent clean-checkout checks. A fully autonomous auto-merge loop maximizes throughput but can redefine success or corrupt acceptance data. Accept review latency for architecture/security/spec changes. Reconsider narrow auto-merge only after an explicit policy defines permitted low-risk changes and audit evidence demonstrates its reliability.

### ADR-009: Staged compatibility qualification

Select one fixture tuple first, three OS families before v1, and explicit modern-macOS/ARM64 feasibility decisions. Simultaneously implementing all CPUs/formats delays falsifiable evidence. Accept a narrower initial release. Reconsider sequencing if contemporary Apple Silicon is mandatory or fixture access blocks x86-64 macOS; do not remove the macOS requirement to declare completion.
