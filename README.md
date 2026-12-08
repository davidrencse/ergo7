# Reid

**Evidence-aware memory forensics, built around checked translation and reproducible results.**

Reid is a local memory-forensics workbench and Rust engine under development. Its Electron desktop application selects evidence, runs the analysis pipeline, explores process/module observations and provenance, reproduces structural findings, and exports verified inventories and HTML reports. The current engine reconstructs Linux-shaped development fixtures and supplied layouts from raw/LiME images.

The repository is hosted as [`davidrencse/ergo7`](https://github.com/davidrencse/ergo7); the product is named **Reid** and the executable is `reid`. The engine analyzes existing evidence without acquisition drivers or a hosted service.

**Design revision:** 0.1, 2026-12-07. **Implementation status:** experimental foundation, not a completed engine; no qualified real OS builds. Windows/macOS reconstruction, user-space modules, network endpoints, broad memory-anomaly detection, SQLite/checkpointing and production isolation remain unfinished. See [overall completion status](docs/implementation/status.md) and the [current structural-findings increment](docs/implementation/m4-structural-findings.md).

## Product and feature map

“Implemented” means implemented for the experimental scope, without real-target qualification. Windows is the locally verified execution host; it is not a supported target for reconstruction.

| Product surface | Current capability | Production destination |
|---|---|---|
| Evidence inspection | Explicit raw maps; uncompressed little-endian LiME v1 | Qualified containers with precise identity and coverage |
| Address translation | Four-level x86-64; 4 KiB, 2 MiB and enabled 1 GiB leaves | Qualified target configurations and validated roots |
| Symbol interpretation | Narrow Linux ISF 6.2.0 import, exact bundle digest and explicit profile | Validated type graphs and exact target capabilities |
| Process inventory | Synthetic Linux task lists with field/page-walk evidence | Qualified process, thread, namespace and lifecycle methods |
| Module inventory | Legacy Linux kernel `module.core_layout` metadata | Modern kernel and per-process module reconstruction |
| Network endpoints | Planned | TCP/UDP, IPv4/IPv6, ownership, namespaces and lifecycle |
| Structural findings | Reported module-range overlaps and traversal issues | Qualified rules with prerequisites and benign counterexamples |
| Results | Immutable JSON envelopes, source-byte checks and findings replay | Transactional cases, durable recovery and schema migrations |
| Cross-OS support | No qualified real OS builds | Exact Linux, Windows and macOS support tuples |
| Execution security | Explicit developer mode; checked inputs and bounded work | Protected sources, restricted worker, enforced network/resource limits |
| Desktop workspace | Black monochrome Electron UI, native input dialogs, searchable tables, provenance inspector, saved cases and exports | Qualified native host packages and broader engine capabilities |

Acquisition, live response, credential extraction and universal malware classification remain outside the initial product scope. Missing pages and unsupported methods must remain distinguishable from absent artifacts. The desktop workbench is an owner-authorized extension to the original CLI-first design; it does not qualify additional OS targets.

## Desktop application

![Reid desktop workspace showing process observations and field provenance](docs/assets/workbench.png)

The Windows application bundles the Rust executable, fonts and a generated training capture. Its packaged runtime needs no separate Rust, Python, Node installation or local server. Packages are unsigned development artifacts; Windows/macOS memory extraction and network endpoints remain unimplemented.

For development, install Node.js 22.23+ alongside Rust 1.95.0 and Python 3.10+, then run:

```text
npm ci
cargo fetch --locked
npm start
```

In **Evidence workspace**, allow unisolated development analysis and choose **Run training capture** to execute the real pipeline. To analyze a selected image, choose its memory file, matching Linux ISF symbols and explicit profile, then select the requested features and start analysis. The profile/root/layout requirements are the same as the CLI; the UI does not infer unsupported targets.

Results provide searchable process/module/finding tables, capture ranges, method coverage and a field/PTE evidence inspector. Saved cases reopen with checksum/rule verification; source images are not automatically reread. **Open inventory** validates an existing inventory checksum without attaching source evidence or evaluating new rules. **Export JSON** preserves the original engine envelope; **Export report** creates a standalone escaped HTML summary. Existing output files are never overwritten.

The monochrome workspace conveys state through labels and icons. Compact layouts keep consent and the training action visible; inspection reveals the selected details and provides **Back to results**. Keyboard focus follows completed analysis and row inspection. These flows have automated Electron regressions and an agent task-based usability walkthrough; no human-study results are claimed.

Build Windows packages locally:

```text
npm run desktop:package
npm run desktop:portable
```

After building, `npm run test:packaged` verifies the packaged source files and engine against the build inputs, checks Electron fuses, and runs the bundled training pipeline in the packaged application.

The unpacked entry is `dist/win-unpacked/Reid.exe`; the portable artifact is `dist/Reid-0.1.0-windows-x64.exe`. Build-time downloads prepare the Electron runtime and packaging tools; the running app has no downloader or updater. Desktop inputs, IPC, persistence, cancellation and verification contracts are in [desktop/specification.json](desktop/specification.json).

Desktop architecture: sandboxed renderer → narrow context bridge → validated main-process file capabilities and job coordinator → bundled Rust subprocess. The `app://reid` renderer denies remote requests, navigation, new windows and permissions. The Rust subprocess remains the explicitly unisolated development engine; renderer isolation is not a forensic worker sandbox. Case history uses local JSON files, not the proposed transactional case database.

## Run the synthetic example

Requires Rust 1.95.0 and Python 3.10+ for fixture generation and the local verification runner. The engine itself does not require Python. Run from this directory:

```text
cargo fetch --locked
python tools/create_demo.py artifacts/demo
cargo run --locked --offline -p reid-cli -- analyze --image artifacts/demo/memory.raw --symbols artifacts/demo/symbols.json --profile artifacts/demo/profile.json --output artifacts/demo/result.json --developer-mode
cargo run --locked --offline -p reid-cli -- verify --result artifacts/demo/result.json --image artifacts/demo/memory.raw
python scripts/verify.py
```

The generator requires a new destination directory; exports refuse existing output paths. Choose a new directory/output filename when repeating the example. Expected records: PID 0 `swapper/0`, PID 42 `reid-demo`, PID 1337 `fixture-worker`. The fixture is generated data, not a real Linux capture or kernel layout.

For a synthetic LiME v1 container with three captured ranges and physical gaps:

```text
python tools/create_demo.py artifacts/demo-lime --format lime
cargo run --locked --offline -p reid-cli -- inspect --image artifacts/demo-lime/memory.lime --format lime --developer-mode
cargo run --locked --offline -p reid-cli -- analyze --image artifacts/demo-lime/memory.lime --symbols artifacts/demo-lime/symbols.json --profile artifacts/demo-lime/profile.json --output artifacts/demo-lime/result.json --developer-mode
cargo run --locked --offline -p reid-cli -- verify --result artifacts/demo-lime/result.json --image artifacts/demo-lime/memory.lime
```

LiME support is limited to uncompressed little-endian v1. Inspection parses headers without loading or scanning payloads and reports ranges, interior gaps and header digests; it does not hash the whole file or infer an OS. Raw inspection requires `--format raw --map MAP.json`, where the map is an array of `{physical_start, file_offset, length}` entries. LiME mappings come from the container; an external map is rejected.

For process and kernel-module inventory together:

```text
python tools/create_demo.py artifacts/demo-modules --format lime --modules
cargo run --locked --offline -p reid-cli -- analyze --image artifacts/demo-modules/memory.lime --symbols artifacts/demo-modules/symbols.json --profile artifacts/demo-modules/profile.json --output artifacts/demo-modules/result.json --features processes,modules --developer-mode
cargo run --locked --offline -p reid-cli -- verify --result artifacts/demo-modules/result.json --image artifacts/demo-modules/memory.lime
```

Expected module candidates: `reid_alpha` at `0xffff800000500000` with size 12,288 bytes, and `reid_beta` at `0xffff800000600000` with size 20,480 bytes. `--features modules` runs without process layouts; default analysis still requests only processes. `--max-modules` and `--max-processes` independently cap list traversal. A requested unavailable layout is reported as unsupported and makes a combined result partial; it is not a clean empty inventory. Module support currently covers the legacy `module.core_layout` structural family only, using symbol-provided offsets.

For a deliberately inconsistent synthetic fixture and reproducible findings:

```text
python tools/create_demo.py artifacts/demo-findings --format lime --modules --overlap-modules
cargo run --locked --offline -p reid-cli -- analyze --image artifacts/demo-findings/memory.lime --symbols artifacts/demo-findings/symbols.json --profile artifacts/demo-findings/profile.json --output artifacts/demo-findings/analysis.json --features processes,modules --developer-mode
cargo run --locked --offline -p reid-cli -- detect --analysis artifacts/demo-findings/analysis.json --output artifacts/demo-findings/findings.json --image artifacts/demo-findings/memory.lime --developer-mode
cargo run --locked --offline -p reid-cli -- verify-findings --result artifacts/demo-findings/findings.json --analysis artifacts/demo-findings/analysis.json --image artifacts/demo-findings/memory.lime
```

This yields one module-range overlap finding. The two current rules check overlapping reported module ranges and analyzer-reported traversal inconsistencies. They do not scan raw memory or declare malware. Findings cite the original inventory digest and its record/coverage evidence; missing pages alone are not suspicious. `verify-findings` reruns the rules and compares the entire report, so merely recomputing a modified finding's checksum is insufficient. Omit `--image` to work from the inventory alone; that performs no source-byte verification.

Analysis currently refuses by default because the production sandbox is not built. `--developer-mode` explicitly enables unisolated execution on synthetic or approved development inputs; results mark source immutability, isolation and target qualification as unverified. Do not treat this slice as a production forensic tool.

There is no intentional runtime symbol-download or telemetry path, but network denial is not enforced. Read-only handles and before/after hashes do not prevent another process from changing the underlying source. Private evidence must remain outside public issues, agent prompts and public CI.

The experimental export envelope remains `reid.export.m1/1`. New multi-feature results use payload `reid.m2/1`; earlier `reid.m1/1` exports remain readable. These are not the full proposed production record format. `verify` checks the content checksum and optionally the source digest and recorded process/module field, PTE and header bytes. It validates requested-feature coverage consistency, but does not authenticate the supplier, prove acquisition atomicity, replay semantic interpretation, or establish completeness of OS recovery.

## Implemented foundation

- Checked physical/file/virtual address handling and sparse read reports with explicit unavailable intervals.
- Explicit raw maps and bounded LiME v1 parsing; no fallback guessing or decompression.
- Read-only positioned file access; source SHA-256 before and after successful analysis.
- Four-level x86-64 translation, 4 KiB/2 MiB/1 GiB leaves, inherited permissions, explicit PCID/NX settings and page-walk evidence.
- Narrow Linux ISF 6.2.0 importer, exact bundle digest binding, explicit banner/root/slide and required-field validation.
- Independent process and legacy kernel-module layout capabilities, with explicit per-feature coverage.
- Bounded task-list traversal with field partiality and corruption reporting.
- Bounded module-list traversal, sentinel/reciprocal/cycle checks, independent field partiality and checked virtual extents.
- Deterministic exports published without overwriting existing files, plus source/provenance byte checks.
- One selected evidence handle and a shared byte/deadline budget across container discovery, hashing and reconstruction.
- Pure, bounded structural rules with partial/not-evaluated outcomes, evidence links and deterministic reproduction verification.
- Local formatting/build/lint/test/dependency-boundary gates with command logs and source hashes under `artifacts/verification/`.

The [design documents](docs/design/architecture.md) describe the intended product. Requirements labeled MUST govern future production qualification; unfinished requirements are not claimed satisfied by this first slice.

## System design

The current engine is a local pipeline. Container discovery, source hashing and reconstruction retain one selected evidence handle and share a read/deadline budget. Target addresses remain checked integers; they never become host pointers.

```mermaid
flowchart TD
    Analyst[Analyst or test harness] --> CLI[reid CLI]
    Image[Raw image or LiME container] --> Parser[Explicit format parser]
    Map[Raw map when required] --> Parser
    Parser --> Memory[Checked sparse physical reader]
    Memory --> Walk[Configured x86-64 page walker]
    Symbols[Offline ISF and profile] --> Layouts[Validated layout capabilities]
    Walk --> Session[Bounded analysis session]
    Session --> OS[Process and module adapters]
    Layouts --> OS
    OS --> Inventory[Inventory and field evidence]
    Inventory --> Export[Immutable checksum envelope]
    Inventory --> Rules[Pure structural rules]
    Rules --> Findings[Linked findings envelope]
    Export --> Verify[Checksum and optional source checks]
    Findings --> Replay[Reproduction verification]
```

### Component architecture

| Crate | Responsibility |
|---|---|
| `reid-model` | Checked types, records, coverage, errors, metadata validation and experimental wire models |
| `reid-memory` | Positioned reads, sparse mapping, source hashing and read budgets |
| `reid-translate` | Configured page walking, inherited permissions and PTE evidence |
| `reid-symbols` | Narrow ISF import and independent process/module layout capabilities |
| `reid-core` | Raw/LiME dispatch, profiles, session configuration and virtual reads |
| `reid-os` | Process/module traversal and reconstruction |
| `reid-detect` | Pure bounded rule evaluation over existing inventories |
| `reid-case` | No-clobber inventory/findings envelopes and checksum/source verification |
| `reid-cli` | Argument validation, developer-mode admission, orchestration and exit codes |

Core has no OS-adapter or persistence dependency. Detection depends on the model and serialization libraries, with no I/O path. The current CLI calls adapters directly; the production supervisor/worker boundary remains planned. A bounded metadata-file helper currently lives in the model crate and is a documented exception to its intended I/O-free boundary.

### Execution and failure behavior

1. Select the source handle and validate the explicit container and physical map.
2. Bind profile/symbol bytes and validate required layouts and the captured banner.
3. Hash the source and reconstruct requested supported features through checked translation.
4. Retain field bytes, page-table decisions, layout identity, coverage and failures.
5. Recheck the source digest and publish an export without overwriting existing files.
6. Optionally evaluate structural rules and reproduce their complete output.

Default analysis limits are 4,096 process nodes, 4,096 module nodes, 64 MiB of shared physical/hash reads and a 60-second cooperative deadline. Metadata/export inputs and outputs have a 16 MiB cap. Both full source-hash passes consume the shared read allowance; larger images require explicit increases even when few fields are decoded. Detection defaults to 4,096 findings and 1,000,000 module-pair checks.

Traversal damage and node limits can preserve partial inventories. Read-budget, deadline or host I/O failures currently abort analysis without a partial export. Blocking host I/O can exceed cooperative deadline checks. These controls do not provide aggregate OS memory enforcement, durable recovery or measured large-image performance. Completed deterministic results and operationally interrupted runs have different reproducibility guarantees, as defined in the contracts.

## Verification and software factory

```text
python scripts/verify.py
```

The local runner checks workspace dependency boundaries, formatting, all-target compilation, Clippy with warnings denied, and workspace tests using locked offline dependencies. It also checks desktop JavaScript syntax, prepares bundled resources, runs the Node service tests and exercises the actual Electron UI through Playwright. Install npm dependencies first. It records command arguments, exit codes, stdout/stderr hashes, source hashes and source stability under ignored `artifacts/verification/`. Generated desktop resources/fonts are excluded from the source inventory. It is local evidence, not a signed independent CI attestation.

Tests cover sparse reads, retained handles, translation vectors, malformed layouts/containers, traversal failures, independent feature capabilities, exports, rule budgets and CLI reproduction. Native host/target qualification, sustained fuzzing, crash recovery and performance measurements remain release work.

```mermaid
flowchart LR
    Requirement[Requirement and feature ID] --> Contract[Behavior and acceptance contract]
    Contract --> Task[Bounded task and permitted paths]
    Task --> Change[Implementation and regression tests]
    Change --> Gates[Deterministic verification]
    Gates --> Review[Evidence and human review]
    Review --> Integration[Verified integration]
    Integration --> Knowledge[Update engineering knowledge]
    Gates -->|Failure| Repair[Bounded repair]
    Repair --> Change
```

This is the target factory workflow. Agents must not weaken acceptance criteria, disable checks or invent results to close a task. Architecture, security-boundary, dependency and acceptance changes require explicit review. The [factory specification](docs/design/factory.md) defines the intended independent verifier, CI, release and containment policies; those controls are not all implemented.

## Roadmap

Increment filenames record smaller work units and do not mean a design milestone is complete.

| Milestone | Acceptance outcome | Position |
|---|---|---|
| M0 — Baseline and feasibility | Exact captures/symbols, scope, owners and isolation feasibility | Open fixture and release decisions |
| M1 — One process end to end | Independently reproduced real Linux vertical slice | Synthetic pipeline implemented; real tuple acceptance remains |
| M2 — Foundation hardening | Robust readers, translation, types, resource control and recovery | Raw/LiME and checked translation implemented in part |
| M3 — Linux coverage | Qualified processes, modules, endpoints and structural rules | Narrow process/module/rule subsets implemented |
| M4 — Windows | Exact builds, containers, layouts and feature assertions | Planned |
| M5a/M5 — macOS | Feasible capture/symbol path and qualified reconstruction | Planned; contemporary Apple Silicon scope unresolved |
| M6 — Production | Isolation, durability, fuzzing, performance, supply chain and operations | Planned |
| M7 — Extensions | Additional architectures, containers and bounded integrations | Future |

Next: establish a controlled Linux capture, matching debug inputs and independent workload assertions alongside restricted execution. Generated fixtures alone cannot qualify OS support. No delivery date or universal compatibility is asserted. The [full roadmap](docs/design/roadmap.md) includes dependencies, risks, open decisions and release gates.

## Repository map

```text
crates/                  Engine libraries, CLI and component tests
desktop/                 Electron main/preload, renderer, contracts and desktop tests
docs/design/             Target architecture, contracts, research, factory and roadmap
docs/implementation/     Implemented scope, increment records and outstanding work
scripts/verify.py        Local verification and evidence collection
tools/create_demo.py     Deterministic generated development fixtures
AGENTS.md                Repository instructions and implementation boundaries
Cargo.toml               Workspace, dependencies and lint policy
Cargo.lock               Locked dependency resolution
rust-toolchain.toml      Pinned compiler and tools
package.json             Desktop commands, pinned dependencies and Windows packaging
package-lock.json        Locked desktop dependency resolution
artifacts/               Ignored local fixtures, exports and verification logs
```

## Recommended direction

Build a Rust library and command-line application with checked address translation, sparse evidence reads, validated type information, separate Windows/Linux/macOS adapters, and findings that retain their evidence and limitations. Begin with one pinned Linux x86-64 image, then qualify Windows and macOS independently. Analyze existing images without acquisition drivers, network services, or elevated privileges. Never equate missing memory, failed enumeration, or unsupported layouts with absence of an artifact.

The largest cost is maintaining accurate OS layouts and obtaining legitimate, reproducible fixtures and matching symbols. Modern Apple Silicon support is a separate feasibility gate; no design can guarantee useful reconstruction from an unavailable or encrypted capture.

## Reading order and canonical ownership

| File | Authoritative contents |
|---|---|
| [Research](docs/design/research.md) | Verified external facts, comparative analysis, literature, source ledger, build/buy assessment |
| [Architecture](docs/design/architecture.md) | Scope, compatibility policy, NFRs, components, flows, security, performance, reliability, ADRs |
| [Feature specifications and contracts](docs/design/contracts.md) | Feature IDs, behavioral contracts, schema rules, interfaces, errors, acceptance criteria |
| [Software factory and verification](docs/design/factory.md) | Repository structure, agent boundaries, deterministic gates, CI/CD, release policy |
| [Roadmap and readiness](docs/design/roadmap.md) | Milestones, risks, unresolved decisions, production checklist, definition of done |

If prose conflicts, the feature contract governs observable behavior, the architecture governs component boundaries, and verification policy governs what constitutes evidence. Stop integration and resolve a contradiction through a reviewed revision; no document silently overrides another. Source facts describe external systems, not promises made by Reid.

## Contributions and release policy

Keep changes scoped to a feature contract, include regression evidence for behavioral changes, and run the local gate before submitting a PR. Qualified support requires exact input/configuration identities and independent assertions. Keep private evidence outside public issues and CI.

The repository has no declared engine license yet. Public visibility is not a license grant; licensing and symbol/dependency redistribution review remain prerequisites for a distributable release. No signed release, production qualification or automated release pipeline is currently claimed.
