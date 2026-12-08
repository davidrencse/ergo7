# Research and comparative analysis

Research date: 2026-12-07. **Verified** means supported by a linked primary source or the explicitly identified literature abstract. **Recommendation** is Reid's proposed design. **Assumption** needs project validation. No performance figures in this package were measured. No existing product was benchmarked locally. This is targeted primary-source research, not a claim to have exhaustively reviewed every forensic product.

## 1. Existing systems and lessons

| Reference | Verified architecture or status | Strength for this project | Limitation or accepted difference |
|---|---|---|---|
| Volatility 3 | Context combines memory layers, templates/objects, symbol tables, plugins, and renderers. Translation layers form a directed graph. | Closest conceptual reference; mature artifact algorithms and independent comparison target | Reid chooses stricter provenance and bounded reads as public contracts; equivalent plugin coverage would take years, and is not promised |
| MemProcFS | Exposes memory and derived artifacts through a virtual filesystem and several language APIs; supports dump and live-memory workflows | Demonstrates batch/scatter reads and convenient artifact access | Reid needs no filesystem mount, live DMA, or write capability; core integration introduces substantial licensing and platform review |
| Rekall | Archived and discontinued; maintainers describe physical memory analysis as fragile and maintenance-heavy | Important warning about OS maintenance burden and interdependent structures | Historical algorithm reference, not a maintained runtime dependency |
| dwarf2json | Converts ELF/DWARF and Mach-O debug information to Volatility ISF | Existing offline symbol-production path for an initial importer | Converter support is not proof of complete target architecture support; large debug inputs have substantial resource needs |

Sources: [Volatility fundamentals](https://github.com/volatilityfoundation/volatility3/blob/develop/doc/source/basics.rst), [MemProcFS README](https://github.com/ufrisk/MemProcFS/blob/master/README.md?plain=1), [Rekall discontinuation](https://github.com/google/rekall), [dwarf2json](https://github.com/volatilityfoundation/dwarf2json). Reid's limitations and recommendations in the table are design judgments.

Volatility's symbol documentation describes PDB name/GUID/age matching on Windows and exact banner matching for its Linux/macOS ISFs. Symbols may require external acquisition before offline analysis. Reid therefore needs an explicit import and validation workflow, not an assumption that symbols always exist. [Volatility symbol tables](https://volatility3.readthedocs.io/en/stable/symbol-tables.html)

Do not confuse a tool's **host platforms** with its **target memory support**. MemProcFS running on macOS does not by itself establish that it reconstructs macOS targets. Similarly, running a Reid binary on ARM64 does not prove ARM64 page-walk or OS support.

Volatility publishes its own VSL licensing reference. MemProcFS documents AGPLv3 with separately licensed bundled components. These are reasons for an explicit license review before copying, linking, redistribution, or shipping third-party symbol/rule packs; no legal conclusion about compatibility is asserted here. [Volatility licensing](https://github.com/volatilityfoundation/volatility3#licensing-and-copyright), [MemProcFS licensing](https://github.com/ufrisk/MemProcFS/blob/master/README.md?plain=1)

Commercial suites are relevant operational comparators for acquisition, analyst workflow, and report handling, but their undocumented internals are not an architectural basis for Reid. This research does not claim verified feature parity with any commercial product.

## 2. Technical sources and implications

| Source | Verified fact or scope | Consequence for Reid |
|---|---|---|
| [Intel SDM, system programming volumes](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html) | Authoritative x86 architectural reference | Implement walkers against a pinned manual revision; record feature assumptions and reserved-bit tests rather than copying a universal bit mask |
| [Arm AArch64 memory-management guide](https://documentation-service.arm.com/static/6489c105153eb247a5450414) | Translation configuration depends on granule and address-space configuration | ARM64 requires separate configuration, test vectors, and review; not a renamed x86 walker |
| [Microsoft kernel dump varieties](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/varieties-of-kernel-mode-dump-files) | Complete, kernel, small, automatic, and active dumps have different coverage | Classify content and missing ranges explicitly; reject minidumps as full-system evidence |
| [LiME header source](https://github.com/jtsylve/LiME/blob/master/src/lime.h) | Versioned per-range capture header | Normalize inclusive physical ends to checked half-open intervals; never assume file offset equals physical address |
| [DWARF standard](https://dwarfstd.org/) | Standardized debugging-information format | Pin supported DWARF subset; converter errors must be visible and bounded |
| [Linux BTF documentation](https://kernel.org/doc/html/latest/bpf/btf.html) | BTF specifies kernel type/string information and related metadata | BTF can supplement layout production; it does not automatically supply every global address or all required forensic semantics |
| [Microsoft public symbol server](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/microsoft-public-symbols) | Provides debugger symbols with download/cache workflow and stated terms | Connected preparation is separate from the offline runtime; downloaded data needs identity, integrity, and redistribution review |
| [NIST SP 800-86](https://csrc.nist.gov/pubs/sp/800/86/final) | Guidance for integrating forensic techniques into incident response | Preserve originals, document methods and limitations, and support a repeatable analyst workflow; no legal admissibility guarantee |

The architecture distinguishes architectural physical addresses, dump-file offsets, and guest physical addresses. A guest capture needs its guest RAM map; a host capture does not automatically become a guest memory image. Nested translation, firmware tables, DMA/device memory, and VM state-container parsing are separate capabilities.

## 3. Literature and epistemic limits

[Vömel and Freiling, “Correctness, atomicity, and integrity: Defining criteria for forensically-sound memory acquisition” (2012)](https://www.sciencedirect.com/science/article/pii/S1742287612000254) formalizes distinct acquisition-quality properties. The publisher abstract was reviewed; full experimental reproduction was not performed. Reid must record supplied acquisition metadata without claiming to establish atomicity from a file hash.

[“An Experimental Assessment of Inconsistencies in Memory Forensics”](https://doi.org/10.1145/3628600) discusses inconsistencies arising during concurrent acquisition. The available abstract supports treating cross-view disagreements as hypotheses, not automatic proof of hiding or malicious modification. The full paper and experiment details require a follow-up literature review before calibrating detection claims.

Practical implications (recommendations): distinguish active from residual objects; never promise complete recovery; report uncertainty per field and enumeration; establish acquisition ground truth in controlled VMs; and evaluate benign inconsistencies as well as malicious fixtures. Neither differential agreement nor a matching digest proves semantic correctness.

## 4. Build versus reuse

| Capability | Choice | Reason and validation requirement |
|---|---|---|
| Physical mapping, partial reads, translation, evidence lineage | Build in Rust | These define correctness and product differentiation; test independently against architectural vectors and controlled captures |
| OS reconstruction | Build narrow adapters, incrementally | Structure semantics need explicit support manifests; avoid importing a second framework's entire object runtime |
| Executable/container primitives | Evaluate `object` with read-only features | Supports ELF/Mach-O/PE primitives; a PE executable parser is not a Windows crash-dump parser |
| DWARF/PDB reading | Initially import offline ISFs; later evaluate `gimli`/`pdb` converters | Avoid writing complex debug parsers immediately; validate exact required records and compiler variants before adopting native converters |
| Serialization/CLI/hashing | Evaluate `serde`, `serde_json`, `clap`, `sha2` | Mature standard tasks; pin versions, license-check, fuzz deserialization, and disable unnecessary features |
| Persistence | SQLite through evaluated Rust bindings | One local writer, transactions and queryable results; no remote database requirement |
| Comparison | Pinned Volatility subprocess in a test-only environment | Independent implementation for differential diagnosis; differences require adjudication, not blind majority voting |
| Rules, disassembly, Python SDK | Defer; evaluate only against a concrete feature | YARA/YARA-X, Capstone, and PyO3 increase attack surface and packaging effort without being required for structural MVP findings |

Library capabilities were checked against [object](https://docs.rs/object/latest/object/), [gimli](https://docs.rs/gimli/latest/gimli/), and [pdb](https://docs.rs/pdb/latest/pdb/). This verifies their documented purpose, not suitability for every kernel, PDB record, or malformed input. M0/M3 must test selected pinned versions against real symbols. [SQLite's atomic commit documentation](https://sqlite.org/atomiccommit.html) informs recovery design, subject to filesystem and hardware assumptions.

Rejected runtime approaches: a Volatility wrapper would ship fastest but would not independently establish Reid's translation and evidence contracts; an all-C++ engine increases memory-safety review burden; Python-only reduces initial development cost but makes strict memory budgets and a native bounded-read core harder to enforce. These are project-specific engineering judgments, not measured performance claims. Revisit a wrapper if available staffing cannot sustain three OS adapters.

## 5. Poteto attribution and factory interpretation

The upstream [pstack README](https://raw.githubusercontent.com/cursor/plugins/main/pstack/README.md) emphasizes quality, deeper engineering before throughput, and verifiable agent work. The upstream [poteto-mode source](https://raw.githubusercontent.com/cursor/plugins/main/pstack/skills/poteto-mode/SKILL.md) lists foundational data modeling, boundary discipline, verification tools, and deliberate delegation. These were consulted as research references, not installed or executed as instructions in this repository.

Reid adopts the general ideas: encode invariants in types and tests, provide tools that independently prove behavior, keep components understandable, and parallelize only tasks with explicit boundaries. The detailed state machine, evidence format, approval policy, retry limits, and CI gates in this package are **Reid's proposed methodology**. They are not claimed to be a formally published “Poteto standard,” nor do they depend on reported PR-throughput numbers. No model vendor or agent platform is required.

Supply-chain references: [SLSA](https://slsa.dev/spec/v1.2/) supplies a vocabulary for build provenance and verified guarantees; [SPDX](https://spdx.dev/use/specifications/) supplies SBOM formats. Reid proposes using them without claiming certification or a SLSA level until independently demonstrated.

## 6. Research gaps before implementation

1. Obtain exact Windows PDBs, Linux debug packages, and macOS KDK/debug inputs for candidate fixtures; document usage and redistribution restrictions.
2. Prove a usable macOS x86-64 capture and matching symbols. Apple Silicon requires separate acquisition, metadata, pointer-format, and translation feasibility work. Neither architecture is presently validated by Reid.
3. Pin exact LiME, crash-dump, ELF-core, Intel and Arm format/manual revisions in converter/adapter manifests. Source landing pages alone are insufficient implementation specifications.
4. Validate public-symbol coverage for required Windows network structures; missing layouts must block that feature for that tuple.
5. Reproduce paper-informed smearing tests and benign cross-view discrepancies before setting anomaly thresholds.
6. Benchmark candidate native and external symbol import paths, and review dependency licenses/security advisories at selection time. Versions in “latest” documentation links are not lockfile decisions.
