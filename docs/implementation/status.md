# Reid completion status

**The full project is not done.** The current code is an experimental, tested foundation with synthetic fixtures. None of the required operating-system families has a qualified real-image support tuple. A passing local test suite is not production acceptance.

## Implemented versus outstanding

| Area | Implemented evidence | Still required for the intended product |
|---|---|---|
| Image parsing | Checked raw maps and little-endian uncompressed LiME v1; malformed-range tests | Real capture qualification; selected Windows crash formats and additional required containers |
| Address translation | Four-level x86-64 with supported leaf sizes, explicit configuration and walk provenance | Required hardware/configuration coverage; ARM64/modern macOS scope; real-root discovery and qualification |
| Processes | Synthetic Linux task-list decoding and partial fields | Real Linux qualification, richer lifecycle/ownership reconstruction, Windows/macOS adapters |
| Modules | Synthetic legacy Linux core_layout kernel-module metadata | Real layout qualification, modern variants, user libraries, other OS adapters and independent image validation |
| Network endpoints | Not implemented | Required TCP/UDP IPv4/IPv6 extraction, ownership, namespaces, lifecycle and qualified layouts |
| Anomalies | Two reproducible metadata consistency rules | Broader evidence-calibrated memory anomaly methods, benign/positive corpus and per-rule qualification |
| Persistence/recovery | Immutable bounded exports, checksums, source-byte checks and rule reproduction | Transactional case store, durable checkpoints/resume, migrations, backup/restore exercises |
| Security | Read-only handles, checked reads, no intentional runtime downloads, default refusal of unisolated analysis | Enforced network denial, qualified restricted worker, protected source/snapshot path, OS resource enforcement and security regression qualification |
| Quality/release | Local formatter/build/Clippy/dependency/test runner with source hashes and logs | Host/target matrix, sustained fuzzing, measured performance budgets, supply-chain/license review, release signing and operations rehearsal |
| Desktop UI | Electron workbench over the current engine: native selection, training pipeline, result/provenance views, local case history and JSON/HTML export | Qualified host packages, real-image target support and production forensic worker isolation |

## Increment records

- [M1 synthetic vertical slice](m1.md)
- [Raw/LiME container increment](m2-formats.md)
- [Linux kernel-module inventory](m3-linux-modules.md)
- [Structural findings and reproduction](m4-structural-findings.md)

These labels track incremental work, not completed design milestones. For example, adding the format portion of M2 did not complete all M2 hardening, and narrow module/rule code does not complete M3 or all F07/F09 requirements.

The desktop extension is specified in [desktop/specification.json](../../desktop/specification.json). Its renderer sandbox and network denial protect the UI surface; they do not qualify the separate Rust analysis worker. Local saved-case JSON is not the proposed durable transactional case store.

## Next priorities

1. Establish a controlled real Linux capture, exact debug/symbol inputs and independent workload ground truth. Real fixtures require explicit lawful access and appropriate storage; none has been supplied here.
2. Implement and qualify the restricted worker/protected-source execution path before claiming safe processing of untrusted real cases.
3. Add bounded Linux endpoint extraction and broaden accurate process/module methods against qualified layouts.
4. Implement and qualify Windows and macOS adapters; resolve whether contemporary Apple Silicon is mandatory before setting release scope.
5. Complete durable cases, recovery, adversarial/fuzz/performance gates and release/operational engineering.

The authoritative production checklist and milestone acceptance remain in [the roadmap](../design/roadmap.md). Reid is complete for a release only when mandatory features work for the advertised exact support tuples across all required OS families, the security/reliability gates pass, and the release artifact is independently verified and reviewable. No completion percentage or delivery date is asserted without the missing qualification evidence.
