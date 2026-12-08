# Increment: reproducible structural findings over inventories

Status: implemented for experimental inventories. This is a narrow portion of F09, not a complete anomaly detector or production-readiness claim. Local execution is verified on Windows only.

## Contract

- Add a pure `reid-detect` component that consumes an existing `reid.m2/1` inventory, not live memory or arbitrary code. It has no filesystem, network, OS adapter, or persistence dependencies.
- Rule `REID-MODULE-OVERLAP/1` reports overlapping half-open virtual ranges from distinct module observations with known, well-formed bases/sizes. Touching ranges are not overlaps. Unknown/invalid fields are excluded with explicit partial evaluation; unsupported/unrequested inventories are not a clean result.
- Rule `REID-TRAVERSAL-ISSUE/1` reports the analyzer's recorded cycle, nonreciprocal-link, or invalid-list-pointer observation. It cites coverage and existing list evidence. It does not independently prove raw list corruption. Unavailable memory or a node limit does not itself produce a finding.
- All findings cite the immutable analysis payload digest and record IDs/field paths or coverage paths. Alternative explanations include acquisition smear, incompatible interpretation, corruption, and legitimate lifecycle changes. No malware verdict, probability, or hidden-object claim is produced.
- Comparison/finding limits bound rule execution. Exhausting either makes evaluation partial, never clean. A fixed input, rule revision and limits must produce identical output. Range arithmetic is checked; malformed known values and duplicate observation IDs reject.
- Add `reid detect --analysis INVENTORY --output FINDINGS --developer-mode`, optionally `--image IMAGE` to verify the linked inventory's source bytes first. The default must still refuse unisolated detection. No implicit capture, download or evidence modification.
- Persist a separate `reid.findings/1` payload in `reid.findings.export/1`, with no-clobber publication and a checksum. Add `reid verify-findings --result FINDINGS --analysis INVENTORY [--image IMAGE]` that verifies checksums, matches the linked analysis digest, reruns the rules using recorded limits and compares the complete result. A checksum alone is not authentication or a proof of forensic truth.
- Existing inventory schemas and verification remain unchanged. Real OS qualification, endpoint extraction, raw code scanning, production sandboxing and durable recovery remain outstanding.

## Acceptance

1. Known overlap, nesting, touching, disjoint and overflow cases have independent expected outcomes.
2. Incomplete/unavailable data yields partial/not-evaluated status; it cannot produce a clean malware assessment or a finding solely for missing bytes.
3. Recorded traversal inconsistencies produce evidence-linked, qualified findings; node limits and missing pages do not.
4. Limits terminate dense overlap workloads deterministically with partial coverage.
5. The real CLI generates and reproduces a finding from a synthetic overlapping-module fixture; replacing the linked analysis or modifying a finding and recomputing its checksum fails reproduction verification.
6. Legacy inventory/export tests, the workspace gate and independent review pass. No claim of complete F09 or full Reid completion is permitted.

## Implemented details and limitations

Defaults are 4,096 findings and 1,000,000 module-pair checks. Callers may lower these through `--max-findings` and `--max-pair-checks`; zero or values above the admitted maxima reject. Ranges are sorted, then compared until the next start is beyond the current end. Complexity is O(n log n + compared pairs), with bounded pair/finding work. The input metadata and final envelope retain the existing 16 MiB cap; at most 100,000 records per inventory array are admitted. This is cooperative bounded work, not OS-enforced aggregate memory isolation.

Only `reid.m2/1` feature-aware inventories are supported by the rules. IDs must be well-formed and unique across process/module arrays; kinds must match their arrays. Unrequested/unsupported arrays must be empty. The inventory reader additionally checks requested-feature and aggregate-coverage consistency. These checks validate representation, not the truth of captured-state interpretation.

Explicitly invalid producer-derived extents are skipped with partial rule coverage; independently readable fields are not treated as a valid range, and other records are still evaluated. Unknown/invalid component fields are also excluded. Malformed known values without an explicit invalid derived extent reject. A positive overlap is a review condition, including on an otherwise partial capture. Traversal findings say that the analyzer reported an inconsistency; they do not replay list decoding. Node limits or missing bytes do not become suspicious findings.

Findings have stable IDs, rule revisions, subject IDs, payload-linked evidence references, condition details and alternative explanations. Evaluation states distinguish complete, partial and not_evaluated. Unrequested scopes need no invented clean result; unsupported/partial inventory or exhausted rule limits prevent complete overall coverage. Completing a rule set does not mean the system is malware-free or fully reconstructed.

The rule component performs no I/O. The CLI first validates the inventory envelope and optionally its source/PTE/header bytes, then runs pure rules. Findings do not persist an authenticated claim that optional source checks occurred; `verify-findings --image ...` can perform those checks again. Reproduction compares the linked inventory digest, rule engine revision, limits, all findings and all evaluation metadata. The checksum-only `read_findings` API does not perform that reproduction; the CLI does. Unknown rule-engine revisions reject.

The new dependency boundary is `reid-detect -> reid-model` with existing serialization dependencies. `reid-case` handles separate findings envelopes without depending on rule interpretation. `reid-cli` coordinates reading, evaluation and reproduction. This preserves the existing core/OS/persistence boundaries and adds no third-party package.
