# Next increment: LiME v1 and explicit image inspection

This records the container increment. The later [module inventory increment](m3-linux-modules.md) introduces `reid.m2/1` multi-feature payloads while preserving these image formats and legacy export reading.

Status: implemented, continuing the experimental M1 slice. This is the format portion of the M2 roadmap, not completion of M2 or real OS qualification. Windows is the execution host verified locally; no additional host support is asserted.

## Scope and contracts

- Add `reid-core::formats` for explicit `raw` and little-endian uncompressed `lime` image formats. No guessing, raw fallback, decompression, acquisition or network access.
- Parse LiME v1's packed 32-byte headers: magic `0x4c694d45`, version 1, unsigned 64-bit physical start and inclusive end, and eight reserved bytes. Convert ranges to checked half-open intervals. One-byte ranges are valid; reversed ranges, overflow, overlaps, unsupported versions, truncated headers/payloads and trailing garbage reject.
- Reserved bytes are not interpreted as extensions. Preserve a header digest and a nonzero-reserved indicator so they are not silently discarded from the interpretation record.
- Retain the same read-only file handle from container parsing through physical reads and hashing. No image bytes become target-independent host pointers, and payloads are skipped during header discovery rather than loaded into RAM.
- Charge header reads to the same job byte/deadline budget used by hashing and reconstruction. Limit discovery to 65,536 ranges; validate extents before constructing the physical reader.
- Raw input continues to require an explicit map. A LiME profile must omit its map or supply an empty map; an external map cannot override container headers. Existing profiles without `image_format` continue to mean `raw`.
- The experimental profile gains `image_format` (`raw` or `lime`). Format and resolved header/map evidence are part of the semantic analysis fingerprint and export. Existing result envelopes remain verifiable.
- Add `reid inspect --image ... --format raw|lime [--map ...] --developer-mode`. Inspection reports container identity, file length, physical extents, interior gaps, and header provenance as bounded JSON. It does not infer the OS, scan payloads, hash the whole source, or claim acquisition completeness.
- Both inspection and analysis still require explicit developer mode. Production isolation and source immutability remain unverified.

## Implemented behavior and limits

`reid inspect` emits `reid.image-layout/1` JSON to stdout, capped at 16 MiB before anything is printed. `--format` is required. Raw `--map` input is a metadata JSON array and must pass the same extent validation as analysis. A LiME profile uses `"image_format":"lime"` and an omitted/empty `extents` array. Raw profiles without the new field keep their previous meaning. Unsupported format names and conflicting maps reject; there is no autodetection.

Header reads debit 32 bytes per range, with a 65,536-range cap and the caller's byte/deadline limit. Payload lengths are validated against the retained handle's file length before skipping them. Physical ranges may appear out of order in a container, but normalized map output is sorted and overlapping ranges reject. Header evidence stays in original file order. The format cannot represent a half-open interval ending at 2^64; an inclusive physical end of `u64::MAX` is explicitly rejected.

Analysis now includes the resolved layout and original-header digests in exports, and binds their digest into algorithm revision `reid.m1.linux-list/2`'s semantic fingerprint. The metadata report inside an analysis export still describes the discovery step: `source_identity_verified:false` means that report itself did not hash the source. The enclosing analysis records its own before/after source digest. The source-aware export verifier rereads recorded headers as well as field/PTE bytes. Old M1 exports without container metadata remain readable.

The same handle moves from container decoding into the physical reader. The same `ReadBudget` then moves into the session, so parsing cannot reset the hashing/reconstruction allowance. This prevents pathname replacement from selecting different evidence, but does not make the underlying file immutable or prove acquisition atomicity. Host I/O can still block beyond cooperative deadline checks. No production sandbox or aggregate RSS enforcement has been introduced.

The demo generator accepts `--format lime`; its three independently written ranges contain the same expected PIDs/names as the raw fixture. PID 42's bytes are at file offset `0x4158` in this container, rather than raw offset `0x7318`. These synthetic layouts do not qualify a real kernel.

## Reference facts

The header's layout and magic are described by [LiME's header definition](https://raw.githubusercontent.com/jtsylve/LiME/master/src/lime.h), and v1 header emission by [its writer](https://raw.githubusercontent.com/jtsylve/LiME/master/src/main.c). The [LiME README](https://raw.githubusercontent.com/jtsylve/LiME/master/README.md) distinguishes raw, padded and per-range-header output and documents optional zlib compression. This parser implements that data format independently; it does not copy or link acquisition code.

## Acceptance and verification

1. Independently constructed multi-range fixtures preserve each payload byte's physical address/file offset, including one-byte ranges and unavailable gaps.
2. Malformed counts, ranges, arithmetic, versions, endianness, payload lengths and headers reject before large allocation/read; header byte/range limits are enforced.
3. Container probing, hashing and virtual reads share one byte/deadline allowance. File identity stays handle-based if the pathname is replaced.
4. The real CLI can inspect and reconstruct the same known synthetic processes from a LiME container, export correct new backing offsets/header evidence, and verify those bytes against the container.
5. Conflicting explicit maps and unsupported formats fail instead of overriding evidence. Existing raw tests keep passing.
6. Whole-workspace tests, format/build/Clippy/dependency gates and independent review run before completion.

No real captures or debug packages have become available. Windows/macOS adapters, loaded modules, endpoint extraction, anomaly rules, protected-source assurance, durable cases and production sandboxing remain outside this increment.
