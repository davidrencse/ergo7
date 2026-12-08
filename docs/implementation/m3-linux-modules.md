# Increment: Linux kernel-module inventory

Status: implemented for synthetic developer-mode fixtures. This implements a narrow part of F07, not complete Linux support or M3 qualification. Local verification uses Windows; no new host or real target qualification is claimed. This is an increment snapshot; the subsequent [structural-findings increment](m4-structural-findings.md) adds two narrow inventory rules.

## Scope

- Add an explicitly requested `modules` feature alongside default `processes`; `--features processes,modules` runs both independently against one validated session. Module-only requests must not require process layouts or a readable task list.
- Import module capabilities from the exact offline ISF bundle. The first supported structural family is `module.list`, fixed `module.name`, and `module.core_layout` containing a 64-bit `base` pointer and little-endian unsigned 32-bit `size`. Newer `module.mem` layouts and user-space modules remain unsupported.
- Use the `modules` list-head symbol, not a process-derived address. Apply the caller's kernel slide once. Validate list-link types and field bounds; follow a bounded, cycle-detected, reciprocal list with explicit missing-memory/corruption status.
- Emit kernel-module name/base/size, a checked derived virtual extent, layout identity, field bytes and page-table provenance. Listed records are candidates, not proof of live executable code, intact ELF contents, or absence of hidden modules.
- A requested feature whose layouts are unavailable is `unsupported`, not a complete empty inventory. Other independently supported features continue and aggregate coverage becomes partial. If none of the requested features can run, reject before reconstruction. Identity/format/banner errors remain fatal.
- Separate module and process node limits, with the same shared read/deadline allowance and retained source handle. Preserve partial records on node limits or malformed links.
- Introduce result payload `reid.m2/1` for the multi-feature schema. Keep old `reid.m1/1` exports readable. The verifier must check raw module fields and reject unknown result versions; hashes remain unkeyed, not authentication.

## Reference

The [Linux v6.1 module definition](https://raw.githubusercontent.com/torvalds/linux/v6.1/include/linux/module.h) and [module-list implementation](https://raw.githubusercontent.com/torvalds/linux/v6.1/kernel/module/main.c) establish the structural family used here. Actual offsets depend on kernel configuration/build and must come from matching symbols. Referencing this source does not qualify v6.1 or any other real kernel; test layouts remain synthetic.

## Implemented interface and semantics

`reid analyze --features processes,modules` requests both; `--features modules` is independent of `task_struct`/`init_task`. The default remains processes only. Empty/duplicate/unknown feature requests reject. Features are put in a canonical order for planning/fingerprinting, so caller order does not affect results. One parsed symbol index supplies separately validated capabilities.

`Limits.max_modules` and `--max-modules` default to 4,096, with the same admitted 1..100,000 range as process nodes. Header/hash/traversal reads share the existing byte/deadline budget. Budget/deadline or host I/O failures remain run-fatal without a partial export; node limits, missing target fields and list corruption retain partial inventory. Durable incremental recovery is still deferred.

The module list's sentinel is read as an anchor, never decoded as a module. Each node's backward link must match its predecessor, and the anchor's tail must match the final node. Empty lists must have reciprocal self-links. Revisited nodes stop with cycle status; invalid containing-object ranges and overflowing pointers stop explicitly. Anchor bytes are retained with module coverage. A capture can still be smeared: these checks are structural evidence, not proof of a coherent live snapshot.

The importer requires `module`/`module_layout`/`list_head` structures, a fixed char-array name, a pointer-to-void base, and unsigned little-endian 32-bit size, with bounds and overlap checks. Base pointers are already captured virtual addresses; only bootstrap symbols receive the explicit kernel slide. A zero size or invalid base is an invalid field; dependent extent derivation remains unknown. Extent arithmetic overflow is invalid, never wrapped. Image content is not read or validated at the claimed module base.

New payloads are `reid.m2/1` inside the existing checksum envelope. They always contain process/module arrays plus `requested_features` and `feature_coverage`. Unrequested arrays are empty and marked not_requested; unsupported arrays are empty and marked unsupported; neither is an absence claim. Aggregate completion must agree with all requested feature statuses. The writer/verifier reject unknown payload versions and reject module records mislabeled as legacy M1. Legacy M1 exports without modules remain readable.

Source-aware verification checks every known/invalid module name/base/size's raw-byte digest and PTE spans alongside existing process/header checks. Derived extents, list interpretation and decoded semantic values are not independently replayed by the verifier; unkeyed hashes do not authenticate an exporter. Algorithm revision `reid.linux.inventory/3` binds source, profile, symbols, requested features, limits and container layout identity. This is still an experimental schema, not production `reid.record/1`.

`tools/create_demo.py --modules` adds two independently specified synthetic module structures and corresponding symbol definitions. The fixture manifest records expected names, bases and sizes. Both raw and LiME demo containers retain those structures.

## Acceptance

1. A controlled synthetic raw/LiME fixture yields two known module names, bases and sizes with correct source/PTE spans; the sentinel is never emitted as a module.
2. Module-only analysis works after process layouts/symbols are removed. Default process-only requests still accept older bundles with no module types.
3. Missing module capabilities produce explicit per-feature unsupported status, partial aggregate results when processes succeeded, and no fabricated clean module list.
4. Empty valid lists, invalid reciprocal links, cycles, overflow, missing field bytes, node limits and invalid extents are covered. Readable fields survive independently of missing fields.
5. Feature order cannot change semantic output. Limits, requested features and layout identity are frozen into the analysis fingerprint.
6. Source-aware export verification detects changed module data/provenance. Legacy exports remain verifiable; unsupported schema versions fail.
7. Whole-workspace verification and independent review pass before reporting completion.

## Deferred

At this increment, no real image/debug package had been supplied. Production isolation, source immutability, modern module-memory variants, unloaded/pool scanning, cross-view reconciliation, user libraries, Windows/macOS artifacts, network endpoints and anomaly rules remained unimplemented. See the [current completion status](status.md) for subsequent progress.
