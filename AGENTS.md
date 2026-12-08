# Reid implementation guidance

Read `docs/implementation/status.md` and its linked increment specifications for the current scope; the design index is in `README.md`. Design documents are the target architecture, not claims of implemented coverage.

- Keep read-only evidence, checked address arithmetic, explicit unknown fields, bounded work, deterministic output and offline behavior intact.
- Respect crate boundaries. `reid-core` cannot depend on OS adapters, case persistence or CLI. OS semantics live in `reid-os`. Target pointers never become host pointers. Unsafe Rust is forbidden by workspace lint.
- Keep container parsers in `reid-core::formats`. Preserve the selected file handle and shared byte/deadline budget through parsing/hashing/analysis. Raw maps are explicit; LiME headers cannot be overridden by profile maps.
- Feature capabilities are independent: module-only analysis cannot require process layouts. Preserve per-feature unsupported/partial/not-requested status. Add raw-field verification when adding artifact kinds; do not hide new records in a legacy schema the verifier would ignore.
- `reid-detect` is pure inventory/rule logic: no filesystem/network, persistence or OS adapter dependencies. Findings are conditions for review, not malware verdicts. Preserve linked payload digests, recorded limits, reproduction checks and explicit rule coverage.
- Write meaningful failing behavior tests before implementing changes. Use independent byte/translation expectations; never compute expected values through the implementation under test.
- Never use real/private evidence in agent prompts or public CI. Synthetic generators and small minimized regressions are allowed. No qualified OS support may be advertised without exact real fixture evidence.
- The CLI currently has no sandbox. Do not remove default refusal or label developer mode as strict.
- Do not weaken specs, expectations, tests or verification policy to hide a failure. Contract/security/dependency changes require explicit review.
- Run `python scripts/verify.py` before reporting completion. For focused iteration use `cargo test --workspace --locked --offline`. The harness records command logs and source hashes under ignored `artifacts/verification/`.
- The repository remote is `https://github.com/davidrencse/ergo7`. Use actual commit and PR identities; do not invent history, CI runs, production approvals or benchmark results. Local verification logs are not remote CI evidence.
