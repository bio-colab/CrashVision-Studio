# Contributing to CrashVision Studio

Thanks for helping! This project values **honest, verifiable engineering** — code
that actually does what it says, with tests to prove it.

## Ground rules
- The core stays **dependency-free** and **panic-free** on hostile input.
- Every behavioral change ships with a test.
- Keep UI/presentation out of analysis logic (see `ARCHITECTURE.md`).
- Don't add a stub that pretends to work — add a typed interface that returns a
  clear "unsupported" error, and document what it needs.

## Dev setup
```bash
cd core
cargo build
cargo test
cargo fmt        # please run before committing
cargo clippy     # keep it warning-clean where possible
```

## Great first issues
- **Implement a `platform` trait for Windows** (Event Log, WER dumps, Launcher).
  See `docs/windows-runtime.md`. Put native code behind `#[cfg(windows)]`.
- **Extend a knowledge base:** add exception codes (`exceptions/mod.rs`), runtime
  mappings (`runtimes/mod.rs`), or known injected modules (`correlation/rules.rs`).
- **Add a report backend** (PDF/XML) in `report/`.
- **Add correlation rules** — each rule is small, self-contained and testable.

## Adding a static analyzer
1. Create `core/src/<name>/mod.rs` returning `(YourFacts, Vec<Finding>)`.
2. Wire it into `analyze_bytes` in `lib.rs`.
3. Optionally add rules in `correlation` that use your facts.
4. Add tests (extend the synthetic-PE harness in `tests/integration.rs`).

## Commit style
Small, focused commits. Reference the spec module number when relevant
(e.g. "deps: resolve API-set DLLs (spec §3)").

By contributing you agree your work is licensed under the project's MIT license.
