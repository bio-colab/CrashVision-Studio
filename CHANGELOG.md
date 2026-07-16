# Changelog

All notable changes to this project are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/).

## [0.1.0] — 2026-07-16
### Added
- Cross-platform, dependency-free Rust core (`crashvision-core`) + `crashvision` CLI.
- From-scratch PE/PE32+ parser: architecture, subsystem, ImageBase/entry point,
  link timestamp, ASLR/DEP/CFG/HighEntropyVA/LargeAddressAware, .NET detection,
  sections + entropy, import table (DLLs + functions), delay imports, exports,
  embedded-manifest requested execution level.
- From-scratch SHA-256 (NIST-vector tested) + whole-file entropy packing heuristic.
- Dependency & Microsoft-runtime classification (VC++ 2005–2022, UCRT, .NET,
  DirectX/D3DX/XInput/XAudio2, Vulkan, OpenGL, OpenAL, FMOD, PhysX).
- Windows exception-code knowledge base and `explain` / `list-exceptions` commands.
- Deterministic correlation engine producing ranked, confidence-scored hypotheses,
  including detection of known injected modules (overlays, anti-cheat, RGB, AV).
- Report backends: terminal, JSON, Markdown, self-contained HTML, and a shareable
  community support post.
- `platform` trait interfaces for the Windows-only runtime features (roadmap).
- Correlation rule for corrupt/incomplete/non-PE images (surfaced by fuzzing).
- 14 tests (unit + integration) and a synthetic-PE test harness.

### Verified
- SHA-256 matches the system `sha256sum` on real Windows binaries.
- Import parsing validated against real MinGW-built x64/x86 PEs.
- Fuzzed with 36 hostile inputs (truncations, corrupted headers, absurd section
  counts, out-of-bounds `e_lfanew`, junk, empty): 0 panics, 0 aborts, valid JSON
  on every input.
