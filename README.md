<div align="center">

# 🛰️ CrashVision Studio

**A universal, open-source crash-diagnostics engine for Windows executables.**

*Point it at an `.exe`, get a ranked, human-readable explanation of why it crashes — and how to fix it.*

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Core: Rust](https://img.shields.io/badge/core-Rust-orange.svg)](core/)
[![Dependencies: zero](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](core/Cargo.toml)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

</div>

---

> **What this repository actually contains today.**
> CrashVision Studio is designed as a large, long-term platform (see the [original spec](docs/spec.md)). This repository ships a **complete, tested, cross-platform static-analysis core** — the part that can be built and verified on any OS — plus **honest, well-documented interfaces** for the Windows-only *runtime* features that require a live Windows machine and native debugging APIs.
>
> Nothing here is faked. Every module marked ✅ works and is covered by tests; every module marked 🔴 is an explicit interface + roadmap item, not a hidden stub pretending to work. See the [module status matrix](#-module-status).

---

## ✨ What it does right now

Given any Windows `.exe` / `.dll` (or a game folder), the engine performs **static analysis** — no need to run the program, and it works even on a Linux/macOS box analyzing a Windows binary:

- **Parses the PE image from scratch** — architecture, subsystem, ImageBase, entry point, link timestamp, security mitigations (ASLR / DEP / CFG / High-Entropy-VA / Large-Address-Aware), .NET detection, sections + per-section entropy, the **import table** (DLLs *and* function names), delay imports, exports and the embedded manifest's requested execution level.
- **Hashes & fingerprints the file** — a from-scratch **SHA-256** (verified against NIST vectors and the system `sha256sum`) plus whole-file entropy to flag packed/encrypted binaries.
- **Classifies every dependency** into the runtime a user must install — Visual C++ 2005→2022, UCRT, .NET Framework / .NET Desktop Runtime, DirectX 9/10/11/12, D3DX, XInput, XAudio2, Vulkan, OpenGL, OpenAL, FMOD, PhysX…
- **Explains Windows exception codes** — a knowledge base covering the codes you see in Event Viewer / WER (`0xC0000005`, `0xC000007B`, `0xC0000135`, `0xC0000374`, `0xE06D7363`, …) with plain-language + technical explanations and concrete fixes.
- **Correlates everything into ranked hypotheses** — a transparent, deterministic rule engine fuses the signals (and any exception code / faulting module you paste from Event Viewer) into confidence-scored *"most likely causes"* with step-by-step fixes. It even recognizes notorious injected modules (Steam/Discord/NVIDIA overlays, Easy Anti-Cheat, BattlEye, iCUE, antivirus…).
- **Generates reports** — pretty terminal output, **JSON**, **Markdown** and a self-contained **HTML** report (auto dark/light), plus a ready-to-paste **community support post** for GitHub / Reddit / Steam forums / Microsoft Answers.

### Example

```console
$ crashvision analyze "C:\Games\Foo\foo.exe" --exception 0xC0000135 --module vcruntime140.dll

╔═ CrashVision ═══════════════════════════════════════╗
  target : C:\Games\Foo\foo.exe
  arch   : x64 (AMD64) · native
  sha256 : 616123b5ef2faaaa…64a71
  verdict: HIGH (highest severity)
╚═════════════════════════════════════════════════════╝

MOST LIKELY CAUSES

 1. Missing or mismatched runtime dependency   [92%]
    The program relies on Microsoft/graphics runtimes that may not be installed…
      → Install: Microsoft Visual C++ 2015-2022 Redistributable (x86 AND x64)
      → Verify/repair the application's files.
```

---

## 🚀 Quick start

### Build (any OS with Rust ≥ 1.75)

```bash
cd core
cargo build --release          # -> target/release/crashvision
cargo test                     # 13 tests, all green
```

The core has **zero external dependencies** — it builds fully offline.

### Use

```bash
# Analyze one executable (pretty terminal output)
crashvision analyze /path/to/game.exe

# Drag-drop a whole folder: picks the primary .exe, lists the rest
crashvision analyze "/path/to/game_folder"

# Fold in what Event Viewer told you for a sharper diagnosis
crashvision analyze game.exe --exception 0xC0000005 --module nvspcap64.dll

# Emit every report format + a shareable support post
crashvision analyze game.exe --format all --out ./reports --post

# Just explain a code you saw
crashvision explain 0xC000007B
crashvision list-exceptions
```

| Flag | Meaning |
|---|---|
| `-f, --format` | `text` (default) · `json` · `md` · `html` · `all` |
| `-o, --out` | Directory to write report files into |
| `-e, --exception` | Exception code from Event Viewer/WER (e.g. `0xC0000005`) |
| `-m, --module` | Faulting module from Event Viewer (e.g. `vcruntime140.dll`) |
| `--post` | Also emit a community support post (Markdown) |

The process **exit code is `1` when the headline severity is High/Critical**, so it drops straight into CI or scripts.

---

## 🧩 Module status

Mapping the [original 20-module specification](docs/spec.md) to what exists today.
✅ implemented & tested · 🟡 partial (static portion done, live portion is Windows-only) · 🔴 interface / roadmap only.

| # | Spec module | Status | Where |
|---|---|:--:|---|
| 2 | **PE Analyzer** | ✅ | [`core/src/pe`](core/src/pe) |
| 3 | Dependency Analyzer | 🟡 | [`core/src/deps`](core/src/deps) — static import classification (full DLL search-path resolution is Windows-only) |
| 5 | **Exception Analyzer** | ✅ | [`core/src/exceptions`](core/src/exceptions) |
| 13 | **File Integrity** | ✅ | [`core/src/integrity`](core/src/integrity) — from-scratch SHA-256 + entropy |
| 16 | Microsoft Runtime Analyzer | 🟡 | [`core/src/runtimes`](core/src/runtimes) — detection via imports/CLR |
| 20 | **AI / Correlation Engine** | 🟡 | [`core/src/correlation`](core/src/correlation) — transparent rule engine (ONNX/LLM layer is a roadmap item) |
| — | **Reports** (JSON/MD/HTML + posts) | ✅ | [`core/src/report`](core/src/report) — PDF/XML/ZIP planned |
| 9 | Graphics Analyzer | 🟡 | static D3D/Vulkan/OpenGL API detection; live GPU/driver query planned |
| 10 | Audio Analyzer | 🟡 | static OpenAL/XAudio/FMOD detection; live device query planned |
| 11 | Driver Analyzer | 🟡 | known-injector KB (overlays/anti-cheat/AV/RGB); live driver scan planned |
| 15 | DirectX Analyzer | 🟡 | static DX API/version detection; runtime install check planned |
| 1 | Launcher | 🔴 | [`core/src/platform`](core/src/platform) trait — needs Win32 `CreateProcess` |
| 4 | Runtime Monitor | 🔴 | trait — needs ToolHelp/PSAPI/ETW |
| 6 | Crash Dump Engine | 🔴 | trait — needs DbgEng/DbgHelp/WER |
| 7 | Event Log Analyzer | 🔴 | trait — needs Windows Event Log API |
| 8 | Compatibility Analyzer | 🔴 | planned |
| 12 | Registry Analyzer | 🔴 | planned — needs the Windows registry |
| 14 | Memory Diagnostics (live) | 🔴 | planned |
| 17 | Network Analyzer | 🔴 | planned |
| 18 | Steam/Epic/GOG support | 🔴 | planned |
| 19 | Emulator support | 🔴 | planned |
| — | GUI (WinUI 3 / Avalonia) | 🔴 | planned — core is a library + CLI |
| — | Plugin architecture | 🟡 | [designed & documented](plugins/README.md); dynamic loader planned |

See **[docs/windows-runtime.md](docs/windows-runtime.md)** for exactly which native API each 🔴 module needs and how to implement it behind the existing traits.

---

## 🏗️ Architecture

CrashVision follows a clean, layered design so the platform-independent brains never mix with OS-specific plumbing:

```
                 ┌─────────────────────────────┐
   your .exe ──▶ │  CLI  /  library (analyze_*) │
                 └──────────────┬──────────────┘
        ┌───────────────────────┼───────────────────────┐
        ▼                       ▼                        ▼
  ┌───────────┐         ┌──────────────┐         ┌───────────────┐
  │ Analyzers │  facts  │  Correlation │  ranks  │    Reports    │
  │ pe/deps/  │ ──────▶ │   engine     │ ──────▶ │ json/md/html  │
  │ integrity │Findings │ (rules)      │Hypotheses│  + posts     │
  └───────────┘         └──────────────┘         └───────────────┘
        ▲
        │ (Windows only)
  ┌───────────────────────────────────────────────┐
  │ platform traits: Launcher · RuntimeMonitor ·   │
  │ CrashDumpEngine · EventLogAnalyzer  (roadmap)  │
  └───────────────────────────────────────────────┘
```

- Analyzers emit neutral **`Finding`s** ("facts").
- The **correlation engine** turns correlated facts + optional runtime context into ranked **`Hypothesis`** items ("likely cause + fix + confidence").
- **Report** backends render the same model many ways.

Full write-up: **[ARCHITECTURE.md](ARCHITECTURE.md)**.

### Why this language split?

The [spec](docs/spec.md) targets a multi-language stack (Rust core, C++/Win32 native, C# WinUI GUI, Python AI). This repo begins with the **Rust core** because it's the piece that (a) matches the spec's chosen core language, (b) is memory-safe and fast, and (c) can be *fully verified today* independent of Windows. The native (C++), GUI (C#/Avalonia) and optional ML (Python/ONNX) layers plug in behind the interfaces already defined here — that's the roadmap, spelled out honestly rather than stubbed silently.

---

## 🔌 Plugins

The engine is built so new analyzers can be added without touching the core. The design (a JSON-over-stdio contract that works for Python / Rust / C# / native plugins) is documented in **[plugins/README.md](plugins/README.md)**, along with a worked example. The dynamic loader itself is on the roadmap.

---

## 🧪 Tests

```bash
cd core && cargo test
```

- SHA-256 verified against the NIST empty / `abc` / multi-block vectors *and* streaming-vs-oneshot equivalence.
- A **synthetic PE image is constructed in memory** and driven through the whole pipeline: header parsing, import-table walking, runtime detection, correlation, confidence boosting under a loader exception, and all three report formats.
- Non-PE and truncated input is checked to fail cleanly, never panic, and be correctly diagnosed as a corrupt/incomplete file.

Beyond the test suite, the engine was validated against **real MinGW-compiled x64 and x86 Windows executables** (its SHA-256 matches the system `sha256sum` byte-for-byte, and its import parser correctly walks their real import tables), and **fuzzed with 36 hostile inputs** — truncations at every header boundary, randomly corrupted headers, an absurd `NumberOfSections` (65535), an out-of-bounds `e_lfanew`, random junk and empty files. Result: **0 panics, 0 aborts, 100% valid JSON output**.

---

## 🗺️ Roadmap

See **[ROADMAP.md](ROADMAP.md)**. Short version: bring up the Windows `platform` traits (Launcher → Event Log → WER dumps), add PDF/XML/ZIP reports, ship a cross-platform Avalonia GUI over the library, and add an optional ONNX ranking layer on top of the rule engine.

---

## 🤝 Contributing

Contributions are very welcome — implementing a `platform` trait for Windows, expanding the exception / runtime knowledge bases, or adding report formats are all great first issues. Please read **[CONTRIBUTING.md](CONTRIBUTING.md)**.

## 📄 License

[MIT](LICENSE) © bio-colab and contributors.

<div align="center">
<sub>Built by <b>bio-colab</b> · making solid engineering tools open and accessible.</sub>
</div>
