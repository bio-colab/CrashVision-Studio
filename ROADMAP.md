# Roadmap

Legend: ✅ done · 🟡 partial · 🔴 planned

## v0.1 (this release) ✅
- From-scratch PE/PE32+ parser (headers, mitigations, imports, exports, manifest)
- From-scratch SHA-256 + entropy/packing heuristic
- Dependency & Microsoft-runtime classification from imports/CLR
- Windows exception-code knowledge base + `explain`
- Deterministic correlation engine with confidence-scored hypotheses
- Terminal / JSON / Markdown / HTML reports + shareable support post
- CLI + embeddable library, 13 tests, zero dependencies

## v0.2 — Windows runtime layer (native) 🔴
- `EventLogAnalyzer`: read Application/System logs + WER fault buckets
- `CrashDumpEngine`: configure WER LocalDumps, find newest dump, summarize via DbgHelp/`MiniDumpReadDumpStream`
- `Launcher`: CreateProcess variants (suspended, elevated, compat flags, job object)
- Feed real exception code + faulting module + stack straight into correlation

## v0.3 — deeper static + system checks 🟡→✅
- Full Windows DLL search-path resolution (System32/SxS/app dir/PATH/API sets)
- Runtime *install-state* checks (is the required VC++/.NET actually present?)
- Compatibility, Registry, Network, DirectX-install analyzers
- Steam/Epic/GOG + emulator recognition

## v0.4 — reports & UX 🔴
- PDF / XML / ZIP diagnostic package
- Cross-platform **Avalonia** GUI over the library (dark/light, graphs, module explorer)

## v0.5 — intelligence & plugins 🔴
- Dynamic plugin loader (Python/Rust/C#/native) over the documented stdio contract
- Optional ONNX/embedding ranking layer *on top of* the transparent rule engine
- Incremental analysis + on-disk cache of previous results

## Non-goals
- Being a launcher/"fix-it" that changes the user's system without consent.
- A black-box "AI" that can't explain its reasoning — hypotheses stay auditable.
