# Original specification

This is the full product vision CrashVision Studio was designed against. The
[README module matrix](../README.md#-module-status) tracks which parts are
implemented today versus on the roadmap.

> **CrashVision Studio — Universal Windows Crash Analysis Platform.** A complete
> diagnostic suite (not a launcher) that automatically gathers hundreds of
> diagnostic signals from a Windows executable, correlates them, ranks likely
> causes, and generates actionable recommendations — wrapped in a modern GUI.
> Target OS range: Windows 7–11 (x64) with graceful degradation.

## Core philosophy
The user browses to an EXE (or drags a folder) and clicks **Analyze**; everything
else is automatic. The software should reason like an experienced Windows
debugging engineer.

## Major modules (20)
1. Launcher · 2. PE Analyzer · 3. Dependency Analyzer · 4. Runtime Monitor ·
5. Exception Analyzer · 6. Crash Dump Engine · 7. Event Log Analyzer ·
8. Compatibility Analyzer · 9. Graphics Analyzer · 10. Audio Analyzer ·
11. Driver Analyzer · 12. Registry Analyzer · 13. File Integrity ·
14. Memory Diagnostics · 15. DirectX Analyzer · 16. Microsoft Runtime Analyzer ·
17. Network Analyzer · 18. Steam/Epic/GOG support · 19. Emulator support ·
20. AI Analysis Engine.

Plus: multi-format reports (HTML/Markdown/JSON/XML/PDF/ZIP), a modern Fluent GUI,
share/export helpers, and a plugin architecture (Python/Rust/C#/native).

## Intended stack
- **Core engine:** Rust (memory safety, speed, concurrency).
- **Windows integration:** C++ (Win32, DbgHelp, DbgEng, COM, WER, PE parsing).
- **GUI:** C# / .NET 9 / WinUI 3 (or Avalonia for cross-platform).
- **AI engine:** Python (ONNX Runtime, optional LLM).
- **Scripting:** PowerShell/Batch for helper tasks only.
- **Installer:** WiX / MSIX / portable ZIP.

## Architecture & quality goals
Clean architecture (UI / services / core / infrastructure / plugins separated),
dependency injection, unit + integration tests, logging. Startup < 2s; handle
50 GB+ apps and 10 GB+ dumps; parallel/async; caching; incremental analysis.
Deterministic, reproducible reports. A long-term platform, not a one-off utility.
