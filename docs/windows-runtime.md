# Implementing the Windows runtime layer

The cross-platform core does everything that can be learned *statically*. The
features below need a live Windows OS and native APIs. Each maps to a trait in
[`core/src/platform`](../core/src/platform/mod.rs); implement it behind
`#[cfg(windows)]` and the rest of the engine picks it up unchanged.

## Launcher (spec §1) — `trait Launcher`
- `CreateProcessW` with `CREATE_SUSPENDED`, custom environment, job objects.
- Elevation via `ShellExecuteExW` (`runas`) or a manifested helper.
- Compatibility flags via the `__COMPAT_LAYER` environment variable or the
  `AppCompatFlags` registry layer.

## Runtime Monitor (spec §4) — `trait RuntimeMonitor`
- Module list: `CreateToolhelp32Snapshot` / `EnumProcessModulesEx`.
- Counters: `GetProcessMemoryInfo` (PSAPI), `GetGuiResources` (GDI/USER objects),
  `GetProcessHandleCount`, thread/child enumeration.
- Live events: an ETW session (`TraceLogging`/`EventTrace`) for loads/exceptions.

## Crash Dump Engine (spec §6) — `trait CrashDumpEngine`
- Enable per-app dumps under
  `HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\<app>.exe`
  (`DumpType`, `DumpFolder`, `DumpCount`).
- Find the newest `.dmp`, then read it: `DbgHelp!MiniDumpReadDumpStream`
  (Exception + Module + Thread streams) or drive `DbgEng` (`IDebugClient`) for a
  full `!analyze -v`-style summary. Fill in `DumpSummary { exception_code,
  faulting_module, stack }` and hand it to the correlation engine.

## Event Log Analyzer (spec §7) — `trait EventLogAnalyzer`
- Query the Application log for **Application Error (1000)**,
  **Application Hang (1002)** and **Windows Error Reporting (1001)** via
  `EvtQuery`/`EvtNext` with an XPath filter on the app name.
- Extract Faulting application, Faulting **module**, Exception **code** and Fault
  offset — exactly the `--exception` / `--module` inputs the CLI already accepts.

## Registry / Compatibility / Network / DirectX-install (spec §8, §12, §15, §17)
- Registry: `RegGetValueW` for compat flags, install state, file associations.
- Runtime install-state: check the redistributable registry keys / `WinSxS` /
  `%WINDIR%\Microsoft.NET` to confirm a *detected* requirement is actually met.
- Network: `WSAStartup` probes, `INetFwPolicy2` firewall rules, `WinHTTP` proxy.
- DirectX: `D3D11CreateDevice` feature levels, `IDXGIFactory` adapters, driver
  version from the registry / `DXGI`.

## Wiring it up
`analyze_bytes` already accepts an exception code + faulting module through
`Options`. A Windows front-end should: run the static core → gather live data via
these traits → pass the real exception/module (and future stack data) into
correlation → render. No core changes required.
