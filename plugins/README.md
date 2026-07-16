# Plugin architecture

CrashVision plugins add new analyzers **without recompiling the core**. The
contract is deliberately language-agnostic: a plugin is any executable that
speaks one JSON request/response exchange over **stdin/stdout**. That lets people
write plugins in Python, Rust, C#, or a native DLL wrapper — anything that can
read stdin and print JSON.

> Status: the contract and an example are provided here. The dynamic loader that
> discovers and runs plugins during an analysis is a roadmap item (see ROADMAP).

## Contract

The host sends the plugin a JSON object on stdin:

```json
{
  "schema": "crashvision.plugin.v1",
  "target": "C:\\Games\\Foo\\foo.exe",
  "sha256": "….",
  "pe": { "machine": "x64 (AMD64)", "is_64bit": true, "is_dotnet": false,
          "imports": ["KERNEL32.dll", "vcruntime140.dll"] },
  "context": { "exception_code": "0xC0000005", "faulting_module": "nvspcap64.dll" }
}
```

The plugin replies on stdout with findings and/or hypotheses:

```json
{
  "schema": "crashvision.plugin.v1",
  "plugin": "my-analyzer",
  "findings": [
    { "source": "my-analyzer", "severity": "MEDIUM",
      "title": "Foo config invalid", "detail": "…" }
  ],
  "hypotheses": [
    { "id": "foo-bad-config", "title": "Corrupt Foo config",
      "confidence": 60, "severity": "HIGH",
      "human": "…", "technical": "…",
      "fixes": ["Delete %APPDATA%\\Foo\\config.ini"] }
  ]
}
```

`severity` is one of `INFO LOW MEDIUM HIGH CRITICAL`. The host merges the
plugin's findings/hypotheses into the report and re-ranks by confidence.

## Manifest

Each plugin ships a `plugin.json` beside it:

```json
{
  "schema": "crashvision.plugin.v1",
  "name": "my-analyzer",
  "version": "0.1.0",
  "run": ["python3", "my_analyzer.py"],
  "applies_when": { "is_dotnet": false }
}
```

## Example

See [`example_python_plugin.py`](example_python_plugin.py) — a ~30-line analyzer
that flags a missing Visual C++ runtime from the imports it's handed. Test it
manually:

```bash
echo '{"pe":{"imports":["vcruntime140.dll"]}}' | python3 example_python_plugin.py
```
