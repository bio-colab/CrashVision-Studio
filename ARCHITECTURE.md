# Architecture

CrashVision Studio is layered so that platform-independent analysis logic is
completely decoupled from OS-specific plumbing and from presentation.

## Layers

1. **Entry (`lib.rs`, `main.rs`)** — `analyze_path` / `analyze_bytes` orchestrate
   a run; the CLI is a thin wrapper. The library is the real API and is embeddable.
2. **Analyzers (`pe`, `integrity`, `deps`)** — pure, static, cross-platform. Each
   consumes bytes and emits neutral `Finding`s plus structured facts.
3. **Knowledge bases (`exceptions`, `runtimes`, `correlation::rules`)** — curated
   data (exception codes, runtime→redistributable mapping, known injected modules).
4. **Correlation (`correlation`)** — a transparent, deterministic rule engine that
   fuses facts + optional runtime context (exception code, faulting module) into
   ranked, confidence-scored `Hypothesis` items.
5. **Reports (`report`)** — render the shared `AnalysisReport` model to terminal,
   JSON, Markdown, HTML, and community support posts.
6. **Platform (`platform`)** — trait definitions for the Windows-only *runtime*
   features (launching, live monitoring, dump reading, event logs). The default
   implementation returns `Unsupported`; a `cfg(windows)` native backend fulfils
   the same traits without touching any other layer.

## Data model (`model.rs`)

```
Finding      { source, severity, title, detail }          // a neutral fact
Hypothesis   { id, title, confidence, severity,
               human, technical, fixes[] }                 // a ranked cause+fix
AnalysisReport { target, integrity, pe, findings[],
                 hypotheses[], sibling_executables[] }     // the whole result
```

Everything downstream (every report backend, every future GUI) depends only on
this model, never on the analyzers directly. That is what keeps UI out of
business logic.

## Design rules

- **No `unsafe`, no panics on malicious input.** All byte access goes through a
  bounds-checked `Reader`; a truncated/hostile PE yields partial results, never a
  crash.
- **Zero external dependencies** in the core. SHA-256, the PE parser and the JSON
  writer are implemented from scratch — small attack surface for a
  security-adjacent tool, and a fully offline build.
- **Determinism.** Same input ⇒ byte-identical reports (a spec goal). No wall-clock
  values leak into analysis, only into the `generated_utc` header field.
- **Honesty over stubs.** Unimplemented Windows features are *typed interfaces*
  that return a clear `Unsupported` error, not fake success.

## Extending

- New static analyzer → add a module that returns `(Facts, Vec<Finding>)`, call it
  from `analyze_bytes`, and (optionally) add correlation rules.
- New Windows runtime feature → implement the relevant `platform` trait behind
  `cfg(windows)`; see `docs/windows-runtime.md`.
- New report format → add a backend in `report` and a `Format` variant.
