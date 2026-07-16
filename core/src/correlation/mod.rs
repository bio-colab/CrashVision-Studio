//! The correlation engine — CrashVision's "analysis brain".
//!
//! The spec calls for an AI Analysis Engine. This is a *transparent,
//! deterministic* rule engine that fuses signals from every analyzer into
//! ranked, confidence-scored hypotheses with concrete fixes. It is honest about
//! being rule-based (no black box), and it is the natural place to later bolt on
//! an ONNX/LLM ranking layer — the [`Hypothesis`] contract stays identical.
//!
//! Design: each rule inspects the accumulated evidence and, when it fires,
//! emits a hypothesis with a base confidence. Confidence is nudged up when
//! independent signals agree (e.g. a DLL-not-found exception code *and* a
//! detected missing VC++ runtime).

pub mod rules;

use crate::deps::DepReport;
use crate::exceptions;
use crate::model::{Hypothesis, IntegrityInfo, PeInfo, Severity};

/// Extra runtime context the caller may supply (from Event Viewer/WER/user).
#[derive(Default)]
pub struct Context {
    /// e.g. "0xC0000005" — an exception code the user pasted or that WER logged.
    pub exception_code: Option<u32>,
    /// e.g. "nvspcap64.dll" — the faulting module from Event Viewer.
    pub faulting_module: Option<String>,
}

pub fn correlate(
    pe: &PeInfo,
    integrity: &IntegrityInfo,
    deps: &DepReport,
    ctx: &Context,
) -> Vec<Hypothesis> {
    let mut hyps: Vec<Hypothesis> = Vec::new();

    let exc = ctx.exception_code.and_then(exceptions::lookup);
    let is_loader_failure = matches!(
        ctx.exception_code,
        Some(0xC0000135) | Some(0xC0000139) | Some(0xC000007B) | Some(0xC0000138)
            | Some(0xC06D007E) | Some(0xC0150002)
    );

    // Rule 0 — The image isn't a valid PE at all. This outranks everything:
    // no amount of runtime tinkering fixes a truncated or corrupted download,
    // and it's one of the most common real-world "it won't start" causes.
    if !pe.is_pe {
        let tiny = integrity.size < 4096;
        hyps.push(Hypothesis {
            id: "corrupt-image".into(),
            title: "File is not a valid Windows executable (corrupt or incomplete)".into(),
            confidence: 95,
            severity: Severity::Critical,
            human: format!(
                "This file isn't a usable Windows program. {} Windows cannot run \
                 it, so it will fail instantly or show an error instead of \
                 starting.",
                if tiny {
                    "It is also suspiciously small, which usually means the \
                     download was interrupted."
                } else {
                    "It is most likely an interrupted/corrupted download, a file \
                     damaged by antivirus, or not actually an .exe."
                }
            ),
            technical: format!(
                "PE parsing failed: the DOS 'MZ' stub and/or the 'PE\\0\\0' \
                 header could not be validated. File size {} bytes, SHA-256 {}.",
                integrity.size, integrity.sha256
            ),
            fixes: vec![
                "Re-download the file from the official source.".into(),
                "Check antivirus quarantine — AV sometimes truncates or replaces files.".into(),
                "Verify/repair the installation (Steam: Verify Integrity of Game Files).".into(),
                "Compare the SHA-256 above against the publisher's published hash.".into(),
                "Confirm the file really is a Windows .exe/.dll and not a renamed archive or script.".into(),
            ],
        });
        // Nothing else can be inferred from an unparsable image.
        return hyps;
    }

    // Rule 1 — Missing / mismatched runtime dependency.
    if !deps.requirements.is_empty() {
        let mut confidence = 55u8;
        let mut severity = Severity::High;
        if is_loader_failure {
            confidence = 92;
            severity = Severity::Critical;
        }
        let mut fixes: Vec<String> = deps
            .requirements
            .iter()
            .map(|r| format!("Install: {} ({})", r.redistributable, r.hint))
            .collect();
        fixes.push("Install both x86 and x64 redistributables where applicable.".into());
        fixes.push("Verify/repair the application's files.".into());

        hyps.push(Hypothesis {
            id: "missing-runtime".into(),
            title: "Missing or mismatched runtime dependency".into(),
            confidence,
            severity,
            human: "The program relies on Microsoft/graphics runtimes that may \
                not be installed or may be the wrong version. When a required \
                DLL is missing the program usually fails before its window even \
                appears."
                .into(),
            technical: format!(
                "Import/CLR analysis indicates dependence on: {}.{}",
                deps.requirements
                    .iter()
                    .map(|r| r.family)
                    .collect::<Vec<_>>()
                    .join(", "),
                if is_loader_failure {
                    format!(
                        " The supplied exception ({}) is a loader-stage failure, \
                         which strongly corroborates a dependency problem.",
                        exc.as_ref().map(|e| e.name).unwrap_or("loader error")
                    )
                } else {
                    String::new()
                }
            ),
            fixes,
        });
    }

    // Rule 2 — Architecture / bitness mismatch (0xC000007B is the smoking gun).
    if ctx.exception_code == Some(0xC000007B) {
        hyps.push(Hypothesis {
            id: "bitness-mismatch".into(),
            title: "Architecture (32/64-bit) mismatch — 0xc000007b".into(),
            confidence: 90,
            severity: Severity::Critical,
            human: "Windows reported the classic 0xc000007b error. A program \
                tried to load a DLL of the wrong bitness (a 32-bit app pulling a \
                64-bit DLL, or vice-versa)."
                .into(),
            technical: format!(
                "Target image is {}. STATUS_INVALID_IMAGE_FORMAT means a \
                 dependency's bitness/format didn't match the process.",
                if pe.is_64bit { "64-bit" } else { "32-bit" }
            ),
            fixes: vec![
                "Install BOTH x86 and x64 Visual C++ Redistributables.".into(),
                "Remove any stray DLLs of the wrong bitness from the app folder.".into(),
                "Run `sfc /scannow` to repair system runtime DLLs.".into(),
                "Reinstall/verify the application.".into(),
            ],
        });
    }

    // Rule 3 — .NET runtime requirement.
    if pe.is_dotnet {
        let confidence = if is_loader_failure { 80 } else { 60 };
        hyps.push(Hypothesis {
            id: "dotnet-runtime".into(),
            title: "Requires a specific .NET runtime".into(),
            confidence,
            severity: Severity::High,
            human: "This is a .NET program. If the matching .NET runtime isn't \
                installed it won't start."
                .into(),
            technical: "CLR data directory present → managed assembly. Framework \
                vs .NET (Core) 5+ and the exact major version must match the \
                build target."
                .into(),
            fixes: vec![
                "Install the matching .NET Desktop Runtime (e.g. .NET 6/8) OR .NET Framework 4.8.".into(),
                "Check the app's docs/readme for the exact .NET version.".into(),
            ],
        });
    }

    // Rule 4 — Elevation required by manifest.
    if let Some(level) = &pe.requested_execution_level {
        if level.contains("require") || level.contains("highest") {
            hyps.push(Hypothesis {
                id: "needs-admin".into(),
                title: "Application requests elevation (admin rights)".into(),
                confidence: 50,
                severity: Severity::Medium,
                human: "The app's manifest asks to run as administrator. If it's \
                    started without elevation it can exit immediately or fail to \
                    write its files."
                    .into(),
                technical: format!("Manifest requestedExecutionLevel = {level}."),
                fixes: vec![
                    "Right-click → Run as administrator (or enable it in Properties → Compatibility).".into(),
                    "Ensure the install location is writable / not virtualized.".into(),
                ],
            });
        }
    }

    // Rule 5 — Packed binary / antivirus false-positive angle.
    if integrity.likely_packed {
        hyps.push(Hypothesis {
            id: "packed-av".into(),
            title: "Packed/protected binary — possible AV interference".into(),
            confidence: 40,
            severity: Severity::Medium,
            human: "The executable looks packed or encrypted. Such files are \
                frequently quarantined or blocked by antivirus, which can look \
                exactly like a crash or a silent failure to launch."
                .into(),
            technical: format!(
                "Whole-file entropy {:.2} bits/byte (>7.2). Packers/protectors \
                 and some DRM produce this profile.",
                integrity.entropy
            ),
            fixes: vec![
                "Check antivirus quarantine; add an exclusion if you trust the source.".into(),
                "Re-download from the official source (packed files corrupt easily mid-download).".into(),
            ],
        });
    }

    // Rule 6 — Known injected module implicated as faulting module.
    if let Some(fm) = &ctx.faulting_module {
        if let Some(km) = rules::match_module(fm) {
            hyps.push(Hypothesis {
                id: "injected-module".into(),
                title: format!("{} ({}) implicated", km.product, km.kind),
                confidence: 78,
                severity: Severity::High,
                human: format!(
                    "The crash was reported inside '{fm}', which belongs to \
                     {} — a common source of third-party crashes.",
                    km.product
                ),
                technical: format!(
                    "Faulting module '{fm}' matched known {} component.",
                    km.kind
                ),
                fixes: vec![km.advice.to_string(), "Re-test with that software fully closed.".into()],
            });
        }
    }

    // Rule 7 — Access violation with overlay-class dependencies present.
    if ctx.exception_code == Some(0xC0000005) {
        let overlayish: Vec<String> = deps
            .non_system_unknown
            .iter()
            .filter(|d| rules::match_module(d).is_some())
            .cloned()
            .collect();
        let mut fixes = vec![
            "Disable all overlays (Steam/Discord/NVIDIA/RivaTuner).".into(),
            "Update GPU and audio drivers.".into(),
            "Verify/repair game files.".into(),
        ];
        if !overlayish.is_empty() {
            fixes.insert(
                0,
                format!("Detected overlay/injector modules: {}.", overlayish.join(", ")),
            );
        }
        hyps.push(Hypothesis {
            id: "access-violation".into(),
            title: "Access violation (0xc0000005) at runtime".into(),
            confidence: if overlayish.is_empty() { 45 } else { 65 },
            severity: Severity::High,
            human: "The program crashed reading/writing invalid memory. When it \
                appears mid-session (not at launch), overlays, drivers and \
                corrupted assets are the usual suspects."
                .into(),
            technical: "0xC0000005 is a page-fault access violation; correlate \
                with the faulting module and a crash dump to localize it."
                .into(),
            fixes,
        });
    }

    // Rule 8 — Fold in the exception KB itself as a hypothesis if we have a code
    // that no structural rule already covered well.
    if let Some(e) = &exc {
        let already = hyps.iter().any(|h| {
            matches!(
                (e.code, h.id.as_str()),
                (0xC000007B, "bitness-mismatch")
                    | (0xC0000005, "access-violation")
                    | (0xC0000135, "missing-runtime")
            )
        });
        if !already {
            hyps.push(Hypothesis {
                id: format!("exc-{:08x}", e.code),
                title: format!("{} (0x{:08X})", e.name, e.code),
                confidence: 70,
                severity: Severity::High,
                human: e.human.to_string(),
                technical: e.technical.to_string(),
                fixes: e.fixes.iter().map(|s| s.to_string()).collect(),
            });
        }
    }

    // Rule 9 — Fallback: not enough evidence → tell the user how to get a dump.
    if hyps.is_empty() {
        hyps.push(Hypothesis {
            id: "collect-evidence".into(),
            title: "Not enough evidence yet — collect a crash dump".into(),
            confidence: 30,
            severity: Severity::Info,
            human: "Static analysis didn't find an obvious cause. To pinpoint it \
                we need the actual crash data from the failing machine."
                .into(),
            technical: "No loader-stage exception, missing-runtime signal, packing \
                or known injector was detected. A user-mode minidump plus the \
                Application event-log entry would localize the fault."
                .into(),
            fixes: vec![
                "Enable WER LocalDumps (see docs/windows-runtime.md) and reproduce the crash.".into(),
                "Open Event Viewer → Windows Logs → Application; note the Exception code and Faulting module.".into(),
                "Re-run: `crashvision explain <exception-code>` with that code.".into(),
            ],
        });
    }

    // Rank: confidence desc, then severity desc.
    hyps.sort_by(|a, b| {
        b.confidence
            .cmp(&a.confidence)
            .then(b.severity.cmp(&a.severity))
    });
    hyps
}
