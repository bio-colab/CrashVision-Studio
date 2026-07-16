//! Static dependency analyzer.
//!
//! We can't perform Windows' full runtime DLL search here (that requires the
//! target OS), but we CAN read the import table and classify every dependency,
//! surfacing the runtimes the user most likely needs and any obvious risks.
//! Full on-disk/search-path resolution is a Windows-only roadmap item.

use crate::model::{Finding, PeInfo, Severity};
use crate::runtimes::{self, RuntimeRequirement};

/// Result of dependency classification.
pub struct DepReport {
    pub requirements: Vec<RuntimeRequirement>,
    pub graphics_apis: Vec<String>,
    pub audio_apis: Vec<String>,
    pub non_system_unknown: Vec<String>,
}

pub fn analyze(pe: &PeInfo) -> (DepReport, Vec<Finding>) {
    let mut findings = Vec::new();
    let mut requirements: Vec<RuntimeRequirement> = Vec::new();
    let mut graphics = Vec::new();
    let mut audio = Vec::new();
    let mut unknown = Vec::new();

    let mut all_dlls: Vec<String> = pe.imports.iter().map(|m| m.dll.clone()).collect();
    all_dlls.extend(pe.delay_imports.iter().cloned());

    for dll in &all_dlls {
        if let Some(req) = runtimes::classify(dll) {
            match req.family {
                "DirectX 9" | "DirectX 10" | "DirectX 11" | "DirectX 12" | "DXGI"
                | "Vulkan" | "OpenGL" | "DirectX D3DX helper" => {
                    if !graphics.contains(&req.family.to_string()) {
                        graphics.push(req.family.to_string());
                    }
                }
                "OpenAL" | "FMOD audio" | "XAudio2 (DirectX Audio)" => {
                    if !audio.contains(&req.family.to_string()) {
                        audio.push(req.family.to_string());
                    }
                }
                _ => {}
            }
            if !requirements.iter().any(|r| r.redistributable == req.redistributable) {
                requirements.push(req);
            }
        } else if !runtimes::is_core_system_dll(dll) {
            unknown.push(dll.clone());
        }
    }

    // .NET from the CLR header even if mscoree isn't a classic import.
    if pe.is_dotnet && !requirements.iter().any(|r| r.family.starts_with(".NET")) {
        findings.push(Finding::new(
            "deps",
            Severity::High,
            "Requires the .NET runtime",
            "This is a managed .NET assembly. Install the matching .NET \
             Framework or .NET Desktop Runtime, or launch fails with a \
             runtime-not-found error.",
        ));
    }

    for req in &requirements {
        let sev = match req.family {
            "Visual C++ Runtime" | "Universal CRT" | ".NET Framework"
            | ".NET Core / .NET 5+" | "Visual C++ MFC Runtime" => Severity::High,
            _ => Severity::Medium,
        };
        findings.push(Finding::new(
            "deps",
            sev,
            format!("Depends on {} (via {})", req.family, req.dll),
            format!("Likely needs: {}. {}", req.redistributable, req.hint),
        ));
    }

    if !graphics.is_empty() {
        findings.push(Finding::new(
            "deps",
            Severity::Info,
            "Graphics APIs used",
            format!("{} — ensure current GPU drivers.", graphics.join(", ")),
        ));
    }
    if !audio.is_empty() {
        findings.push(Finding::new(
            "deps",
            Severity::Info,
            "Audio APIs used",
            audio.join(", "),
        ));
    }

    if !unknown.is_empty() {
        let shown: Vec<String> = unknown.iter().take(30).cloned().collect();
        findings.push(Finding::new(
            "deps",
            Severity::Info,
            "Bundled / third-party dependencies",
            format!(
                "These non-system DLLs must be present next to the executable \
                 (or on PATH): {}{}",
                shown.join(", "),
                if unknown.len() > 30 {
                    format!(" … (+{} more)", unknown.len() - 30)
                } else {
                    String::new()
                }
            ),
        ));
    }

    if all_dlls.is_empty() {
        findings.push(Finding::new(
            "deps",
            Severity::Medium,
            "No imports readable",
            "The import table is empty or unreadable. This is normal for fully \
             static builds, but also happens with packed/protected executables \
             where dependencies are resolved at runtime — those can fail in \
             ways static analysis cannot predict.",
        ));
    }

    (
        DepReport {
            requirements,
            graphics_apis: graphics,
            audio_apis: audio,
            non_system_unknown: unknown,
        },
        findings,
    )
}
