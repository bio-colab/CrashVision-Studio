//! CrashVision core — a cross-platform, dependency-free static crash-diagnostics
//! engine for Windows executables.
//!
//! The public entry point is [`analyze_path`], which reads a file (or picks the
//! primary executable in a folder), runs every static analyzer, correlates the
//! evidence into ranked hypotheses, and returns a fully-populated
//! [`model::AnalysisReport`] that any report backend can render.

pub mod correlation;
pub mod deps;
pub mod exceptions;
pub mod integrity;
pub mod model;
pub mod pe;
pub mod platform;
pub mod report;
pub mod runtimes;
mod util;

use std::fs;
use std::path::Path;

use correlation::Context;
use model::AnalysisReport;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Options controlling an analysis run.
#[derive(Default)]
pub struct Options {
    /// An exception code (e.g. from Event Viewer) to fold into correlation.
    pub exception_code: Option<u32>,
    /// A faulting module name (e.g. from Event Viewer) to fold into correlation.
    pub faulting_module: Option<String>,
}

/// Analyze a path (file or directory) and produce a complete report.
pub fn analyze_path(path: &str, opts: &Options) -> std::io::Result<AnalysisReport> {
    let p = Path::new(path);
    let (target_path, siblings) = if p.is_dir() {
        resolve_primary_executable(p)?
    } else {
        (path.to_string(), Vec::new())
    };

    let data = fs::read(&target_path)?;
    Ok(analyze_bytes(&target_path, &data, siblings, opts))
}

/// Analyze an in-memory buffer (useful for tests and embedding).
pub fn analyze_bytes(
    target: &str,
    data: &[u8],
    siblings: Vec<String>,
    opts: &Options,
) -> AnalysisReport {
    let mut report = AnalysisReport {
        tool_version: VERSION.to_string(),
        target: target.to_string(),
        generated_utc: now_utc_string(),
        sibling_executables: siblings,
        ..Default::default()
    };

    // 1. Integrity.
    let (integrity, mut f_integrity) = integrity::analyze(target, data);
    report.integrity = integrity;
    report.findings.append(&mut f_integrity);

    // 2. PE.
    let (pe, mut f_pe) = pe::analyze(data);
    report.pe = pe;
    report.findings.append(&mut f_pe);

    // 3. Dependencies (only meaningful if it parsed as PE).
    let dep_report = if report.pe.is_pe {
        let (dr, mut f_deps) = deps::analyze(&report.pe);
        report.findings.append(&mut f_deps);
        dr
    } else {
        deps::DepReport {
            requirements: Vec::new(),
            graphics_apis: Vec::new(),
            audio_apis: Vec::new(),
            non_system_unknown: Vec::new(),
        }
    };

    // 4. Correlation → ranked hypotheses.
    let ctx = Context {
        exception_code: opts.exception_code,
        faulting_module: opts.faulting_module.clone(),
    };
    report.hypotheses = correlation::correlate(&report.pe, &report.integrity, &dep_report, &ctx);

    report
}

/// Pick the "primary" executable in a folder: prefer a non-redistributable EXE,
/// break ties by largest file. Returns (primary_path, other_exe_paths).
fn resolve_primary_executable(dir: &Path) -> std::io::Result<(String, Vec<String>)> {
    let mut exes: Vec<(String, u64)> = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("exe")) == Some(true) {
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            exes.push((path.to_string_lossy().into_owned(), size));
        }
    }
    if exes.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no .exe files found in the folder",
        ));
    }

    let is_redist = |name: &str| {
        let n = name.to_ascii_lowercase();
        ["vcredist", "vc_redist", "unins", "setup", "dxsetup", "dotnet", "redist", "crashpad"]
            .iter()
            .any(|k| n.contains(k))
    };

    exes.sort_by(|a, b| {
        let ar = is_redist(&a.0);
        let br = is_redist(&b.0);
        ar.cmp(&br).then(b.1.cmp(&a.1)) // non-redist first, then largest
    });

    let primary = exes[0].0.clone();
    let siblings = exes.iter().skip(1).map(|(p, _)| p.clone()).collect();
    Ok((primary, siblings))
}

/// A dependency-free UTC timestamp string (seconds precision).
fn now_utc_string() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let (y, mo, d) = civil_from_days(days as i64);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02} UTC")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}
