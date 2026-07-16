//! Core data model shared across every analyzer and every report backend.
//!
//! The design goal is that each analyzer emits neutral [`Finding`]s ("facts"),
//! and the correlation engine turns correlated facts into ranked
//! [`Hypothesis`] items ("likely causes + fixes"). Reports render both.

use std::fmt;

/// Severity / priority ladder used by both findings and hypotheses.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Severity {
    /// Purely informational context.
    Info,
    /// Worth noting but unlikely to be the crash cause on its own.
    Low,
    /// A plausible contributor to instability.
    Medium,
    /// A likely crash cause.
    High,
    /// Almost certainly prevents the program from running.
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }

    /// A short emoji marker for terminal / markdown output.
    pub fn marker(&self) -> &'static str {
        match self {
            Severity::Info => "ℹ",
            Severity::Low => "·",
            Severity::Medium => "▲",
            Severity::High => "✖",
            Severity::Critical => "⛔",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single neutral observation produced by an analyzer.
#[derive(Clone, Debug)]
pub struct Finding {
    /// Analyzer that produced this, e.g. "pe", "deps", "integrity".
    pub source: String,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
}

impl Finding {
    pub fn new(
        source: &str,
        severity: Severity,
        title: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Finding {
            source: source.to_string(),
            severity,
            title: title.into(),
            detail: detail.into(),
        }
    }
}

/// A ranked, actionable candidate cause produced by the correlation engine.
#[derive(Clone, Debug)]
pub struct Hypothesis {
    pub id: String,
    pub title: String,
    /// Confidence 0..=100.
    pub confidence: u8,
    pub severity: Severity,
    /// Plain-language explanation aimed at end users.
    pub human: String,
    /// Deep explanation aimed at engineers.
    pub technical: String,
    /// Ordered, concrete remediation steps.
    pub fixes: Vec<String>,
}

/// Everything known about the analyzed target's PE image.
#[derive(Clone, Debug, Default)]
pub struct PeInfo {
    pub is_pe: bool,
    pub machine: String,
    pub is_64bit: bool,
    pub subsystem: String,
    pub is_dll: bool,
    pub is_dotnet: bool,
    pub image_base: u64,
    pub entry_point: u32,
    pub size_of_image: u32,
    pub timestamp: u32,
    pub timestamp_human: String,
    pub checksum: u32,
    pub linker: String,
    pub compiler_hint: String,
    pub large_address_aware: bool,
    pub aslr: bool,
    pub dep_nx: bool,
    pub high_entropy_va: bool,
    pub no_seh: bool,
    pub cfg: bool,
    pub force_integrity: bool,
    pub appcontainer: bool,
    pub sections: Vec<SectionInfo>,
    pub imports: Vec<ImportedModule>,
    pub exports: Vec<String>,
    pub has_manifest_resource: bool,
    pub requested_execution_level: Option<String>,
    pub delay_imports: Vec<String>,
    pub has_tls: bool,
    pub has_relocs: bool,
    pub has_resources: bool,
}

#[derive(Clone, Debug)]
pub struct SectionInfo {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub characteristics: u32,
    pub entropy: f64,
    pub executable: bool,
    pub writable: bool,
}

#[derive(Clone, Debug)]
pub struct ImportedModule {
    pub dll: String,
    pub functions: Vec<String>,
}

/// File-level integrity facts.
#[derive(Clone, Debug, Default)]
pub struct IntegrityInfo {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub entropy: f64,
    pub likely_packed: bool,
}

/// The complete analysis result, ready to be rendered by any report backend.
#[derive(Clone, Debug, Default)]
pub struct AnalysisReport {
    pub tool_version: String,
    pub target: String,
    pub generated_utc: String,
    pub integrity: IntegrityInfo,
    pub pe: PeInfo,
    pub findings: Vec<Finding>,
    pub hypotheses: Vec<Hypothesis>,
    /// Additional executables discovered when a folder was analyzed.
    pub sibling_executables: Vec<String>,
}

impl AnalysisReport {
    /// Highest severity present among findings/hypotheses (for a headline).
    pub fn top_severity(&self) -> Severity {
        let f = self.findings.iter().map(|f| f.severity).max();
        let h = self.hypotheses.iter().map(|h| h.severity).max();
        f.max(h).unwrap_or(Severity::Info)
    }
}
