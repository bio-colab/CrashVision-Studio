//! Report backends and shareable-post generators.

pub mod html;
pub mod json;
pub mod markdown;

use crate::model::AnalysisReport;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Json,
    Markdown,
    Html,
}

impl Format {
    pub fn parse(s: &str) -> Option<Format> {
        match s.to_ascii_lowercase().as_str() {
            "json" => Some(Format::Json),
            "md" | "markdown" => Some(Format::Markdown),
            "html" => Some(Format::Html),
            _ => None,
        }
    }
    pub fn ext(&self) -> &'static str {
        match self {
            Format::Json => "json",
            Format::Markdown => "md",
            Format::Html => "html",
        }
    }
}

pub fn render(r: &AnalysisReport, fmt: Format) -> String {
    match fmt {
        Format::Json => json::render(r),
        Format::Markdown => markdown::render(r),
        Format::Html => html::render(r),
    }
}

/// A short, community-ready support post summarizing the top cause.
pub fn support_post(r: &AnalysisReport) -> String {
    let top = r.hypotheses.first();
    let mut s = String::new();
    s.push_str("**Crash help — CrashVision diagnosis**\n\n");
    s.push_str(&format!(
        "App: `{}`\nArch: {} · {}\n\n",
        r.target,
        r.pe.machine,
        if r.pe.is_dotnet { ".NET" } else { "native" }
    ));
    if let Some(h) = top {
        s.push_str(&format!(
            "Most likely cause ({}%): **{}**\n\n{}\n\nTried/­to try:\n",
            h.confidence, h.title, h.human
        ));
        for fx in &h.fixes {
            s.push_str(&format!("- {fx}\n"));
        }
    } else {
        s.push_str("No clear cause found yet; attaching full report.\n");
    }
    s.push_str(&format!("\nSHA-256: `{}`\n", r.integrity.sha256));
    s
}
