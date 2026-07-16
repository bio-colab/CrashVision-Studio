//! A tiny JSON serializer + the JSON report backend. Hand-rolled so the crate
//! stays dependency-free; output is compact, valid, and deterministic.

use crate::model::AnalysisReport;

/// Escape a string per the JSON spec.
pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn kv_str(k: &str, v: &str) -> String {
    format!("\"{}\":\"{}\"", esc(k), esc(v))
}

pub fn render(r: &AnalysisReport) -> String {
    let mut s = String::new();
    s.push('{');
    s.push_str(&kv_str("tool", "crashvision-core"));
    s.push(',');
    s.push_str(&kv_str("tool_version", &r.tool_version));
    s.push(',');
    s.push_str(&kv_str("target", &r.target));
    s.push(',');
    s.push_str(&kv_str("generated_utc", &r.generated_utc));
    s.push(',');
    s.push_str(&kv_str("top_severity", r.top_severity().as_str()));

    // integrity
    s.push_str(",\"integrity\":{");
    s.push_str(&kv_str("sha256", &r.integrity.sha256));
    s.push_str(&format!(",\"size\":{}", r.integrity.size));
    s.push_str(&format!(",\"entropy\":{:.4}", r.integrity.entropy));
    s.push_str(&format!(",\"likely_packed\":{}", r.integrity.likely_packed));
    s.push('}');

    // pe
    let pe = &r.pe;
    s.push_str(",\"pe\":{");
    s.push_str(&format!("\"is_pe\":{}", pe.is_pe));
    s.push(',');
    s.push_str(&kv_str("machine", &pe.machine));
    s.push_str(&format!(",\"is_64bit\":{}", pe.is_64bit));
    s.push(',');
    s.push_str(&kv_str("subsystem", &pe.subsystem));
    s.push_str(&format!(",\"is_dll\":{}", pe.is_dll));
    s.push_str(&format!(",\"is_dotnet\":{}", pe.is_dotnet));
    s.push_str(&format!(",\"image_base\":{}", pe.image_base));
    s.push_str(&format!(",\"entry_point\":{}", pe.entry_point));
    s.push_str(&format!(",\"timestamp\":{}", pe.timestamp));
    s.push(',');
    s.push_str(&kv_str("timestamp_human", &pe.timestamp_human));
    s.push_str(&format!(",\"aslr\":{}", pe.aslr));
    s.push_str(&format!(",\"dep_nx\":{}", pe.dep_nx));
    s.push_str(&format!(",\"cfg\":{}", pe.cfg));
    s.push_str(&format!(",\"large_address_aware\":{}", pe.large_address_aware));
    if let Some(l) = &pe.requested_execution_level {
        s.push(',');
        s.push_str(&kv_str("requested_execution_level", l));
    }
    // imports
    s.push_str(",\"imports\":[");
    for (i, m) in pe.imports.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!("\"{}\"", esc(&m.dll)));
    }
    s.push(']');
    s.push('}');

    // findings
    s.push_str(",\"findings\":[");
    for (i, f) in r.findings.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push('{');
        s.push_str(&kv_str("source", &f.source));
        s.push(',');
        s.push_str(&kv_str("severity", f.severity.as_str()));
        s.push(',');
        s.push_str(&kv_str("title", &f.title));
        s.push(',');
        s.push_str(&kv_str("detail", &f.detail));
        s.push('}');
    }
    s.push(']');

    // hypotheses
    s.push_str(",\"hypotheses\":[");
    for (i, h) in r.hypotheses.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push('{');
        s.push_str(&kv_str("id", &h.id));
        s.push(',');
        s.push_str(&kv_str("title", &h.title));
        s.push_str(&format!(",\"confidence\":{}", h.confidence));
        s.push(',');
        s.push_str(&kv_str("severity", h.severity.as_str()));
        s.push(',');
        s.push_str(&kv_str("human", &h.human));
        s.push(',');
        s.push_str(&kv_str("technical", &h.technical));
        s.push_str(",\"fixes\":[");
        for (j, fx) in h.fixes.iter().enumerate() {
            if j > 0 {
                s.push(',');
            }
            s.push_str(&format!("\"{}\"", esc(fx)));
        }
        s.push(']');
        s.push('}');
    }
    s.push(']');

    s.push('}');
    s
}
