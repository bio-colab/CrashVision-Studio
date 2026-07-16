//! File-integrity analyzer: SHA-256, size and a whole-file entropy heuristic
//! used to flag packed / encrypted binaries (which frequently trigger false
//! antivirus detections and confusing crashes).

pub mod sha256;

use crate::model::{Finding, IntegrityInfo, Severity};
use crate::util::shannon_entropy;

/// Compute integrity facts for a raw file buffer.
pub fn analyze(path: &str, data: &[u8]) -> (IntegrityInfo, Vec<Finding>) {
    let digest = sha256::hex_digest(data);
    let entropy = shannon_entropy(data);
    let likely_packed = entropy > 7.2 && data.len() > 4096;

    let info = IntegrityInfo {
        path: path.to_string(),
        size: data.len() as u64,
        sha256: digest.clone(),
        entropy,
        likely_packed,
    };

    let mut findings = Vec::new();
    findings.push(Finding::new(
        "integrity",
        Severity::Info,
        "SHA-256",
        digest,
    ));
    findings.push(Finding::new(
        "integrity",
        Severity::Info,
        "File size",
        format!("{} bytes ({:.2} MiB)", info.size, info.size as f64 / 1_048_576.0),
    ));
    findings.push(Finding::new(
        "integrity",
        Severity::Info,
        "Whole-file entropy",
        format!("{:.3} bits/byte", entropy),
    ));

    if likely_packed {
        findings.push(Finding::new(
            "integrity",
            Severity::Medium,
            "High entropy — likely packed/compressed/encrypted",
            "Overall entropy is very high, which is typical of packers (UPX, \
             Themida, VMProtect), installers, or encrypted payloads. Packed \
             binaries can crash under debuggers/overlays and often trip \
             antivirus heuristics.",
        ));
    }

    (info, findings)
}
