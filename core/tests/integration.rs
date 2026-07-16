//! End-to-end tests that build a minimal-but-valid PE image in memory and run
//! the full analysis pipeline over it. No real .exe files are needed, so the
//! tests run anywhere.

use crashvision_core::model::Severity;
use crashvision_core::report::{self, Format};
use crashvision_core::{analyze_bytes, Options};

/// Construct a tiny PE32+ (x64 GUI EXE) with one section and one import
/// (vcruntime140.dll) so the pipeline has something realistic to chew on.
fn synthetic_pe() -> Vec<u8> {
    // Layout (file offsets):
    //   0x000 DOS header (e_lfanew -> 0x80)
    //   0x080 PE sig + COFF + optional header + 1 section header
    //   0x400 .rdata raw data: import descriptor, thunks, names
    let mut buf = vec![0u8; 0x600];

    // ---- DOS header ----
    buf[0] = b'M';
    buf[1] = b'Z';
    write_u32(&mut buf, 0x3c, 0x80); // e_lfanew

    let pe = 0x80usize;
    // ---- PE signature ----
    buf[pe] = b'P';
    buf[pe + 1] = b'E';
    // COFF header at pe+4
    let coff = pe + 4;
    write_u16(&mut buf, coff, 0x8664); // machine x64
    write_u16(&mut buf, coff + 2, 1); // NumberOfSections
    write_u32(&mut buf, coff + 4, 0x5F5E_0100); // timestamp (some 2020-ish value)
    write_u16(&mut buf, coff + 16, 240); // SizeOfOptionalHeader (PE32+)
    write_u16(&mut buf, coff + 18, 0x0022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    // ---- Optional header (PE32+) ----
    let opt = coff + 20;
    write_u16(&mut buf, opt, 0x20b); // magic PE32+
    buf[opt + 2] = 14; // MajorLinkerVersion
    write_u32(&mut buf, opt + 16, 0x1000); // AddressOfEntryPoint
    write_u64(&mut buf, opt + 24, 0x1_4000_0000); // ImageBase
    write_u32(&mut buf, opt + 56, 0x4000); // SizeOfImage
    write_u32(&mut buf, opt + 64, 0); // CheckSum
    write_u16(&mut buf, opt + 68, 2); // Subsystem = GUI
    write_u16(&mut buf, opt + 70, 0x4160); // DllChars: HIGH_ENTROPY|DYNAMIC_BASE|NX_COMPAT|GUARD_CF
    write_u32(&mut buf, opt + 108, 16); // NumberOfRvaAndSizes

    // Data directory [1] = Import table (RVA + size). Section maps RVA 0x2000 -> file 0x400.
    let dirs = opt + 112;
    let import_rva = 0x2000u32;
    write_u32(&mut buf, dirs + 1 * 8, import_rva);
    write_u32(&mut buf, dirs + 1 * 8 + 4, 40);

    // ---- Section header (immediately after optional header) ----
    let sec = opt + 240;
    let name = b".rdata\0\0";
    buf[sec..sec + 8].copy_from_slice(name);
    write_u32(&mut buf, sec + 8, 0x200); // VirtualSize
    write_u32(&mut buf, sec + 12, 0x2000); // VirtualAddress
    write_u32(&mut buf, sec + 16, 0x200); // SizeOfRawData
    write_u32(&mut buf, sec + 20, 0x400); // PointerToRawData
    write_u32(&mut buf, sec + 36, 0x4000_0040); // INITIALIZED_DATA | READ

    // ---- .rdata contents at file 0x400 (RVA 0x2000) ----
    // Import descriptor (20 bytes) at RVA 0x2000:
    //   OriginalFirstThunk -> 0x2028, Name -> 0x2040, FirstThunk -> 0x2028
    let idesc = 0x400usize;
    write_u32(&mut buf, idesc, 0x2028); // OriginalFirstThunk (ILT)
    write_u32(&mut buf, idesc + 12, 0x2040); // Name RVA
    write_u32(&mut buf, idesc + 16, 0x2028); // FirstThunk
    // terminator descriptor is already zeroed (idesc+20..)

    // ILT at RVA 0x2028 (file 0x428): one thunk -> IMAGE_IMPORT_BY_NAME at 0x2050, then null.
    write_u64(&mut buf, 0x428, 0x2050);
    write_u64(&mut buf, 0x430, 0);

    // DLL name at RVA 0x2040 (file 0x440).
    let dll = b"vcruntime140.dll\0";
    buf[0x440..0x440 + dll.len()].copy_from_slice(dll);

    // IMAGE_IMPORT_BY_NAME at RVA 0x2050 (file 0x450): u16 hint + name.
    let func = b"memcpy\0";
    write_u16(&mut buf, 0x450, 0);
    buf[0x452..0x452 + func.len()].copy_from_slice(func);

    buf
}

fn write_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn write_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn write_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[test]
fn parses_synthetic_pe_headers() {
    let data = synthetic_pe();
    let report = analyze_bytes("synthetic.exe", &data, vec![], &Options::default());
    assert!(report.pe.is_pe, "should be recognized as PE");
    assert!(report.pe.is_64bit, "machine is x64");
    assert_eq!(report.pe.subsystem, "Windows GUI");
    assert!(report.pe.aslr && report.pe.dep_nx && report.pe.cfg);
    assert!(report.pe.large_address_aware);
    assert_eq!(report.pe.image_base, 0x1_4000_0000);
}

#[test]
fn parses_import_table() {
    let data = synthetic_pe();
    let report = analyze_bytes("synthetic.exe", &data, vec![], &Options::default());
    let dlls: Vec<&str> = report.pe.imports.iter().map(|m| m.dll.as_str()).collect();
    assert!(dlls.contains(&"vcruntime140.dll"), "imports: {dlls:?}");
    let vc = report
        .pe
        .imports
        .iter()
        .find(|m| m.dll == "vcruntime140.dll")
        .unwrap();
    assert!(vc.functions.iter().any(|f| f == "memcpy"), "funcs: {:?}", vc.functions);
}

#[test]
fn detects_vc_runtime_requirement_and_hypothesis() {
    let data = synthetic_pe();
    let report = analyze_bytes("synthetic.exe", &data, vec![], &Options::default());
    // A VC++ runtime dependency should surface as a finding and a hypothesis.
    assert!(report
        .findings
        .iter()
        .any(|f| f.title.contains("Visual C++")));
    assert!(report
        .hypotheses
        .iter()
        .any(|h| h.id == "missing-runtime"));
}

#[test]
fn loader_exception_boosts_missing_runtime_confidence() {
    let data = synthetic_pe();
    let base = analyze_bytes("synthetic.exe", &data, vec![], &Options::default());
    let with_exc = analyze_bytes(
        "synthetic.exe",
        &data,
        vec![],
        &Options {
            exception_code: Some(0xC0000135),
            faulting_module: None,
        },
    );
    let b = base.hypotheses.iter().find(|h| h.id == "missing-runtime").unwrap();
    let w = with_exc.hypotheses.iter().find(|h| h.id == "missing-runtime").unwrap();
    assert!(w.confidence > b.confidence, "{} !> {}", w.confidence, b.confidence);
}

#[test]
fn non_pe_input_is_reported_cleanly() {
    let data = b"#!/bin/sh\necho hi\n";
    let report = analyze_bytes("script.sh", data, vec![], &Options::default());
    assert!(!report.pe.is_pe);
    assert!(report
        .findings
        .iter()
        .any(|f| f.title.contains("Not a PE")));
    // Should produce the corrupt-image hypothesis, never panic.
    assert!(report.hypotheses.iter().any(|h| h.id == "corrupt-image"));
    assert_eq!(report.top_severity(), Severity::Critical);
}

#[test]
fn truncated_pe_does_not_panic_and_flags_corruption() {
    let full = synthetic_pe();
    // Truncate at many boundaries; every one must survive and be diagnosed.
    for n in [0usize, 1, 2, 0x3c, 0x40, 0x80, 0x84, 0x90, 0x100, 0x200, 0x410] {
        let report = analyze_bytes("trunc.exe", &full[..n.min(full.len())], vec![], &Options::default());
        assert!(!report.hypotheses.is_empty(), "no hypothesis for len {n}");
        if !report.pe.is_pe {
            assert!(
                report.hypotheses.iter().any(|h| h.id == "corrupt-image"),
                "len {n} should be flagged corrupt"
            );
        }
    }
}

#[test]
fn all_report_formats_render() {
    let data = synthetic_pe();
    let report = analyze_bytes("synthetic.exe", &data, vec![], &Options::default());
    let json = report::render(&report, Format::Json);
    assert!(json.starts_with('{') && json.trim_end().ends_with('}'));
    assert!(json.contains("\"hypotheses\""));
    let md = report::render(&report, Format::Markdown);
    assert!(md.contains("# CrashVision Diagnostic Report"));
    let html = report::render(&report, Format::Html);
    assert!(html.contains("<!doctype html>"));
}

#[test]
fn bitness_mismatch_exception_recognized() {
    let data = synthetic_pe();
    let report = analyze_bytes(
        "synthetic.exe",
        &data,
        vec![],
        &Options {
            exception_code: Some(0xC000007B),
            faulting_module: None,
        },
    );
    assert!(report.hypotheses.iter().any(|h| h.id == "bitness-mismatch"));
}
