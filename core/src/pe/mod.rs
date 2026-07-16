//! A from-scratch PE/PE32+ parser.
//!
//! Scope: everything that can be learned *statically* from the image without
//! running it — architecture, subsystem, mitigations (ASLR/DEP/CFG…), the
//! import table (which drives dependency + runtime detection), exports, .NET
//! detection, section entropy and the embedded application manifest.
//!
//! Robustness: the parser is fully bounds-checked via [`crate::util::Reader`]
//! and returns partial results rather than panicking on malformed input.

use crate::model::{Finding, ImportedModule, PeInfo, SectionInfo, Severity};
use crate::util::{contains_ascii_ci, shannon_entropy, Reader};

// --- COFF machine types ---------------------------------------------------
const IMAGE_FILE_MACHINE_I386: u16 = 0x014c;
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_FILE_MACHINE_ARM64: u16 = 0xaa64;
const IMAGE_FILE_MACHINE_ARM: u16 = 0x01c0;
const IMAGE_FILE_MACHINE_ARMNT: u16 = 0x01c4;
const IMAGE_FILE_MACHINE_IA64: u16 = 0x0200;

// --- COFF characteristics -------------------------------------------------
const IMAGE_FILE_LARGE_ADDRESS_AWARE: u16 = 0x0020;
const IMAGE_FILE_DLL: u16 = 0x2000;

// --- Optional header magic ------------------------------------------------
const MAGIC_PE32: u16 = 0x10b;
const MAGIC_PE32PLUS: u16 = 0x20b;

// --- DllCharacteristics ---------------------------------------------------
const DLLCHAR_HIGH_ENTROPY_VA: u16 = 0x0020;
const DLLCHAR_DYNAMIC_BASE: u16 = 0x0040; // ASLR
const DLLCHAR_FORCE_INTEGRITY: u16 = 0x0080;
const DLLCHAR_NX_COMPAT: u16 = 0x0100; // DEP
const DLLCHAR_NO_SEH: u16 = 0x0400;
const DLLCHAR_APPCONTAINER: u16 = 0x1000;
const DLLCHAR_GUARD_CF: u16 = 0x4000;

// --- Section characteristics ----------------------------------------------
const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const SCN_MEM_WRITE: u32 = 0x8000_0000;

// --- Data directory indices -----------------------------------------------
const DIR_EXPORT: usize = 0;
const DIR_IMPORT: usize = 1;
const DIR_RESOURCE: usize = 2;
const DIR_BASERELOC: usize = 5;
const DIR_TLS: usize = 9;
const DIR_DELAY_IMPORT: usize = 13;
const DIR_CLR: usize = 14;

struct Section {
    virtual_address: u32,
    virtual_size: u32,
    raw_ptr: u32,
    raw_size: u32,
}

/// Parse a PE image, returning structured info plus neutral findings.
///
/// If the buffer is not a PE at all, `PeInfo::is_pe` is false and a single
/// finding explains why (this itself is an important crash signal — e.g. a
/// renamed script or a truncated download).
pub fn analyze(data: &[u8]) -> (PeInfo, Vec<Finding>) {
    let mut info = PeInfo::default();
    let mut findings = Vec::new();
    let r = Reader::new(data);

    // DOS header: "MZ" magic + e_lfanew pointer at 0x3C.
    if r.u16(0) != Some(0x5a4d) {
        findings.push(Finding::new(
            "pe",
            Severity::Critical,
            "Not a PE image (missing 'MZ' signature)",
            "The file does not begin with the DOS 'MZ' magic. It is not a \
             Windows executable/DLL — it may be a script, data file, a \
             truncated/corrupt download, or a different platform's binary.",
        ));
        return (info, findings);
    }
    let e_lfanew = match r.u32(0x3c) {
        Some(v) => v as usize,
        None => {
            findings.push(err(data, "Truncated DOS header"));
            return (info, findings);
        }
    };

    // PE signature "PE\0\0".
    if r.u32(e_lfanew) != Some(0x0000_4550) {
        findings.push(Finding::new(
            "pe",
            Severity::Critical,
            "Invalid PE signature",
            "Has an 'MZ' stub but no valid 'PE\\0\\0' header — the image is \
             corrupt or is a legacy DOS/16-bit executable that 64-bit Windows \
             cannot run.",
        ));
        return (info, findings);
    }

    let coff = e_lfanew + 4;
    let machine = match r.u16(coff) {
        Some(v) => v,
        None => {
            findings.push(err(data, "Truncated COFF header"));
            return (info, findings);
        }
    };
    let num_sections = r.u16(coff + 2).unwrap_or(0) as usize;
    let timestamp = r.u32(coff + 4).unwrap_or(0);
    let size_opt_header = r.u16(coff + 16).unwrap_or(0) as usize;
    let characteristics = r.u16(coff + 18).unwrap_or(0);

    info.is_pe = true;
    info.timestamp = timestamp;
    info.timestamp_human = format_timestamp(timestamp);
    info.is_dll = characteristics & IMAGE_FILE_DLL != 0;
    info.large_address_aware = characteristics & IMAGE_FILE_LARGE_ADDRESS_AWARE != 0;

    let (mach_name, is_64) = machine_name(machine);
    info.machine = mach_name.to_string();
    info.is_64bit = is_64;

    // Optional header.
    let opt = coff + 20;
    let magic = r.u16(opt).unwrap_or(0);
    let is_plus = magic == MAGIC_PE32PLUS;
    if magic != MAGIC_PE32 && magic != MAGIC_PE32PLUS {
        findings.push(Finding::new(
            "pe",
            Severity::High,
            "Unknown optional-header magic",
            format!("Optional header magic 0x{magic:04x} is neither PE32 nor PE32+."),
        ));
    }

    info.linker = format!(
        "{}.{}",
        r.u8(opt + 2).unwrap_or(0),
        r.u8(opt + 3).unwrap_or(0)
    );
    info.entry_point = r.u32(opt + 16).unwrap_or(0);

    // ImageBase and the variable-width fields differ between PE32/PE32+.
    let (image_base, subsystem_off, dllchar_off, dir_count_off, dirs_off) = if is_plus {
        (
            r.u64(opt + 24).unwrap_or(0),
            opt + 68,
            opt + 70,
            opt + 108,
            opt + 112,
        )
    } else {
        (
            r.u32(opt + 28).unwrap_or(0) as u64,
            opt + 68,
            opt + 70,
            opt + 92,
            opt + 96,
        )
    };
    info.image_base = image_base;
    info.size_of_image = r.u32(opt + 56).unwrap_or(0);
    info.checksum = r.u32(opt + 64).unwrap_or(0);

    let subsystem = r.u16(subsystem_off).unwrap_or(0);
    info.subsystem = subsystem_name(subsystem).to_string();

    let dllchar = r.u16(dllchar_off).unwrap_or(0);
    info.aslr = dllchar & DLLCHAR_DYNAMIC_BASE != 0;
    info.dep_nx = dllchar & DLLCHAR_NX_COMPAT != 0;
    info.high_entropy_va = dllchar & DLLCHAR_HIGH_ENTROPY_VA != 0;
    info.no_seh = dllchar & DLLCHAR_NO_SEH != 0;
    info.cfg = dllchar & DLLCHAR_GUARD_CF != 0;
    info.force_integrity = dllchar & DLLCHAR_FORCE_INTEGRITY != 0;
    info.appcontainer = dllchar & DLLCHAR_APPCONTAINER != 0;

    // Data directories.
    let num_dirs = r.u32(dir_count_off).unwrap_or(0) as usize;
    let dir = |i: usize| -> (u32, u32) {
        if i >= num_dirs {
            return (0, 0);
        }
        let base = dirs_off + i * 8;
        (r.u32(base).unwrap_or(0), r.u32(base + 4).unwrap_or(0))
    };

    info.is_dotnet = dir(DIR_CLR).0 != 0;
    info.has_tls = dir(DIR_TLS).0 != 0;
    info.has_relocs = dir(DIR_BASERELOC).0 != 0;
    info.has_resources = dir(DIR_RESOURCE).0 != 0;

    // Section table (starts right after the optional header).
    let sec_table = opt + size_opt_header;
    let mut sections = Vec::new();
    for i in 0..num_sections {
        let s = sec_table + i * 40;
        let name = r.cstr(s, 8).unwrap_or_default();
        let vsize = r.u32(s + 8).unwrap_or(0);
        let vaddr = r.u32(s + 12).unwrap_or(0);
        let raw_size = r.u32(s + 16).unwrap_or(0);
        let raw_ptr = r.u32(s + 20).unwrap_or(0);
        let sc = r.u32(s + 36).unwrap_or(0);

        let entropy = section_entropy(data, raw_ptr, raw_size);
        info.sections.push(SectionInfo {
            name,
            virtual_size: vsize,
            virtual_address: vaddr,
            raw_size,
            characteristics: sc,
            entropy,
            executable: sc & SCN_MEM_EXECUTE != 0,
            writable: sc & SCN_MEM_WRITE != 0,
        });
        sections.push(Section {
            virtual_address: vaddr,
            virtual_size: vsize,
            raw_ptr,
            raw_size,
        });
    }

    // Imports — the single most useful signal for "why won't it start".
    let (import_rva, _) = dir(DIR_IMPORT);
    if import_rva != 0 {
        info.imports = parse_imports(&r, &sections, import_rva, is_plus);
    }

    // Delay imports (module names only).
    let (delay_rva, _) = dir(DIR_DELAY_IMPORT);
    if delay_rva != 0 {
        info.delay_imports = parse_delay_import_names(&r, &sections, delay_rva);
    }

    // Exports (names only, capped).
    let (export_rva, _) = dir(DIR_EXPORT);
    if export_rva != 0 {
        info.exports = parse_export_names(&r, &sections, export_rva);
    }

    // Manifest: look for RT_MANIFEST and the requested execution level. A full
    // resource walk is heavy; a bounded raw scan is robust and good enough to
    // recover the elevation requirement, which is a common launch-failure cause.
    scan_manifest(data, &mut info);

    // ---- Emit findings ----------------------------------------------------
    findings.push(Finding::new(
        "pe",
        Severity::Info,
        "Architecture",
        format!(
            "{} ({}), subsystem: {}{}",
            info.machine,
            if info.is_64bit { "64-bit" } else { "32-bit" },
            info.subsystem,
            if info.is_dll { ", DLL" } else { "" }
        ),
    ));
    findings.push(Finding::new(
        "pe",
        Severity::Info,
        "Link timestamp",
        format!("0x{:08x} ({})", info.timestamp, info.timestamp_human),
    ));
    findings.push(Finding::new(
        "pe",
        Severity::Info,
        "ImageBase / EntryPoint",
        format!(
            "base 0x{:x}, entry RVA 0x{:x}, SizeOfImage {} bytes",
            info.image_base, info.entry_point, info.size_of_image
        ),
    ));

    if info.is_dotnet {
        findings.push(Finding::new(
            "pe",
            Severity::Info,
            ".NET managed assembly (CLR header present)",
            "This image runs on the .NET runtime. The correct .NET Framework or \
             .NET Desktop Runtime version must be installed, or it will fail to \
             start with a runtime-not-found error.",
        ));
    }

    // Mitigation posture (mostly informational, but useful during triage).
    let mut mitig = Vec::new();
    mitig.push(format!("ASLR: {}", yn(info.aslr)));
    mitig.push(format!("DEP/NX: {}", yn(info.dep_nx)));
    mitig.push(format!("CFG: {}", yn(info.cfg)));
    mitig.push(format!("HighEntropyVA: {}", yn(info.high_entropy_va)));
    mitig.push(format!("LargeAddressAware: {}", yn(info.large_address_aware)));
    findings.push(Finding::new(
        "pe",
        Severity::Info,
        "Security mitigations",
        mitig.join(" · "),
    ));

    if !info.dep_nx {
        findings.push(Finding::new(
            "pe",
            Severity::Low,
            "DEP/NX not enabled",
            "The image opts out of Data Execution Prevention. Legacy, and on \
             modern Windows a mismatch can surface as access violations in \
             self-modifying/JIT code paths.",
        ));
    }
    if info.no_seh {
        findings.push(Finding::new(
            "pe",
            Severity::Low,
            "Image declares NO_SEH",
            "Structured Exception Handling is disabled for this image.",
        ));
    }

    if let Some(level) = &info.requested_execution_level {
        let sev = if level.contains("require") {
            Severity::Medium
        } else {
            Severity::Info
        };
        findings.push(Finding::new(
            "pe",
            sev,
            "Manifest requested execution level",
            format!(
                "requestedExecutionLevel = {level}. If elevation is required and \
                 the app is launched without admin rights, it may fail silently \
                 or exit immediately."
            ),
        ));
    }

    let imported: Vec<String> = info.imports.iter().map(|m| m.dll.clone()).collect();
    findings.push(Finding::new(
        "pe",
        Severity::Info,
        "Imported modules",
        if imported.is_empty() {
            "(none found — statically linked, packed, or import table unreadable)".to_string()
        } else {
            format!("{} modules: {}", imported.len(), imported.join(", "))
        },
    ));

    // Flag writable+executable sections (classic packer/anti-analysis smell).
    for s in &info.sections {
        if s.executable && s.writable {
            findings.push(Finding::new(
                "pe",
                Severity::Low,
                format!("Section '{}' is writable AND executable", s.name),
                "W+X sections are unusual for normal builds and typical of \
                 packers/self-modifying code; may correlate with AV false \
                 positives or debugger-only crashes.",
            ));
        }
    }

    (info, findings)
}

fn parse_imports(
    r: &Reader,
    sections: &[Section],
    import_rva: u32,
    is_plus: bool,
) -> Vec<ImportedModule> {
    let mut out = Vec::new();
    let base = match rva_to_off(sections, import_rva) {
        Some(o) => o,
        None => return out,
    };

    // IMAGE_IMPORT_DESCRIPTOR is 20 bytes; iterate until an all-zero record.
    for i in 0..1024 {
        let d = base + i * 20;
        let orig_first_thunk = r.u32(d).unwrap_or(0);
        let name_rva = r.u32(d + 12).unwrap_or(0);
        let first_thunk = r.u32(d + 16).unwrap_or(0);
        if orig_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            break;
        }
        let dll = rva_to_off(sections, name_rva)
            .and_then(|o| r.cstr(o, 256))
            .unwrap_or_default();
        if dll.is_empty() {
            continue;
        }

        // Walk the Import Lookup Table for function names (bounded).
        let thunk_rva = if orig_first_thunk != 0 {
            orig_first_thunk
        } else {
            first_thunk
        };
        let mut functions = Vec::new();
        if let Some(mut toff) = rva_to_off(sections, thunk_rva) {
            let step = if is_plus { 8 } else { 4 };
            for _ in 0..4096 {
                let (val, by_ordinal) = if is_plus {
                    let v = r.u64(toff).unwrap_or(0);
                    (v, v & 0x8000_0000_0000_0000 != 0)
                } else {
                    let v = r.u32(toff).unwrap_or(0) as u64;
                    (v, v & 0x8000_0000 != 0)
                };
                if val == 0 {
                    break;
                }
                if by_ordinal {
                    let ord = val & 0xffff;
                    functions.push(format!("#{ord}"));
                } else {
                    // Low bits are an RVA to IMAGE_IMPORT_BY_NAME (u16 hint + name).
                    let hint_rva = (val & 0x7fff_ffff) as u32;
                    if let Some(no) = rva_to_off(sections, hint_rva) {
                        if let Some(name) = r.cstr(no + 2, 256) {
                            if !name.is_empty() {
                                functions.push(name);
                            }
                        }
                    }
                }
                if functions.len() >= 512 {
                    break;
                }
                toff += step;
            }
        }
        out.push(ImportedModule { dll, functions });
        if out.len() >= 512 {
            break;
        }
    }
    out
}

fn parse_delay_import_names(r: &Reader, sections: &[Section], rva: u32) -> Vec<String> {
    let mut out = Vec::new();
    let base = match rva_to_off(sections, rva) {
        Some(o) => o,
        None => return out,
    };
    // IMAGE_DELAYLOAD_DESCRIPTOR is 32 bytes; DllName RVA at offset 4.
    for i in 0..512 {
        let d = base + i * 32;
        let attrs = r.u32(d).unwrap_or(0);
        let name_rva = r.u32(d + 4).unwrap_or(0);
        if attrs == 0 && name_rva == 0 {
            break;
        }
        if let Some(o) = rva_to_off(sections, name_rva) {
            if let Some(name) = r.cstr(o, 256) {
                if !name.is_empty() {
                    out.push(name);
                }
            }
        }
    }
    out
}

fn parse_export_names(r: &Reader, sections: &[Section], rva: u32) -> Vec<String> {
    let mut out = Vec::new();
    let base = match rva_to_off(sections, rva) {
        Some(o) => o,
        None => return out,
    };
    let num_names = r.u32(base + 24).unwrap_or(0) as usize;
    let names_rva = r.u32(base + 32).unwrap_or(0);
    let names_off = match rva_to_off(sections, names_rva) {
        Some(o) => o,
        None => return out,
    };
    for i in 0..num_names.min(4096) {
        let name_ptr = r.u32(names_off + i * 4).unwrap_or(0);
        if let Some(o) = rva_to_off(sections, name_ptr) {
            if let Some(name) = r.cstr(o, 256) {
                if !name.is_empty() {
                    out.push(name);
                }
            }
        }
    }
    out
}

/// Bounded raw scan for the embedded application manifest and its requested
/// execution level. Cheap, robust, and immune to resource-tree corruption.
fn scan_manifest(data: &[u8], info: &mut PeInfo) {
    if contains_ascii_ci(data, "requestedExecutionLevel") || contains_ascii_ci(data, "<assembly")
    {
        info.has_manifest_resource = true;
    }
    for level in ["requireAdministrator", "highestAvailable", "asInvoker"] {
        if contains_ascii_ci(data, level) {
            info.requested_execution_level = Some(level.to_string());
            break;
        }
    }
}

/// Translate an RVA to a file offset using the section table.
fn rva_to_off(sections: &[Section], rva: u32) -> Option<usize> {
    if rva == 0 {
        return None;
    }
    for s in sections {
        let size = s.virtual_size.max(s.raw_size);
        if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(size) {
            let delta = rva - s.virtual_address;
            if delta < s.raw_size {
                return Some((s.raw_ptr + delta) as usize);
            }
        }
    }
    None
}

fn section_entropy(data: &[u8], raw_ptr: u32, raw_size: u32) -> f64 {
    let start = raw_ptr as usize;
    let end = (start + raw_size as usize).min(data.len());
    if start >= end {
        return 0.0;
    }
    shannon_entropy(&data[start..end])
}

fn machine_name(m: u16) -> (&'static str, bool) {
    match m {
        IMAGE_FILE_MACHINE_I386 => ("x86 (i386)", false),
        IMAGE_FILE_MACHINE_AMD64 => ("x64 (AMD64)", true),
        IMAGE_FILE_MACHINE_ARM64 => ("ARM64", true),
        IMAGE_FILE_MACHINE_ARM => ("ARM", false),
        IMAGE_FILE_MACHINE_ARMNT => ("ARM Thumb-2", false),
        IMAGE_FILE_MACHINE_IA64 => ("Itanium IA-64", true),
        _ => ("Unknown", false),
    }
}

fn subsystem_name(s: u16) -> &'static str {
    match s {
        1 => "Native",
        2 => "Windows GUI",
        3 => "Windows Console (CUI)",
        5 => "OS/2 Console",
        7 => "POSIX Console",
        9 => "Windows CE GUI",
        10 => "EFI Application",
        16 => "Windows Boot Application",
        _ => "Unknown",
    }
}

fn format_timestamp(ts: u32) -> String {
    if ts == 0 {
        return "not set (0)".to_string();
    }
    // Reproducible-build timestamps are often a hash, not a real date.
    if ts > 0x8000_0000 {
        return format!("non-date value (reproducible build?) raw=0x{ts:08x}");
    }
    // Minimal UTC calendar conversion from Unix seconds (no chrono dependency).
    let days = ts / 86_400;
    let secs = ts % 86_400;
    let (h, mi, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    let (y, mo, d) = civil_from_days(days as i64);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02} UTC")
}

/// Howard Hinnant's `civil_from_days` algorithm (public domain).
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

fn yn(b: bool) -> &'static str {
    if b {
        "on"
    } else {
        "off"
    }
}

fn err(_data: &[u8], msg: &str) -> Finding {
    Finding::new("pe", Severity::High, msg, "The PE structure ends prematurely.")
}
