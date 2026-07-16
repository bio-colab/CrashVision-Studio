//! Knowledge base of Windows exception / NTSTATUS codes.
//!
//! These are the codes you see in Event Viewer ("Exception code: 0xc0000005"),
//! WER reports and debuggers. Given a code, we return a human explanation, a
//! technical explanation, the usual causes and concrete fixes.

/// A resolved explanation for one exception code.
#[derive(Clone, Debug)]
pub struct ExceptionInfo {
    pub code: u32,
    pub name: &'static str,
    pub human: &'static str,
    pub technical: &'static str,
    pub common_causes: &'static [&'static str],
    pub fixes: &'static [&'static str],
}

/// Look up an exception code (accepts the raw u32; callers parse "0x..." first).
pub fn lookup(code: u32) -> Option<ExceptionInfo> {
    TABLE
        .iter()
        .find(|e| e.code == code)
        .cloned()
}

/// Parse a code written as decimal or `0x`-prefixed hex.
pub fn parse_code(s: &str) -> Option<u32> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16).ok();
    }
    // No 0x prefix: people usually paste hex, so try hex first, then decimal.
    u32::from_str_radix(t, 16)
        .ok()
        .or_else(|| t.parse::<u32>().ok())
}

/// All codes (for `crashvision list-exceptions`).
pub fn all() -> &'static [ExceptionInfo] {
    TABLE
}

macro_rules! exc {
    ($code:expr, $name:expr, $human:expr, $tech:expr, [$($c:expr),* $(,)?], [$($f:expr),* $(,)?]) => {
        ExceptionInfo {
            code: $code,
            name: $name,
            human: $human,
            technical: $tech,
            common_causes: &[$($c),*],
            fixes: &[$($f),*],
        }
    };
}

static TABLE: &[ExceptionInfo] = &[
    exc!(0xC0000005, "EXCEPTION_ACCESS_VIOLATION",
        "The program tried to read or write memory it isn't allowed to. This is the single most common crash.",
        "The CPU raised a page fault for an address the process cannot access (often NULL / 0x00000000, freed memory, or a bad pointer). Frequently a downstream symptom of a missing dependency, corrupted asset, or a driver/overlay injecting bad code.",
        ["Null or dangling pointer in the app or a plugin", "A required DLL failed to load and code called into it anyway", "Corrupted game assets or save files", "Injected overlay/anti-cheat/mod writing where it shouldn't"],
        ["Update GPU and audio drivers", "Verify/repair game files (Steam: Verify Integrity)", "Disable overlays (Discord/Steam/RivaTuner/GeForce Experience)", "Temporarily disable anti-cheat/AV to isolate", "Re-check that all runtime dependencies are installed"]),

    exc!(0xC000001D, "EXCEPTION_ILLEGAL_INSTRUCTION",
        "The CPU hit an instruction it doesn't understand.",
        "The instruction pointer landed on bytes that aren't a valid opcode for this CPU — usually corrupted code memory or a CPU/instruction-set mismatch (e.g. AVX2 build on an older CPU).",
        ["Corrupted executable in memory", "Binary built for newer CPU features (AVX/AVX2/AVX-512) than the machine has", "Jumped into data due to a prior memory bug"],
        ["Check the CPU meets the app's instruction-set requirements", "Reinstall/verify the binary", "Update microcode/BIOS"]),

    exc!(0xC0000094, "EXCEPTION_INT_DIVIDE_BY_ZERO",
        "The program divided a whole number by zero.",
        "Integer division/modulo by zero. Deterministic logic bug, often triggered by an unexpected config value, zero-size resolution, or missing data.",
        ["Bad/edge-case configuration value", "Division by a count that turned out to be zero"],
        ["Reset the app's config to defaults", "Report to the developer with repro steps"]),

    exc!(0xC00000FD, "EXCEPTION_STACK_OVERFLOW",
        "The program ran out of stack space, usually from runaway recursion.",
        "The thread's stack guard page was hit. Typically infinite/very deep recursion or huge stack allocations.",
        ["Infinite recursion (a bug)", "Very deep call chains in mods/plugins", "Huge on-stack buffers"],
        ["Update the app/plugin that recurses", "Remove the offending mod/plugin", "Report with a stack trace from a dump"]),

    exc!(0xC0000374, "STATUS_HEAP_CORRUPTION",
        "The program's memory heap is corrupted — something wrote outside the bounds it was given.",
        "The heap manager detected metadata corruption (heap overflow, double-free, use-after-free). The crash point is usually far from the real bug.",
        ["Buggy plugin/mod corrupting memory", "Mismatched CRT versions across DLLs", "Overlay/injector writing into the heap"],
        ["Remove recently added mods/plugins one by one", "Ensure all components use matching VC++ runtimes", "Enable Application Verifier / PageHeap to catch the culprit", "Update drivers and overlays"]),

    exc!(0xC0000409, "STATUS_STACK_BUFFER_OVERRUN / __fastfail",
        "A security check tripped — memory was overwritten in a way Windows treats as an attack, so it killed the app immediately.",
        "/GS stack-cookie failure or a __fastfail() from the CRT/CFG. Modern Windows uses this code broadly for fail-fast conditions, not only classic stack smashes.",
        ["Buffer overrun in the app or a plugin", "CFG/heap integrity violation", "Corrupted install"],
        ["Verify/repair the installation", "Remove mods/injected DLLs", "Update the software; report with a full dump"]),

    exc!(0x80000003, "EXCEPTION_BREAKPOINT",
        "A debugger breakpoint was hit with no debugger attached.",
        "An int3/__debugbreak executed. Often a shipped assertion, an anti-tamper trap, or leftover debug code.",
        ["Assertion/debug break left in a build", "Anti-debug/anti-tamper protection reacting"],
        ["Run without debuggers/overlays", "If anti-tamper: verify files and update", "Report to the developer"]),

    exc!(0xC0000135, "STATUS_DLL_NOT_FOUND",
        "A required DLL is missing, so the program can't start at all.",
        "The loader could not resolve a statically-imported DLL along the search path. This happens BEFORE the app's own code runs — the window never appears.",
        ["Missing Visual C++ runtime (vcruntime/msvcp)", "Missing .NET runtime", "Missing DirectX end-user runtime (xinput/d3dx)", "A dependency DLL not shipped with the app"],
        ["Install the matching Visual C++ Redistributable (x86 AND x64)", "Install the required .NET runtime", "Install the DirectX End-User Runtime (June 2010) for legacy titles", "Verify/repair the installation"]),

    exc!(0xC0000139, "STATUS_ENTRYPOINT_NOT_FOUND",
        "A DLL was found, but it's the wrong version — a function the program needs isn't in it.",
        "A named import could not be resolved in an otherwise-loadable module. Classic 'wrong DLL version on the search path' problem.",
        ["An older/newer DLL shadowing the correct one (often in the app folder or System32)", "Partial/broken runtime install"],
        ["Remove stray DLLs from the app folder that duplicate system ones", "Reinstall the relevant runtime cleanly", "Check PATH for a conflicting older DLL"]),

    exc!(0xC0000142, "STATUS_DLL_INIT_FAILED",
        "A DLL loaded but its startup code failed.",
        "DllMain returned failure or threw during process/thread attach. Often resource, permissions, or environment problems during init.",
        ["Overlay/anti-cheat DLL failing to initialize", "Corrupt or incompatible dependency", "Insufficient permissions/resources"],
        ["Run as administrator to test", "Disable overlays/injectors", "Update or reinstall the failing component"]),

    exc!(0xC000007B, "STATUS_INVALID_IMAGE_FORMAT",
        "Architecture mismatch — a 32-bit program tried to load a 64-bit DLL or vice-versa.",
        "The loader rejected a dependency whose bitness/format doesn't match the process. Extremely common cause of 'application was unable to start correctly (0xc000007b)'.",
        ["32-bit app loading a 64-bit DLL (or vice-versa)", "A corrupted system runtime DLL", "Wrong-bitness VC++ redist installed"],
        ["Install BOTH x86 and x64 Visual C++ Redistributables", "Verify/repair the app", "Run a system file check (sfc /scannow)", "Ensure no wrong-bitness DLLs are in the app folder"]),

    exc!(0xC0000138, "STATUS_ORDINAL_NOT_FOUND",
        "A DLL is present but missing a specific numbered function the app needs.",
        "An import-by-ordinal could not be resolved — again a wrong-version DLL on the search path.",
        ["Mismatched/old dependency DLL", "Broken runtime install"],
        ["Reinstall the relevant runtime", "Remove conflicting DLLs from the app directory"]),

    exc!(0xC06D007E, "VcppException MODULE_NOT_FOUND (delay-load)",
        "A delay-loaded DLL was needed at runtime but couldn't be found.",
        "The MSVC delay-load helper raised 0xC06D007E because a module referenced lazily was absent when first called.",
        ["Optional/feature DLL not installed", "Missing runtime component pulled in only on certain paths"],
        ["Install the missing feature/runtime", "Verify/repair the installation"]),

    exc!(0xE06D7363, "C++ EH exception (MSVC throw)",
        "An unhandled C++ exception escaped to the top of the program.",
        "0xE06D7363 ('.msc') is the MSVC magic for a thrown C++ exception. The program threw and nothing caught it, so it terminated.",
        ["Application logic error given the current input/state", "Missing file/resource that the code turns into an exception"],
        ["Check logs for the underlying message", "Verify data/config files", "Report to the developer with a dump"]),

    exc!(0xC0000006, "EXCEPTION_IN_PAGE_ERROR",
        "The program couldn't read a page of memory backed by a file — often failing storage or a network drive.",
        "A memory page couldn't be paged in from its backing store (mapped file / pagefile). Points at I/O errors more than logic bugs.",
        ["Failing disk / bad sectors", "App running from a flaky network/USB drive", "Corrupted page/backing file"],
        ["Run chkdsk / check drive health (SMART)", "Copy the app to a healthy local drive", "Reinstall to fresh storage"]),

    exc!(0xC0000017, "STATUS_NO_MEMORY",
        "The program asked for memory and the system couldn't give it.",
        "A committed allocation failed — real exhaustion, address-space limits (32-bit apps), or fragmentation.",
        ["32-bit app hitting the ~2/4 GB address-space limit", "System genuinely low on RAM + pagefile", "Severe heap fragmentation"],
        ["Close other apps / add RAM or pagefile", "Use the 64-bit build if available", "For 32-bit apps, enable Large Address Aware"]),

    exc!(0xC0000420, "STATUS_ASSERTION_FAILURE",
        "An internal consistency check in the program failed.",
        "A shipped assertion fired, indicating the program reached a state its authors considered impossible.",
        ["Corrupted state/data", "A bug exposed by specific input or mods"],
        ["Reset config/saves", "Remove mods", "Report with repro steps and a dump"]),

    exc!(0xC0150002, "STATUS_SXS_CANT_GEN_ACTCTX",
        "A side-by-side (SxS) component the app needs isn't installed correctly.",
        "The activation context couldn't be generated — the manifest references an assembly (often a specific VC++ CRT version) that isn't present in WinSxS.",
        ["Missing/broken Visual C++ redistributable referenced by the manifest", "Corrupted WinSxS store"],
        ["Install the exact VC++ redistributable the app targets", "Run sfc /scannow and DISM /Online /Cleanup-Image /RestoreHealth"]),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hex_and_decimal() {
        assert_eq!(parse_code("0xC0000005"), Some(0xC0000005));
        assert_eq!(parse_code("c0000005"), Some(0xC0000005));
    }

    #[test]
    fn resolves_access_violation() {
        let e = lookup(0xC0000005).unwrap();
        assert_eq!(e.name, "EXCEPTION_ACCESS_VIOLATION");
        assert!(!e.fixes.is_empty());
    }
}
