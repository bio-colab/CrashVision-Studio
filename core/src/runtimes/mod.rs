//! Maps imported runtime DLLs to the redistributable a user must install.
//!
//! This is what turns "imports vcruntime140.dll" into an actionable
//! "install Microsoft Visual C++ 2015-2022 Redistributable (x64)".

#[derive(Clone, Debug)]
pub struct RuntimeRequirement {
    pub dll: String,
    pub family: &'static str,
    pub redistributable: &'static str,
    pub hint: &'static str,
}

/// Classify a single imported DLL name (case-insensitive) into a known runtime.
pub fn classify(dll: &str) -> Option<RuntimeRequirement> {
    let d = dll.to_ascii_lowercase();
    let d = d.trim_end_matches(".dll");

    // Visual C++ runtimes (version-tied CRT DLLs).
    let vc = |redist: &'static str| Some(("Visual C++ Runtime", redist));
    let (family, redist) = if d.starts_with("vcruntime140") || d.starts_with("msvcp140") || d == "concrt140" || d == "vccorlib140" {
        vc("Microsoft Visual C++ 2015-2022 Redistributable")?
    } else if d == "msvcr120" || d == "msvcp120" {
        vc("Microsoft Visual C++ 2013 Redistributable")?
    } else if d == "msvcr110" || d == "msvcp110" {
        vc("Microsoft Visual C++ 2012 Redistributable")?
    } else if d == "msvcr100" || d == "msvcp100" {
        vc("Microsoft Visual C++ 2010 Redistributable")?
    } else if d == "msvcr90" || d == "msvcp90" {
        vc("Microsoft Visual C++ 2008 Redistributable")?
    } else if d == "msvcr80" || d == "msvcp80" {
        vc("Microsoft Visual C++ 2005 Redistributable")?
    } else if d == "msvcr71" || d == "msvcp71" {
        vc("Visual C++ 2003 runtime (usually shipped alongside the app)")?
    } else if d.starts_with("mfc") {
        ("Visual C++ MFC Runtime", "Microsoft Visual C++ Redistributable (MFC component)")
    } else if d == "ucrtbase" || d.starts_with("api-ms-win-crt") {
        ("Universal CRT", "Windows Universal C Runtime (Windows Update KB2999226 on Win7/8, or the VC++ 2015-2022 redist)")
    } else if d == "mscoree" || d == "mscoreei" {
        (".NET Framework", "Microsoft .NET Framework (version per the app; often 4.8)")
    } else if d.starts_with("hostfxr") || d.starts_with("hostpolicy") || d.starts_with("coreclr") {
        (".NET Core / .NET 5+", "Microsoft .NET Desktop Runtime (matching major version)")
    } else if d.starts_with("d3d12") {
        ("DirectX 12", "DirectX runtime + up-to-date GPU drivers (D3D12-capable GPU)")
    } else if d.starts_with("d3d11") {
        ("DirectX 11", "DirectX runtime + GPU drivers")
    } else if d.starts_with("d3d10") {
        ("DirectX 10", "DirectX runtime + GPU drivers")
    } else if d.starts_with("d3d9") {
        ("DirectX 9", "DirectX End-User Runtime (June 2010) for D3D9 titles")
    } else if d.starts_with("d3dx9") || d.starts_with("d3dx10") || d.starts_with("d3dx11") || d.starts_with("d3dcompiler") {
        ("DirectX D3DX helper", "DirectX End-User Runtime (June 2010) — ships the versioned d3dx/d3dcompiler DLLs")
    } else if d.starts_with("xinput") {
        ("XInput (DirectX)", "DirectX End-User Runtime (June 2010) for legacy xinput1_3")
    } else if d.starts_with("xaudio") || d.starts_with("xactengine") || d.starts_with("x3daudio") {
        ("XAudio2 (DirectX Audio)", "DirectX End-User Runtime provides legacy XAudio2_7 and earlier")
    } else if d == "dxgi" {
        ("DXGI", "System component; ensure GPU drivers are current")
    } else if d.starts_with("vulkan") {
        ("Vulkan", "Vulkan runtime/loader (installed by current GPU drivers)")
    } else if d == "opengl32" {
        ("OpenGL", "OpenGL provided by the GPU driver; update the driver")
    } else if d.starts_with("openal") {
        ("OpenAL", "OpenAL runtime (OpenAL Soft / vendor installer)")
    } else if d.starts_with("fmod") {
        ("FMOD audio", "FMOD ships with the app; a missing fmod DLL means a broken install")
    } else if d.contains("physx") {
        ("NVIDIA PhysX", "NVIDIA PhysX System Software")
    } else if d.starts_with("openssl") || d.starts_with("libssl") || d.starts_with("libcrypto") {
        ("OpenSSL", "OpenSSL ships with the app; a missing lib means a broken install")
    } else {
        return None;
    };

    Some(RuntimeRequirement {
        dll: dll.to_string(),
        family,
        redistributable: redist,
        hint: hint_for(family),
    })
}

fn hint_for(family: &str) -> &'static str {
    match family {
        "Visual C++ Runtime" | "Visual C++ MFC Runtime" =>
            "Install BOTH the x86 and x64 versions — many apps need the x86 redist even on 64-bit Windows.",
        "Universal CRT" =>
            "On Windows 10/11 this is built in; on Windows 7/8 it arrives via Windows Update.",
        ".NET Framework" =>
            ".NET Framework is Windows-only and largely pre-installed on Windows 10/11 (4.8).",
        ".NET Core / .NET 5+" =>
            "Match the runtime's MAJOR version to what the app targets (e.g. .NET 8 Desktop Runtime).",
        "DirectX 9" | "DirectX D3DX helper" | "XInput (DirectX)" | "XAudio2 (DirectX Audio)" =>
            "The modern DirectX in Windows does NOT include the legacy versioned DLLs — the June 2010 End-User Runtime does.",
        _ => "Keep GPU/audio drivers current.",
    }
}

/// True if the DLL is a plain Windows system DLL we don't warn about.
pub fn is_core_system_dll(dll: &str) -> bool {
    let d = dll.to_ascii_lowercase();
    matches!(
        d.trim_end_matches(".dll"),
        "kernel32" | "kernelbase" | "ntdll" | "user32" | "gdi32" | "gdi32full"
            | "advapi32" | "shell32" | "shlwapi" | "ole32" | "oleaut32" | "combase"
            | "rpcrt4" | "sechost" | "ws2_32" | "wsock32" | "crypt32" | "bcrypt"
            | "comctl32" | "comdlg32" | "winmm" | "imm32" | "setupapi" | "cfgmgr32"
            | "version" | "psapi" | "powrprof" | "dwmapi" | "uxtheme" | "wintrust"
            | "userenv" | "netapi32" | "iphlpapi" | "dbghelp" | "msvcrt"
    )
}
