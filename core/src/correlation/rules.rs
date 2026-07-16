//! Static knowledge used by the correlation engine: modules that are commonly
//! *injected* into other processes and are frequent culprits behind third-party
//! crashes (overlays, anti-cheat, RGB software, AV, capture tools).
//!
//! Matching is by substring on a lowercased module name, so it works both on
//! import names and on "faulting module" strings from Event Viewer/WER.

#[derive(Clone, Copy)]
pub struct KnownModule {
    pub needle: &'static str,
    pub kind: &'static str,
    pub product: &'static str,
    pub advice: &'static str,
}

pub const KNOWN_MODULES: &[KnownModule] = &[
    // Overlays
    KnownModule { needle: "gameoverlayrenderer", kind: "Overlay", product: "Steam Overlay", advice: "Disable the Steam overlay for this game (Properties → General)." },
    KnownModule { needle: "discordhook", kind: "Overlay", product: "Discord Overlay", advice: "Turn off Discord's in-game overlay." },
    KnownModule { needle: "rtsshooks", kind: "Overlay", product: "RivaTuner / MSI Afterburner", advice: "Close RivaTuner Statistics Server / Afterburner OSD." },
    KnownModule { needle: "nvspcap", kind: "Overlay", product: "NVIDIA GeForce Experience / ShadowPlay", advice: "Disable the NVIDIA in-game overlay / instant replay." },
    KnownModule { needle: "gfxrecorder", kind: "Overlay", product: "GPU capture hook", advice: "Disable capture/streaming overlays." },
    KnownModule { needle: "obs-hook", kind: "Overlay", product: "OBS game capture", advice: "Switch OBS off 'game capture' hook or close OBS." },

    // Anti-cheat
    KnownModule { needle: "easyanticheat", kind: "Anti-cheat", product: "Easy Anti-Cheat", advice: "Repair EAC via the game's installer; ensure it's whitelisted in AV." },
    KnownModule { needle: "eac", kind: "Anti-cheat", product: "Easy Anti-Cheat", advice: "Repair/reinstall EAC; allow it through antivirus." },
    KnownModule { needle: "battleye", kind: "Anti-cheat", product: "BattlEye", advice: "Reinstall BattlEye; allow it through antivirus/firewall." },
    KnownModule { needle: "vgk", kind: "Anti-cheat", product: "Vanguard (Riot)", advice: "Ensure Vanguard is running and up to date; may require reboot." },
    KnownModule { needle: "vac", kind: "Anti-cheat", product: "Valve Anti-Cheat", advice: "Verify game files; disable conflicting injectors." },

    // RGB / peripheral software (notorious for DLL injection crashes)
    KnownModule { needle: "icue", kind: "RGB/peripheral", product: "Corsair iCUE", advice: "Close/uninstall iCUE to test; it injects overlays into games." },
    KnownModule { needle: "rgb", kind: "RGB/peripheral", product: "RGB control software", advice: "Close RGB software (iCUE/Synapse/Mystic Light) to test." },
    KnownModule { needle: "razer", kind: "RGB/peripheral", product: "Razer Synapse", advice: "Close Razer Synapse to test for conflicts." },

    // Antivirus / security
    KnownModule { needle: "avast", kind: "Antivirus", product: "Avast", advice: "Add an exclusion for the app; test with AV shields off." },
    KnownModule { needle: "avghook", kind: "Antivirus", product: "AVG", advice: "Add an exclusion for the app." },
    KnownModule { needle: "kaspersky", kind: "Antivirus", product: "Kaspersky", advice: "Add an exclusion for the app." },
    KnownModule { needle: "bdhkm", kind: "Antivirus", product: "Bitdefender", advice: "Add an exclusion for the app." },

    // Virtualization (context, not necessarily a fault)
    KnownModule { needle: "vboxdd", kind: "Virtualization", product: "VirtualBox guest", advice: "Some anti-cheat/DRM refuses to run inside a VM." },
    KnownModule { needle: "vmware", kind: "Virtualization", product: "VMware guest", advice: "Some anti-cheat/DRM refuses to run inside a VM." },
];

/// Find a known module by matching a substring of `name`.
pub fn match_module(name: &str) -> Option<&'static KnownModule> {
    let n = name.to_ascii_lowercase();
    KNOWN_MODULES.iter().find(|m| n.contains(m.needle))
}
