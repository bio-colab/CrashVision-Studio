//! Platform layer for the runtime (live) analyzers described in the spec.
//!
//! HONESTY NOTE
//! ------------
//! The modules below require a running Windows OS and Win32/DbgEng/WER/ETW
//! APIs. They are **not implemented in this cross-platform reference core** —
//! they are defined here as stable interfaces (the contract the eventual native
//! layer must satisfy) and return [`PlatformError::Unsupported`] everywhere.
//!
//! This keeps the crate buildable and testable on any OS while making the
//! roadmap explicit rather than pretending these features already work. See
//! `docs/windows-runtime.md` for exactly what each needs.

use std::fmt;

#[derive(Debug)]
pub enum PlatformError {
    /// The feature requires Windows and native APIs unavailable here.
    Unsupported(&'static str),
}

impl fmt::Display for PlatformError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlatformError::Unsupported(what) => write!(
                f,
                "{what} is a Windows-only runtime feature and is not implemented \
                 in the cross-platform core (see docs/windows-runtime.md)"
            ),
        }
    }
}

impl std::error::Error for PlatformError {}

pub type PResult<T> = Result<T, PlatformError>;

/// Launch the target with the various strategies from the spec (§1).
pub trait Launcher {
    fn launch(&self, exe: &str) -> PResult<u32>;
    fn launch_suspended(&self, exe: &str) -> PResult<u32>;
    fn launch_elevated(&self, exe: &str) -> PResult<u32>;
    fn launch_with_compat_flags(&self, exe: &str, flags: &[String]) -> PResult<u32>;
}

/// Monitor a live process from creation to exit (spec §4).
pub trait RuntimeMonitor {
    fn attach(&self, pid: u32) -> PResult<()>;
    fn snapshot(&self) -> PResult<ProcessSnapshot>;
}

/// Configure WER LocalDumps + collect/read the newest crash dump (spec §6).
pub trait CrashDumpEngine {
    fn enable_local_dumps(&self, app: &str) -> PResult<()>;
    fn newest_dump(&self, app: &str) -> PResult<String>;
    fn summarize_dump(&self, path: &str) -> PResult<DumpSummary>;
}

/// Read Application/System event logs + WER fault buckets (spec §7).
pub trait EventLogAnalyzer {
    fn recent_app_faults(&self, app: &str) -> PResult<Vec<AppFault>>;
}

#[derive(Debug, Default, Clone)]
pub struct ProcessSnapshot {
    pub pid: u32,
    pub modules: Vec<String>,
    pub threads: u32,
    pub handles: u32,
    pub working_set: u64,
}

#[derive(Debug, Default, Clone)]
pub struct DumpSummary {
    pub exception_code: Option<u32>,
    pub faulting_module: Option<String>,
    pub stack: Vec<String>,
}

#[derive(Debug, Default, Clone)]
pub struct AppFault {
    pub app: String,
    pub exception_code: String,
    pub faulting_module: String,
    pub fault_offset: String,
    pub when: String,
}

/// The default no-op implementations available on every platform. On Windows,
/// a `cfg(windows)` native implementation would replace these.
pub struct NullPlatform;

impl Launcher for NullPlatform {
    fn launch(&self, _e: &str) -> PResult<u32> {
        Err(PlatformError::Unsupported("Launcher"))
    }
    fn launch_suspended(&self, _e: &str) -> PResult<u32> {
        Err(PlatformError::Unsupported("Launcher (suspended)"))
    }
    fn launch_elevated(&self, _e: &str) -> PResult<u32> {
        Err(PlatformError::Unsupported("Launcher (elevated)"))
    }
    fn launch_with_compat_flags(&self, _e: &str, _f: &[String]) -> PResult<u32> {
        Err(PlatformError::Unsupported("Launcher (compat flags)"))
    }
}

impl EventLogAnalyzer for NullPlatform {
    fn recent_app_faults(&self, _app: &str) -> PResult<Vec<AppFault>> {
        Err(PlatformError::Unsupported("Event Log Analyzer"))
    }
}
