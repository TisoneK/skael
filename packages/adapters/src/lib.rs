//! Skael's platform capture backends and the tool orchestrator.
//!
//! The raw backends implement [`skael_core::CaptureBackend`]: `nl80211` on
//! Linux and `npcap` on Windows; [`default_backend`] selects one for the host.
//! The [`Orchestrator`] is the active direction (see `docs/ORCHESTRATOR.md`):
//! rather than reimplement the radio stack, Skael drives the proven tools
//! (`hcxdumptool`, the `aircrack-ng` suite, `hashcat`) and keeps the value in
//! its own capability-aware layer. It starts with toolchain discovery.

use skael_core::{CaptureBackend, CaptureError};

mod nl80211;
mod npcap;
mod orchestrator;

pub use nl80211::Nl80211Backend;
pub use npcap::NpcapBackend;
pub use orchestrator::{
    CaptureSummary, CommandResult, CommandRunner, DependencyReport, Orchestrator,
    OrchestratorError, SystemRunner, Tool, ToolStatus,
};

/// Pick the best capture backend for the current platform.
pub fn default_backend() -> Result<Box<dyn CaptureBackend>, CaptureError> {
    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(Nl80211Backend::new()))
    }
    #[cfg(target_os = "windows")]
    {
        Ok(Box::new(NpcapBackend::new()))
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Err(CaptureError::Unsupported(std::env::consts::OS.to_string()))
    }
}
