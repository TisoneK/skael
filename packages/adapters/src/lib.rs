//! Platform capture backends for Skael.
//!
//! Each backend implements [`skael_core::CaptureBackend`]. The trait surface
//! and backend selection are real; the radio I/O is stubbed (`TODO`).

use skael_core::{CaptureBackend, CaptureError};

mod nl80211;
mod npcap;

pub use nl80211::Nl80211Backend;
pub use npcap::NpcapBackend;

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
