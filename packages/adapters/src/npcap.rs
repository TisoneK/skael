//! Windows capture backend using Npcap. Monitor-mode capture only: native
//! Windows adapters cannot transmit while in monitor mode, so active attacks
//! (deauth) are unavailable here — use the WSL2 path for full capability.

use skael_core::capability::CapabilityReport;
use skael_core::handshake::Handshake;
use skael_core::types::Target;
use skael_core::{CaptureBackend, CaptureError};

pub struct NpcapBackend {
    iface: String,
}

impl NpcapBackend {
    pub fn new() -> Self {
        Self {
            iface: "Wi-Fi".to_string(),
        }
    }

    pub fn with_iface(iface: impl Into<String>) -> Self {
        Self {
            iface: iface.into(),
        }
    }

    pub fn iface(&self) -> &str {
        &self.iface
    }
}

impl Default for NpcapBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl CaptureBackend for NpcapBackend {
    fn name(&self) -> &str {
        "npcap"
    }

    fn probe(&self) -> Result<CapabilityReport, CaptureError> {
        // TODO: open the Npcap "-wifi" device and query raw 802.11 support.
        // Injection is always false on this backend by design.
        Err(CaptureError::Unsupported(
            "npcap probe not yet implemented".into(),
        ))
    }

    fn scan(&mut self) -> Result<Vec<Target>, CaptureError> {
        Err(CaptureError::Backend("scan not yet implemented".into()))
    }

    fn capture(&mut self, _target: &Target) -> Result<Handshake, CaptureError> {
        // Capture-only. The Windows shim reads frames from the Npcap "-wifi"
        // device and passes each to `skael_core::frame::pmkid_from_radiotap`,
        // attaching the target's ESSID. Only the device read is Windows-specific.
        Err(CaptureError::Backend(
            "npcap capture requires a Windows host".into(),
        ))
    }
}
