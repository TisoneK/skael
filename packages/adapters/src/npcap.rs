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
        // Injection is always false on this backend by design. Npcap *is*
        // available on Windows, so this is NotImplemented, not Unsupported.
        Err(CaptureError::NotImplemented(
            "npcap probe not yet implemented".into(),
        ))
    }

    fn scan(&mut self) -> Result<Vec<Target>, CaptureError> {
        Err(CaptureError::NotImplemented(
            "scan not yet implemented".into(),
        ))
    }

    fn capture(&mut self, _target: &Target) -> Result<Handshake, CaptureError> {
        // Capture-only. The Windows shim reads frames from the Npcap "-wifi"
        // device and passes each to `skael_core::frame::pmkid_from_radiotap`,
        // attaching the target's ESSID. Only the device read is Windows-specific.
        Err(CaptureError::NotImplemented(
            "npcap capture not yet implemented".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Pins the stub output so it can't silently drift from the Windows test
    // plan again (T0.4 / T0.5). Matched with `match` rather than `unwrap_err`
    // so the test does not depend on the Ok types implementing `Debug`.
    #[test]
    fn stub_errors_print_the_bare_message() {
        let probe = match NpcapBackend::new().probe() {
            Err(e) => e.to_string(),
            Ok(_) => panic!("stub probe should not succeed"),
        };
        assert_eq!(probe, "npcap probe not yet implemented");

        let scan = match NpcapBackend::new().scan() {
            Err(e) => e.to_string(),
            Ok(_) => panic!("stub scan should not succeed"),
        };
        assert_eq!(scan, "scan not yet implemented");
    }
}
