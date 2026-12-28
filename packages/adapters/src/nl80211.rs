//! Linux capture backend using nl80211/cfg80211 — the full-capability path
//! (monitor mode + injection, hardware permitting).

use skael_core::capability::CapabilityReport;
use skael_core::handshake::Handshake;
use skael_core::types::Target;
use skael_core::{CaptureBackend, CaptureError};

pub struct Nl80211Backend {
    iface: String,
}

impl Nl80211Backend {
    pub fn new() -> Self {
        Self {
            iface: "wlan0".to_string(),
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

impl Default for Nl80211Backend {
    fn default() -> Self {
        Self::new()
    }
}

impl CaptureBackend for Nl80211Backend {
    fn name(&self) -> &str {
        "nl80211"
    }

    fn probe(&self) -> Result<CapabilityReport, CaptureError> {
        // TODO: query nl80211 (NL80211_CMD_GET_WIPHY) for monitor + injection.
        Err(CaptureError::NotImplemented(
            "nl80211 probe not yet implemented".into(),
        ))
    }

    fn scan(&mut self) -> Result<Vec<Target>, CaptureError> {
        // TODO: trigger NL80211_CMD_TRIGGER_SCAN and parse results.
        Err(CaptureError::NotImplemented(
            "scan not yet implemented".into(),
        ))
    }

    fn capture(&mut self, _target: &Target) -> Result<Handshake, CaptureError> {
        // TODO: channel-lock, capture 4-way / PMKID, export hc22000.
        Err(CaptureError::NotImplemented(
            "capture not yet implemented".into(),
        ))
    }
}
