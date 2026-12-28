//! The platform capture/injection backend trait.

use crate::capability::CapabilityReport;
use crate::handshake::Handshake;
use crate::types::Target;

#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    #[error("adapter does not support monitor mode")]
    NoMonitorMode,
    #[error("adapter does not support packet injection")]
    NoInjection,
    #[error("backend unavailable on this platform: {0}")]
    Unsupported(String),
    #[error("backend error: {0}")]
    Backend(String),
    /// An operation that is planned but not yet implemented. Prints the bare
    /// message (no prefix) so stub output reads as a plain "not yet
    /// implemented" line rather than a misleading platform/backend error.
    #[error("{0}")]
    NotImplemented(String),
}

/// A platform capture/injection backend.
///
/// Implementations live in `skael-adapters`: `nl80211` (Linux, full),
/// `npcap` (Windows, capture-only), and a planned `wsl` backend.
pub trait CaptureBackend {
    /// Human-readable backend name, e.g. `"nl80211"`.
    fn name(&self) -> &str;

    /// Probe the adapter's real capabilities. Always call this first.
    fn probe(&self) -> Result<CapabilityReport, CaptureError>;

    /// Scan for nearby access points.
    fn scan(&mut self) -> Result<Vec<Target>, CaptureError>;

    /// Capture a handshake / PMKID for one target.
    fn capture(&mut self, target: &Target) -> Result<Handshake, CaptureError>;
}
