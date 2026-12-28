//! Adapter capability probing. Step zero of every run: never offer an attack
//! the hardware cannot actually perform.

use serde::{Deserialize, Serialize};

/// A single radio capability Skael probes for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Capability {
    MonitorMode,
    PacketInjection,
    ChannelHopping,
}

/// Result of probing an adapter. Drives which actions the UI/CLI will offer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityReport {
    pub adapter: String,
    pub driver: Option<String>,
    pub monitor_mode: bool,
    pub injection: bool,
    pub channel_hopping: bool,
}

impl CapabilityReport {
    /// Capture-only: passive capture works, but active attacks (deauth) do not.
    /// This is the typical native-Windows / Npcap situation.
    pub fn capture_only(&self) -> bool {
        self.monitor_mode && !self.injection
    }

    pub fn has(&self, cap: Capability) -> bool {
        match cap {
            Capability::MonitorMode => self.monitor_mode,
            Capability::PacketInjection => self.injection,
            Capability::ChannelHopping => self.channel_hopping,
        }
    }
}
