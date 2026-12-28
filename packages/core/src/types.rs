//! Core domain types shared across the engine.

use serde::{Deserialize, Serialize};

/// A discovered access point.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Target {
    pub bssid: String,
    pub ssid: Option<String>,
    pub channel: u16,
    pub band: Band,
    pub signal_dbm: i16,
    pub encryption: Encryption,
    pub clients: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Band {
    TwoGhz,
    FiveGhz,
    SixGhz,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Encryption {
    Open,
    Wep,
    Wpa,
    Wpa2,
    Wpa3,
    /// WPA2/WPA3 transition mode.
    Wpa2Wpa3,
}

impl Encryption {
    /// WPA3-SAE largely defeats offline handshake cracking. Surface this early
    /// instead of letting a user capture something they can never crack.
    pub fn handshake_crackable(self) -> bool {
        matches!(
            self,
            Encryption::Wep | Encryption::Wpa | Encryption::Wpa2 | Encryption::Wpa2Wpa3
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HandshakeKind {
    /// Classic 4-way handshake (needs a connecting client, often a deauth).
    FourWay,
    /// Clientless PMKID (no deauth needed on many APs).
    Pmkid,
}

/// A captured credential artifact, ready for export to hashcat (mode 22000).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Handshake {
    pub target_bssid: String,
    pub kind: HandshakeKind,
    /// Quality 0.0–1.0: is this a complete, crackable capture or a partial one?
    pub quality: f32,
    /// Path to the exported `.hc22000` file, once written.
    pub hc22000_path: Option<String>,
}
