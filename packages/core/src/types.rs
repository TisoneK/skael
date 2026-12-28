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
    pub pmf: Pmf,
    /// 802.1X (RADIUS) network — authenticates with EAP, not a PSK, so handshake
    /// capture and offline PSK cracking don't apply.
    pub enterprise: bool,
    pub clients: u32,
}

/// Protected Management Frames (802.11w) as advertised by an AP. It decides
/// whether a deauthentication can be forged to force a handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Pmf {
    /// Not advertised — deauth and disassoc frames can be forged.
    #[default]
    Disabled,
    /// Capable but optional — unprotected clients may still be deauthable.
    Capable,
    /// Required — management frames are protected, so deauth won't work.
    Required,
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

/// Order targets by signal, strongest first — the order to attack them in.
pub fn strongest_first(targets: &mut [Target]) {
    targets.sort_by_key(|t| std::cmp::Reverse(t.signal_dbm));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(signal_dbm: i16) -> Target {
        Target {
            bssid: "AA:BB:CC:DD:EE:FF".into(),
            ssid: None,
            channel: 6,
            band: Band::TwoGhz,
            signal_dbm,
            encryption: Encryption::Wpa2,
            pmf: Pmf::Disabled,
            enterprise: false,
            clients: 0,
        }
    }

    #[test]
    fn sorts_strongest_signal_first() {
        let mut targets = vec![at(-70), at(-40), at(-85), at(-55)];
        strongest_first(&mut targets);
        let order: Vec<i16> = targets.iter().map(|t| t.signal_dbm).collect();
        assert_eq!(order, vec![-40, -55, -70, -85]);
    }
}
