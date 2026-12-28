//! Captured credential material — the raw product of a capture, ready to be
//! exported for cracking. See [`crate::hashcat`] for the hc22000 encoding.

use serde::{Deserialize, Serialize};

/// A 48-bit hardware address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    /// 12 lowercase hex characters with no separators — the hc22000 encoding.
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

impl std::fmt::Display for Mac {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let parts: Vec<String> = self.0.iter().map(|b| format!("{b:02x}")).collect();
        write!(f, "{}", parts.join(":"))
    }
}

/// Which kind of handshake a capture produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HandshakeKind {
    /// Clientless PMKID (RSN) — no connected client required.
    Pmkid,
    /// Classic 4-way EAPOL handshake.
    FourWay,
}

/// A captured PMKID. Exports to a hashcat `WPA*01` line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PmkidCapture {
    pub pmkid: [u8; 16],
    pub ap: Mac,
    pub client: Mac,
    /// Network name as raw bytes (hex-encoded on export).
    pub essid: Vec<u8>,
    /// hc22000 message-pair bitmask byte.
    pub message_pair: u8,
}

/// A captured 4-way EAPOL handshake. Exports to a hashcat `WPA*02` line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EapolCapture {
    pub mic: [u8; 16],
    pub ap: Mac,
    pub client: Mac,
    pub essid: Vec<u8>,
    /// AP nonce (ANONCE).
    pub anonce: [u8; 32],
    /// Raw EAPOL-Key frame with the MIC field zeroed.
    pub eapol: Vec<u8>,
    pub message_pair: u8,
}

/// Credential material captured from one target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Handshake {
    Pmkid(PmkidCapture),
    Eapol(EapolCapture),
}

impl Handshake {
    pub fn kind(&self) -> HandshakeKind {
        match self {
            Handshake::Pmkid(_) => HandshakeKind::Pmkid,
            Handshake::Eapol(_) => HandshakeKind::FourWay,
        }
    }

    /// The access point this material belongs to.
    pub fn ap(&self) -> Mac {
        match self {
            Handshake::Pmkid(p) => p.ap,
            Handshake::Eapol(e) => e.ap,
        }
    }
}
