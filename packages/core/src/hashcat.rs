//! hashcat mode 22000 (`.hc22000`) export.
//!
//! Two line layouts, `*`-separated, signature `WPA`:
//!
//! ```text
//! WPA*01*PMKID*MAC_AP*MAC_CLIENT*ESSID***MESSAGEPAIR
//! WPA*02*MIC*MAC_AP*MAC_CLIENT*ESSID*NONCE_AP*EAPOL*MESSAGEPAIR
//! ```
//!
//! MACs are 12 hex chars with no separators; the ESSID is hex-encoded; the
//! PMKID and MIC are 16 bytes; the AP nonce is 32 bytes.

use crate::handshake::{EapolCapture, Handshake, PmkidCapture};

const SIGNATURE: &str = "WPA";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl PmkidCapture {
    /// Render this capture as a hashcat 22000 `WPA*01` line.
    pub fn to_hc22000(&self) -> String {
        format!(
            "{SIGNATURE}*01*{pmkid}*{ap}*{client}*{essid}***{mp:02x}",
            pmkid = hex(&self.pmkid),
            ap = self.ap.to_hex(),
            client = self.client.to_hex(),
            essid = hex(&self.essid),
            mp = self.message_pair,
        )
    }
}

impl EapolCapture {
    /// Render this capture as a hashcat 22000 `WPA*02` line.
    pub fn to_hc22000(&self) -> String {
        format!(
            "{SIGNATURE}*02*{mic}*{ap}*{client}*{essid}*{anonce}*{eapol}*{mp:02x}",
            mic = hex(&self.mic),
            ap = self.ap.to_hex(),
            client = self.client.to_hex(),
            essid = hex(&self.essid),
            anonce = hex(&self.anonce),
            eapol = hex(&self.eapol),
            mp = self.message_pair,
        )
    }
}

impl Handshake {
    /// Render this capture as a single hashcat 22000 line.
    pub fn to_hc22000(&self) -> String {
        match self {
            Handshake::Pmkid(p) => p.to_hc22000(),
            Handshake::Eapol(e) => e.to_hc22000(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::Mac;

    #[test]
    fn pmkid_line_has_the_right_shape() {
        let cap = PmkidCapture {
            pmkid: [0xab; 16],
            ap: Mac([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            client: Mac([0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]),
            essid: b"Skael".to_vec(),
            message_pair: 0,
        };
        let line = cap.to_hc22000();
        let fields: Vec<&str> = line.split('*').collect();

        assert_eq!(fields.len(), 9, "hc22000 has nine *-separated fields");
        assert_eq!(fields[0], "WPA");
        assert_eq!(fields[1], "01");
        assert_eq!(fields[2].len(), 32); // 16-byte PMKID
        assert_eq!(fields[3], "001122334455"); // AP mac, no separators
        assert_eq!(fields[4], "66778899aabb"); // client mac
        assert_eq!(fields[5], "536b61656c"); // "Skael" hex-encoded
        assert_eq!(fields[6], ""); // nonce empty for PMKID
        assert_eq!(fields[7], ""); // eapol empty for PMKID
        assert_eq!(fields[8], "00"); // message pair
    }

    #[test]
    fn eapol_line_has_the_right_shape() {
        let cap = EapolCapture {
            mic: [0x01; 16],
            ap: Mac([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            client: Mac([0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]),
            essid: b"Skael".to_vec(),
            anonce: [0x02; 32],
            eapol: vec![0xde, 0xad, 0xbe, 0xef],
            message_pair: 2,
        };
        let fields: Vec<String> = cap.to_hc22000().split('*').map(String::from).collect();

        assert_eq!(fields.len(), 9);
        assert_eq!(fields[1], "02");
        assert_eq!(fields[2].len(), 32); // 16-byte MIC
        assert_eq!(fields[6].len(), 64); // 32-byte ANONCE
        assert_eq!(fields[7], "deadbeef");
        assert_eq!(fields[8], "02");
    }
}
