//! Capture validation — is what we grabbed actually crackable, and how good is
//! it? Skael refuses to hand a user a capture that will only waste their
//! cracking time, and it's honest about the difference between a handshake that
//! *proves* the key and one that merely *challenges* it.

use serde::{Deserialize, Serialize};

use crate::handshake::Handshake;

/// How strong a capture is as evidence, best first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CaptureQuality {
    /// PMKID (RSN) — directly crackable, no client needed. The cleanest result.
    Pmkid,
    /// An authorized EAPOL pair (M1+M4, M2+M3, or M3+M4). A matching key is
    /// proof the client belongs to this network.
    Authorized,
    /// A challenge pair (M1+M2). Crackable, but a matching key is *not* proof
    /// the client belongs here — the AP's nonce went unanswered. Prefer
    /// re-capturing an authorized pair where it matters.
    Challenge,
}

impl CaptureQuality {
    /// Whether a cracked key from this capture reliably belongs to the network.
    pub fn is_trustworthy(self) -> bool {
        !matches!(self, CaptureQuality::Challenge)
    }
}

/// Why a capture can't be cracked as it stands.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ValidationError {
    #[error("capture has no ESSID — can't key the hc22000 line")]
    MissingEssid,
    #[error("EAPOL capture is missing its key frame")]
    MissingEapol,
}

/// Validate a capture and report its quality, or why it's unusable.
pub fn validate(handshake: &Handshake) -> Result<CaptureQuality, ValidationError> {
    match handshake {
        Handshake::Pmkid(p) => {
            if p.essid.is_empty() {
                return Err(ValidationError::MissingEssid);
            }
            Ok(CaptureQuality::Pmkid)
        }
        Handshake::Eapol(e) => {
            if e.essid.is_empty() {
                return Err(ValidationError::MissingEssid);
            }
            if e.eapol.is_empty() {
                return Err(ValidationError::MissingEapol);
            }
            // Low 3 bits of the message-pair byte: 0 means M1+M2 (challenge).
            if e.message_pair & 0x07 == 0 {
                Ok(CaptureQuality::Challenge)
            } else {
                Ok(CaptureQuality::Authorized)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::{EapolCapture, Mac, PmkidCapture};

    fn pmkid(essid: &[u8]) -> Handshake {
        Handshake::Pmkid(PmkidCapture {
            pmkid: [0xab; 16],
            ap: Mac([0; 6]),
            client: Mac([1; 6]),
            essid: essid.to_vec(),
            message_pair: 0,
        })
    }

    fn eapol(essid: &[u8], eapol: Vec<u8>, message_pair: u8) -> Handshake {
        Handshake::Eapol(EapolCapture {
            mic: [0xcd; 16],
            ap: Mac([0; 6]),
            client: Mac([1; 6]),
            essid: essid.to_vec(),
            anonce: [0x11; 32],
            eapol,
            message_pair,
        })
    }

    #[test]
    fn pmkid_is_the_cleanest_quality() {
        assert_eq!(validate(&pmkid(b"Net")), Ok(CaptureQuality::Pmkid));
        assert!(validate(&pmkid(b"Net")).unwrap().is_trustworthy());
    }

    #[test]
    fn m1_m2_is_a_challenge_pair() {
        let q = validate(&eapol(b"Net", vec![1, 2, 3], 0x00)).unwrap();
        assert_eq!(q, CaptureQuality::Challenge);
        assert!(!q.is_trustworthy());
    }

    #[test]
    fn an_authorized_pair_is_trustworthy() {
        let q = validate(&eapol(b"Net", vec![1, 2, 3], 0x02)).unwrap();
        assert_eq!(q, CaptureQuality::Authorized);
        assert!(q.is_trustworthy());
    }

    #[test]
    fn a_capture_without_an_essid_is_rejected() {
        assert_eq!(validate(&pmkid(b"")), Err(ValidationError::MissingEssid));
    }

    #[test]
    fn an_eapol_capture_without_a_frame_is_rejected() {
        assert_eq!(
            validate(&eapol(b"Net", vec![], 0x02)),
            Err(ValidationError::MissingEapol)
        );
    }
}
