//! 802.11 / EAPOL-Key frame parsing — enough to lift a PMKID from a message 1
//! and to assemble a crackable 4-way handshake. Platform-independent and
//! byte-exact: every capture backend feeds its raw frames here, so parsing is
//! written and tested once.
//!
//! EAPOL 802.1X payload offsets: key-info at 5, replay counter at 9, nonce at
//! 17, MIC at 81, key-data-length at 97, key-data at 99. The PMKID is an RSN
//! KDE (`0xDD`, len `0x14`, OUI `00-0F-AC`, type `04`, then 16 bytes).

use std::collections::HashMap;

use crate::handshake::{EapolCapture, Mac, PmkidCapture};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("frame is too short")]
    TooShort,
    #[error("not an EAPOL (802.1X) frame")]
    NotEapol,
    #[error("not an EAPOL-Key frame")]
    NotEapolKey,
    #[error("no PMKID present (not message 1, or no RSN PMKID KDE)")]
    NoPmkid,
    #[error("not a beacon or probe-response frame")]
    NotBeacon,
}

// EAPOL-Key offsets within the 802.1X payload.
const KEY_INFO: usize = 5;
const REPLAY: usize = 9;
const NONCE: usize = 17;
const MIC: usize = 81;
const KEY_DATA_LEN: usize = 97;
const KEY_DATA: usize = 99;

// ---------------------------------------------------------------------------
// PMKID (clientless, message 1)
// ---------------------------------------------------------------------------

/// A PMKID lifted from a frame, before the network name is attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedPmkid {
    pub pmkid: [u8; 16],
    pub ap: Mac,
    pub client: Mac,
}

impl ParsedPmkid {
    /// Attach the known ESSID to produce an exportable capture.
    pub fn with_essid(self, essid: impl Into<Vec<u8>>) -> PmkidCapture {
        PmkidCapture {
            pmkid: self.pmkid,
            ap: self.ap,
            client: self.client,
            essid: essid.into(),
            message_pair: 0,
        }
    }
}

/// Extract a PMKID from a captured frame that still carries its radiotap header.
pub fn pmkid_from_radiotap(frame: &[u8]) -> Result<ParsedPmkid, ParseError> {
    pmkid_from_dot11(strip_radiotap(frame)?)
}

/// Extract a PMKID from a bare 802.11 frame (no radiotap header).
pub fn pmkid_from_dot11(dot11: &[u8]) -> Result<ParsedPmkid, ParseError> {
    let (ap, client, eapol) = dot11_eapol(dot11)?;
    let pmkid = pmkid_from_eapol(eapol)?;
    Ok(ParsedPmkid { pmkid, ap, client })
}

fn pmkid_from_eapol(eapol: &[u8]) -> Result<[u8; 16], ParseError> {
    if eapol.len() < 4 {
        return Err(ParseError::TooShort);
    }
    if eapol[1] != 0x03 {
        return Err(ParseError::NotEapolKey);
    }
    if eapol.len() < KEY_DATA {
        return Err(ParseError::NotEapolKey);
    }
    // Message 1: Key Ack (0x0080) set, Key MIC (0x0100) clear.
    let key_info = u16::from_be_bytes([eapol[KEY_INFO], eapol[KEY_INFO + 1]]);
    if key_info & 0x0080 == 0 || key_info & 0x0100 != 0 {
        return Err(ParseError::NoPmkid);
    }
    let kd_len = u16::from_be_bytes([eapol[KEY_DATA_LEN], eapol[KEY_DATA_LEN + 1]]) as usize;
    let key_data = eapol
        .get(KEY_DATA..KEY_DATA + kd_len)
        .ok_or(ParseError::TooShort)?;
    find_pmkid_kde(key_data).ok_or(ParseError::NoPmkid)
}

fn find_pmkid_kde(mut kd: &[u8]) -> Option<[u8; 16]> {
    while kd.len() >= 2 {
        let id = kd[0];
        let len = kd[1] as usize;
        let body = kd.get(2..2 + len)?;
        if id == 0xdd && body.len() >= 20 && body.starts_with(&[0x00, 0x0f, 0xac, 0x04]) {
            let mut pmkid = [0u8; 16];
            pmkid.copy_from_slice(&body[4..20]);
            return Some(pmkid);
        }
        kd = &kd[2 + len..];
    }
    None
}

// ---------------------------------------------------------------------------
// 4-way handshake (EAPOL message pair)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyMessage {
    M1,
    M2,
    M3,
    M4,
    Other,
}

fn classify(key_info: u16) -> KeyMessage {
    let ack = key_info & 0x0080 != 0;
    let mic = key_info & 0x0100 != 0;
    let secure = key_info & 0x0200 != 0;
    match (ack, mic, secure) {
        (true, false, _) => KeyMessage::M1,
        (true, true, _) => KeyMessage::M3,
        (false, true, false) => KeyMessage::M2,
        (false, true, true) => KeyMessage::M4,
        _ => KeyMessage::Other,
    }
}

struct KeyFrame {
    ap: Mac,
    client: Mac,
    message: KeyMessage,
    replay: [u8; 8],
    nonce: [u8; 32],
    mic: [u8; 16],
    /// The full 802.1X EAPOL-Key payload.
    raw: Vec<u8>,
}

fn parse_key_frame(dot11: &[u8]) -> Result<KeyFrame, ParseError> {
    let (ap, client, eapol) = dot11_eapol(dot11)?;
    if eapol.len() < 4 || eapol[1] != 0x03 {
        return Err(ParseError::NotEapolKey);
    }
    if eapol.len() < KEY_DATA {
        return Err(ParseError::NotEapolKey);
    }
    let key_info = u16::from_be_bytes([eapol[KEY_INFO], eapol[KEY_INFO + 1]]);
    let mut replay = [0u8; 8];
    replay.copy_from_slice(&eapol[REPLAY..REPLAY + 8]);
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&eapol[NONCE..NONCE + 32]);
    let mut mic = [0u8; 16];
    mic.copy_from_slice(&eapol[MIC..MIC + 16]);

    // Full EAPOL frame = 4-byte 802.1X header + declared body length.
    let body_len = u16::from_be_bytes([eapol[2], eapol[3]]) as usize;
    let total = (4 + body_len).min(eapol.len());

    Ok(KeyFrame {
        ap,
        client,
        message: classify(key_info),
        replay,
        nonce,
        mic,
        raw: eapol[..total].to_vec(),
    })
}

/// Assembles a crackable EAPOL handshake from the frames of a 4-way exchange.
///
/// It pairs message 1 (which carries the AP nonce) with message 2 (which
/// carries the MIC and the frame hashcat actually cracks), matching on the
/// replay counter. Emits a [`EapolCapture`] as soon as the pair completes.
#[derive(Default)]
pub struct HandshakeAssembler {
    /// (ap, client) -> (anonce, replay counter) seen in message 1.
    pending_m1: HashMap<(Mac, Mac), ([u8; 32], [u8; 8])>,
}

impl HandshakeAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed a captured frame that still carries its radiotap header.
    pub fn offer_radiotap(&mut self, frame: &[u8], essid: &[u8]) -> Option<EapolCapture> {
        let dot11 = strip_radiotap(frame).ok()?;
        self.offer_dot11(dot11, essid)
    }

    /// Feed a bare 802.11 frame. Returns a capture once an M1+M2 pair completes.
    pub fn offer_dot11(&mut self, dot11: &[u8], essid: &[u8]) -> Option<EapolCapture> {
        let key = parse_key_frame(dot11).ok()?;
        match key.message {
            KeyMessage::M1 => {
                self.pending_m1
                    .insert((key.ap, key.client), (key.nonce, key.replay));
                None
            }
            KeyMessage::M2 => {
                let (anonce, replay) = self.pending_m1.get(&(key.ap, key.client)).copied()?;
                if replay != key.replay {
                    return None;
                }
                let mut eapol = key.raw;
                zero_mic(&mut eapol);
                Some(EapolCapture {
                    mic: key.mic,
                    ap: key.ap,
                    client: key.client,
                    essid: essid.to_vec(),
                    anonce,
                    eapol,
                    message_pair: 0x00, // M1+M2, EAPOL from M2
                })
            }
            KeyMessage::M3 | KeyMessage::M4 | KeyMessage::Other => None,
        }
    }
}

/// Zero the MIC field, as hashcat expects in the exported EAPOL frame.
fn zero_mic(eapol: &mut [u8]) {
    if eapol.len() >= MIC + 16 {
        eapol[MIC..MIC + 16].fill(0);
    }
}

// ---------------------------------------------------------------------------
// Shared 802.11 helpers
// ---------------------------------------------------------------------------

pub(crate) fn strip_radiotap(frame: &[u8]) -> Result<&[u8], ParseError> {
    if frame.len() < 4 {
        return Err(ParseError::TooShort);
    }
    // Radiotap: version(1), pad(1), it_len(2, little-endian).
    let it_len = u16::from_le_bytes([frame[2], frame[3]]) as usize;
    frame.get(it_len..).ok_or(ParseError::TooShort)
}

/// Parse an 802.11 data frame carrying EAPOL; return (AP, client, 802.1X payload).
fn dot11_eapol(dot11: &[u8]) -> Result<(Mac, Mac, &[u8]), ParseError> {
    if dot11.len() < 24 {
        return Err(ParseError::TooShort);
    }
    let fc0 = dot11[0];
    let fc1 = dot11[1];
    if (fc0 >> 2) & 0x3 != 2 {
        return Err(ParseError::NotEapol); // data frames only
    }
    let to_ds = fc1 & 0x01 != 0;
    let from_ds = fc1 & 0x02 != 0;

    let addr1 = mac_at(dot11, 4)?;
    let addr2 = mac_at(dot11, 10)?;

    let mut offset = 24;
    if (fc0 >> 4) & 0x08 != 0 {
        offset += 2; // QoS control
    }

    let snap = dot11.get(offset..offset + 8).ok_or(ParseError::TooShort)?;
    if !snap.starts_with(&[0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00]) {
        return Err(ParseError::NotEapol);
    }
    if u16::from_be_bytes([snap[6], snap[7]]) != 0x888e {
        return Err(ParseError::NotEapol);
    }

    // AP transmits in FromDS frames (M1/M3); the client transmits ToDS (M2/M4).
    let (ap, client) = if to_ds && !from_ds {
        (addr1, addr2)
    } else {
        (addr2, addr1)
    };
    Ok((ap, client, &dot11[offset + 8..]))
}

pub(crate) fn mac_at(buf: &[u8], off: usize) -> Result<Mac, ParseError> {
    let slice = buf.get(off..off + 6).ok_or(ParseError::TooShort)?;
    let mut mac = [0u8; 6];
    mac.copy_from_slice(slice);
    Ok(Mac(mac))
}

#[cfg(test)]
mod tests {
    use super::*;

    const AP: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    const STA: [u8; 6] = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];

    /// Wrap an EAPOL 802.1X payload in an 802.11 data frame.
    fn wrap_dot11(eapol: &[u8], from_ds: bool) -> Vec<u8> {
        let mut f = vec![0x08, if from_ds { 0x02 } else { 0x01 }, 0x00, 0x00];
        if from_ds {
            f.extend_from_slice(&STA); // addr1 = DA (client)
            f.extend_from_slice(&AP); // addr2 = BSSID (AP)
        } else {
            f.extend_from_slice(&AP); // addr1 = BSSID (AP)
            f.extend_from_slice(&STA); // addr2 = SA (client)
        }
        f.extend_from_slice(&AP); // addr3
        f.extend_from_slice(&[0, 0]); // seq
        f.extend_from_slice(&[0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e]);
        f.extend_from_slice(eapol);
        f
    }

    /// Build an EAPOL-Key 802.1X payload.
    fn eapol_key(key_info: u16, replay: u64, nonce: [u8; 32], mic: [u8; 16], kd: &[u8]) -> Vec<u8> {
        let mut body = vec![0x02]; // descriptor type (RSN)
        body.extend_from_slice(&key_info.to_be_bytes());
        body.extend_from_slice(&[0, 0]); // key length
        body.extend_from_slice(&replay.to_be_bytes());
        body.extend_from_slice(&nonce);
        body.extend_from_slice(&[0; 16]); // key IV
        body.extend_from_slice(&[0; 8]); // key RSC
        body.extend_from_slice(&[0; 8]); // reserved
        body.extend_from_slice(&mic);
        body.extend_from_slice(&(kd.len() as u16).to_be_bytes());
        body.extend_from_slice(kd);

        let mut eapol = vec![0x02, 0x03];
        eapol.extend_from_slice(&(body.len() as u16).to_be_bytes());
        eapol.extend_from_slice(&body);
        eapol
    }

    fn m1_pmkid_frame(pmkid: [u8; 16]) -> Vec<u8> {
        let mut kd = vec![0xdd, 0x14, 0x00, 0x0f, 0xac, 0x04];
        kd.extend_from_slice(&pmkid);
        wrap_dot11(&eapol_key(0x008a, 1, [0x11; 32], [0; 16], &kd), true)
    }

    // --- PMKID ---

    #[test]
    fn extracts_pmkid_and_addresses() {
        let parsed = pmkid_from_dot11(&m1_pmkid_frame([0xab; 16])).unwrap();
        assert_eq!(parsed.pmkid, [0xab; 16]);
        assert_eq!(parsed.ap, Mac(AP));
        assert_eq!(parsed.client, Mac(STA));
    }

    #[test]
    fn parsed_pmkid_exports_to_hc22000() {
        let parsed = pmkid_from_dot11(&m1_pmkid_frame([0xab; 16])).unwrap();
        let line = parsed.with_essid(b"HomeLab".to_vec()).to_hc22000();
        let fields: Vec<&str> = line.split('*').collect();
        assert_eq!(fields[1], "01");
        assert_eq!(fields[2], "abababababababababababababababab");
        assert_eq!(fields[3], "001122334455");
        assert_eq!(fields[4], "66778899aabb");
        assert_eq!(fields[5], "486f6d654c6162"); // "HomeLab"
    }

    #[test]
    fn strips_a_radiotap_header() {
        let mut frame = vec![0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00];
        frame.extend_from_slice(&m1_pmkid_frame([0x01; 16]));
        assert_eq!(pmkid_from_radiotap(&frame).unwrap().pmkid, [0x01; 16]);
    }

    #[test]
    fn rejects_short_and_non_eapol_frames() {
        assert_eq!(pmkid_from_dot11(&[0u8; 10]), Err(ParseError::TooShort));
        let mut f = vec![0x08, 0x02, 0x00, 0x00];
        f.extend_from_slice(&STA);
        f.extend_from_slice(&AP);
        f.extend_from_slice(&AP);
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(&[0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00]); // IPv4
        assert_eq!(pmkid_from_dot11(&f), Err(ParseError::NotEapol));
    }

    // --- 4-way handshake ---

    #[test]
    fn assembles_m1_m2_into_a_capture() {
        let m1 = wrap_dot11(&eapol_key(0x008a, 7, [0x11; 32], [0; 16], &[]), true);
        let m2 = wrap_dot11(&eapol_key(0x010a, 7, [0x22; 32], [0xcd; 16], &[]), false);

        let mut asm = HandshakeAssembler::new();
        assert!(asm.offer_dot11(&m1, b"HomeLab").is_none()); // M1 alone: nothing yet
        let cap = asm.offer_dot11(&m2, b"HomeLab").expect("M1+M2 completes");

        assert_eq!(cap.mic, [0xcd; 16]);
        assert_eq!(cap.anonce, [0x11; 32]); // ANONCE comes from M1
        assert_eq!(cap.ap, Mac(AP));
        assert_eq!(cap.client, Mac(STA));
        assert_eq!(cap.message_pair, 0x00);
        // The MIC must be zeroed inside the exported EAPOL frame.
        assert_eq!(&cap.eapol[MIC..MIC + 16], &[0u8; 16]);

        let fields: Vec<String> = cap.to_hc22000().split('*').map(String::from).collect();
        assert_eq!(fields[1], "02");
        assert_eq!(fields[2].len(), 32); // MIC
        assert_eq!(fields[6].len(), 64); // ANONCE
        assert!(!fields[7].is_empty()); // EAPOL frame
    }

    #[test]
    fn mismatched_replay_counter_does_not_pair() {
        let m1 = wrap_dot11(&eapol_key(0x008a, 7, [0x11; 32], [0; 16], &[]), true);
        let m2 = wrap_dot11(&eapol_key(0x010a, 8, [0x22; 32], [0xcd; 16], &[]), false);
        let mut asm = HandshakeAssembler::new();
        asm.offer_dot11(&m1, b"Net");
        assert!(asm.offer_dot11(&m2, b"Net").is_none());
    }

    #[test]
    fn m2_without_m1_does_not_pair() {
        let m2 = wrap_dot11(&eapol_key(0x010a, 7, [0x22; 32], [0xcd; 16], &[]), false);
        let mut asm = HandshakeAssembler::new();
        assert!(asm.offer_dot11(&m2, b"Net").is_none());
    }
}
