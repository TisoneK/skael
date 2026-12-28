//! 802.11 beacon / probe-response parsing — the scanner's eyes.
//!
//! A beacon tells Skael what a network *is* before it attacks: its name,
//! channel, encryption, and — crucially for honesty — whether it demands
//! Protected Management Frames (802.11w), which decides if a deauth can even
//! work. Platform-independent and tested, like the rest of `frame`.
//!
//! Layout (after radiotap is stripped): a 24-byte 802.11 header, then the
//! fixed beacon body — timestamp (8), beacon interval (2), capability info
//! (2, little-endian) — then tagged information elements (id, len, data).
//! Encryption lives in the RSN element (id 48) and the WPA vendor element
//! (id 221, OUI 00-50-F2 type 1).

use crate::frame::{mac_at, strip_radiotap, ParseError};
use crate::handshake::Mac;
use crate::types::{Band, Encryption, Pmf, Target};

/// Suite type numbers in an RSN AKM list (OUI 00-0F-AC).
const AKM_8021X: &[u8] = &[1, 3, 5, 11, 12, 13];
const AKM_PSK: &[u8] = &[2, 6];
const AKM_SAE: &[u8] = &[8, 9];

/// What a beacon reveals about an access point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeaconInfo {
    pub bssid: Mac,
    /// The network name, or `None` when the AP cloaks it (hidden SSID).
    pub ssid: Option<Vec<u8>>,
    pub channel: Option<u16>,
    pub encryption: Encryption,
    pub pmf: Pmf,
    /// 802.1X (RADIUS) network — not PSK-crackable by handshake capture.
    pub enterprise: bool,
}

impl BeaconInfo {
    /// Fold into a [`Target`], supplying the signal and client count the
    /// scanner measures separately.
    pub fn to_target(&self, signal_dbm: i16, clients: u32) -> Target {
        Target {
            bssid: self.bssid.to_string(),
            ssid: self
                .ssid
                .as_deref()
                .map(|s| String::from_utf8_lossy(s).into_owned()),
            channel: self.channel.unwrap_or(0),
            band: band_from_channel(self.channel.unwrap_or(0)),
            signal_dbm,
            encryption: self.encryption,
            pmf: self.pmf,
            enterprise: self.enterprise,
            clients,
        }
    }
}

fn band_from_channel(channel: u16) -> Band {
    // 6 GHz shares channel numbers with other bands and needs the HE operation
    // element to disambiguate, so it is left to a later pass.
    if (1..=14).contains(&channel) {
        Band::TwoGhz
    } else {
        Band::FiveGhz
    }
}

/// Parse a beacon that still carries its radiotap header.
pub fn parse_beacon_radiotap(frame: &[u8]) -> Result<BeaconInfo, ParseError> {
    parse_beacon(strip_radiotap(frame)?)
}

/// Parse a bare 802.11 beacon or probe-response management frame.
pub fn parse_beacon(dot11: &[u8]) -> Result<BeaconInfo, ParseError> {
    if dot11.len() < 36 {
        return Err(ParseError::TooShort);
    }
    let fc0 = dot11[0];
    let frame_type = (fc0 >> 2) & 0x3;
    let subtype = (fc0 >> 4) & 0xf;
    // Management frame (type 0), beacon (8) or probe response (5).
    if frame_type != 0 || !(subtype == 8 || subtype == 5) {
        return Err(ParseError::NotBeacon);
    }
    let bssid = mac_at(dot11, 16)?; // address 3

    let capability = u16::from_le_bytes([dot11[34], dot11[35]]);
    let privacy = capability & 0x0010 != 0;

    let mut ssid = None;
    let mut channel = None;
    let mut rsn: Option<Rsn> = None;
    let mut wpa1 = false;

    // Tagged information elements start at offset 36.
    let mut tags = &dot11[36..];
    while tags.len() >= 2 {
        let id = tags[0];
        let len = tags[1] as usize;
        let Some(data) = tags.get(2..2 + len) else {
            break;
        };
        match id {
            0 => ssid = read_ssid(data),
            3 if !data.is_empty() => channel = Some(data[0] as u16),
            48 => rsn = parse_rsn(data),
            221 if data.starts_with(&[0x00, 0x50, 0xf2, 0x01]) => wpa1 = true,
            _ => {}
        }
        tags = &tags[2 + len..];
    }

    let (encryption, pmf, enterprise) = classify(rsn, wpa1, privacy);

    Ok(BeaconInfo {
        bssid,
        ssid,
        channel,
        encryption,
        pmf,
        enterprise,
    })
}

fn read_ssid(data: &[u8]) -> Option<Vec<u8>> {
    // A hidden network advertises an empty or all-null SSID.
    if data.is_empty() || data.iter().all(|&b| b == 0) {
        None
    } else {
        Some(data.to_vec())
    }
}

struct Rsn {
    akms: Vec<u8>,
    pmf: Pmf,
}

fn parse_rsn(data: &[u8]) -> Option<Rsn> {
    // version(2) + group suite(4) + pairwise count(2).
    let mut pos = 2 + 4;
    let pairwise_count = u16::from_le_bytes([*data.get(pos)?, *data.get(pos + 1)?]) as usize;
    pos += 2 + pairwise_count * 4;

    let akm_count = u16::from_le_bytes([*data.get(pos)?, *data.get(pos + 1)?]) as usize;
    pos += 2;
    let mut akms = Vec::with_capacity(akm_count);
    for _ in 0..akm_count {
        let suite = data.get(pos..pos + 4)?;
        // OUI 00-0F-AC identifies the standard suites; take the type byte.
        if suite[..3] == [0x00, 0x0f, 0xac] {
            akms.push(suite[3]);
        }
        pos += 4;
    }

    // RSN capabilities are optional; absent means no PMF.
    let pmf = match data.get(pos..pos + 2) {
        Some(caps) => {
            let caps = u16::from_le_bytes([caps[0], caps[1]]);
            if caps & 0x0040 != 0 {
                Pmf::Required // MFPR
            } else if caps & 0x0080 != 0 {
                Pmf::Capable // MFPC
            } else {
                Pmf::Disabled
            }
        }
        None => Pmf::Disabled,
    };

    Some(Rsn { akms, pmf })
}

fn classify(rsn: Option<Rsn>, wpa1: bool, privacy: bool) -> (Encryption, Pmf, bool) {
    if let Some(rsn) = rsn {
        let has_psk = rsn.akms.iter().any(|a| AKM_PSK.contains(a));
        let has_sae = rsn.akms.iter().any(|a| AKM_SAE.contains(a));
        let has_8021x = rsn.akms.iter().any(|a| AKM_8021X.contains(a));

        let encryption = if has_sae && has_psk {
            Encryption::Wpa2Wpa3
        } else if has_sae {
            Encryption::Wpa3
        } else {
            // PSK, 802.1X, or an unknown AKM in an RSN element: all WPA2-class.
            Encryption::Wpa2
        };
        let enterprise = has_8021x && !has_psk && !has_sae;
        return (encryption, rsn.pmf, enterprise);
    }

    if wpa1 {
        (Encryption::Wpa, Pmf::Disabled, false)
    } else if privacy {
        (Encryption::Wep, Pmf::Disabled, false)
    } else {
        (Encryption::Open, Pmf::Disabled, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BSSID: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];

    fn beacon(tags: &[u8], privacy: bool, subtype: u8) -> Vec<u8> {
        let mut f = vec![subtype << 4, 0x00, 0x00, 0x00];
        f.extend_from_slice(&[0xff; 6]); // addr1 broadcast
        f.extend_from_slice(&BSSID); // addr2
        f.extend_from_slice(&BSSID); // addr3 = BSSID
        f.extend_from_slice(&[0, 0]); // sequence control
        f.extend_from_slice(&[0; 8]); // timestamp
        f.extend_from_slice(&[0x64, 0x00]); // beacon interval
        let cap: u16 = if privacy { 0x0011 } else { 0x0001 }; // ESS (+Privacy)
        f.extend_from_slice(&cap.to_le_bytes());
        f.extend_from_slice(tags);
        f
    }

    fn ie(id: u8, data: &[u8]) -> Vec<u8> {
        let mut v = vec![id, data.len() as u8];
        v.extend_from_slice(data);
        v
    }

    fn rsn_ie(akms: &[u8], mfpr: bool, mfpc: bool) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&1u16.to_le_bytes()); // version
        b.extend_from_slice(&[0x00, 0x0f, 0xac, 0x04]); // group: CCMP
        b.extend_from_slice(&1u16.to_le_bytes()); // pairwise count
        b.extend_from_slice(&[0x00, 0x0f, 0xac, 0x04]); // pairwise: CCMP
        b.extend_from_slice(&(akms.len() as u16).to_le_bytes());
        for &a in akms {
            b.extend_from_slice(&[0x00, 0x0f, 0xac, a]);
        }
        let mut caps = 0u16;
        if mfpr {
            caps |= 0x0040;
        }
        if mfpc {
            caps |= 0x0080;
        }
        b.extend_from_slice(&caps.to_le_bytes());
        ie(48, &b)
    }

    fn parse(tags: &[u8], privacy: bool) -> BeaconInfo {
        parse_beacon(&beacon(tags, privacy, 8)).unwrap()
    }

    #[test]
    fn open_network() {
        let info = parse(&ie(0, b"Cafe"), false);
        assert_eq!(info.encryption, Encryption::Open);
        assert_eq!(info.pmf, Pmf::Disabled);
        assert!(!info.enterprise);
    }

    #[test]
    fn wep_is_privacy_without_rsn_or_wpa() {
        let info = parse(&ie(0, b"Old"), true);
        assert_eq!(info.encryption, Encryption::Wep);
    }

    #[test]
    fn wpa1_vendor_element() {
        let mut tags = ie(0, b"Legacy");
        tags.extend(ie(221, &[0x00, 0x50, 0xf2, 0x01, 0x01, 0x00])); // WPA IE
        let info = parse_beacon(&beacon(&tags, true, 8)).unwrap();
        assert_eq!(info.encryption, Encryption::Wpa);
    }

    #[test]
    fn wpa2_psk() {
        let info = parse(&rsn_ie(&[2], false, false), true);
        assert_eq!(info.encryption, Encryption::Wpa2);
        assert_eq!(info.pmf, Pmf::Disabled);
        assert!(!info.enterprise);
    }

    #[test]
    fn wpa3_sae_requires_pmf() {
        let info = parse(&rsn_ie(&[8], true, true), true);
        assert_eq!(info.encryption, Encryption::Wpa3);
        assert_eq!(info.pmf, Pmf::Required);
    }

    #[test]
    fn transition_mode_has_psk_and_sae() {
        let info = parse(&rsn_ie(&[2, 8], false, true), true);
        assert_eq!(info.encryption, Encryption::Wpa2Wpa3);
        assert_eq!(info.pmf, Pmf::Capable);
    }

    #[test]
    fn enterprise_is_8021x_without_psk() {
        let info = parse(&rsn_ie(&[1], false, false), true);
        assert_eq!(info.encryption, Encryption::Wpa2);
        assert!(info.enterprise);
    }

    #[test]
    fn pmf_capable_but_not_required() {
        let info = parse(&rsn_ie(&[2], false, true), true);
        assert_eq!(info.pmf, Pmf::Capable);
    }

    #[test]
    fn reads_ssid_and_channel() {
        let mut tags = ie(0, b"HomeLab");
        tags.extend(ie(3, &[6])); // DS parameter set: channel 6
        tags.extend(rsn_ie(&[2], false, false));
        let info = parse_beacon(&beacon(&tags, true, 8)).unwrap();
        assert_eq!(info.ssid.as_deref(), Some(&b"HomeLab"[..]));
        assert_eq!(info.channel, Some(6));
    }

    #[test]
    fn hidden_ssid_is_none() {
        let info = parse(&ie(0, &[0, 0, 0]), true);
        assert_eq!(info.ssid, None);
    }

    #[test]
    fn probe_response_also_parses() {
        let info = parse_beacon(&beacon(&rsn_ie(&[2], false, false), true, 5)).unwrap();
        assert_eq!(info.encryption, Encryption::Wpa2);
    }

    #[test]
    fn to_target_bridges_into_the_scan_model() {
        let mut tags = ie(0, b"HomeLab");
        tags.extend(ie(3, &[11]));
        tags.extend(rsn_ie(&[2, 8], true, true));
        let info = parse_beacon(&beacon(&tags, true, 8)).unwrap();
        let t = info.to_target(-55, 3);
        assert_eq!(t.bssid, "00:11:22:33:44:55");
        assert_eq!(t.ssid.as_deref(), Some("HomeLab"));
        assert_eq!(t.channel, 11);
        assert_eq!(t.encryption, Encryption::Wpa2Wpa3);
        assert_eq!(t.pmf, Pmf::Required);
        assert_eq!(t.signal_dbm, -55);
        assert_eq!(t.clients, 3);
    }

    #[test]
    fn rejects_a_non_beacon_frame() {
        let mut data = vec![0x08, 0x00]; // data frame, not management
        data.extend_from_slice(&[0; 40]);
        assert_eq!(parse_beacon(&data), Err(ParseError::NotBeacon));
    }
}
