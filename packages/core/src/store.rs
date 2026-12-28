//! The capture store — gathers validated captures and keeps only the best one
//! per access point, then emits a single hc22000 file ready for hashcat. A
//! later, weaker capture never displaces a stronger one already held.

use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::handshake::{Handshake, Mac};
use crate::validate::{validate, CaptureQuality, ValidationError};

/// Holds the best capture seen for each access point.
#[derive(Default)]
pub struct CaptureStore {
    best: HashMap<Mac, (Handshake, CaptureQuality)>,
}

/// One persisted capture. A `Mac` can't be a JSON object key, so the store is
/// saved as a flat list and re-indexed on load.
#[derive(Serialize, Deserialize)]
struct StoredCapture {
    handshake: Handshake,
    quality: CaptureQuality,
}

/// Why loading or saving a capture store failed.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("capture store is not valid JSON: {0}")]
    Json(#[from] serde_json::Error),
}

impl CaptureStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Validate a capture and keep it only if it beats what's already stored for
    /// its AP. Returns the stored quality, or why the capture was rejected.
    pub fn insert(&mut self, handshake: Handshake) -> Result<CaptureQuality, ValidationError> {
        let quality = validate(&handshake)?;
        let ap = handshake.ap();
        let keep = match self.best.get(&ap) {
            Some((_, held)) => rank(quality) > rank(*held),
            None => true,
        };
        if keep {
            self.best.insert(ap, (handshake, quality));
        }
        Ok(quality)
    }

    /// Number of access points with a stored capture.
    pub fn len(&self) -> usize {
        self.best.len()
    }

    pub fn is_empty(&self) -> bool {
        self.best.is_empty()
    }

    /// The quality of the capture held for an AP, if any.
    pub fn quality_for(&self, ap: &Mac) -> Option<CaptureQuality> {
        self.best.get(ap).map(|(_, q)| *q)
    }

    /// The combined hc22000 file: one sorted line per stored capture.
    pub fn to_hc22000(&self) -> String {
        let mut lines: Vec<String> = self.best.values().map(|(h, _)| h.to_hc22000()).collect();
        lines.sort();
        lines.join("\n")
    }

    /// Persist the store to a JSON file.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<(), StoreError> {
        let entries: Vec<StoredCapture> = self
            .best
            .values()
            .map(|(handshake, quality)| StoredCapture {
                handshake: handshake.clone(),
                quality: *quality,
            })
            .collect();
        std::fs::write(path, serde_json::to_string_pretty(&entries)?)?;
        Ok(())
    }

    /// Load a store previously written by [`save`](Self::save).
    pub fn load(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let entries: Vec<StoredCapture> = serde_json::from_str(&std::fs::read_to_string(path)?)?;
        let mut best = HashMap::new();
        for entry in entries {
            best.insert(entry.handshake.ap(), (entry.handshake, entry.quality));
        }
        Ok(Self { best })
    }
}

/// Higher is better, so a stronger capture wins.
fn rank(quality: CaptureQuality) -> u8 {
    match quality {
        CaptureQuality::Pmkid => 3,
        CaptureQuality::Authorized => 2,
        CaptureQuality::Challenge => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::{EapolCapture, PmkidCapture};

    const AP: Mac = Mac([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    const AP2: Mac = Mac([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);

    fn pmkid(ap: Mac, essid: &[u8]) -> Handshake {
        Handshake::Pmkid(PmkidCapture {
            pmkid: [0xab; 16],
            ap,
            client: Mac([1; 6]),
            essid: essid.to_vec(),
            message_pair: 0,
        })
    }

    fn eapol(ap: Mac, message_pair: u8) -> Handshake {
        Handshake::Eapol(EapolCapture {
            mic: [0xcd; 16],
            ap,
            client: Mac([1; 6]),
            essid: b"Net".to_vec(),
            anonce: [0x11; 32],
            eapol: vec![0xde, 0xad, 0xbe, 0xef],
            message_pair,
        })
    }

    #[test]
    fn stores_one_capture_per_ap() {
        let mut store = CaptureStore::new();
        assert_eq!(store.insert(pmkid(AP, b"Net")), Ok(CaptureQuality::Pmkid));
        assert_eq!(
            store.insert(pmkid(AP2, b"Other")),
            Ok(CaptureQuality::Pmkid)
        );
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn a_stronger_capture_replaces_a_weaker_one() {
        let mut store = CaptureStore::new();
        store.insert(eapol(AP, 0x00)).unwrap(); // challenge
        assert_eq!(store.quality_for(&AP), Some(CaptureQuality::Challenge));
        store.insert(pmkid(AP, b"Net")).unwrap(); // stronger
        assert_eq!(store.quality_for(&AP), Some(CaptureQuality::Pmkid));
        assert_eq!(store.len(), 1); // still one AP
    }

    #[test]
    fn a_weaker_capture_does_not_displace_a_stronger_one() {
        let mut store = CaptureStore::new();
        store.insert(pmkid(AP, b"Net")).unwrap();
        store.insert(eapol(AP, 0x00)).unwrap(); // weaker challenge
        assert_eq!(store.quality_for(&AP), Some(CaptureQuality::Pmkid));
    }

    #[test]
    fn an_invalid_capture_is_rejected_and_not_stored() {
        let mut store = CaptureStore::new();
        assert_eq!(
            store.insert(pmkid(AP, b"")),
            Err(ValidationError::MissingEssid)
        );
        assert!(store.is_empty());
    }

    #[test]
    fn round_trips_through_disk() {
        let mut store = CaptureStore::new();
        store.insert(pmkid(AP, b"Net")).unwrap();
        store.insert(eapol(AP2, 0x02)).unwrap();

        let path = std::env::temp_dir().join(format!(
            "skael-store-{}.json",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        store.save(&path).unwrap();
        let loaded = CaptureStore::load(&path).unwrap();
        std::fs::remove_file(&path).ok();

        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded.quality_for(&AP), Some(CaptureQuality::Pmkid));
        assert_eq!(loaded.quality_for(&AP2), Some(CaptureQuality::Authorized));
        assert_eq!(loaded.to_hc22000(), store.to_hc22000());
    }

    #[test]
    fn exports_one_hc22000_line_per_ap() {
        let mut store = CaptureStore::new();
        store.insert(pmkid(AP, b"Net")).unwrap();
        store.insert(eapol(AP2, 0x02)).unwrap();
        let out = store.to_hc22000();
        assert_eq!(out.lines().count(), 2);
        assert!(out.contains("WPA*01*"));
        assert!(out.contains("WPA*02*"));
    }
}
