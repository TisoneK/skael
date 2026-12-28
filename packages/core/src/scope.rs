//! Authorization gate.
//!
//! Skael only performs active operations against targets the operator has
//! explicitly scoped in. Attacking networks you do not own or have written
//! authorization to test is illegal in most jurisdictions.

use serde::{Deserialize, Serialize};

/// The operator's authorized-target allowlist.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Scope {
    pub allowed_bssids: Vec<String>,
    pub allowed_ssids: Vec<String>,
}

impl Scope {
    /// Is this target authorized for active testing?
    pub fn authorizes(&self, bssid: &str, ssid: Option<&str>) -> bool {
        if self
            .allowed_bssids
            .iter()
            .any(|b| b.eq_ignore_ascii_case(bssid))
        {
            return true;
        }
        if let Some(ssid) = ssid {
            if self.allowed_ssids.iter().any(|s| s == ssid) {
                return true;
            }
        }
        false
    }

    /// An empty scope authorizes nothing — active attacks stay disabled.
    pub fn is_empty(&self) -> bool {
        self.allowed_bssids.is_empty() && self.allowed_ssids.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_scope_authorizes_nothing() {
        let scope = Scope::default();
        assert!(scope.is_empty());
        assert!(!scope.authorizes("AA:BB:CC:DD:EE:FF", Some("HomeNet")));
    }

    #[test]
    fn bssid_match_is_case_insensitive() {
        let scope = Scope {
            allowed_bssids: vec!["aa:bb:cc:dd:ee:ff".into()],
            allowed_ssids: vec![],
        };
        assert!(scope.authorizes("AA:BB:CC:DD:EE:FF", None));
    }
}
