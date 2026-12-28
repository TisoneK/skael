//! The attack planner — where Skael is honest instead of hopeful.
//!
//! Given a target and the adapter's *real* capabilities, it returns only the
//! attacks that can actually succeed, and names why the rest can't.

use crate::capability::CapabilityReport;
use crate::types::{Encryption, Pmf, Target};

/// An attack Skael can attempt against a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attack {
    /// Clientless PMKID request. Needs injection, but no connected client and
    /// no deauth — the quiet path, preferred where it works.
    Pmkid,
    /// Deauthenticate a client to force a fresh 4-way handshake. Needs injection.
    DeauthHandshake,
    /// Passively wait for a 4-way handshake. Works in capture-only mode.
    PassiveHandshake,
}

/// Why an attack is not possible against a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blocked {
    /// Open network — nothing to crack.
    OpenNetwork,
    /// WPA3-SAE is not vulnerable to offline handshake cracking.
    Wpa3NotCrackable,
    /// WPA-Enterprise (802.1X) authenticates with EAP, not a PSK — handshake
    /// capture won't yield a crackable key; it needs an EAP/evil-twin attack.
    EnterpriseNotPsk,
    /// The adapter can't even listen, so nothing is possible.
    NoMonitorMode,
    /// The adapter can't inject and no client is present to capture passively.
    NoInjectionNoClients,
    /// The AP requires Protected Management Frames (802.11w), so a forged
    /// deauth can't dislodge a client — passive capture only.
    DeauthPmfProtected,
}

/// What Skael can and can't do against one target with this adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttackPlan {
    pub available: Vec<Attack>,
    pub blocked: Vec<Blocked>,
}

impl AttackPlan {
    /// Is there at least one attack worth attempting?
    pub fn is_actionable(&self) -> bool {
        !self.available.is_empty()
    }
}

/// Decide, honestly, what is possible against `target` with `cap`.
pub fn plan(target: &Target, cap: &CapabilityReport) -> AttackPlan {
    let mut available = Vec::new();
    let mut blocked = Vec::new();

    if matches!(target.encryption, Encryption::Open) {
        blocked.push(Blocked::OpenNetwork);
        return AttackPlan { available, blocked };
    }
    if matches!(target.encryption, Encryption::Wpa3) {
        blocked.push(Blocked::Wpa3NotCrackable);
        return AttackPlan { available, blocked };
    }
    if target.enterprise {
        blocked.push(Blocked::EnterpriseNotPsk);
        return AttackPlan { available, blocked };
    }
    if !cap.monitor_mode {
        blocked.push(Blocked::NoMonitorMode);
        return AttackPlan { available, blocked };
    }

    // Encryption is crackable and we can at least listen.
    if cap.injection {
        available.push(Attack::Pmkid);
        if target.clients > 0 {
            // Deauth only works where management frames aren't protected.
            if target.pmf == Pmf::Required {
                blocked.push(Blocked::DeauthPmfProtected);
            } else {
                available.push(Attack::DeauthHandshake);
            }
        }
    }
    if target.clients > 0 {
        available.push(Attack::PassiveHandshake);
    }

    if available.is_empty() {
        // Monitor-only adapter and no client to wait for.
        blocked.push(Blocked::NoInjectionNoClients);
    }

    AttackPlan { available, blocked }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Band;

    fn report(monitor: bool, injection: bool) -> CapabilityReport {
        CapabilityReport {
            adapter: "test".into(),
            driver: None,
            monitor_mode: monitor,
            injection,
            channel_hopping: true,
        }
    }

    fn target(encryption: Encryption, clients: u32) -> Target {
        target_pmf(encryption, clients, Pmf::Disabled)
    }

    fn target_pmf(encryption: Encryption, clients: u32, pmf: Pmf) -> Target {
        Target {
            bssid: "AA:BB:CC:DD:EE:FF".into(),
            ssid: Some("Net".into()),
            channel: 6,
            band: Band::TwoGhz,
            signal_dbm: -45,
            encryption,
            pmf,
            enterprise: false,
            clients,
        }
    }

    #[test]
    fn open_network_is_blocked() {
        let p = plan(&target(Encryption::Open, 3), &report(true, true));
        assert!(!p.is_actionable());
        assert_eq!(p.blocked, vec![Blocked::OpenNetwork]);
    }

    #[test]
    fn wpa3_is_refused_even_with_a_perfect_adapter() {
        let p = plan(&target(Encryption::Wpa3, 5), &report(true, true));
        assert!(!p.is_actionable());
        assert_eq!(p.blocked, vec![Blocked::Wpa3NotCrackable]);
    }

    #[test]
    fn full_adapter_offers_everything() {
        let p = plan(&target(Encryption::Wpa2, 2), &report(true, true));
        assert_eq!(
            p.available,
            vec![
                Attack::Pmkid,
                Attack::DeauthHandshake,
                Attack::PassiveHandshake
            ]
        );
    }

    #[test]
    fn capture_only_adapter_offers_only_passive() {
        // Monitor but no injection: the native-Windows / Npcap situation.
        let p = plan(&target(Encryption::Wpa2, 1), &report(true, false));
        assert_eq!(p.available, vec![Attack::PassiveHandshake]);
    }

    #[test]
    fn no_monitor_mode_blocks_everything() {
        let p = plan(&target(Encryption::Wpa2, 1), &report(false, false));
        assert_eq!(p.blocked, vec![Blocked::NoMonitorMode]);
    }

    #[test]
    fn transition_mode_is_crackable() {
        let p = plan(&target(Encryption::Wpa2Wpa3, 1), &report(true, true));
        assert!(p.is_actionable());
    }

    #[test]
    fn enterprise_is_refused_as_not_psk() {
        let mut t = target(Encryption::Wpa2, 3);
        t.enterprise = true;
        let p = plan(&t, &report(true, true));
        assert!(!p.is_actionable());
        assert_eq!(p.blocked, vec![Blocked::EnterpriseNotPsk]);
    }

    #[test]
    fn pmf_required_blocks_deauth_but_not_the_quiet_paths() {
        let p = plan(
            &target_pmf(Encryption::Wpa2, 2, Pmf::Required),
            &report(true, true),
        );
        assert!(p.available.contains(&Attack::Pmkid));
        assert!(p.available.contains(&Attack::PassiveHandshake));
        assert!(!p.available.contains(&Attack::DeauthHandshake));
        assert!(p.blocked.contains(&Blocked::DeauthPmfProtected));
    }
}
