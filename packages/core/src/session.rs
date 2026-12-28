//! The capture session — the orchestration layer.
//!
//! A [`Session`] drives scan → plan → capture over any [`CaptureBackend`], and
//! refuses to act on a target that isn't both authorized (in [`Scope`]) and
//! actionable (per the [`plan`]).

use crate::capture::{CaptureBackend, CaptureError};
use crate::handshake::Handshake;
use crate::plan::{plan, AttackPlan};
use crate::scope::Scope;
use crate::types::Target;

/// Why a session refused to capture.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("target {bssid} is not in the authorized scope")]
    NotAuthorized { bssid: String },
    #[error("no attack is possible against {bssid} with this adapter")]
    NotActionable { bssid: String },
    #[error(transparent)]
    Capture(#[from] CaptureError),
}

/// Drives a capture workflow over one backend, within one authorization scope.
pub struct Session<B: CaptureBackend> {
    backend: B,
    scope: Scope,
}

impl<B: CaptureBackend> Session<B> {
    pub fn new(backend: B, scope: Scope) -> Self {
        Self { backend, scope }
    }

    /// Scan for nearby access points.
    pub fn scan(&mut self) -> Result<Vec<Target>, CaptureError> {
        self.backend.scan()
    }

    /// What can we honestly do against this target with this adapter?
    pub fn plan_for(&self, target: &Target) -> Result<AttackPlan, CaptureError> {
        Ok(plan(target, &self.backend.probe()?))
    }

    /// Capture from a target — but only if it is authorized and actionable.
    pub fn capture(&mut self, target: &Target) -> Result<Handshake, SessionError> {
        if !self.scope.authorizes(&target.bssid, target.ssid.as_deref()) {
            return Err(SessionError::NotAuthorized {
                bssid: target.bssid.clone(),
            });
        }
        if !plan(target, &self.backend.probe()?).is_actionable() {
            return Err(SessionError::NotActionable {
                bssid: target.bssid.clone(),
            });
        }
        Ok(self.backend.capture(target)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::CapabilityReport;
    use crate::handshake::{Mac, PmkidCapture};
    use crate::types::{Band, Encryption, Pmf};

    /// A backend that reports a fixed capability and hands back a canned PMKID.
    struct MockBackend {
        cap: CapabilityReport,
    }

    impl CaptureBackend for MockBackend {
        fn name(&self) -> &str {
            "mock"
        }
        fn probe(&self) -> Result<CapabilityReport, CaptureError> {
            Ok(self.cap.clone())
        }
        fn scan(&mut self) -> Result<Vec<Target>, CaptureError> {
            Ok(vec![])
        }
        fn capture(&mut self, target: &Target) -> Result<Handshake, CaptureError> {
            Ok(Handshake::Pmkid(PmkidCapture {
                pmkid: [0; 16],
                ap: Mac([0; 6]),
                client: Mac([0; 6]),
                essid: target.ssid.clone().unwrap_or_default().into_bytes(),
                message_pair: 0,
            }))
        }
    }

    fn full_cap() -> CapabilityReport {
        CapabilityReport {
            adapter: "mock".into(),
            driver: None,
            monitor_mode: true,
            injection: true,
            channel_hopping: true,
        }
    }

    fn target(encryption: Encryption) -> Target {
        Target {
            bssid: "AA:BB:CC:DD:EE:FF".into(),
            ssid: Some("Lab".into()),
            channel: 6,
            band: Band::TwoGhz,
            signal_dbm: -40,
            encryption,
            pmf: Pmf::Disabled,
            enterprise: false,
            clients: 1,
        }
    }

    fn scope_allowing(bssid: &str) -> Scope {
        Scope {
            allowed_bssids: vec![bssid.into()],
            allowed_ssids: vec![],
        }
    }

    #[test]
    fn refuses_a_target_outside_scope() {
        let mut s = Session::new(MockBackend { cap: full_cap() }, Scope::default());
        let err = s.capture(&target(Encryption::Wpa2)).unwrap_err();
        assert!(matches!(err, SessionError::NotAuthorized { .. }));
    }

    #[test]
    fn refuses_wpa3_even_when_authorized() {
        let mut s = Session::new(
            MockBackend { cap: full_cap() },
            scope_allowing("AA:BB:CC:DD:EE:FF"),
        );
        let err = s.capture(&target(Encryption::Wpa3)).unwrap_err();
        assert!(matches!(err, SessionError::NotActionable { .. }));
    }

    #[test]
    fn captures_an_authorized_actionable_target() {
        let mut s = Session::new(
            MockBackend { cap: full_cap() },
            scope_allowing("AA:BB:CC:DD:EE:FF"),
        );
        let hs = s.capture(&target(Encryption::Wpa2)).unwrap();
        assert_eq!(hs.kind(), crate::handshake::HandshakeKind::Pmkid);
    }
}
