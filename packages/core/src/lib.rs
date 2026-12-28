//! The Skael engine.
//!
//! Platform-independent by design: the domain types, the
//! [`capture::CaptureBackend`] contract every platform implements, adapter
//! [`capability`] probing, the [`plan`] that decides what's actually possible,
//! the [`scope`] authorization gate, the [`session`] that ties them together,
//! and [`hashcat`] export. The platform backends live in `skael-adapters`.

pub mod beacon;
pub mod capability;
pub mod capture;
pub mod frame;
pub mod handshake;
pub mod hashcat;
pub mod plan;
pub mod scope;
pub mod session;
pub mod store;
pub mod types;
pub mod validate;

pub use beacon::{parse_beacon, parse_beacon_radiotap, BeaconInfo};
pub use capability::{Capability, CapabilityReport};
pub use capture::{CaptureBackend, CaptureError};
pub use frame::{
    pmkid_from_dot11, pmkid_from_radiotap, HandshakeAssembler, ParseError, ParsedPmkid,
};
pub use handshake::{EapolCapture, Handshake, HandshakeKind, Mac, PmkidCapture};
pub use plan::{plan, Attack, AttackPlan, Blocked};
pub use scope::Scope;
pub use session::{Session, SessionError};
pub use store::{CaptureStore, StoreError};
pub use types::{strongest_first, Band, Encryption, Pmf, Target};
pub use validate::{validate, CaptureQuality, ValidationError};
