//! `skael-core`: backend-agnostic engine primitives for Skael.
//!
//! Platform capture backends live in `skael-adapters` and implement
//! [`capture::CaptureBackend`].

pub mod capability;
pub mod capture;
pub mod scope;
pub mod types;

pub use capability::{Capability, CapabilityReport};
pub use capture::{CaptureBackend, CaptureError};
pub use scope::Scope;
pub use types::{Band, Encryption, Handshake, HandshakeKind, Target};
