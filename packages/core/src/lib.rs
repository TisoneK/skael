//! The Skael engine.
//!
//! Platform-independent by design: the domain types, the
//! [`capture::CaptureBackend`] contract every platform implements, adapter
//! [`capability`] probing, and the [`scope`] authorization gate. The platform
//! backends themselves live in `skael-adapters`.

pub mod capability;
pub mod capture;
pub mod scope;
pub mod types;

pub use capability::{Capability, CapabilityReport};
pub use capture::{CaptureBackend, CaptureError};
pub use scope::Scope;
pub use types::{Band, Encryption, Handshake, HandshakeKind, Target};
