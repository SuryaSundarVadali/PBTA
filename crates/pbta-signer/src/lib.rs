#![forbid(unsafe_code)]

//! FROST threshold signing implementation for PBTA.
//!
//! This crate will eventually contain:
//! - FROST key and public-key configuration.
//! - Two-round signing.
//! - Signature aggregation.
//! - Signer authorization enforcement.
//! - Persistent nonce management.
//! - Crash recovery.

pub mod authorization_gate;

pub use authorization_gate::{
    begin_authorized_signing, complete_authorized_signing, AuthorizationBinding,
    AuthorizationGateError, AuthorizedSigningSession, LocalAuthorizationGate, SignerError,
};
