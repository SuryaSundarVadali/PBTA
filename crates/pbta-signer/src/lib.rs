#![forbid(unsafe_code)]

//! FROST threshold signing implementation for PBTA.

pub mod authorization_gate;
mod nonce_store;

pub use authorization_gate::{
    begin_persistent_authorized_signing, complete_persistent_authorized_signing,
    resume_persistent_authorized_signing, AuthorizationBinding, AuthorizationGateError,
    LocalAuthorizationGate, PersistentAuthorizedSigningSession, SignerError,
};

pub use nonce_store::{NonceStore, NonceStoreError};
