#![forbid(unsafe_code)]

//! FROST threshold signing, DKG, persistent nonce, and group-key lifecycle support for PBTA.

pub mod authorization_gate;
pub mod dkg;
pub mod group_key;
pub mod mpc_gate;
mod nonce_store;

pub use authorization_gate::{
    begin_persistent_authorized_signing, complete_persistent_authorized_signing,
    resume_persistent_authorized_signing, AuthorizationBinding, AuthorizationGateError,
    LocalAuthorizationGate, PersistentAuthorizedSigningSession, SignerError,
};
pub use dkg::{
    derive_group_key_id, open_key_package, DkgContext, DkgError, DkgOutput, DkgRound1Broadcast,
    DkgRound1State, DkgRound2Envelope, DkgRound2State, EncryptedKeyPackage, GroupKeyDescriptor,
    MAX_DKG_PACKAGE_BYTES, MAX_DKG_PARTICIPANTS,
};
pub use group_key::{
    BootstrapGroupConfig, GroupBoundAuthorizationGate, GroupKeyRecord, GroupKeyRegistry,
    GroupKeyRegistryError, GroupKeyStatus,
};
pub use nonce_store::{NonceStore, NonceStoreError};

pub use mpc_gate::{
    load_local_key_32, MpcGateConfig, MpcLocalAuthorizationGate, PrivatePolicyInput,
};
