#![forbid(unsafe_code)]

//! FROST threshold signing, DKG, persistent authorization, peer transport,
//! and rollback-anchored signer state for PBTA.

pub mod authorization_gate;
pub mod dkg;
pub mod dkg_artifact;
pub mod dkg_store;
pub mod group_key;
pub mod mpc_gate;
mod nonce_store;
pub mod peer_transport;
pub mod tpm_anchor;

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
pub use dkg_artifact::{
    decode_group_key_descriptor, encode_group_key_descriptor, DkgArtifactError,
};
pub use dkg_store::{DkgCeremonyState, DkgCeremonyStore, DkgCeremonyStoreError};
pub use group_key::{
    GroupBoundAuthorizationGate, GroupKeyRecord, GroupKeyRegistry, GroupKeyRegistryError,
    GroupKeyStatus,
};
pub use mpc_gate::{
    load_local_key_32, MpcGateConfig, MpcGateInitError, MpcLocalAuthorizationGate,
    PrivatePolicyInput,
};
pub use nonce_store::{NonceStore, NonceStoreError};
pub use peer_transport::{
    certificate_fingerprint, PeerMessage, PeerMessageKind, PeerTlsConfig, PeerTransportError,
    TlsPeerChannel, TranscriptAgreement,
};
pub use tpm_anchor::{MonotonicAnchor, Tpm2NvExtendAnchor, TpmAnchorError};
