#![forbid(unsafe_code)]

//! Shared protocol types for Policy-Bound Threshold Authorization.

pub mod authorization;
pub mod encoding;
pub mod hash;
pub mod input_commitment;

pub use authorization::AuthorizationV1;

pub use encoding::{encode_authorization_body, AUTHORIZATION_BODY_LENGTH};

pub use hash::{
    authorization_digest, encode_authorization_preimage, AUTHORIZATION_DOMAIN_TAG,
    AUTHORIZATION_PREIMAGE_LENGTH,
};

pub use input_commitment::{
    derive_input_precommit_context, input_commitment_leaf_hash, input_commitment_node_hash,
    input_commitment_padding_leaf_hash, input_commitment_root_from_leaf_hashes,
    input_commitment_root_from_openings, verify_input_commitment_leaf_manifest,
    verify_input_commitment_openings, InputCommitmentError, InputCommitmentOpening,
};
