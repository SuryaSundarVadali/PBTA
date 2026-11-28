
#![forbid(unsafe_code)]

//! Shared protocol types for Policy-Bound Threshold Authorization.

pub mod authorization;
pub mod encoding;
pub mod hash;

pub use authorization::AuthorizationV1;

pub use encoding::{
    encode_authorization_body,
    AUTHORIZATION_BODY_LENGTH,
};

pub use hash::{
    authorization_digest,
    encode_authorization_preimage,
    AUTHORIZATION_DOMAIN_TAG,
    AUTHORIZATION_PREIMAGE_LENGTH,
};
