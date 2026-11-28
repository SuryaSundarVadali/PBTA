#![forbid(unsafe_code)]

//! Shared protocol types for Policy-Bound Threshold Authorization.

pub mod authorization;
pub mod encoding;

pub use authorization::AuthorizationV1;

pub use encoding::{
    encode_authorization_body,
    AUTHORIZATION_BODY_LENGTH,
};