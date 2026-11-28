#![forbid(unsafe_code)]

//! Shared protocol types for Policy-Bound Threshold Authorization.

pub mod authorization;

// Re-export the main authorization structure.
pub use authorization::AuthorizationV1;
