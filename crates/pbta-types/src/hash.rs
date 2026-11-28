
use alloy_primitives::{keccak256, B256};

use crate::authorization::AuthorizationV1;
use crate::encoding::{
    encode_authorization_body,
    AUTHORIZATION_BODY_LENGTH,
};

/// Exact PBTA authorization domain-separation tag.
///
/// This must match the specification:
/// spec/authorization.md
pub const AUTHORIZATION_DOMAIN_TAG: &[u8; 7] = b"PBTA-v1";

/// Length of the complete authorization preimage.
///
/// 7-byte domain tag + 416-byte ABI body = 423 bytes.
pub const AUTHORIZATION_PREIMAGE_LENGTH: usize =
    AUTHORIZATION_DOMAIN_TAG.len() + AUTHORIZATION_BODY_LENGTH;

/// Constructs the complete authorization preimage.
///
/// Format:
///
/// PBTA-v1 || ABI_ENCODED_AUTHORIZATION
///
/// The returned preimage is exactly 423 bytes.
pub fn encode_authorization_preimage(
    auth: &AuthorizationV1,
) -> [u8; AUTHORIZATION_PREIMAGE_LENGTH] {
    let body = encode_authorization_body(auth);

    let mut preimage = [0u8; AUTHORIZATION_PREIMAGE_LENGTH];

    let domain_length = AUTHORIZATION_DOMAIN_TAG.len();

    // Insert the seven-byte domain tag.
    preimage[..domain_length]
        .copy_from_slice(AUTHORIZATION_DOMAIN_TAG);

    // Append the 416-byte authorization body.
    preimage[domain_length..]
        .copy_from_slice(&body);

    preimage
}

/// Calculates the PBTA AuthorizationV1 digest.
///
/// The digest is:
///
/// keccak256("PBTA-v1" || ABI_ENCODED_AUTHORIZATION)
///
/// Returns a fixed-width 32-byte Ethereum Keccak-256 hash.
pub fn authorization_digest(
    auth: &AuthorizationV1,
) -> B256 {
    let preimage = encode_authorization_preimage(auth);

    keccak256(preimage)
}

#[cfg(test)]
mod tests {
    use super::*;

    use alloy_primitives::{Address, U256};

    fn sample_authorization() -> AuthorizationV1 {
        AuthorizationV1 {
            protocol_version: 1,
            chain_id: U256::from(31337_u64),
            executor_contract: Address::from([0x11; 20]),
            group_key_id: B256::from([0x22; 32]),
            epoch: 2,
            workflow_root: B256::from([0x33; 32]),
            step_index: 3,
            action_hash: B256::from([0x44; 32]),
            policy_id: B256::from([0x55; 32]),
            input_commitment_root: B256::from([0x66; 32]),
            session_id: B256::from([0x77; 32]),
            expected_state_version: 4,
            expiry: 1_800_000_000,
        }
    }

    #[test]
    fn authorization_preimage_has_exact_length() {
        let auth = sample_authorization();

        let preimage = encode_authorization_preimage(&auth);

        assert_eq!(preimage.len(), 423);
        assert_eq!(
            preimage.len(),
            AUTHORIZATION_PREIMAGE_LENGTH
        );
    }

    #[test]
    fn authorization_preimage_starts_with_domain_tag() {
        let auth = sample_authorization();

        let preimage = encode_authorization_preimage(&auth);

        assert_eq!(
            &preimage[..7],
            b"PBTA-v1"
        );
    }

    #[test]
    fn authorization_preimage_contains_exact_abi_body() {
        let auth = sample_authorization();

        let body = encode_authorization_body(&auth);

        let preimage = encode_authorization_preimage(&auth);

        assert_eq!(
            &preimage[7..],
            &body[..]
        );
    }

    #[test]
    fn keccak256_matches_ethereum_known_answer() {
        // Known Keccak-256 digest of the ASCII string "abc".
        //
        // This is Keccak-256, not NIST SHA3-256.

        let expected = B256::from([
            0x4e, 0x03, 0x65, 0x7a,
            0xea, 0x45, 0xa9, 0x4f,
            0xc7, 0xd4, 0x7b, 0xa8,
            0x26, 0xc8, 0xd6, 0x67,
            0xc0, 0xd1, 0xe6, 0xe3,
            0x3a, 0x64, 0xa0, 0x36,
            0xec, 0x44, 0xf5, 0x8f,
            0xa1, 0x2d, 0x6c, 0x45,
        ]);

        assert_eq!(keccak256(b"abc"), expected);
    }

    #[test]
    fn authorization_digest_is_deterministic() {
        let auth = sample_authorization();

        let digest_1 = authorization_digest(&auth);
        let digest_2 = authorization_digest(&auth);

        assert_eq!(digest_1, digest_2);
    }

    #[test]
    fn modifying_policy_changes_authorization_digest() {
        let auth = sample_authorization();

        let original_digest = authorization_digest(&auth);

        let mut modified_auth = auth.clone();

        modified_auth.policy_id = B256::from([0x99; 32]);

        let modified_digest = authorization_digest(&modified_auth);

        assert_ne!(original_digest, modified_digest);
    }
}
