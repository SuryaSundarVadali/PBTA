
use crate::AuthorizationV1;

/// Size of one standard ABI word in bytes.
pub const ABI_WORD_BYTES: usize = 32;

/// Number of fields in AuthorizationV1.
pub const AUTHORIZATION_FIELD_COUNT: usize = 13;

/// Total length of the ABI-encoded AuthorizationV1 body.
///
/// 13 fields * 32 bytes = 416 bytes.
pub const AUTHORIZATION_BODY_LENGTH: usize =
    AUTHORIZATION_FIELD_COUNT * ABI_WORD_BYTES;

/// Encodes AuthorizationV1 into its canonical ABI body.
///
/// Each field occupies exactly one 32-byte ABI word.
///
/// Encoding rules:
/// - Integers are big-endian and left-padded with zeros.
/// - Addresses are left-padded with 12 zero bytes.
/// - bytes32 values occupy their complete 32-byte word.
///
/// This function does NOT prepend the PBTA-v1 domain tag.
/// Domain separation and hashing are implemented separately.
pub fn encode_authorization_body(
    auth: &AuthorizationV1,
) -> [u8; AUTHORIZATION_BODY_LENGTH] {
    let mut encoded = [0u8; AUTHORIZATION_BODY_LENGTH];

    // Word 0: protocol_version (uint16)
    write_padded_word(
        &mut encoded,
        0,
        &auth.protocol_version.to_be_bytes(),
    );

    // Word 1: chain_id (uint256)
    write_padded_word(
        &mut encoded,
        1,
        &auth.chain_id.to_be_bytes::<32>(),
    );

    // Word 2: executor_contract (address)
    write_padded_word(
        &mut encoded,
        2,
        auth.executor_contract.as_slice(),
    );

    // Word 3: group_key_id (bytes32)
    write_padded_word(
        &mut encoded,
        3,
        auth.group_key_id.as_slice(),
    );

    // Word 4: epoch (uint64)
    write_padded_word(
        &mut encoded,
        4,
        &auth.epoch.to_be_bytes(),
    );

    // Word 5: workflow_root (bytes32)
    write_padded_word(
        &mut encoded,
        5,
        auth.workflow_root.as_slice(),
    );

    // Word 6: step_index (uint32)
    write_padded_word(
        &mut encoded,
        6,
        &auth.step_index.to_be_bytes(),
    );

    // Word 7: action_hash (bytes32)
    write_padded_word(
        &mut encoded,
        7,
        auth.action_hash.as_slice(),
    );

    // Word 8: policy_id (bytes32)
    write_padded_word(
        &mut encoded,
        8,
        auth.policy_id.as_slice(),
    );

    // Word 9: input_commitment_root (bytes32)
    write_padded_word(
        &mut encoded,
        9,
        auth.input_commitment_root.as_slice(),
    );

    // Word 10: session_id (bytes32)
    write_padded_word(
        &mut encoded,
        10,
        auth.session_id.as_slice(),
    );

    // Word 11: expected_state_version (uint64)
    write_padded_word(
        &mut encoded,
        11,
        &auth.expected_state_version.to_be_bytes(),
    );

    // Word 12: expiry (uint64)
    write_padded_word(
        &mut encoded,
        12,
        &auth.expiry.to_be_bytes(),
    );

    encoded
}

/// Writes a value into an ABI word using left-padding.
///
/// `word_index` identifies the 32-byte word.
/// `value` contains the big-endian representation.
///
/// This is private because callers must use the
/// fixed-width fields defined by AuthorizationV1.
fn write_padded_word(
    output: &mut [u8; AUTHORIZATION_BODY_LENGTH],
    word_index: usize,
    value: &[u8],
) {
    debug_assert!(word_index < AUTHORIZATION_FIELD_COUNT);
    debug_assert!(value.len() <= ABI_WORD_BYTES);

    let word_start = word_index * ABI_WORD_BYTES;
    let word_end = word_start + ABI_WORD_BYTES;

    let value_start = word_end - value.len();

    output[value_start..word_end].copy_from_slice(value);
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Address, B256, U256};

    fn sample_authorization() -> AuthorizationV1 {
        AuthorizationV1 {
            protocol_version: 0x1234,
            chain_id: U256::from(0x0102030405060708_u64),
            executor_contract: Address::from([0x11; 20]),
            group_key_id: B256::from([0x22; 32]),
            epoch: 0x3132333435363738,
            workflow_root: B256::from([0x33; 32]),
            step_index: 0x41424344,
            action_hash: B256::from([0x44; 32]),
            policy_id: B256::from([0x55; 32]),
            input_commitment_root: B256::from([0x66; 32]),
            session_id: B256::from([0x77; 32]),
            expected_state_version: 0x5152535455565758,
            expiry: 0x6162636465666768,
        }
    }

    fn get_word(
        encoded: &[u8; AUTHORIZATION_BODY_LENGTH],
        index: usize,
    ) -> &[u8] {
        let start = index * ABI_WORD_BYTES;
        let end = start + ABI_WORD_BYTES;

        &encoded[start..end]
    }

    #[test]
    fn authorization_body_has_exact_length() {
        let auth = sample_authorization();

        let encoded = encode_authorization_body(&auth);

        assert_eq!(encoded.len(), 416);
        assert_eq!(encoded.len(), AUTHORIZATION_BODY_LENGTH);
    }

    #[test]
    fn fields_are_encoded_in_canonical_order() {
        let auth = sample_authorization();

        let encoded = encode_authorization_body(&auth);

        // Word 0: protocol_version (uint16)
        assert_eq!(
            &get_word(&encoded, 0)[30..32],
            &[0x12, 0x34]
        );
        assert!(get_word(&encoded, 0)[..30]
            .iter()
            .all(|b| *b == 0));

        // Word 1: chain_id (uint256)
        assert_eq!(
            &get_word(&encoded, 1)[24..32],
            &[1, 2, 3, 4, 5, 6, 7, 8]
        );

        // Word 2: executor_contract (address)
        assert!(get_word(&encoded, 2)[..12]
            .iter()
            .all(|b| *b == 0));
        assert_eq!(
            &get_word(&encoded, 2)[12..32],
            &[0x11; 20]
        );

        // Word 3: group_key_id
        assert_eq!(get_word(&encoded, 3), &[0x22; 32]);

        // Word 4: epoch (uint64)
        assert_eq!(
            &get_word(&encoded, 4)[24..32],
            &[0x31, 0x32, 0x33, 0x34,
              0x35, 0x36, 0x37, 0x38]
        );

        // Word 5: workflow_root
        assert_eq!(get_word(&encoded, 5), &[0x33; 32]);

        // Word 6: step_index (uint32)
        assert_eq!(
            &get_word(&encoded, 6)[28..32],
            &[0x41, 0x42, 0x43, 0x44]
        );

        // Word 7: action_hash
        assert_eq!(get_word(&encoded, 7), &[0x44; 32]);

        // Word 8: policy_id
        assert_eq!(get_word(&encoded, 8), &[0x55; 32]);

        // Word 9: input_commitment_root
        assert_eq!(get_word(&encoded, 9), &[0x66; 32]);

        // Word 10: session_id
        assert_eq!(get_word(&encoded, 10), &[0x77; 32]);

        // Word 11: expected_state_version (uint64)
        assert_eq!(
            &get_word(&encoded, 11)[24..32],
            &[0x51, 0x52, 0x53, 0x54,
              0x55, 0x56, 0x57, 0x58]
        );

        // Word 12: expiry (uint64)
        assert_eq!(
            &get_word(&encoded, 12)[24..32],
            &[0x61, 0x62, 0x63, 0x64,
              0x65, 0x66, 0x67, 0x68]
        );
    }

    #[test]
    fn supports_full_uint256_chain_id() {
        let mut auth = sample_authorization();

        auth.chain_id = U256::MAX;

        let encoded = encode_authorization_body(&auth);

        assert_eq!(
            get_word(&encoded, 1),
            &[0xff; 32]
        );
    }
}
