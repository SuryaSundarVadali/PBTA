use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, U256};
use frost_secp256k1 as frost;
use pbta_types::{authorization_digest, AuthorizationV1};

/// Total number of FROST participants.
const MAX_SIGNERS: u16 = 5;

/// Minimum number of participants required to sign.
const SIGNING_THRESHOLD: u16 = 3;

/// Creates the same AuthorizationV1 fixture used in the
/// Rust/Solidity interoperability tests.
fn sample_authorization() -> AuthorizationV1 {
    AuthorizationV1 {
        protocol_version: 1,
        chain_id: U256::from(31337_u64),

        executor_contract: Address::from([
            0x56, 0x15, 0xde, 0xb7, 0x98, 0xbb, 0x3e, 0x4d, 0xfa, 0x01, 0x39, 0xdf, 0xa1, 0xb3,
            0xd4, 0x33, 0xcc, 0x23, 0xb7, 0x2f,
        ]),

        group_key_id: B256::from([
            0x9f, 0x9b, 0x70, 0xd4, 0x6d, 0xd2, 0xfa, 0xa5, 0x5b, 0x86, 0x87, 0xc3, 0x8f, 0xa3,
            0x3c, 0x4f, 0xd5, 0xc9, 0xbf, 0xf7, 0x2d, 0x93, 0x12, 0x74, 0x65, 0xa6, 0x76, 0x7d,
            0xcc, 0xca, 0x43, 0xc5,
        ]),

        epoch: 1,

        workflow_root: B256::from([
            0xf7, 0x22, 0x39, 0x59, 0x92, 0xed, 0x8c, 0x0e, 0x28, 0xda, 0x95, 0x93, 0x2c, 0x83,
            0xba, 0x9d, 0xe6, 0x92, 0x4e, 0xd6, 0xa5, 0x08, 0x36, 0xd9, 0x50, 0x2b, 0xcf, 0x3f,
            0x2f, 0x05, 0x8b, 0xeb,
        ]),

        step_index: 0,

        action_hash: B256::from([
            0x28, 0x8c, 0xa0, 0x5b, 0x61, 0x68, 0x84, 0xcf, 0x84, 0x4d, 0x7b, 0xd4, 0x9e, 0xfa,
            0x49, 0x3b, 0x73, 0x74, 0xe7, 0xd4, 0x5d, 0xb2, 0x93, 0x9e, 0x2f, 0xc2, 0x4e, 0x66,
            0x50, 0x08, 0xd9, 0xd7,
        ]),

        policy_id: B256::from([
            0x3f, 0x56, 0xfd, 0x99, 0xbc, 0xa5, 0x86, 0x73, 0xbe, 0xc3, 0x0e, 0xec, 0x8c, 0x51,
            0x80, 0x33, 0xbd, 0x80, 0xad, 0x24, 0xeb, 0xe2, 0x2f, 0x46, 0xb9, 0x3a, 0xff, 0x2d,
            0x8a, 0x8a, 0x9b, 0x55,
        ]),

        input_commitment_root: B256::from([
            0x6a, 0x9a, 0x78, 0xad, 0xa3, 0x85, 0x57, 0xfb, 0x91, 0xb2, 0x00, 0x05, 0x46, 0x15,
            0x21, 0x9f, 0xd3, 0x86, 0x3c, 0x4b, 0x25, 0xb2, 0xd8, 0x27, 0x54, 0x38, 0xf1, 0xa8,
            0xf8, 0x4f, 0x55, 0x4e,
        ]),

        session_id: "0x7f92e9a10bb2ad498bdf47270af6c34538d0b8808b95e2b31c9de0ea7fa75ca6"
            .parse()
            .expect("Invalid session ID"),

        expected_state_version: 0,
        expiry: u64::MAX,
    }
}

#[test]
fn frost_3_of_5_signs_pbta_authorization_digest() {
    // -------------------------------------------------
    // 1. Generate the PBTA authorization digest
    // -------------------------------------------------

    let authorization = sample_authorization();

    let digest = authorization_digest(&authorization);

    let expected_digest: B256 =
        "0x96857b27fff3f86c96c2ed82f145589383cdb14982d26ad9aa2149bc6bfec43b"
            .parse()
            .expect("Invalid expected authorization digest");

    assert_eq!(
        digest, expected_digest,
        "Rust authorization digest does not match Solidity"
    );

    let message: &[u8] = digest.as_slice();

    assert_eq!(message.len(), 32);

    // -------------------------------------------------
    // 2. Development-only trusted dealer key generation
    // -------------------------------------------------

    let mut rng = rand::rngs::OsRng;

    let (secret_shares, public_key_package) = frost::keys::generate_with_dealer(
        MAX_SIGNERS,
        SIGNING_THRESHOLD,
        frost::keys::IdentifierList::Default,
        rng,
    )
    .expect("FROST trusted-dealer key generation failed");

    assert_eq!(secret_shares.len(), MAX_SIGNERS as usize);

    // -------------------------------------------------
    // 3. Convert and verify the secret shares
    // -------------------------------------------------

    let mut key_packages = BTreeMap::new();

    for (identifier, secret_share) in secret_shares {
        let key_package = frost::keys::KeyPackage::try_from(secret_share)
            .expect("FROST secret-share validation failed");

        key_packages.insert(identifier, key_package);
    }

    assert_eq!(key_packages.len(), MAX_SIGNERS as usize);

    // -------------------------------------------------
    // 4. Round 1: Generate nonce commitments
    // -------------------------------------------------

    let mut nonces_map = BTreeMap::new();

    let mut commitments_map = BTreeMap::new();

    // Only three out of five participants will sign.
    for participant_index in 1..=SIGNING_THRESHOLD {
        let participant_identifier: frost::Identifier = participant_index
            .try_into()
            .expect("Invalid participant identifier");

        let key_package = key_packages
            .get(&participant_identifier)
            .expect("Participant key package not found");

        let (nonces, commitments) = frost::round1::commit(key_package.signing_share(), &mut rng);

        // Nonces remain local to their respective signers.
        nonces_map.insert(participant_identifier, nonces);

        // Only commitments are collected by the coordinator.
        commitments_map.insert(participant_identifier, commitments);
    }

    assert_eq!(commitments_map.len(), SIGNING_THRESHOLD as usize);

    // -------------------------------------------------
    // 5. Create the FROST signing package
    // -------------------------------------------------

    let signing_package = frost::SigningPackage::new(commitments_map, message);

    // -------------------------------------------------
    // 6. Round 2: Generate signature shares
    // -------------------------------------------------

    let mut signature_shares = BTreeMap::new();

    for (participant_identifier, nonces) in &nonces_map {
        let key_package = key_packages
            .get(participant_identifier)
            .expect("Participant key package not found");

        let signature_share = frost::round2::sign(&signing_package, nonces, key_package)
            .expect("FROST signature-share generation failed");

        signature_shares.insert(*participant_identifier, signature_share);
    }

    assert_eq!(signature_shares.len(), SIGNING_THRESHOLD as usize);

    // -------------------------------------------------
    // 7. Aggregate the signature shares
    // -------------------------------------------------

    let group_signature =
        frost::aggregate(&signing_package, &signature_shares, &public_key_package)
            .expect("FROST signature aggregation failed");

    // -------------------------------------------------
    // 7.1 Serialize the FROST signature and group key
    // -------------------------------------------------

    let signature_bytes = group_signature
        .serialize()
        .expect("Signature serialization failed");

    let public_key_bytes = public_key_package
        .verifying_key()
        .serialize()
        .expect("Group public key serialization failed");

    // RFC 9591 secp256k1 encoding:
    // 33-byte compressed R + 32-byte scalar z.

    assert_eq!(signature_bytes.len(), 65);
    assert_eq!(public_key_bytes.len(), 33);

    // -------------------------------------------------
    // 7.2 Deserialize and verify the signature
    // -------------------------------------------------

    let decoded_signature =
        frost::Signature::deserialize(&signature_bytes).expect("Signature deserialization failed");

    assert_eq!(decoded_signature, group_signature);

    public_key_package
        .verifying_key()
        .verify(message, &decoded_signature)
        .expect("Serialized signature verification failed");

    fn to_hex(data: &[u8]) -> String {
        use std::fmt::Write;

        let mut output = String::with_capacity(data.len() * 2);

        for byte in data {
            write!(&mut output, "{byte:02x}").expect("Writing to String cannot fail");
        }

        output
    }

    println!("FROST VERIFICATION VECTOR");

    println!("MESSAGE=0x{}", to_hex(message));

    println!("GROUP_PUBLIC_KEY=0x{}", to_hex(&public_key_bytes));

    println!("SIGNATURE=0x{}", to_hex(&signature_bytes));

    // -------------------------------------------------
    // 8. Verify the aggregated Schnorr signature
    // -------------------------------------------------

    let verification_result = public_key_package
        .verifying_key()
        .verify(message, &group_signature);

    assert!(
        verification_result.is_ok(),
        "Aggregated FROST signature verification failed"
    );

    // -------------------------------------------------
    // 9. Verify that a modified authorization fails
    // -------------------------------------------------

    let mut modified_authorization = authorization.clone();

    modified_authorization.policy_id = B256::from([0x99; 32]);

    let modified_digest = authorization_digest(&modified_authorization);

    assert_ne!(digest, modified_digest);

    let modified_verification = public_key_package
        .verifying_key()
        .verify(modified_digest.as_slice(), &group_signature);

    assert!(
        modified_verification.is_err(),
        "Original FROST signature must not verify against a modified authorization"
    );
}
