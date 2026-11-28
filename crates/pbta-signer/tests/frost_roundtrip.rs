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
fn frost_3_of_5_signs_pbta_authorization_digest() {
    // -------------------------------------------------
    // 1. Generate the PBTA authorization digest
    // -------------------------------------------------

    let authorization = sample_authorization();

    let digest = authorization_digest(&authorization);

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
        &mut rng,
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
