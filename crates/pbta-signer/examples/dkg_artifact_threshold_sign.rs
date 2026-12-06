#![forbid(unsafe_code)]

//! Single-host development integration test for persisted DKG artifacts.
//!
//! Loads two participant-local encrypted FROST key packages, checks that
//! they belong to the same DKG group, performs a 2-of-3 FROST signature,
//! and verifies the signature against the DKG-generated public key.
//!
//! SECURITY: This example deliberately loads two signing shares into one
//! process. It is only for local development and must never be deployed
//! as a production signer or used across organizational trust boundaries.

use std::collections::BTreeMap;
use std::env;
use std::error::Error;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use alloy_primitives::keccak256;
use frost_secp256k1 as frost;
use pbta_signer::{
    decode_group_key_descriptor, open_key_package, EncryptedKeyPackage, GroupKeyDescriptor,
};
use rand::rngs::OsRng;
use zeroize::Zeroizing;

const PARTY_COUNT: u16 = 3;
const SIGNING_THRESHOLD: u16 = 2;
const DKG_PASS_MARKER: &str = "M9_DISTRIBUTED_DKG_V1: PASS";

struct LoadedSigner {
    party_index: u16,
    identifier: frost::Identifier,
    key_package: frost::keys::KeyPackage,
    public_key_package: frost::keys::PublicKeyPackage,
    descriptor: GroupKeyDescriptor,
}

fn invalid_input(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// Reads a participant-local encryption key.
///
/// Symlinks and files accessible by group or other users are rejected.
fn read_local_encryption_key(path: &Path) -> Result<Zeroizing<[u8; 32]>, Box<dyn Error>> {
    let metadata = fs::symlink_metadata(path)?;

    if !metadata.file_type().is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(invalid_data(
            "participant DKG encryption key must be a regular private file (0600 or stricter)",
        )
        .into());
    }

    let bytes = Zeroizing::new(fs::read(path)?);

    let key: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| invalid_data("participant DKG encryption key must be exactly 32 bytes"))?;

    Ok(Zeroizing::new(key))
}

/// Finds the only encrypted key package in one participant's artifact directory.
fn find_single_key_package(directory: &Path) -> Result<PathBuf, Box<dyn Error>> {
    let mut packages = Vec::new();

    for entry in fs::read_dir(directory)? {
        let path = entry?.path();

        if path.extension().and_then(|extension| extension.to_str()) == Some("keypkg") {
            packages.push(path);
        }
    }

    if packages.len() != 1 {
        return Err(invalid_data(format!(
            "expected exactly one .keypkg file in {}, found {}",
            directory.display(),
            packages.len()
        ))
        .into());
    }

    Ok(packages.remove(0))
}

/// Loads one participant's persisted DKG output.
///
/// The caller must supply the participant index used by the local DKG
/// runner: P0 maps to FROST identifier 1, P1 to 2, and P2 to 3.
fn load_signer(
    state_root: &Path,
    key_dir: &Path,
    party_index: u16,
) -> Result<LoadedSigner, Box<dyn Error>> {
    if party_index >= PARTY_COUNT {
        return Err(invalid_input("participant index must be 0, 1, or 2").into());
    }

    let expected_identifier = frost::Identifier::try_from(party_index + 1).map_err(|_| {
        invalid_input("could not construct the expected FROST participant identifier")
    })?;

    let party_state = state_root.join(format!("party-{party_index}"));
    let artifact_dir = party_state.join("key-packages");

    let encrypted_path = find_single_key_package(&artifact_dir)?;

    let stem = encrypted_path
        .file_stem()
        .and_then(|value| value.to_str())
        .ok_or_else(|| invalid_data("invalid DKG artifact filename"))?;

    let public_path = artifact_dir.join(format!("{stem}.pubpkg"));
    let descriptor_path = artifact_dir.join(format!("{stem}.descriptor.bin"));

    let encryption_key_path = key_dir.join(format!("party-{party_index}.dkg.key"));

    let encryption_key = read_local_encryption_key(&encryption_key_path)?;

    let encrypted_bytes = fs::read(&encrypted_path)?;
    let encrypted = EncryptedKeyPackage::decode(&encrypted_bytes)?;

    let descriptor_bytes = fs::read(&descriptor_path)?;
    let descriptor = decode_group_key_descriptor(&descriptor_bytes)?;

    // Decrypt the participant's own persisted FROST KeyPackage.
    // The library also checks its participant identity and group binding.
    let key_package = open_key_package(&encrypted, &descriptor, &encryption_key)?;

    if *key_package.identifier() != expected_identifier {
        return Err(invalid_data(format!(
            "P{party_index} key package contains an unexpected FROST identifier"
        ))
        .into());
    }

    let public_bytes = fs::read(&public_path)?;

    let public_key_package = frost::keys::PublicKeyPackage::deserialize(&public_bytes)?;

    if public_key_package.min_signers() != Some(descriptor.min_signers)
        || public_key_package.max_signers() != descriptor.max_signers
        || public_key_package.verifying_key().serialize()? != descriptor.group_public_key_compressed
    {
        return Err(invalid_data(format!(
            "P{party_index} public key package does not match its group descriptor"
        ))
        .into());
    }

    println!("Loaded P{party_index}: participant identity and group descriptor verified.");

    Ok(LoadedSigner {
        party_index,
        identifier: expected_identifier,
        key_package,
        public_key_package,
        descriptor,
    })
}

/// Checks that all three processes completed the same successful DKG run.
fn verify_dkg_run(state_root: &Path) -> Result<(), Box<dyn Error>> {
    for party in 0..PARTY_COUNT {
        let log_path = state_root.join(format!("party-{party}.log"));
        let log = fs::read_to_string(&log_path)?;

        if !log.lines().any(|line| line == DKG_PASS_MARKER) {
            return Err(
                invalid_data(format!("P{party} did not report successful DKG completion")).into(),
            );
        }
    }

    Ok(())
}

/// Checks that independently persisted participant artifacts describe
/// exactly the same FROST group.
fn verify_shared_group(left: &LoadedSigner, right: &LoadedSigner) -> Result<(), Box<dyn Error>> {
    let left_descriptor = &left.descriptor;
    let right_descriptor = &right.descriptor;

    if left_descriptor.group_key_id != right_descriptor.group_key_id
        || left_descriptor.transcript_hash != right_descriptor.transcript_hash
        || left_descriptor.roster_hash != right_descriptor.roster_hash
        || left_descriptor.group_public_key_compressed
            != right_descriptor.group_public_key_compressed
        || left_descriptor.min_signers != right_descriptor.min_signers
        || left_descriptor.max_signers != right_descriptor.max_signers
        || left_descriptor.participant_ids != right_descriptor.participant_ids
    {
        return Err(invalid_data(
            "participant artifacts contain inconsistent DKG group descriptors",
        )
        .into());
    }

    let left_public = left.public_key_package.serialize()?;
    let right_public = right.public_key_package.serialize()?;

    if left_public != right_public {
        return Err(invalid_data(
            "participants have different serialized FROST public key packages",
        )
        .into());
    }

    if left_descriptor.min_signers != SIGNING_THRESHOLD
        || left_descriptor.max_signers != PARTY_COUNT
    {
        return Err(invalid_data("DKG descriptor is not a 2-of-3 FROST group").into());
    }

    Ok(())
}

/// Parses a 32-byte hexadecimal PBTA digest.
fn decode_digest(value: &str) -> Result<[u8; 32], Box<dyn Error>> {
    let value = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);

    if !value.is_ascii() || value.len() != 64 {
        return Err(invalid_input(
            "message must be exactly 32 bytes represented by 64 hexadecimal characters",
        )
        .into());
    }

    let mut digest = [0u8; 32];

    for (index, byte) in digest.iter_mut().enumerate() {
        let offset = index * 2;

        *byte = u8::from_str_radix(&value[offset..offset + 2], 16)
            .map_err(|_| invalid_input("message contains invalid hexadecimal characters"))?;
    }

    Ok(digest)
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().collect();

    if args.len() != 7 || args[1] != "--allow-single-host-test" {
        return Err(invalid_input(
            "Usage: dkg_artifact_threshold_sign --allow-single-host-test \
             STATE_ROOT KEY_DIR PARTY_A PARTY_B MESSAGE_HEX",
        )
        .into());
    }

    println!("PBTA M9 DKG artifact threshold-signing development test");
    println!("WARNING: Two participant signing shares will coexist in this process.");
    println!("Do not use this example for production or independent-host deployment.");

    let state_root = PathBuf::from(&args[2]);
    let key_dir = PathBuf::from(&args[3]);

    let party_a: u16 = args[4].parse()?;
    let party_b: u16 = args[5].parse()?;

    if party_a >= PARTY_COUNT || party_b >= PARTY_COUNT {
        return Err(invalid_input("participant indexes must be 0, 1, or 2").into());
    }

    if party_a == party_b {
        return Err(invalid_input("2-of-3 signing requires two distinct participants").into());
    }

    let message = decode_digest(&args[6])?;

    // Ensure this is a completed three-party DKG run.
    verify_dkg_run(&state_root)?;

    println!("All three participants reported successful DKG completion.");

    // Load two actual persisted artifacts, not dealer-generated test keys.
    let signer_a = load_signer(&state_root, &key_dir, party_a)?;
    let signer_b = load_signer(&state_root, &key_dir, party_b)?;

    if signer_a.identifier == signer_b.identifier {
        return Err(invalid_data("duplicate FROST signer identifier").into());
    }

    verify_shared_group(&signer_a, &signer_b)?;

    // Round one: each selected participant generates its own nonce and
    // commitment. Signing nonces remain local to this process's signer state.
    let mut rng = OsRng;

    let (nonces_a, commitments_a) =
        frost::round1::commit(signer_a.key_package.signing_share(), &mut rng);

    let (nonces_b, commitments_b) =
        frost::round1::commit(signer_b.key_package.signing_share(), &mut rng);

    let mut commitments = BTreeMap::new();

    commitments.insert(signer_a.identifier, commitments_a);
    commitments.insert(signer_b.identifier, commitments_b);

    let signing_package = frost::SigningPackage::new(commitments, message.as_slice());

    // Round two: each selected DKG participant produces its signature share.
    let signature_share_a =
        frost::round2::sign(&signing_package, &nonces_a, &signer_a.key_package)?;

    let signature_share_b =
        frost::round2::sign(&signing_package, &nonces_b, &signer_b.key_package)?;

    let mut signature_shares = BTreeMap::new();

    signature_shares.insert(signer_a.identifier, signature_share_a);
    signature_shares.insert(signer_b.identifier, signature_share_b);

    // Aggregate using the common DKG-generated public key package.
    let signature = frost::aggregate(
        &signing_package,
        &signature_shares,
        &signer_a.public_key_package,
    )?;

    // Verify the resulting group signature against the original digest.
    signer_a
        .public_key_package
        .verifying_key()
        .verify(message.as_slice(), &signature)?;

    let signature_bytes = signature.serialize()?;

    if signature_bytes.len() != 65 {
        return Err(invalid_data("unexpected FROST secp256k1 signature length").into());
    }

    // Negative test: the same signature must not verify against a modified digest.
    let mut modified_message = message;
    modified_message[0] ^= 0x01;

    if signer_a
        .public_key_package
        .verifying_key()
        .verify(modified_message.as_slice(), &signature)
        .is_ok()
    {
        return Err(invalid_data(
            "FROST signature incorrectly verified against a modified message",
        )
        .into());
    }

    let signature_hash = keccak256(&signature_bytes);

    println!();
    println!("PBTA_M9_DKG_ARTIFACT_THRESHOLD_SIGN_V1: PASS");
    println!("group_key_id={:#x}", signer_a.descriptor.group_key_id);
    println!(
        "signing_participants=P{},P{}",
        signer_a.party_index, signer_b.party_index
    );
    println!("threshold=2-of-3");
    println!("signature_length={}", signature_bytes.len());
    println!("signature_hash={signature_hash:#x}");
    println!("modified_message_rejected=1");
    println!("signature_verified_against_DKG_group_key=1");
    println!("No private signing shares or signature nonces were printed.");

    // Keep the local signer objects alive until all verification is complete.
    drop(signer_a);
    drop(signer_b);

    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("PBTA_M9_DKG_ARTIFACT_THRESHOLD_SIGN_V1: FAIL: {error}");
        std::process::exit(1);
    }
}
