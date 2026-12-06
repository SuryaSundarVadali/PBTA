#![forbid(unsafe_code)]

//! Verifies and decrypts one participant's persisted DKG artifacts.
//!
//! Run on the participant's own signer host. This example never prints the
//! decrypted FROST KeyPackage or its share.

use std::error::Error;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use frost_secp256k1 as frost;
use pbta_signer::{decode_group_key_descriptor, open_key_package, EncryptedKeyPackage};
use zeroize::Zeroizing;

fn main() {
    match run() {
        Ok(()) => {}
        Err(error) => {
            eprintln!("PBTA_M9_DKG_ARTIFACT_VERIFY_V1: FAIL: {error}");
            std::process::exit(1);
        }
    }
}

fn read_local_key(path: &Path) -> Result<Zeroizing<[u8; 32]>, Box<dyn Error>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err("DKG encryption key must be a regular 0600 file".into());
    }
    let bytes = Zeroizing::new(fs::read(path)?);
    let key: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| "DKG key must be exactly 32 bytes")?;
    Ok(Zeroizing::new(key))
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 {
        return Err("Usage: verify_dkg_artifacts DKG_KEY_FILE ENCRYPTED_KEY_PACKAGE PUBLIC_KEY_PACKAGE GROUP_DESCRIPTOR_BIN".into());
    }

    let encryption_key = read_local_key(Path::new(&args[1]))?;
    let encrypted = EncryptedKeyPackage::decode(&fs::read(&args[2])?)?;
    let public_bytes = fs::read(&args[3])?;
    let descriptor = decode_group_key_descriptor(&fs::read(&args[4])?)?;

    let key_package = open_key_package(&encrypted, &descriptor, &encryption_key)?;
    let public_key_package = frost::keys::PublicKeyPackage::deserialize(&public_bytes)?;
    if public_key_package.min_signers() != Some(descriptor.min_signers)
        || public_key_package.max_signers() != descriptor.max_signers
        || public_key_package.verifying_key().serialize()? != descriptor.group_public_key_compressed
    {
        return Err("public key package does not match the canonical group descriptor".into());
    }

    println!("PBTA_M9_DKG_ARTIFACT_VERIFY_V1: PASS");
    println!("group_key_id={:#x}", descriptor.group_key_id);
    println!("participant_identifier={:?}", key_package.identifier());
    println!(
        "threshold={}-of-{}",
        descriptor.min_signers, descriptor.max_signers
    );
    println!("The decrypted key package remains in memory and was not printed.");
    Ok(())
}
