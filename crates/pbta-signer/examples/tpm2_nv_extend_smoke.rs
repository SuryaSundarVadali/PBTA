#![forbid(unsafe_code)]

//! Irreversible smoke test for one dedicated TPM 2.0 NV Extend index.
//! Never point this at a receipt, nonce, or DKG production index.

use pbta_signer::{MonotonicAnchor, Tpm2NvExtendAnchor};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::error::Error;

fn main() {
    match run() {
        Ok(()) => {}
        Err(error) => {
            eprintln!("PBTA_M9_TPM_NV_EXTEND_V1: FAIL: {error}");
            std::process::exit(1);
        }
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 {
        return Err(
            "Usage: tpm2_nv_extend_smoke NV_INDEX (dedicated disposable test index only)".into(),
        );
    }
    let anchor = Tpm2NvExtendAnchor::new(args[1].clone())?;
    let before = anchor.read()?;
    let mut event = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut event);
    let mut hasher = Sha256::new();
    hasher.update(before);
    hasher.update(event);
    let expected: [u8; 32] = hasher.finalize().into();
    anchor.extend(&event)?;
    let after = anchor.read()?;
    if after != expected || after == before {
        return Err("TPM NV Extend value did not match SHA-256(previous || event)".into());
    }
    println!("PBTA_M9_TPM_NV_EXTEND_V1: PASS");
    println!("nv_index={}", anchor.index());
    println!("before_hash={}", hex(&before));
    println!("after_hash={}", hex(&after));
    println!("The NV index was irreversibly extended; do not reuse it for production stores.");
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        write!(&mut output, "{byte:02x}").expect("String write cannot fail");
    }
    output
}
