//! Single-host integration harness for the M7 signer-local MPC gate.
//!
//! This creates a demo-only dealer-generated FROST test group, then starts
//! three independent signer-side gates. Each gate launches only its own
//! mascot-party.x process and can persist a FROST round-one nonce only if its
//! own MASCOT party returns accepted=1.

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;
use std::thread;
use std::time::Duration;

use alloy_primitives::{Address, B256, U256};
use frost_secp256k1 as frost;
use pbta_signer::{
    begin_persistent_authorized_signing, load_local_key_32, AuthorizationGateError, MpcGateConfig,
    MpcLocalAuthorizationGate, NonceStore, PrivatePolicyInput, SignerError,
};
use pbta_types::{
    derive_input_precommit_context, input_commitment_leaf_hash,
    input_commitment_root_from_leaf_hashes, AuthorizationV1,
};
use rand::RngCore;
use zeroize::Zeroizing;

fn derive_policy_id(repo_root: &Path, mp_spdz_home: &Path) -> Result<B256, Box<dyn Error>> {
    let output = Command::new("bash")
        .arg(repo_root.join("mpc/scripts/derive-policy-id.sh"))
        .env("MP_SPDZ_HOME", mp_spdz_home)
        .output()?;
    if !output.status.success() {
        return Err("derive-policy-id.sh failed".into());
    }
    let stdout = String::from_utf8(output.stdout)?;
    let value = stdout
        .lines()
        .find_map(|line| line.strip_prefix("policy_id="))
        .ok_or("policy_id missing from derive-policy-id.sh output")?;
    Ok(B256::from_str(value)?)
}

fn prepare_private_directory(path: &Path) -> Result<(), Box<dyn Error>> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 7 {
        eprintln!(
            "Usage: mpc_gate_local_demo REQUESTED_AMOUNT MAX_TOTAL_RISK SESSION_ID STATE_DIR KEY_DIR MP_SPDZ_HOME"
        );
        std::process::exit(2);
    }

    let requested_amount: u64 = args[1].parse()?;
    let max_total_risk: u64 = args[2].parse()?;
    let session_id = B256::from_str(&args[3])?;
    let state_dir = PathBuf::from(&args[4]);
    let key_dir = PathBuf::from(&args[5]);
    let mp_spdz_home = PathBuf::from(&args[6]);
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");

    prepare_private_directory(&state_dir)?;
    prepare_private_directory(&key_dir)?;
    let policy_id = derive_policy_id(&repo_root, &mp_spdz_home)?;
    let party_home_root = std::env::var_os("PBTA_MPC_PARTY_HOME_ROOT").map(PathBuf::from);
    let encrypted_transport = std::env::var("PBTA_MPC_ENCRYPTED_TRANSPORT")
        .ok()
        .as_deref()
        == Some("1");

    // This AuthorizationV1 is a local integration fixture only. It is not a
    // valid request for a deployed executor and must never be signed/submitted.
    // Synthetic inputs and salts are generated afresh for each demo run.
    let mut salts = [[0u8; 32]; 3];
    for salt in &mut salts {
        rand::rngs::OsRng.fill_bytes(salt);
    }
    let private_inputs = [
        PrivatePolicyInput {
            capacity: 500_000_000,
            compliant: 1,
            risk: 40,
            salt: Zeroizing::new(salts[0]),
        },
        PrivatePolicyInput {
            capacity: 400_000_000,
            compliant: 1,
            risk: 30,
            salt: Zeroizing::new(salts[1]),
        },
        PrivatePolicyInput {
            capacity: 300_000_000,
            compliant: 1,
            risk: 20,
            salt: Zeroizing::new(salts[2]),
        },
    ];

    let mut authorization = AuthorizationV1 {
        protocol_version: 1,
        chain_id: U256::from(20261205_u64),
        executor_contract: Address::ZERO,
        group_key_id: B256::ZERO,
        epoch: 1,
        workflow_root: B256::from([0x11; 32]),
        step_index: 0,
        action_hash: B256::from([0x22; 32]),
        policy_id,
        input_commitment_root: B256::ZERO,
        session_id,
        expected_state_version: 0,
        expiry: 4_000_000_000,
    };

    let precommit_context = derive_input_precommit_context(&authorization);
    let input_commitment_leaf_hashes = private_inputs
        .iter()
        .enumerate()
        .map(|(party_index, input)| {
            input_commitment_leaf_hash(
                precommit_context,
                party_index as u16,
                input.capacity as u64,
                input.compliant as u8,
                input.risk as u64,
                &*input.salt,
            )
        })
        .collect::<Vec<_>>();
    authorization.input_commitment_root =
        input_commitment_root_from_leaf_hashes(precommit_context, &input_commitment_leaf_hashes)?;

    // Demo-only dealer key generation gives this test harness three FROST
    // KeyPackages. Production signers load their participant-local DKG output.
    let (secret_shares, _public_key_package) = frost::keys::generate_with_dealer(
        3,
        2,
        frost::keys::IdentifierList::Default,
        rand::rngs::OsRng,
    )?;
    let mut key_packages = secret_shares
        .into_iter()
        .map(|(identifier, share)| {
            let key_package = frost::keys::KeyPackage::try_from(share)?;
            Ok((identifier, key_package))
        })
        .collect::<Result<Vec<_>, frost::Error>>()?;
    key_packages.sort_by_key(|(identifier, _)| identifier.serialize());
    let canonical_roster = key_packages
        .iter()
        .map(|(identifier, _)| identifier.serialize())
        .collect::<Vec<_>>();

    let mut handles = Vec::new();
    for (party_index, (identifier, key_package)) in key_packages.into_iter().enumerate() {
        let party_id = u16::try_from(party_index)?;
        let party_state = state_dir.join(format!("party-{party_id}"));
        let party_run_root = party_state.join("runs");
        prepare_private_directory(&party_state)?;
        prepare_private_directory(&party_run_root)?;

        let receipt_key = load_local_key_32(key_dir.join(format!("party-{party_id}.key")))?;
        let nonce_key = load_local_key_32(key_dir.join(format!("party-{party_id}.nonce.key")))?;
        let receipt_db = party_state.join("mpc-receipts.sqlite3");
        let nonce_db = party_state.join("frost-nonces.sqlite3");
        let party_authorization = authorization.clone();
        let party_mp_spdz_home = party_home_root
            .as_ref()
            .map(|root| root.join(format!("party-{party_id}")))
            .unwrap_or_else(|| mp_spdz_home.clone());
        let config = MpcGateConfig {
            repository_root: repo_root.clone(),
            mp_spdz_home: party_mp_spdz_home,
            run_root: party_run_root,
            party_id,
            party_count: 3,
            requested_amount,
            max_total_risk,
            first_party_host: "localhost".to_string(),
            encrypted_transport,
            port_base: 28_500,
            timeout: Duration::from_secs(900),
            approved_policy_id: policy_id,
            expected_chain_id: authorization.chain_id,
            expected_executor_contract: authorization.executor_contract,
            // In a production caller, construct these from the locally
            // validated action and active on-chain group configuration.
            expected_action_hash: authorization.action_hash,
            expected_group_key_id: authorization.group_key_id,
            expected_epoch: authorization.epoch,
            expected_frost_identifier: identifier.serialize(),
            canonical_roster: canonical_roster.clone(),
            private_input: private_inputs[party_index].clone(),
            input_commitment_leaf_hashes: input_commitment_leaf_hashes.clone(),
        };

        handles.push(thread::spawn(
            move || -> Result<(u16, bool, bool), String> {
                let gate = MpcLocalAuthorizationGate::open(config, receipt_db, receipt_key)
                    .map_err(|error| error.to_string())?;
                let mut nonce_store =
                    NonceStore::open(&nonce_db, nonce_key).map_err(|error| error.to_string())?;
                let mut rng = rand::rngs::OsRng;

                match begin_persistent_authorized_signing(
                    &party_authorization,
                    &gate,
                    &key_package,
                    &mut nonce_store,
                    &mut rng,
                ) {
                    Ok(session) => {
                        // The round-one commitment has been durably associated
                        // with this session before being exposed to the caller.
                        let _commitment = session.commitments();
                        Ok((party_id, true, true))
                    }
                    Err(SignerError::Gate(AuthorizationGateError::Denied)) => {
                        Ok((party_id, false, false))
                    }
                    Err(error) => Err(format!("party {party_id} signer failed: {error:?}")),
                }
            },
        ));
    }

    let mut decisions = Vec::new();
    for handle in handles {
        decisions.push(handle.join().map_err(|_| "party thread panicked")??);
    }
    decisions.sort_by_key(|(party, _, _)| *party);
    for (party, accepted, commitment_created) in &decisions {
        println!(
            "party={party} accepted={} round1_commitment_created={}",
            u8::from(*accepted),
            u8::from(*commitment_created),
        );
    }

    let first = decisions
        .first()
        .map(|entry| entry.1)
        .ok_or("no party results")?;
    if decisions
        .iter()
        .any(|entry| entry.1 != first || entry.2 != first)
    {
        return Err("MPC parties disagree or nonce-commitment behavior is inconsistent".into());
    }
    println!("PBTA_MPC_SIGNER_GATE_V1: PASS");
    println!("accepted={}", u8::from(first));
    println!("frost_round1_commitment_created={}", u8::from(first));
    println!("Note: dealer-generated demo keys and localhost transport are test-only; no FROST round-two share or Besu transaction is produced.");
    Ok(())
}
