#![forbid(unsafe_code)]

//! Local-only QBFT/Besu end-to-end fixture generator.
//!
//! This program simulates three DKG participants in one process, using
//! deterministic TEST-ONLY pairwise keys. It creates a genuine FROST 2-of-3
//! group and signs an AuthorizationV1 bound to the predicted Besu executor.
//! It is an integration harness, not a production DKG transport.

use std::collections::BTreeMap;
use std::env;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::RngCore;

use alloy_primitives::{keccak256, Address, B256, U256};
use frost_secp256k1 as frost;
use pbta_signer::{
    begin_persistent_authorized_signing, complete_persistent_authorized_signing, load_local_key_32,
    AuthorizationBinding, AuthorizationGateError, DkgContext, DkgOutput, DkgRound1State,
    DkgRound2Envelope, LocalAuthorizationGate, MpcGateConfig, MpcLocalAuthorizationGate,
    NonceStore, PrivatePolicyInput,
};
use pbta_types::{
    authorization_digest, derive_input_precommit_context, input_commitment_leaf_hash,
    input_commitment_root_from_leaf_hashes, AuthorizationV1,
};
use zeroize::Zeroizing;

type DkgOutputs = BTreeMap<frost::Identifier, DkgOutput>;
type DemoDkgFixture = (DkgOutputs, Vec<frost::Identifier>);

const DEMO_PAIRWISE_KEY_TAG: &[u8] = b"PBTA-BESU-LOCAL-TEST-ONLY-PAIRWISE-v1\0";
const CEREMONY_TAG: &[u8] = b"PBTA-BESU-LOCAL-TEST-CEREMONY-v1\0";
const WORKFLOW_TAG: &[u8] = b"PBTA-BESU-WORKFLOW-INSTANCE-v1";
const WORKFLOW_LEAF_TAG: &[u8] = b"PBTA-workflow-leaf-v1";
const WORKFLOW_ROOT_TAG: &[u8] = b"PBTA-workflow-root-v1";

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(2 + bytes.len() * 2);
    output.push_str("0x");
    for byte in bytes {
        use std::fmt::Write;
        write!(&mut output, "{byte:02x}").expect("String writes cannot fail");
    }
    output
}

fn abi_word_u32(value: u32) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[28..].copy_from_slice(&value.to_be_bytes());
    word
}

fn abi_word_address(value: Address) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(value.as_slice());
    word
}

fn pairwise_test_key(
    context_hash: B256,
    left: frost::Identifier,
    right: frost::Identifier,
) -> [u8; 32] {
    let (first, second) = if left < right {
        (left, right)
    } else {
        (right, left)
    };

    let mut preimage = Vec::with_capacity(DEMO_PAIRWISE_KEY_TAG.len() + 96);
    preimage.extend_from_slice(DEMO_PAIRWISE_KEY_TAG);
    preimage.extend_from_slice(context_hash.as_slice());
    preimage.extend_from_slice(&first.serialize());
    preimage.extend_from_slice(&second.serialize());
    let digest = keccak256(preimage);
    let mut key = [0u8; 32];
    key.copy_from_slice(digest.as_slice());
    key
}

fn make_action_hash(target: Address, action_data: &[u8]) -> B256 {
    let mut encoded = Vec::with_capacity(96);
    encoded.extend_from_slice(&abi_word_address(target));
    encoded.extend_from_slice(&[0u8; 32]); // uint256 value = 0
    encoded.extend_from_slice(keccak256(action_data).as_slice());
    keccak256(encoded)
}

fn workflow_root(workflow_instance_id: B256, action_hash: B256) -> B256 {
    let mut leaf_preimage = Vec::with_capacity(WORKFLOW_LEAF_TAG.len() + 64);
    leaf_preimage.extend_from_slice(WORKFLOW_LEAF_TAG);
    leaf_preimage.extend_from_slice(&abi_word_u32(0));
    leaf_preimage.extend_from_slice(action_hash.as_slice());
    let leaf = keccak256(leaf_preimage);

    let mut root_preimage = Vec::with_capacity(WORKFLOW_ROOT_TAG.len() + 96);
    root_preimage.extend_from_slice(WORKFLOW_ROOT_TAG);
    root_preimage.extend_from_slice(workflow_instance_id.as_slice());
    root_preimage.extend_from_slice(&abi_word_u32(1)); // one-step workflow
    root_preimage.extend_from_slice(leaf.as_slice());
    keccak256(root_preimage)
}

fn run_dkg(chain_id: U256, executor: Address) -> Result<DemoDkgFixture, Box<dyn Error>> {
    let participant_ids: Vec<frost::Identifier> = (1u16..=3)
        .map(|value| {
            value
                .try_into()
                .expect("valid local DKG participant identifier")
        })
        .collect();

    let mut ceremony_preimage = Vec::with_capacity(CEREMONY_TAG.len() + 52);
    ceremony_preimage.extend_from_slice(CEREMONY_TAG);
    ceremony_preimage.extend_from_slice(&chain_id.to_be_bytes::<32>());
    ceremony_preimage.extend_from_slice(executor.as_slice());
    let ceremony_id = keccak256(ceremony_preimage);

    let context = DkgContext {
        chain_id,
        executor_contract: executor,
        ceremony_id,
        previous_group_key_id: B256::ZERO,
        epoch: 1,
        min_signers: 2,
        max_signers: 3,
        participant_ids: participant_ids.clone(),
    };
    context.validate()?;
    let context_hash = context.context_hash()?;

    let mut rng = rand::rngs::OsRng;
    let mut round1_states = BTreeMap::new();
    let mut broadcasts = BTreeMap::new();

    // DKG round one: each participant creates a secret local state and a
    // public package. The demo collects all public packages in one process.
    for participant in &participant_ids {
        let (state, broadcast) = DkgRound1State::start(context.clone(), *participant, &mut rng)?;
        round1_states.insert(*participant, state);
        broadcasts.insert(*participant, broadcast);
    }

    // DKG round two: each participant verifies the same round-one view and
    // encrypts one package to each other participant.
    let mut round2_states = BTreeMap::new();
    let mut incoming_by_recipient: BTreeMap<
        frost::Identifier,
        BTreeMap<frost::Identifier, DkgRound2Envelope>,
    > = BTreeMap::new();

    for participant in &participant_ids {
        let mut pairwise_keys = BTreeMap::new();
        for peer in &participant_ids {
            if peer != participant {
                pairwise_keys.insert(*peer, pairwise_test_key(context_hash, *participant, *peer));
            }
        }

        let state = round1_states
            .remove(participant)
            .ok_or("missing DKG round-one state")?;
        let (round2_state, outgoing) = state.complete_round1(&broadcasts, &pairwise_keys)?;
        round2_states.insert(*participant, round2_state);

        for (recipient, envelope) in outgoing {
            incoming_by_recipient
                .entry(recipient)
                .or_default()
                .insert(*participant, envelope);
        }
    }

    // DKG round three: each participant decrypts its two incoming packages
    // and independently derives the same group public key.
    let mut outputs = BTreeMap::new();
    for participant in &participant_ids {
        let mut pairwise_keys = BTreeMap::new();
        for peer in &participant_ids {
            if peer != participant {
                pairwise_keys.insert(*peer, pairwise_test_key(context_hash, *participant, *peer));
            }
        }

        let state = round2_states
            .remove(participant)
            .ok_or("missing DKG round-two state")?;
        let incoming = incoming_by_recipient
            .remove(participant)
            .ok_or("missing DKG incoming envelopes")?;
        let output = state.complete_round2(&incoming, &pairwise_keys)?;
        output.validate()?;
        outputs.insert(*participant, output);
    }

    let first = outputs.values().next().ok_or("empty DKG output set")?;
    for output in outputs.values() {
        if output.descriptor.group_key_id != first.descriptor.group_key_id
            || output.descriptor.transcript_hash != first.descriptor.transcript_hash
            || output.descriptor.roster_hash != first.descriptor.roster_hash
            || output.descriptor.group_public_key_compressed
                != first.descriptor.group_public_key_compressed
        {
            return Err("participants derived inconsistent DKG outputs".into());
        }
    }

    Ok((outputs, participant_ids))
}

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
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn execute_amount_calldata(amount: u64) -> Vec<u8> {
    let selector = keccak256(b"execute(uint64)");
    let mut data = Vec::with_capacity(36);
    data.extend_from_slice(&selector.as_slice()[..4]);
    data.extend_from_slice(&[0u8; 24]);
    data.extend_from_slice(&amount.to_be_bytes());
    data
}

struct MpcDemoParams<'a> {
    repo_root: &'a Path,
    mp_spdz_home: &'a Path,
    state_dir: &'a Path,
    key_dir: &'a Path,
    policy_id: B256,
    requested_amount: u64,
    max_total_risk: u64,
}

fn make_gate_config(
    params: &MpcDemoParams<'_>,
    party_id: u16,
    identifier: frost::Identifier,
    authorization: &AuthorizationV1,
    private_input: PrivatePolicyInput,
    input_commitment_leaf_hashes: &[B256],
    canonical_roster: &[Vec<u8>],
) -> MpcGateConfig {
    let party_state = params.state_dir.join(format!("party-{party_id}"));
    MpcGateConfig {
        repository_root: params.repo_root.to_path_buf(),
        mp_spdz_home: params.mp_spdz_home.to_path_buf(),
        run_root: party_state.join("runs"),
        party_id,
        party_count: 3,
        requested_amount: params.requested_amount,
        max_total_risk: params.max_total_risk,
        first_party_host: "localhost".to_string(),
        encrypted_transport: false,
        port_base: 28_500,
        timeout: Duration::from_secs(900),
        approved_policy_id: params.policy_id,
        expected_chain_id: authorization.chain_id,
        expected_executor_contract: authorization.executor_contract,
        expected_action_hash: authorization.action_hash,
        expected_group_key_id: authorization.group_key_id,
        expected_epoch: authorization.epoch,
        expected_frost_identifier: identifier.serialize(),
        canonical_roster: canonical_roster.to_vec(),
        private_input,
        input_commitment_leaf_hashes: input_commitment_leaf_hashes.to_vec(),
    }
}

fn run_three_party_mpc_preflight(
    authorization: &AuthorizationV1,
    participants: &[frost::Identifier],
    private_inputs: &[PrivatePolicyInput; 3],
    params: &MpcDemoParams<'_>,
) -> Result<bool, Box<dyn Error>> {
    let precommit_context = derive_input_precommit_context(authorization);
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
    if input_commitment_root_from_leaf_hashes(precommit_context, &input_commitment_leaf_hashes)?
        != authorization.input_commitment_root
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "fixture inputs do not open to AuthorizationV1 root",
        )
        .into());
    }

    let canonical_roster = participants
        .iter()
        .map(|identifier| identifier.serialize())
        .collect::<Vec<_>>();
    let mut handles = Vec::with_capacity(3);

    for (index, identifier) in participants.iter().copied().enumerate() {
        let party_id = u16::try_from(index)?;
        let party_state = params.state_dir.join(format!("party-{party_id}"));
        let receipt_db = party_state.join("mpc-receipts.sqlite3");
        let receipt_key_path = params.key_dir.join(format!("party-{party_id}.key"));
        let party_params = MpcDemoParams {
            repo_root: params.repo_root,
            mp_spdz_home: params.mp_spdz_home,
            state_dir: params.state_dir,
            key_dir: params.key_dir,
            policy_id: params.policy_id,
            requested_amount: params.requested_amount,
            max_total_risk: params.max_total_risk,
        };
        let config = make_gate_config(
            &party_params,
            party_id,
            identifier,
            authorization,
            private_inputs[index].clone(),
            &input_commitment_leaf_hashes,
            &canonical_roster,
        );
        let expected_identifier = identifier.serialize();
        let party_authorization = authorization.clone();

        handles.push(thread::spawn(move || -> Result<(u16, bool), String> {
            prepare_private_directory(&party_state).map_err(|error| error.to_string())?;
            prepare_private_directory(&party_state.join("runs"))
                .map_err(|error| error.to_string())?;
            let receipt_key =
                load_local_key_32(&receipt_key_path).map_err(|error| error.to_string())?;
            let gate = MpcLocalAuthorizationGate::open(config, &receipt_db, receipt_key)
                .map_err(|error| error.to_string())?;
            let binding = AuthorizationBinding::from_authorization(&party_authorization);
            match gate.verify_approval(&binding, &expected_identifier) {
                Ok(()) => Ok((party_id, true)),
                Err(AuthorizationGateError::Denied) => Ok((party_id, false)),
                Err(error) => Err(format!("party {party_id} MPC gate failed: {error:?}")),
            }
        }));
    }

    let mut decisions = Vec::with_capacity(3);
    let mut thread_errors = Vec::new();
    for handle in handles {
        match handle.join() {
            Ok(Ok(decision)) => decisions.push(decision),
            Ok(Err(error)) => thread_errors.push(error),
            Err(_) => thread_errors.push("MPC preflight party thread panicked".to_string()),
        }
    }
    if !thread_errors.is_empty() {
        return Err(std::io::Error::other(thread_errors.join("; ")).into());
    }
    decisions.sort_by_key(|(party_id, _)| *party_id);

    for (party_id, accepted) in &decisions {
        println!("mpc_party={party_id} accepted={}", u8::from(*accepted));
    }

    let first = decisions
        .first()
        .map(|(_, accepted)| *accepted)
        .ok_or("MPC preflight returned no party decisions")?;
    if decisions.iter().any(|(_, accepted)| *accepted != first) {
        return Err("MPC parties returned inconsistent authorization decisions".into());
    }

    println!("PBTA_MPC_PREFLIGHT_V1: PASS");
    println!("mpc_accepted={}", u8::from(first));
    Ok(first)
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 10 {
        eprintln!(
            "Usage: mpc_besu_e2e_fixture REQUESTED_AMOUNT MAX_TOTAL_RISK CHAIN_ID EXECUTOR TARGET OUTPUT_JSON STATE_DIR KEY_DIR MP_SPDZ_HOME"
        );
        std::process::exit(2);
    }

    let requested_amount: u64 = args[1].parse()?;
    let max_total_risk: u64 = args[2].parse()?;
    let chain_id = U256::from(args[3].parse::<u64>()?);
    let executor = Address::from_str(&args[4])?;
    let target = Address::from_str(&args[5])?;
    let output_path = PathBuf::from(&args[6]);
    let state_dir = PathBuf::from(&args[7]);
    let key_dir = PathBuf::from(&args[8]);
    let mp_spdz_home = PathBuf::from(&args[9]);
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");

    if requested_amount == 0 {
        return Err("requested amount must be non-zero".into());
    }
    prepare_private_directory(&state_dir)?;
    prepare_private_directory(&key_dir)?;

    let policy_id = derive_policy_id(&repo_root, &mp_spdz_home)?;
    let (outputs, participant_ids) = run_dkg(chain_id, executor)?;
    let first_output = outputs.values().next().ok_or("missing DKG output")?;
    let descriptor = &first_output.descriptor;
    let public_key_package = &first_output.public_key_package;

    // The amount is part of the exact signed calldata. The local policy amount
    // is therefore derived from the same value used to build the action.
    let action_data = execute_amount_calldata(requested_amount);
    let action_hash = make_action_hash(target, &action_data);
    let workflow_instance_id = keccak256(WORKFLOW_TAG);
    let workflow_root = workflow_root(workflow_instance_id, action_hash);
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let expiry = now.checked_add(3600).ok_or("expiry overflow")?;

    // Every attempt receives a fresh session, including local rejection tests.
    let mut session_randomness = [0u8; 32];
    let mut session_rng = rand::rngs::OsRng;
    session_rng.fill_bytes(&mut session_randomness);
    let session_id = keccak256(
        [
            b"PBTA-M8-MPC-BESU-SESSION-v1\0".as_slice(),
            descriptor.ceremony_id.as_slice(),
            session_randomness.as_slice(),
        ]
        .concat(),
    );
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
        chain_id,
        executor_contract: executor,
        group_key_id: descriptor.group_key_id,
        epoch: descriptor.epoch,
        workflow_root,
        step_index: 0,
        action_hash,
        policy_id,
        input_commitment_root: B256::ZERO,
        session_id,
        expected_state_version: 0,
        expiry,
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
    let digest = authorization_digest(&authorization);

    // All three MPC parties must finish their signer-local checks. This
    // preflight does not create FROST nonces; denied requests stop here.
    let mpc_params = MpcDemoParams {
        repo_root: &repo_root,
        mp_spdz_home: &mp_spdz_home,
        state_dir: &state_dir,
        key_dir: &key_dir,
        policy_id,
        requested_amount,
        max_total_risk,
    };
    let mpc_accepted = run_three_party_mpc_preflight(
        &authorization,
        &participant_ids,
        &private_inputs,
        &mpc_params,
    )?;
    if !mpc_accepted {
        println!("frost_signer_sessions_created=0");
        println!("frost_signature_shares_created=0");
        println!("PBTA_MPC_FROST_E2E_V1: PASS");
        return Ok(());
    }

    // This is a 2-of-3 threshold signing demonstration. All three MASCOT
    // parties approve, but only participants 1 and 2 create FROST nonces and
    // release signature shares. Their begin/complete calls reuse each local
    // ACCEPTED receipt instead of rerunning MASCOT.
    let canonical_roster = participant_ids
        .iter()
        .map(|identifier| identifier.serialize())
        .collect::<Vec<_>>();
    let signing_participants = &participant_ids[..2];
    let mut signer_states = Vec::with_capacity(2);
    let mut commitments = BTreeMap::new();

    for (index, participant) in signing_participants.iter().copied().enumerate() {
        let party_id = u16::try_from(index)?;
        let output = outputs
            .get(&participant)
            .ok_or("missing DKG signer output")?;
        let party_state = state_dir.join(format!("party-{party_id}"));
        let receipt_db = party_state.join("mpc-receipts.sqlite3");
        let nonce_db = party_state.join("frost-nonces.sqlite3");
        let receipt_key = load_local_key_32(key_dir.join(format!("party-{party_id}.key")))?;
        let nonce_key = load_local_key_32(key_dir.join(format!("party-{party_id}.nonce.key")))?;
        let config = make_gate_config(
            &mpc_params,
            party_id,
            participant,
            &authorization,
            private_inputs[index].clone(),
            &input_commitment_leaf_hashes,
            &canonical_roster,
        );
        let gate = MpcLocalAuthorizationGate::open(config, &receipt_db, receipt_key)?;
        let mut nonce_store = NonceStore::open(&nonce_db, nonce_key)?;
        let mut rng = rand::rngs::OsRng;
        let session = begin_persistent_authorized_signing(
            &authorization,
            &gate,
            &output.key_package,
            &mut nonce_store,
            &mut rng,
        )
        .map_err(|error| std::io::Error::other(format!("FROST round one failed: {error:?}")))?;
        commitments.insert(participant, *session.commitments());
        signer_states.push((participant, gate, nonce_store, session));
    }

    let signing_package = frost::SigningPackage::new(commitments, digest.as_slice());
    let mut signature_shares = BTreeMap::new();
    for (participant, gate, mut nonce_store, session) in signer_states {
        let output = outputs
            .get(&participant)
            .ok_or("missing DKG signer output")?;
        let share = complete_persistent_authorized_signing(
            &authorization,
            &gate,
            session,
            &signing_package,
            &output.key_package,
            &mut nonce_store,
        )
        .map_err(|error| std::io::Error::other(format!("FROST round two failed: {error:?}")))?;
        signature_shares.insert(participant, share);
    }

    let signature = frost::aggregate(&signing_package, &signature_shares, public_key_package)?;
    public_key_package
        .verifying_key()
        .verify(digest.as_slice(), &signature)?;
    let signature_bytes = signature.serialize()?;
    if signature_bytes.len() != 65 {
        return Err("unexpected FROST signature length".into());
    }

    let participant_ids_json = participant_ids
        .iter()
        .map(|participant| format!("\"{}\"", hex(&participant.serialize())))
        .collect::<Vec<_>>()
        .join(",");
    let json = format!(
        r#"{{
  "chainId": "{chain_id}",
  "executorAddress": "{executor:#x}",
  "targetAddress": "{target:#x}",
  "ceremonyId": "{ceremony_id}",
  "groupKeyId": "{group_key_id}",
  "epoch": "{epoch}",
  "threshold": 2,
  "participantCount": 3,
  "participantIds": [{participant_ids}],
  "rosterHash": "{roster_hash}",
  "transcriptHash": "{transcript_hash}",
  "publicKeyX": "{public_key_x}",
  "publicKeyY": "{public_key_y}",
  "workflowInstanceId": "{workflow_instance_id}",
  "stepCount": 1,
  "workflowProof": [],
  "authorizationDigest": "{digest}",
  "authorization": {{
    "protocolVersion": 1,
    "chainId": "{chain_id}",
    "executorContract": "{executor:#x}",
    "groupKeyId": "{group_key_id}",
    "epoch": "{epoch}",
    "workflowRoot": "{workflow_root}",
    "stepIndex": 0,
    "actionHash": "{action_hash}",
    "policyId": "{policy_id}",
    "inputCommitmentRoot": "{input_root}",
    "sessionId": "{session_id}",
    "expectedStateVersion": "0",
    "expiry": "{expiry}"
  }},
  "action": {{
    "target": "{target:#x}",
    "value": "0",
    "data": "{action_data}"
  }},
  "signature": "{signature}",
  "mpcAccepted": true,
  "frostSignerCount": 2
}}
"#,
        chain_id = chain_id,
        executor = executor,
        target = target,
        ceremony_id = hex(descriptor.ceremony_id.as_slice()),
        group_key_id = hex(descriptor.group_key_id.as_slice()),
        epoch = descriptor.epoch,
        participant_ids = participant_ids_json,
        roster_hash = hex(descriptor.roster_hash.as_slice()),
        transcript_hash = hex(descriptor.transcript_hash.as_slice()),
        public_key_x = hex(descriptor.group_public_key_x.as_slice()),
        public_key_y = hex(descriptor.group_public_key_y.as_slice()),
        workflow_instance_id = hex(workflow_instance_id.as_slice()),
        digest = hex(digest.as_slice()),
        workflow_root = hex(authorization.workflow_root.as_slice()),
        action_hash = hex(authorization.action_hash.as_slice()),
        policy_id = hex(authorization.policy_id.as_slice()),
        input_root = hex(authorization.input_commitment_root.as_slice()),
        session_id = hex(authorization.session_id.as_slice()),
        expiry = authorization.expiry,
        action_data = hex(&action_data),
        signature = hex(&signature_bytes),
    );

    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&output_path, json)?;
    println!("DKG ceremony: {}", hex(descriptor.ceremony_id.as_slice()));
    println!("Group key ID: {}", hex(descriptor.group_key_id.as_slice()));
    println!("Authorization digest: {}", hex(digest.as_slice()));
    println!("MPC parties accepted: 3");
    println!("FROST threshold: 2-of-3; signature shares: 2");
    println!("FROST signature verified locally: yes");
    println!("Fixture written: {}", output_path.display());
    println!("PBTA_MPC_FROST_E2E_V1: PASS");
    println!("WARNING: local DKG pairwise keys, localhost MASCOT transport, test keys, and demo inputs are not production deployment controls.");
    Ok(())
}
