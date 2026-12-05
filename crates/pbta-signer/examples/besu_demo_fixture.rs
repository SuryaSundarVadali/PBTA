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
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use alloy_primitives::{keccak256, Address, B256, U256};
use frost_secp256k1 as frost;
use pbta_signer::{
    DkgContext, DkgRound1State, DkgRound2Envelope,
};
use pbta_types::{authorization_digest, AuthorizationV1};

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

fn run_dkg(
    chain_id: U256,
    executor: Address,
) -> Result<
    (
        BTreeMap<frost::Identifier, pbta_signer::dkg::DkgOutput>,
        Vec<frost::Identifier>,
    ),
    Box<dyn Error>,
> {
    let participant_ids: Vec<frost::Identifier> = (1u16..=3)
        .map(|value| value.try_into().expect("valid local DKG participant identifier"))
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
        let (state, broadcast) =
            DkgRound1State::start(context.clone(), *participant, &mut rng)?;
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
                pairwise_keys.insert(
                    *peer,
                    pairwise_test_key(context_hash, *participant, *peer),
                );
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
                pairwise_keys.insert(
                    *peer,
                    pairwise_test_key(context_hash, *participant, *peer),
                );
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

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = env::args().skip(1);
    let chain_id = args
        .next()
        .ok_or("usage: besu_demo_fixture <chain-id> <executor-address> <target-address> <output-json>")?
        .parse::<u64>()?;
    let executor = Address::from_str(&args.next().ok_or("missing executor address")?)?;
    let target = Address::from_str(&args.next().ok_or("missing target address")?)?;
    let output_path = args.next().ok_or("missing output JSON path")?;

    let chain_id = U256::from(chain_id);
    let (outputs, participant_ids) = run_dkg(chain_id, executor)?;
    let first = outputs.values().next().ok_or("missing DKG output")?;
    let descriptor = &first.descriptor;
    let public_key_package = &first.public_key_package;

    // Demo target calldata: BesuDemoTarget.increment().
    let selector_hash = keccak256(b"increment()");
    let action_data = selector_hash.as_slice()[..4].to_vec();
    let action_hash = make_action_hash(target, &action_data);

    let workflow_instance_id = keccak256(WORKFLOW_TAG);
    let workflow_root = workflow_root(workflow_instance_id, action_hash);
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let expiry = now.checked_add(3600).ok_or("expiry overflow")?;
    let session_id = keccak256(
        [
            b"PBTA-BESU-LOCAL-TEST-SESSION-v1\0".as_slice(),
            descriptor.ceremony_id.as_slice(),
        ]
        .concat(),
    );

    let authorization = AuthorizationV1 {
        protocol_version: 1,
        chain_id,
        executor_contract: executor,
        group_key_id: descriptor.group_key_id,
        epoch: descriptor.epoch,
        workflow_root,
        step_index: 0,
        action_hash,
        policy_id: keccak256(b"PBTA Besu demo policy (not an MPC result)"),
        input_commitment_root: keccak256(b"PBTA Besu demo input commitment placeholder"),
        session_id,
        expected_state_version: 0,
        expiry,
    };
    let digest = authorization_digest(&authorization);

    // Sign with participants 1 and 2 of the DKG-derived 2-of-3 group.
    let signing_participants = &participant_ids[..2];
    let mut rng = rand::rngs::OsRng;
    let mut nonces = BTreeMap::new();
    let mut commitments = BTreeMap::new();

    for participant in signing_participants {
        let output = outputs.get(participant).ok_or("missing signer output")?;
        let (signing_nonces, signing_commitments) =
            frost::round1::commit(output.key_package.signing_share(), &mut rng);
        nonces.insert(*participant, signing_nonces);
        commitments.insert(*participant, signing_commitments);
    }

    let signing_package =
        frost::SigningPackage::new(commitments, digest.as_slice());
    let mut signature_shares = BTreeMap::new();

    for participant in signing_participants {
        let output = outputs.get(participant).ok_or("missing signer output")?;
        let signer_nonces = nonces.get(participant).ok_or("missing signer nonces")?;
        let share = frost::round2::sign(
            &signing_package,
            signer_nonces,
            &output.key_package,
        )?;
        signature_shares.insert(*participant, share);
    }

    let signature = frost::aggregate(
        &signing_package,
        &signature_shares,
        public_key_package,
    )?;
    public_key_package
        .verifying_key()
        .verify(digest.as_slice(), &signature)?;

    let signature_bytes = signature.serialize()?;
    if signature_bytes.len() != 65 {
        return Err("unexpected FROST signature length".into());
    }

    let participant_ids_json = participant_ids
        .iter()
        .map(|participant| {
            let bytes = participant.serialize();
            format!("\"{}\"", hex(&bytes))
        })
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
  "signature": "{signature}"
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

    fs::write(&output_path, json)?;
    println!("DKG ceremony: {}", hex(descriptor.ceremony_id.as_slice()));
    println!("Group key ID: {}", hex(descriptor.group_key_id.as_slice()));
    println!("Roster hash: {}", hex(descriptor.roster_hash.as_slice()));
    println!("Transcript hash: {}", hex(descriptor.transcript_hash.as_slice()));
    println!("Authorization digest: {}", hex(digest.as_slice()));
    println!("FROST signature: {}", hex(&signature_bytes));
    println!("Fixture written: {output_path}");
    println!("WARNING: pairwise DKG keys are deterministic test-only keys; this is not a distributed DKG transport.");

    Ok(())
}
