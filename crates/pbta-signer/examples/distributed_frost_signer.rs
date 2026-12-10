#![forbid(unsafe_code)]

//! Independent-process M9 FROST signing development runner.
//!
//! P0 and P1 load only their own encrypted DKG key package, independently
//! execute their local MASCOT authorization gate, persist and consume their
//! own FROST nonce, and exchange commitments/signature shares over mTLS.
//! P2 executes the third MASCOT party but does not load a FROST signing key.
//!
//! The supplied anchored local runner uses one development host, encrypted
//! MP-SPDZ transport, and TPM NV-Extend anchors through a swtpm simulator.
//! The signer-to-signer FROST channel uses mTLS. This example is not a
//! production deployment template: production requires independently
//! administered hosts, physical TPMs or an externally controlled monotonic
//! anchor service, and trusted per-host configuration.

use std::collections::BTreeMap;
use std::env;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;
use std::thread;
use std::time::{Duration, Instant};

use alloy_primitives::{keccak256, Address, B256, U256};
use frost_secp256k1 as frost;
use pbta_signer::peer_transport::{
    certificate_fingerprint, PeerMessageKind, PeerTlsConfig, PeerTransportError, TlsPeerChannel,
};
use pbta_signer::{
    begin_persistent_authorized_signing, complete_persistent_authorized_signing,
    decode_group_key_descriptor, load_local_key_32, open_key_package, AuthorizationBinding,
    EncryptedKeyPackage, LocalAuthorizationGate, MpcGateConfig, MpcLocalAuthorizationGate,
    NonceStore, PrivatePolicyInput, Tpm2NvExtendAnchor,
};
use pbta_types::{authorization_digest, AuthorizationV1};
use rand::rngs::OsRng;
use zeroize::Zeroizing;

const PARTY_COUNT: u16 = 3;
const SIGNING_THRESHOLD: u16 = 2;
const WORKFLOW_TAG: &[u8] = b"PBTA-M9-DIST-WORKFLOW-v1\0";
const WORKFLOW_LEAF_TAG: &[u8] = b"PBTA-workflow-leaf-v1";
const WORKFLOW_ROOT_TAG: &[u8] = b"PBTA-workflow-root-v1";
const COMMITMENT_TAG: &[u8] = b"PBTA-M9-FROST-COMMITMENT-v1\0";
const SIGNATURE_SHARE_TAG: &[u8] = b"PBTA-M9-FROST-SIGNATURE-SHARE-v1\0";
const SIGNING_CONTEXT_TAG: &[u8] = b"PBTA-M9-FROST-SIGNING-CONTEXT-v1\0";
const COMMITMENT_SET_TAG: &[u8] = b"PBTA-M9-FROST-COMMITMENT-SET-v1\0";
const CONNECT_RETRY_WINDOW: Duration = Duration::from_secs(90);

struct DkgArtifacts {
    descriptor: pbta_signer::dkg::GroupKeyDescriptor,
    public_key_package: frost::keys::PublicKeyPackage,
    key_package: Option<frost::keys::KeyPackage>,
}

fn invalid_input(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn invalid_data(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn env_string(name: &str, default: &str) -> String {
    env::var(name).unwrap_or_else(|_| default.to_string())
}

fn env_u64(name: &str, default: u64) -> Result<u64, Box<dyn Error>> {
    Ok(env_string(name, &default.to_string()).parse()?)
}

fn env_u16(name: &str, default: u16) -> Result<u16, Box<dyn Error>> {
    Ok(env_string(name, &default.to_string()).parse()?)
}

fn env_bool(name: &str, default: bool) -> Result<bool, Box<dyn Error>> {
    match env::var(name) {
        Ok(value) if value == "1" || value.eq_ignore_ascii_case("true") => Ok(true),
        Ok(value) if value == "0" || value.eq_ignore_ascii_case("false") => Ok(false),
        Ok(_) => Err(invalid_input(format!("{name} must be 0 or 1")).into()),
        Err(_) => Ok(default),
    }
}

fn parse_b256(name: &str) -> Result<B256, Box<dyn Error>> {
    Ok(B256::from_str(&env::var(name)?)?)
}

fn ensure_private_directory(path: &Path) -> Result<(), Box<dyn Error>> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.file_type().is_dir() || metadata.permissions().mode() & 0o077 != 0 {
            return Err(invalid_data("state directory is not private").into());
        }
    }
    Ok(())
}

fn read_local_dkg_key(path: &Path) -> Result<Zeroizing<[u8; 32]>, Box<dyn Error>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err(invalid_data("DKG encryption key must be a regular file").into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(invalid_data("DKG encryption key must have mode 0600 or stricter").into());
        }
    }
    let bytes = Zeroizing::new(fs::read(path)?);
    let key: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| invalid_data("DKG encryption key must be exactly 32 bytes"))?;
    Ok(Zeroizing::new(key))
}

fn find_exactly_one(directory: &Path, extension: &str) -> Result<PathBuf, Box<dyn Error>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if path.extension().and_then(|value| value.to_str()) == Some(extension) {
            found.push(path);
        }
    }
    if found.len() != 1 {
        return Err(invalid_data(format!(
            "expected exactly one .{extension} artifact in {}, found {}",
            directory.display(),
            found.len()
        ))
        .into());
    }
    Ok(found.remove(0))
}

fn load_dkg_artifacts(
    dkg_run_root: &Path,
    key_dir: &Path,
    party_id: u16,
    load_secret: bool,
) -> Result<DkgArtifacts, Box<dyn Error>> {
    let artifact_dir = dkg_run_root
        .join(format!("party-{party_id}"))
        .join("key-packages");
    let descriptor_path = find_exactly_one(&artifact_dir, "bin")?;
    let stem = descriptor_path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_suffix(".descriptor.bin"))
        .ok_or_else(|| invalid_data("invalid descriptor artifact filename"))?;
    let descriptor = decode_group_key_descriptor(&fs::read(&descriptor_path)?)?;
    let public_key_package = frost::keys::PublicKeyPackage::deserialize(&fs::read(
        artifact_dir.join(format!("{stem}.pubpkg")),
    )?)?;

    if public_key_package.min_signers() != Some(descriptor.min_signers)
        || public_key_package.max_signers() != descriptor.max_signers
        || public_key_package.verifying_key().serialize()? != descriptor.group_public_key_compressed
    {
        return Err(invalid_data("public key package does not match the DKG descriptor").into());
    }

    if !load_secret {
        return Ok(DkgArtifacts {
            descriptor,
            public_key_package,
            key_package: None,
        });
    }

    let encrypted_path = artifact_dir.join(format!("{stem}.keypkg"));
    let encrypted = EncryptedKeyPackage::decode(&fs::read(&encrypted_path)?)?;
    let key_path = key_dir.join(format!("party-{party_id}.dkg.key"));
    let encryption_key = read_local_dkg_key(&key_path)?;
    let key_package = open_key_package(&encrypted, &descriptor, &encryption_key)?;
    let expected_identifier = frost::Identifier::try_from(party_id + 1)?;
    if key_package.identifier() != &expected_identifier {
        return Err(invalid_data("DKG key package participant identity mismatch").into());
    }

    Ok(DkgArtifacts {
        descriptor,
        public_key_package,
        key_package: Some(key_package),
    })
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

fn execute_amount_calldata(amount: u64) -> Vec<u8> {
    let selector = keccak256(b"execute(uint64)");
    let mut data = Vec::with_capacity(36);
    data.extend_from_slice(&selector.as_slice()[..4]);
    data.extend_from_slice(&[0u8; 24]);
    data.extend_from_slice(&amount.to_be_bytes());
    data
}

fn make_action_hash(target: Address, amount: u64) -> B256 {
    let calldata = execute_amount_calldata(amount);
    let mut encoded = Vec::with_capacity(96);
    encoded.extend_from_slice(&abi_word_address(target));
    encoded.extend_from_slice(&[0u8; 32]);
    encoded.extend_from_slice(keccak256(calldata).as_slice());
    keccak256(encoded)
}

fn make_workflow_root(session_id: B256, action_hash: B256) -> B256 {
    let workflow_instance_id = keccak256([WORKFLOW_TAG, session_id.as_slice()].concat());
    let mut leaf_preimage = Vec::with_capacity(WORKFLOW_LEAF_TAG.len() + 64);
    leaf_preimage.extend_from_slice(WORKFLOW_LEAF_TAG);
    leaf_preimage.extend_from_slice(&abi_word_u32(0));
    leaf_preimage.extend_from_slice(action_hash.as_slice());
    let leaf = keccak256(leaf_preimage);

    let mut root_preimage = Vec::with_capacity(WORKFLOW_ROOT_TAG.len() + 96);
    root_preimage.extend_from_slice(WORKFLOW_ROOT_TAG);
    root_preimage.extend_from_slice(workflow_instance_id.as_slice());
    root_preimage.extend_from_slice(&abi_word_u32(1));
    root_preimage.extend_from_slice(leaf.as_slice());
    keccak256(root_preimage)
}

fn derive_policy_id(repo_root: &Path, mp_spdz_home: &Path) -> Result<B256, Box<dyn Error>> {
    // The party runtime home carries its own Player-Data but is not the
    // canonical MP-SPDZ Git checkout. Derive the approved policy ID from the
    // canonical source tree while launching MASCOT from the party runtime home.
    let canonical_home = env::var_os("PBTA_MP_SPDZ_CANONICAL_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| mp_spdz_home.to_path_buf());
    let output = Command::new("bash")
        .arg(repo_root.join("mpc/scripts/derive-policy-id.sh"))
        .env("MP_SPDZ_HOME", canonical_home)
        .output()?;
    if !output.status.success() {
        return Err(invalid_data(format!(
            "derive-policy-id.sh failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ))
        .into());
    }
    let stdout = String::from_utf8(output.stdout)?;
    let value = stdout
        .lines()
        .find_map(|line| line.strip_prefix("policy_id="))
        .ok_or_else(|| invalid_data("policy_id missing from derive-policy-id.sh output"))?;
    Ok(B256::from_str(value.trim())?)
}

fn build_authorization(
    descriptor: &pbta_signer::dkg::GroupKeyDescriptor,
    repo_root: &Path,
    mp_spdz_home: &Path,
) -> Result<(AuthorizationV1, B256, u64, u64), Box<dyn Error>> {
    let chain_id = U256::from(env_u64("PBTA_CHAIN_ID", 20261205)?);
    let executor = Address::from_str(&env_string(
        "PBTA_EXECUTOR",
        "0x1111111111111111111111111111111111111111",
    ))?;
    let target = Address::from_str(&env_string(
        "PBTA_TARGET",
        "0x2222222222222222222222222222222222222222",
    ))?;
    let requested_amount = env_u64("PBTA_REQUESTED_AMOUNT", 1_000_000_000)?;
    let max_total_risk = env_u64("PBTA_MAX_TOTAL_RISK", 100)?;
    let session_id = parse_b256("PBTA_SESSION_ID")?;
    let expiry = env_u64("PBTA_EXPIRY", 0)?;
    if session_id == B256::ZERO || expiry == 0 || requested_amount == 0 {
        return Err(
            invalid_input("session ID, expiry, and requested amount must be non-zero").into(),
        );
    }
    if descriptor.chain_id != chain_id || descriptor.executor_contract != executor {
        return Err(
            invalid_data("local DKG descriptor does not match configured chain/executor").into(),
        );
    }

    let policy_id = derive_policy_id(repo_root, mp_spdz_home)?;
    let action_hash = make_action_hash(target, requested_amount);
    let workflow_root = make_workflow_root(session_id, action_hash);
    // PBTA-in-v1 requires an externally constructed root whose ordered leaf
    // manifest is independently checked by every signer. No placeholder is
    // accepted on the distributed signing path.
    let input_root = parse_b256("PBTA_INPUT_COMMITMENT_ROOT")?;

    let authorization = AuthorizationV1 {
        protocol_version: 1,
        chain_id,
        executor_contract: executor,
        group_key_id: descriptor.group_key_id,
        epoch: descriptor.epoch,
        workflow_root,
        step_index: 0,
        action_hash,
        policy_id,
        input_commitment_root: input_root,
        session_id,
        expected_state_version: env_u64("PBTA_EXPECTED_STATE_VERSION", 0)?,
        expiry,
    };
    let digest = authorization_digest(&authorization);
    Ok((authorization, digest, requested_amount, max_total_risk))
}

fn hex_prefixed(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(2 + bytes.len() * 2);
    output.push_str("0x");
    for byte in bytes {
        use std::fmt::Write as FmtWrite;
        write!(&mut output, "{byte:02x}").expect("String formatting cannot fail");
    }
    output
}

/// Writes a public-only fixture that the local Besu runner can submit after
/// independently validating the aggregate signature. No private key, nonce,
/// receipt plaintext, or signature share is written here.
fn write_besu_signature_fixture(
    output_path: &Path,
    descriptor: &pbta_signer::dkg::GroupKeyDescriptor,
    authorization: &AuthorizationV1,
    signature_bytes: &[u8],
    requested_amount: u64,
) -> Result<(), Box<dyn Error>> {
    if signature_bytes.len() != 65 {
        return Err(invalid_data("Besu fixture requires a 65-byte FROST signature").into());
    }

    let target = Address::from_str(&env::var("PBTA_TARGET")?)?;
    let action_data = execute_amount_calldata(requested_amount);
    let workflow_instance_id =
        keccak256([WORKFLOW_TAG, authorization.session_id.as_slice()].concat());

    let participant_ids_json = descriptor
        .participant_ids
        .iter()
        .map(|identifier| format!("\"{}\"", hex_prefixed(identifier.as_slice())))
        .collect::<Vec<_>>()
        .join(",");

    let json = format!(
        r#"{{
  "chainId": "{chain_id}",
  "executorAddress": "{executor}",
  "targetAddress": "{target}",
  "ceremonyId": "{ceremony_id}",
  "groupKeyId": "{group_key_id}",
  "epoch": "{epoch}",
  "threshold": {threshold},
  "participantCount": {participant_count},
  "participantIds": [{participant_ids}],
  "rosterHash": "{roster_hash}",
  "transcriptHash": "{transcript_hash}",
  "publicKeyX": "{public_key_x}",
  "publicKeyY": "{public_key_y}",
  "workflowInstanceId": "{workflow_instance_id}",
  "stepCount": 1,
  "workflowProof": [],
  "authorizationDigest": "{authorization_digest}",
  "authorization": {{
    "protocolVersion": {protocol_version},
    "chainId": "{chain_id}",
    "executorContract": "{executor}",
    "groupKeyId": "{group_key_id}",
    "epoch": "{epoch}",
    "workflowRoot": "{workflow_root}",
    "stepIndex": {step_index},
    "actionHash": "{action_hash}",
    "policyId": "{policy_id}",
    "inputCommitmentRoot": "{input_commitment_root}",
    "sessionId": "{session_id}",
    "expectedStateVersion": "{expected_state_version}",
    "expiry": "{expiry}"
  }},
  "action": {{
    "target": "{target}",
    "value": "0",
    "data": "{action_data}"
  }},
  "signature": "{signature}",
  "mpcAccepted": true,
  "frostSignerCount": 2
}}
"#,
        chain_id = authorization.chain_id,
        executor = hex_prefixed(authorization.executor_contract.as_slice()),
        target = hex_prefixed(target.as_slice()),
        ceremony_id = hex_prefixed(descriptor.ceremony_id.as_slice()),
        group_key_id = hex_prefixed(descriptor.group_key_id.as_slice()),
        epoch = descriptor.epoch,
        threshold = descriptor.min_signers,
        participant_count = descriptor.max_signers,
        participant_ids = participant_ids_json,
        roster_hash = hex_prefixed(descriptor.roster_hash.as_slice()),
        transcript_hash = hex_prefixed(descriptor.transcript_hash.as_slice()),
        public_key_x = hex_prefixed(descriptor.group_public_key_x.as_slice()),
        public_key_y = hex_prefixed(descriptor.group_public_key_y.as_slice()),
        workflow_instance_id = hex_prefixed(workflow_instance_id.as_slice()),
        authorization_digest = hex_prefixed(authorization_digest(authorization).as_slice()),
        protocol_version = authorization.protocol_version,
        workflow_root = hex_prefixed(authorization.workflow_root.as_slice()),
        step_index = authorization.step_index,
        action_hash = hex_prefixed(authorization.action_hash.as_slice()),
        policy_id = hex_prefixed(authorization.policy_id.as_slice()),
        input_commitment_root = hex_prefixed(authorization.input_commitment_root.as_slice()),
        session_id = hex_prefixed(authorization.session_id.as_slice()),
        expected_state_version = authorization.expected_state_version,
        expiry = authorization.expiry,
        action_data = hex_prefixed(&action_data),
        signature = hex_prefixed(signature_bytes),
    );

    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
    }

    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(output_path)?;
    file.write_all(json.as_bytes())?;
    file.sync_all()?;

    println!("besu_public_signature_fixture={}", output_path.display());
    Ok(())
}

fn next_private_input_field<'a>(
    fields: &mut std::str::SplitWhitespace<'a>,
    label: &str,
    party_id: u16,
) -> Result<&'a str, io::Error> {
    fields
        .next()
        .ok_or_else(|| invalid_input(format!("P{party_id} private input is missing {label}")))
}

fn private_input(party_id: u16) -> Result<PrivatePolicyInput, Box<dyn Error>> {
    // The environment contains only a path, never private values or salts.
    // The file must be the signer-owned seven-integer staging file produced by
    // mpc/scripts/stage-inputs.py, protected by a 0700 parent and mode 0600.
    let path = PathBuf::from(env::var("PBTA_PRIVATE_INPUT_FILE")?);
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.file_type().is_file() || metadata.len() > 512 {
        return Err(invalid_input(format!(
            "P{party_id} private input must be a regular non-symlink file of at most 512 bytes"
        ))
        .into());
    }
    let parent = path
        .parent()
        .ok_or_else(|| invalid_input("private input path has no parent"))?;
    let parent_metadata = fs::symlink_metadata(parent)?;
    if !parent_metadata.is_dir() {
        return Err(invalid_input("private input parent must be a directory").into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if parent_metadata.permissions().mode() & 0o077 != 0 {
            return Err(invalid_input(format!(
                "P{party_id} private input parent directory must be mode 0700 or stricter"
            ))
            .into());
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(invalid_input(format!(
                "P{party_id} private input must not be accessible by group or others"
            ))
            .into());
        }
    }

    let contents = Zeroizing::new(fs::read(&path)?);
    let text = std::str::from_utf8(&contents)?;
    let mut fields = text.split_whitespace();
    let capacity = next_private_input_field(&mut fields, "capacity", party_id)?.parse::<i128>()?;
    let compliant =
        next_private_input_field(&mut fields, "compliance", party_id)?.parse::<i128>()?;
    let risk = next_private_input_field(&mut fields, "risk", party_id)?.parse::<i128>()?;
    let mut salt = Zeroizing::new([0u8; 32]);
    for limb_index in 0..4 {
        let limb = next_private_input_field(&mut fields, "salt limb", party_id)?.parse::<u64>()?;
        let offset = limb_index * 8;
        salt[offset..offset + 8].copy_from_slice(&limb.to_be_bytes());
    }
    if fields.next().is_some() {
        return Err(invalid_input(format!(
            "P{party_id} private input must contain exactly seven integers"
        ))
        .into());
    }

    Ok(PrivatePolicyInput {
        capacity,
        compliant,
        risk,
        salt,
    })
}

fn input_commitment_leaf_hashes() -> Result<Vec<B256>, Box<dyn Error>> {
    let value = env::var("PBTA_INPUT_COMMITMENT_LEAF_HASHES")?;
    let leaves = value
        .split(',')
        .map(|item| B256::from_str(item.trim()).map_err(Into::into))
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    if leaves.len() != usize::from(PARTY_COUNT) {
        return Err(invalid_input(
            "PBTA_INPUT_COMMITMENT_LEAF_HASHES must contain exactly three roster-ordered hashes",
        )
        .into());
    }
    Ok(leaves)
}

fn open_gate(
    config: MpcGateConfig,
    receipt_database: &Path,
    receipt_key: Zeroizing<[u8; 32]>,
) -> Result<MpcLocalAuthorizationGate, Box<dyn Error>> {
    if env_bool("PBTA_M9_REQUIRE_ANCHORS", false)? {
        if !config.encrypted_transport {
            return Err(invalid_input(
                "anchored multi-host mode requires encrypted MP-SPDZ transport",
            )
            .into());
        }
        let index = env::var("PBTA_MPC_RECEIPT_ANCHOR_NV_INDEX")?;
        let anchor = Tpm2NvExtendAnchor::new(index)?;
        let anchor: std::sync::Arc<dyn pbta_signer::MonotonicAnchor> = std::sync::Arc::new(anchor);
        Ok(MpcLocalAuthorizationGate::open_anchored(
            config,
            receipt_database,
            receipt_key,
            anchor,
        )?)
    } else {
        Ok(MpcLocalAuthorizationGate::open(
            config,
            receipt_database,
            receipt_key,
        )?)
    }
}

fn open_nonce_store(
    database: &Path,
    encryption_key: Zeroizing<[u8; 32]>,
) -> Result<NonceStore, Box<dyn Error>> {
    if env_bool("PBTA_M9_REQUIRE_ANCHORS", false)? {
        let index = env::var("PBTA_FROST_NONCE_ANCHOR_NV_INDEX")?;
        let anchor = Tpm2NvExtendAnchor::new(index)?;
        let anchor: std::sync::Arc<dyn pbta_signer::MonotonicAnchor> = std::sync::Arc::new(anchor);
        Ok(NonceStore::open_anchored(database, encryption_key, anchor)?)
    } else {
        Ok(NonceStore::open(database, encryption_key)?)
    }
}

struct GateConfigParams<'a> {
    repo_root: &'a Path,
    canonical_roster: &'a [B256],
    mp_spdz_home: &'a Path,
    state_root: &'a Path,
    party_id: u16,
    identifier: frost::Identifier,
    authorization: &'a AuthorizationV1,
    requested_amount: u64,
    max_total_risk: u64,
}

fn make_gate_config(params: GateConfigParams<'_>) -> Result<MpcGateConfig, Box<dyn Error>> {
    let GateConfigParams {
        repo_root,
        canonical_roster,
        mp_spdz_home,
        state_root,
        party_id,
        identifier,
        authorization,
        requested_amount,
        max_total_risk,
    } = params;

    let party_state = state_root.join(format!("party-{party_id}"));
    ensure_private_directory(&party_state)?;
    let run_root = party_state.join("runs");
    ensure_private_directory(&run_root)?;

    Ok(MpcGateConfig {
        repository_root: repo_root.to_path_buf(),
        mp_spdz_home: mp_spdz_home.to_path_buf(),
        run_root,
        party_id,
        party_count: PARTY_COUNT,
        requested_amount,
        max_total_risk,
        first_party_host: env_string("PBTA_MPC_FIRST_PARTY_HOST", "127.0.0.1"),
        encrypted_transport: env_bool("PBTA_MPC_ENCRYPTED_TRANSPORT", false)?,
        port_base: env_u16("PBTA_MPC_PORT_BASE", 29500)?,
        timeout: Duration::from_secs(env_u64("PBTA_MPC_TIMEOUT_SECONDS", 900)?),
        approved_policy_id: authorization.policy_id,
        expected_chain_id: authorization.chain_id,
        expected_executor_contract: authorization.executor_contract,
        expected_action_hash: authorization.action_hash,
        expected_group_key_id: authorization.group_key_id,
        expected_epoch: authorization.epoch,
        expected_frost_identifier: identifier.serialize(),
        canonical_roster: canonical_roster
            .iter()
            .map(|identifier| identifier.as_slice().to_vec())
            .collect(),
        private_input: private_input(party_id)?,
        input_commitment_leaf_hashes: input_commitment_leaf_hashes()?,
    })
}

fn build_tls_config(
    party_id: u16,
    local_identifier: frost::Identifier,
    pki_root: &Path,
) -> Result<PeerTlsConfig, Box<dyn Error>> {
    let bundle = pki_root
        .join(format!("party-{party_id}"))
        .join("Player-Data");
    let mut peers = BTreeMap::new();
    for peer_party in 0..PARTY_COUNT {
        if peer_party == party_id {
            continue;
        }
        let peer_identifier = frost::Identifier::try_from(peer_party + 1)?;
        let certificate = bundle.join(format!("P{peer_party}.pem"));
        peers.insert(peer_identifier, certificate_fingerprint(certificate)?);
    }
    let config = PeerTlsConfig {
        local_identifier,
        ca_certificate: bundle.join("ca.pem"),
        certificate_chain: bundle.join(format!("P{party_id}.pem")),
        private_key: bundle.join(format!("P{party_id}.key")),
        peers,
        connect_timeout: Duration::from_secs(5),
        io_timeout: Duration::from_secs(60),
    };
    config.validate()?;
    Ok(config)
}

fn signing_context_hash(group_key_id: B256, digest: B256) -> B256 {
    let id_a = frost::Identifier::try_from(1u16).expect("valid FROST identifier");
    let id_b = frost::Identifier::try_from(2u16).expect("valid FROST identifier");
    let mut preimage = Vec::new();
    preimage.extend_from_slice(SIGNING_CONTEXT_TAG);
    preimage.extend_from_slice(group_key_id.as_slice());
    preimage.extend_from_slice(digest.as_slice());
    preimage.extend_from_slice(&id_a.serialize());
    preimage.extend_from_slice(&id_b.serialize());
    keccak256(preimage)
}

fn connect_with_retry(
    config: &PeerTlsConfig,
    peer_identifier: frost::Identifier,
    address: SocketAddr,
    server_name: &str,
    context_hash: B256,
) -> Result<TlsPeerChannel, Box<dyn Error>> {
    let deadline = Instant::now() + CONNECT_RETRY_WINDOW;
    loop {
        match TlsPeerChannel::connect(config, peer_identifier, address, server_name, context_hash) {
            Ok(channel) => return Ok(channel),
            Err(PeerTransportError::Io(error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::AddrNotAvailable
                ) && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(250));
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn encode_envelope(
    tag: &[u8],
    group_key_id: B256,
    digest: B256,
    sender: frost::Identifier,
    body: &[u8],
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(tag.len() + 96 + body.len());
    payload.extend_from_slice(tag);
    payload.extend_from_slice(group_key_id.as_slice());
    payload.extend_from_slice(digest.as_slice());
    payload.extend_from_slice(&sender.serialize());
    payload.extend_from_slice(body);
    payload
}

fn decode_envelope<'a>(
    payload: &'a [u8],
    tag: &[u8],
    group_key_id: B256,
    digest: B256,
    expected_sender: frost::Identifier,
) -> Result<&'a [u8], Box<dyn Error>> {
    let header_len = tag.len() + 32 + 32 + 32;
    if payload.len() <= header_len || !payload.starts_with(tag) {
        return Err(invalid_data("invalid FROST peer payload framing").into());
    }
    let group_start = tag.len();
    let digest_start = group_start + 32;
    let sender_start = digest_start + 32;
    if B256::from_slice(&payload[group_start..digest_start]) != group_key_id
        || B256::from_slice(&payload[digest_start..sender_start]) != digest
    {
        return Err(invalid_data("FROST peer payload group or digest mismatch").into());
    }
    let sender = frost::Identifier::deserialize(&payload[sender_start..header_len])?;
    if sender != expected_sender {
        return Err(invalid_data("FROST peer payload sender identity mismatch").into());
    }
    Ok(&payload[header_len..])
}

fn commitment_set_hash(
    digest: B256,
    commitments: &BTreeMap<frost::Identifier, frost::round1::SigningCommitments>,
) -> Result<B256, Box<dyn Error>> {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(COMMITMENT_SET_TAG);
    preimage.extend_from_slice(digest.as_slice());
    for (identifier, commitment) in commitments {
        preimage.extend_from_slice(&identifier.serialize());
        preimage.extend_from_slice(&commitment.serialize()?);
    }
    Ok(keccak256(preimage))
}

struct PartyRunParams<'a> {
    party_id: u16,
    dkg_run_root: &'a Path,
    state_root: &'a Path,
    key_dir: &'a Path,
    pki_root: &'a Path,
    mp_spdz_home: &'a Path,
    local_bind_arg: &'a str,
    peer_address_arg: &'a str,
}

fn run_party(params: PartyRunParams<'_>) -> Result<(), Box<dyn Error>> {
    let PartyRunParams {
        party_id,
        dkg_run_root,
        state_root,
        key_dir,
        pki_root,
        mp_spdz_home,
        local_bind_arg,
        peer_address_arg,
    } = params;
    if party_id >= PARTY_COUNT {
        return Err(invalid_input("PARTY_ID must be 0, 1, or 2").into());
    }

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let load_secret = party_id < SIGNING_THRESHOLD;
    let artifacts = load_dkg_artifacts(dkg_run_root, key_dir, party_id, load_secret)?;
    let descriptor = &artifacts.descriptor;
    if descriptor.min_signers != SIGNING_THRESHOLD || descriptor.max_signers != PARTY_COUNT {
        return Err(invalid_data("DKG descriptor is not a 2-of-3 group").into());
    }

    let (authorization, digest, requested_amount, max_total_risk) =
        build_authorization(descriptor, &repo_root, mp_spdz_home)?;
    let identifier = frost::Identifier::try_from(party_id + 1)?;
    let config = make_gate_config(GateConfigParams {
        repo_root: &repo_root,
        canonical_roster: &descriptor.participant_ids,
        mp_spdz_home,
        state_root,
        party_id,
        identifier,
        authorization: &authorization,
        requested_amount,
        max_total_risk,
    })?;

    let party_state = state_root.join(format!("party-{party_id}"));
    ensure_private_directory(&party_state)?;
    let receipt_key = load_local_key_32(key_dir.join(format!("party-{party_id}.key")))?;
    let gate = open_gate(
        config,
        &party_state.join("mpc-receipts.sqlite3"),
        receipt_key,
    )?;
    let binding = AuthorizationBinding::from_authorization(&authorization);

    if !load_secret {
        gate.verify_approval(&binding, &identifier.serialize())
            .map_err(|error| invalid_data(format!("P{party_id} MPC gate rejected: {error:?}")))?;
        println!("PBTA_M9_MPC_GATE_PARTY_V1: PASS party={party_id}");
        return Ok(());
    }

    let key_package = artifacts
        .key_package
        .as_ref()
        .ok_or_else(|| invalid_data("signing participant key package missing"))?;
    let nonce_key = load_local_key_32(key_dir.join(format!("party-{party_id}.nonce.key")))?;
    let mut nonce_store = open_nonce_store(&party_state.join("frost-nonces.sqlite3"), nonce_key)?;
    let mut rng = OsRng;
    let signing_session = begin_persistent_authorized_signing(
        &authorization,
        &gate,
        key_package,
        &mut nonce_store,
        &mut rng,
    )
    .map_err(|error| invalid_data(format!("P{party_id} FROST round one failed: {error:?}")))?;

    let peer_identifier = if party_id == 0 {
        frost::Identifier::try_from(2u16)?
    } else {
        frost::Identifier::try_from(1u16)?
    };
    let context_hash = signing_context_hash(descriptor.group_key_id, digest);
    let tls_config = build_tls_config(party_id, identifier, pki_root)?;

    let mut channel = if party_id == 0 {
        let peer_address = SocketAddr::from_str(peer_address_arg)?;
        connect_with_retry(
            &tls_config,
            peer_identifier,
            peer_address,
            "pbta-mpc-p1.local",
            context_hash,
        )?
    } else {
        let local_bind = SocketAddr::from_str(local_bind_arg)?;
        let listener = TcpListener::bind(local_bind)?;
        TlsPeerChannel::accept_any(&tls_config, &listener, context_hash)?
    };

    if channel.peer_identifier() != peer_identifier {
        return Err(invalid_data("authenticated TLS peer is not the expected FROST signer").into());
    }

    // Both participants publish only their public FROST commitment.
    let local_commitment_bytes = signing_session.commitments().serialize()?;
    let local_commitment_payload = encode_envelope(
        COMMITMENT_TAG,
        descriptor.group_key_id,
        digest,
        identifier,
        &local_commitment_bytes,
    );
    channel.send(
        PeerMessageKind::FrostSigningCommitment,
        &local_commitment_payload,
    )?;

    let remote_commitment_message = channel.receive(PeerMessageKind::FrostSigningCommitment)?;
    let remote_commitment_bytes = decode_envelope(
        &remote_commitment_message.payload,
        COMMITMENT_TAG,
        descriptor.group_key_id,
        digest,
        peer_identifier,
    )?;
    let remote_commitment =
        frost::round1::SigningCommitments::deserialize(remote_commitment_bytes)?;

    let mut commitment_map = BTreeMap::new();
    commitment_map.insert(identifier, *signing_session.commitments());
    commitment_map.insert(peer_identifier, remote_commitment);
    if commitment_map.len() != SIGNING_THRESHOLD as usize {
        return Err(invalid_data("FROST commitment roster is incomplete").into());
    }
    let commitment_hash = commitment_set_hash(digest, &commitment_map)?;
    let signing_package = frost::SigningPackage::new(commitment_map, digest.as_slice());

    // complete_persistent_authorized_signing rechecks the local MASCOT receipt,
    // validates the message and original commitment, and burns the nonce before
    // it returns the signature share.
    let local_signature_share = complete_persistent_authorized_signing(
        &authorization,
        &gate,
        signing_session,
        &signing_package,
        key_package,
        &mut nonce_store,
    )
    .map_err(|error| invalid_data(format!("P{party_id} FROST round two failed: {error:?}")))?;
    let local_share_bytes = local_signature_share.serialize();
    let local_share_payload = encode_envelope(
        SIGNATURE_SHARE_TAG,
        descriptor.group_key_id,
        digest,
        identifier,
        &[commitment_hash.as_slice(), local_share_bytes.as_slice()].concat(),
    );
    channel.send(PeerMessageKind::FrostSignatureShare, &local_share_payload)?;

    let remote_share_message = channel.receive(PeerMessageKind::FrostSignatureShare)?;
    let remote_share_body = decode_envelope(
        &remote_share_message.payload,
        SIGNATURE_SHARE_TAG,
        descriptor.group_key_id,
        digest,
        peer_identifier,
    )?;
    if remote_share_body.len() <= 32
        || B256::from_slice(&remote_share_body[..32]) != commitment_hash
    {
        return Err(
            invalid_data("remote signature share is not bound to the agreed commitments").into(),
        );
    }
    let remote_share = frost::round2::SignatureShare::deserialize(&remote_share_body[32..])?;

    let mut signature_shares = BTreeMap::new();
    signature_shares.insert(identifier, local_signature_share);
    signature_shares.insert(peer_identifier, remote_share);
    let signature = frost::aggregate(
        &signing_package,
        &signature_shares,
        &artifacts.public_key_package,
    )?;
    artifacts
        .public_key_package
        .verifying_key()
        .verify(digest.as_slice(), &signature)?;

    let mut altered_digest = digest.0;
    altered_digest[0] ^= 1;
    if artifacts
        .public_key_package
        .verifying_key()
        .verify(&altered_digest, &signature)
        .is_ok()
    {
        return Err(
            invalid_data("signature verified against a modified authorization digest").into(),
        );
    }

    let signature_bytes = signature.serialize()?;
    if signature_bytes.len() != 65 {
        return Err(invalid_data("unexpected secp256k1 FROST signature length").into());
    }
    let signature_hash = keccak256(&signature_bytes);
    if party_id == 0 {
        if let Some(path) = env::var_os("PBTA_M9_BESU_FIXTURE_PATH") {
            write_besu_signature_fixture(
                Path::new(&path),
                descriptor,
                &authorization,
                &signature_bytes,
                requested_amount,
            )?;
        }
    }
    channel.close()?;

    println!("PBTA_M9_DISTRIBUTED_FROST_SIGNING_V1: PASS party={party_id}");
    println!("group_key_id={:#x}", descriptor.group_key_id);
    println!("signing_participants=P0,P1");
    println!("threshold=2-of-3");
    println!("signature_hash={signature_hash:#x}");
    println!("modified_message_rejected=1");
    println!("signature_verified_against_DKG_group_key=1");
    Ok(())
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 9 {
        return Err(invalid_input(
            "Usage: distributed_frost_signer PARTY_ID DKG_RUN_ROOT SIGN_STATE_ROOT KEY_DIR PKI_ROOT MP_SPDZ_HOME LOCAL_BIND PEER_ADDRESS",
        )
        .into());
    }

    let party_id: u16 = args[1].parse()?;
    let dkg_run_root = PathBuf::from(&args[2]);
    let state_root = PathBuf::from(&args[3]);
    let key_dir = PathBuf::from(&args[4]);
    let pki_root = PathBuf::from(&args[5]);
    let mp_spdz_home = PathBuf::from(&args[6]);

    ensure_private_directory(&state_root)?;
    run_party(PartyRunParams {
        party_id,
        dkg_run_root: &dkg_run_root,
        state_root: &state_root,
        key_dir: &key_dir,
        pki_root: &pki_root,
        mp_spdz_home: &mp_spdz_home,
        local_bind_arg: &args[7],
        peer_address_arg: &args[8],
    })
}

fn main() {
    if let Err(error) = run() {
        eprintln!("PBTA_M9_DISTRIBUTED_FROST_SIGNING_V1: FAIL: {error}");
        std::process::exit(1);
    }
}
