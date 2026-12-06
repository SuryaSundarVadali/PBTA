#![forbid(unsafe_code)]

//! One-process-per-participant PBTA DKG runner.
//!
//! Each invocation owns exactly one FROST DKG participant state and one
//! participant-local key-encryption key. The full mesh uses mTLS channels;
//! round-two FROST packages are additionally sealed with keys exported from
//! the same authenticated TLS sessions. This is a development harness for
//! independently launched processes. For production, each process must run
//! on its organization's host with separately provisioned PKI and storage.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::thread;
use std::time::{Duration, Instant};

use alloy_primitives::{keccak256, Address, B256, U256};
use frost_secp256k1 as frost;
use pbta_signer::dkg::GroupKeyDescriptor;
use pbta_signer::peer_transport::{
    certificate_fingerprint, PeerMessageKind, PeerTlsConfig, TlsPeerChannel, TranscriptAgreement,
};
use pbta_signer::{
    encode_group_key_descriptor, DkgCeremonyStore, DkgContext, DkgOutput, DkgRound1Broadcast,
    DkgRound1State, DkgRound2Envelope, MonotonicAnchor, Tpm2NvExtendAnchor,
};
use rand::rngs::OsRng;
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

const PARTY_COUNT: u16 = 3;
const DKG_DESCRIPTOR_TAG: &[u8] = b"PBTA-M9-DKG-DESCRIPTOR-V1\0";
const CONNECT_RETRY_WINDOW: Duration = Duration::from_secs(90);
const ACCEPT_RETRY_WINDOW: Duration = Duration::from_secs(120);

struct PairwiseKeys(BTreeMap<frost::Identifier, [u8; 32]>);

impl Drop for PairwiseKeys {
    fn drop(&mut self) {
        for key in self.0.values_mut() {
            key.zeroize();
        }
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("M9_DISTRIBUTED_DKG_V1: FAIL: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 14 {
        return Err(
            "Usage: distributed_dkg_peer PARTY_ID CHAIN_ID EXECUTOR CEREMONY_ID PREVIOUS_GROUP_KEY_ID EPOCH LOCAL_BIND P0_ADDR P1_ADDR P2_ADDR PKI_ROOT STATE_DIR DKG_KEY_FILE".into(),
        );
    }

    let party_id: u16 = args[1].parse()?;
    if party_id >= PARTY_COUNT {
        return Err("PARTY_ID must be 0, 1, or 2".into());
    }
    let chain_id = U256::from(args[2].parse::<u64>()?);
    let executor_contract = Address::from_str(&args[3])?;
    let ceremony_id = B256::from_str(&args[4])?;
    let previous_group_key_id = B256::from_str(&args[5])?;
    let epoch: u64 = args[6].parse()?;
    let local_bind = SocketAddr::from_str(&args[7])?;
    let peer_addresses = [
        SocketAddr::from_str(&args[8])?,
        SocketAddr::from_str(&args[9])?,
        SocketAddr::from_str(&args[10])?,
    ];
    let pki_root = PathBuf::from(&args[11]);
    let state_dir = PathBuf::from(&args[12]);
    let dkg_key_file = PathBuf::from(&args[13]);

    let participant_ids: Vec<frost::Identifier> = (1u16..=PARTY_COUNT)
        .map(frost::Identifier::try_from)
        .collect::<Result<_, _>>()?;
    let local_identifier = participant_ids[usize::from(party_id)];

    let context = DkgContext {
        chain_id,
        executor_contract,
        ceremony_id,
        previous_group_key_id,
        epoch,
        min_signers: 2,
        max_signers: PARTY_COUNT,
        participant_ids: participant_ids.clone(),
    };
    context.validate()?;
    let context_hash = context.context_hash()?;

    ensure_private_directory(&state_dir)?;
    let encryption_key = load_local_dkg_key(&dkg_key_file)?;

    let tls_config = build_tls_config(party_id, local_identifier, &pki_root)?;
    tls_config.validate()?;

    println!("party={party_id} frost_identifier={local_identifier:?}");
    println!("ceremony_id={ceremony_id:#x}");
    println!("dkg_context_hash={context_hash:#x}");
    println!("Establishing authenticated full-mesh peer channels...");

    let mut channels = connect_full_mesh(
        party_id,
        local_bind,
        &peer_addresses,
        &participant_ids,
        &tls_config,
        context_hash,
    )?;
    if channels.len() != usize::from(PARTY_COUNT - 1) {
        return Err("peer mesh does not contain the complete DKG roster".into());
    }
    println!("party={party_id} authenticated_peers={}", channels.len());

    // Reserve the anchored ceremony only after the complete authenticated
    // peer mesh is established, but before any DKG protocol messages are sent.
    let ceremony_ledger_path = state_dir.join("dkg-ceremonies.sqlite3");
    let mut ceremony_store = open_ceremony_store(&ceremony_ledger_path)?;
    ceremony_store.reserve(ceremony_id, context_hash)?;

    println!("party={party_id} ceremony_reserved=1");

    // DKG round one: local secret state never leaves this process. Only the
    // public broadcast package is sent to the other participants.
    let mut rng = OsRng;
    let (round1_state, own_broadcast) =
        DkgRound1State::start(context.clone(), local_identifier, &mut rng)?;
    let own_broadcast_bytes = own_broadcast.encode()?;
    let mut broadcasts = BTreeMap::new();
    broadcasts.insert(local_identifier, own_broadcast);

    for channel in channels.values_mut() {
        channel.send(PeerMessageKind::DkgRound1, &own_broadcast_bytes)?;
    }
    for (peer, channel) in channels.iter_mut() {
        let message = channel.receive(PeerMessageKind::DkgRound1)?;
        let broadcast = DkgRound1Broadcast::decode(&message.payload)?;
        if broadcast.sender != *peer || broadcast.context_hash != context_hash {
            return Err(format!("round-one sender/context mismatch for peer {peer:?}").into());
        }
        if broadcasts.insert(*peer, broadcast).is_some() {
            return Err("duplicate round-one package".into());
        }
    }
    if broadcasts.len() != participant_ids.len() {
        return Err("incomplete round-one roster".into());
    }

    // Export a distinct pairwise key from each authenticated TLS session.
    // The key is copied only because the existing DKG API accepts [u8; 32];
    // this local copy is explicitly zeroized after round two completes.
    let mut pairwise_keys = PairwiseKeys(BTreeMap::new());
    for (peer, channel) in &channels {
        let exported = channel.export_dkg_pairwise_key()?;
        pairwise_keys.0.insert(*peer, *exported);
    }

    // FROST DKG part two creates recipient-specific AEAD envelopes. The DKG
    // wrapper binds each envelope to the canonical round-one transcript.
    let (round2_state, outgoing_envelopes) =
        round1_state.complete_round1(&broadcasts, &pairwise_keys.0)?;
    let transcript_hash = outgoing_envelopes
        .values()
        .next()
        .map(|envelope| envelope.transcript_hash)
        .ok_or("DKG produced no round-two envelopes")?;
    if outgoing_envelopes.values().any(|envelope| {
        envelope.context_hash != context_hash || envelope.transcript_hash != transcript_hash
    }) {
        return Err("locally generated round-two envelopes disagree on transcript".into());
    }

    // Every participant votes on the exact transcript hash. Local identity
    // is recorded separately; remote voters are taken only from pinned TLS.
    let mut transcript_agreement =
        TranscriptAgreement::new(context_hash, participant_ids.iter().copied())?;
    transcript_agreement.record_local_vote(local_identifier, context_hash, transcript_hash)?;
    let transcript_vote = transcript_hash.as_slice();
    for channel in channels.values_mut() {
        channel.send(PeerMessageKind::DkgTranscriptVote, transcript_vote)?;
    }
    for channel in channels.values_mut() {
        let message = channel.receive(PeerMessageKind::DkgTranscriptVote)?;
        if message.payload.len() != 32 {
            return Err("malformed DKG transcript vote".into());
        }
        let voted_hash = B256::from_slice(&message.payload);
        transcript_agreement.record_authenticated_vote(
            channel.peer_identifier(),
            message.context_hash,
            voted_hash,
        )?;
    }
    if transcript_agreement.finalize()? != transcript_hash {
        return Err("round-one transcript agreement mismatch".into());
    }
    println!("party={party_id} round1_transcript_unanimous=1");

    // Exchange encrypted FROST round-two packages only with their intended
    // recipients. The TLS frame and inner XChaCha envelope both bind context.
    for (recipient, envelope) in &outgoing_envelopes {
        let channel = channels
            .get_mut(recipient)
            .ok_or("missing recipient TLS channel")?;
        channel.send(PeerMessageKind::DkgRound2, &envelope.encode()?)?;
    }

    let mut incoming_envelopes = BTreeMap::new();
    for (peer, channel) in channels.iter_mut() {
        let message = channel.receive(PeerMessageKind::DkgRound2)?;
        let envelope = DkgRound2Envelope::decode(&message.payload)?;
        if envelope.sender != *peer
            || envelope.recipient != local_identifier
            || envelope.context_hash != context_hash
            || envelope.transcript_hash != transcript_hash
        {
            return Err(format!("round-two envelope binding mismatch from {peer:?}").into());
        }
        if incoming_envelopes.insert(*peer, envelope).is_some() {
            return Err("duplicate round-two envelope".into());
        }
    }

    let output: DkgOutput = round2_state.complete_round2(&incoming_envelopes, &pairwise_keys.0)?;
    drop(pairwise_keys);
    output.validate()?;

    // All participants vote on a deterministic digest of the resulting
    // public group descriptor before any key package is persisted as active.
    let descriptor_hash = descriptor_hash(&output.descriptor);
    let mut output_agreement =
        TranscriptAgreement::new(context_hash, participant_ids.iter().copied())?;
    output_agreement.record_local_vote(local_identifier, context_hash, descriptor_hash)?;
    for channel in channels.values_mut() {
        channel.send(PeerMessageKind::DkgOutputVote, descriptor_hash.as_slice())?;
    }
    for channel in channels.values_mut() {
        let message = channel.receive(PeerMessageKind::DkgOutputVote)?;
        if message.payload.len() != 32 {
            return Err("malformed DKG output vote".into());
        }
        output_agreement.record_authenticated_vote(
            channel.peer_identifier(),
            message.context_hash,
            B256::from_slice(&message.payload),
        )?;
    }
    if output_agreement.finalize()? != descriptor_hash {
        return Err("DKG output descriptor agreement mismatch".into());
    }

    // Encrypt the local long-lived FROST key package under this participant's
    // independent at-rest key. Use create_new to prevent accidental overwrite.
    let encrypted_key_package = output.encrypt_key_package(&encryption_key)?;
    let encoded_key_package = encrypted_key_package.encode()?;
    let public_key_package = output.public_key_package.serialize()?;
    let key_package_dir = state_dir.join("key-packages");
    ensure_private_directory(&key_package_dir)?;
    let package_stem = hex(descriptor_hash.as_slice());
    let key_package_path = key_package_dir.join(format!("{package_stem}.keypkg"));
    write_new_private_file(&key_package_path, &encoded_key_package)?;
    let public_package_path = key_package_dir.join(format!("{package_stem}.pubpkg"));
    write_new_private_file(&public_package_path, &public_key_package)?;
    let descriptor_path = key_package_dir.join(format!("{package_stem}.descriptor"));
    write_new_private_file(
        &descriptor_path,
        descriptor_summary(&output.descriptor).as_bytes(),
    )?;
    let descriptor_binary_path = key_package_dir.join(format!("{package_stem}.descriptor.bin"));
    write_new_private_file(
        &descriptor_binary_path,
        &encode_group_key_descriptor(&output.descriptor)?,
    )?;
    ceremony_store.complete(ceremony_id, context_hash)?;

    for channel in channels.values_mut() {
        channel.close()?;
    }

    println!("party={party_id} dkg_rounds=3");
    println!(
        "party={party_id} group_key_id={:#x}",
        output.descriptor.group_key_id
    );
    println!(
        "party={party_id} transcript_hash={:#x}",
        output.descriptor.transcript_hash
    );
    println!("party={party_id} descriptor_vote={descriptor_hash:#x}");
    println!(
        "party={party_id} encrypted_key_package={}",
        key_package_path.display()
    );
    println!(
        "party={party_id} public_key_package={}",
        public_package_path.display()
    );
    println!(
        "party={party_id} group_descriptor={}",
        descriptor_binary_path.display()
    );
    println!("party={party_id} ceremony_state=COMPLETE");
    println!("M9_DISTRIBUTED_DKG_V1: PASS");
    Ok(())
}

fn connect_full_mesh(
    party_id: u16,
    local_bind: SocketAddr,
    peer_addresses: &[SocketAddr; 3],
    participant_ids: &[frost::Identifier],
    config: &PeerTlsConfig,
    context_hash: B256,
) -> Result<BTreeMap<frost::Identifier, TlsPeerChannel>, Box<dyn Error>> {
    let accept_handle = if party_id > 0 {
        let listener = TcpListener::bind(local_bind)?;
        listener.set_nonblocking(true)?;

        println!("party={party_id} listener_ready={local_bind}");
        std::io::stdout().flush()?;
        let accept_config = config.clone();
        let expected_inbound = usize::from(party_id);
        Some(thread::spawn(move || {
            let deadline = Instant::now() + ACCEPT_RETRY_WINDOW;
            let mut accepted = BTreeMap::new();
            while accepted.len() < expected_inbound {
                if Instant::now() >= deadline {
                    return Err("timed out accepting lower-identifier DKG peers".to_string());
                }
                match TlsPeerChannel::accept_any(&accept_config, &listener, context_hash) {
                    Ok(channel) => {
                        let peer = channel.peer_identifier();
                        if peer >= accept_config.local_identifier
                            || accepted.insert(peer, channel).is_some()
                        {
                            return Err(
                                "duplicate or incorrectly directed inbound peer".to_string()
                            );
                        }
                    }
                    Err(pbta_signer::peer_transport::PeerTransportError::Io(error))
                        if error.kind() == std::io::ErrorKind::WouldBlock =>
                    {
                        thread::sleep(Duration::from_millis(50));
                    }
                    Err(error) => return Err(error.to_string()),
                }
            }
            Ok(accepted)
        }))
    } else {
        None
    };

    let mut channels = BTreeMap::new();
    for peer_party in (party_id + 1)..PARTY_COUNT {
        let peer_identifier = participant_ids[usize::from(peer_party)];
        let address = peer_addresses[usize::from(peer_party)];
        let server_name = format!("pbta-mpc-p{peer_party}.local");
        let deadline = Instant::now() + CONNECT_RETRY_WINDOW;
        let channel = loop {
            match TlsPeerChannel::connect(
                config,
                peer_identifier,
                address,
                &server_name,
                context_hash,
            ) {
                Ok(channel) => break channel,
                Err(pbta_signer::peer_transport::PeerTransportError::Io(error))
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionRefused
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::AddrNotAvailable
                    ) && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(250));
                }
                Err(error) => return Err(error.into()),
            }
        };
        channels.insert(peer_identifier, channel);
    }

    if let Some(handle) = accept_handle {
        let accepted = handle
            .join()
            .map_err(|_| "peer accept thread panicked")?
            .map_err(std::io::Error::other)?;
        channels.extend(accepted);
    }
    Ok(channels)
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
    Ok(PeerTlsConfig {
        local_identifier,
        ca_certificate: bundle.join("ca.pem"),
        certificate_chain: bundle.join(format!("P{party_id}.pem")),
        private_key: bundle.join(format!("P{party_id}.key")),
        peers,
        connect_timeout: Duration::from_secs(5),
        io_timeout: Duration::from_secs(30),
    })
}

fn descriptor_hash(descriptor: &GroupKeyDescriptor) -> B256 {
    let mut preimage = Vec::with_capacity(512);
    preimage.extend_from_slice(DKG_DESCRIPTOR_TAG);
    preimage.extend_from_slice(&descriptor.chain_id.to_be_bytes::<32>());
    preimage.extend_from_slice(&abi_word_address(descriptor.executor_contract));
    preimage.extend_from_slice(descriptor.ceremony_id.as_slice());
    preimage.extend_from_slice(descriptor.previous_group_key_id.as_slice());
    preimage.extend_from_slice(&abi_word_u64(descriptor.epoch));
    preimage.extend_from_slice(&abi_word_u16(descriptor.min_signers));
    preimage.extend_from_slice(&abi_word_u16(descriptor.max_signers));
    preimage.extend_from_slice(descriptor.roster_hash.as_slice());
    preimage.extend_from_slice(descriptor.transcript_hash.as_slice());
    preimage.extend_from_slice(descriptor.group_key_id.as_slice());
    preimage.extend_from_slice(descriptor.group_public_key_x.as_slice());
    preimage.extend_from_slice(descriptor.group_public_key_y.as_slice());
    preimage.extend_from_slice(&abi_word_u16(descriptor.participant_ids.len() as u16));
    for participant in &descriptor.participant_ids {
        preimage.extend_from_slice(participant.as_slice());
    }
    preimage.extend_from_slice(&abi_word_u16(
        descriptor.group_public_key_compressed.len() as u16
    ));
    preimage.extend_from_slice(&descriptor.group_public_key_compressed);
    keccak256(preimage)
}

fn descriptor_summary(descriptor: &GroupKeyDescriptor) -> String {
    format!(
        "protocol=PBTA-M9-DKG-DESCRIPTOR-V1\nchain_id={}\nexecutor={}\nceremony_id={:#x}\nprevious_group_key_id={:#x}\nepoch={}\nthreshold={}\nparticipants={}\nroster_hash={:#x}\ntranscript_hash={:#x}\ngroup_key_id={:#x}\npublic_key_x={:#x}\npublic_key_y={:#x}\n",
        descriptor.chain_id,
        descriptor.executor_contract,
        descriptor.ceremony_id,
        descriptor.previous_group_key_id,
        descriptor.epoch,
        descriptor.min_signers,
        descriptor.max_signers,
        descriptor.roster_hash,
        descriptor.transcript_hash,
        descriptor.group_key_id,
        descriptor.group_public_key_x,
        descriptor.group_public_key_y,
    )
}

fn open_ceremony_store(path: &Path) -> Result<DkgCeremonyStore, Box<dyn Error>> {
    match std::env::var("PBTA_DKG_ANCHOR_NV_INDEX") {
        Ok(index) => {
            let counter: Arc<dyn MonotonicAnchor> = Arc::new(Tpm2NvExtendAnchor::new(index)?);
            Ok(DkgCeremonyStore::open_anchored(path, counter)?)
        }
        Err(_) if std::env::var("PBTA_M9_REQUIRE_ANCHORS").ok().as_deref() == Some("1") => {
            Err("PBTA_M9_REQUIRE_ANCHORS=1 but PBTA_DKG_ANCHOR_NV_INDEX is not set".into())
        }
        Err(_) => {
            eprintln!(
                "WARNING: DKG ceremony ledger is not hardware-anchored; development mode only"
            );
            Ok(DkgCeremonyStore::open(path)?)
        }
    }
}

fn load_local_dkg_key(path: &Path) -> Result<Zeroizing<[u8; 32]>, Box<dyn Error>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err("DKG key must be a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err("DKG key permissions must be 0600 or stricter".into());
        }
    }
    let bytes = Zeroizing::new(fs::read(path)?);
    let key: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| "DKG key must be exactly 32 bytes")?;
    Ok(Zeroizing::new(key))
}

fn ensure_private_directory(path: &Path) -> Result<(), Box<dyn Error>> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_new_private_file(path: &Path, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    if let Some(parent) = path.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn abi_word_address(value: Address) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(value.as_slice());
    word
}

fn abi_word_u64(value: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&value.to_be_bytes());
    word
}

fn abi_word_u16(value: u16) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[30..].copy_from_slice(&value.to_be_bytes());
    word
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        use std::fmt::Write;
        write!(&mut output, "{byte:02x}").expect("String writes cannot fail");
    }
    output
}
