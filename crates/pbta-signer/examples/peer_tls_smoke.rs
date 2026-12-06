use std::collections::BTreeMap;
use std::error::Error;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use alloy_primitives::{keccak256, B256};
use frost_secp256k1 as frost;

use pbta_signer::peer_transport::{
    certificate_fingerprint, PeerMessageKind, PeerTlsConfig, TlsPeerChannel,
};

const PARTY_COUNT: u16 = 3;
const REQUEST_PAYLOAD: &[u8] = b"PBTA-M9-MTLS-REQUEST-V1";
const RESPONSE_PAYLOAD: &[u8] = b"PBTA-M9-MTLS-RESPONSE-V1";

fn main() {
    if let Err(error) = run() {
        eprintln!("PBTA_M9_MTLS_SMOKE_V1: FAIL: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();

    if args.len() != 6 {
        return Err(
            "Usage: peer_tls_smoke LOCAL_PARTY PEER_PARTY ADDRESS PKI_ROOT CONTEXT_HASH".into(),
        );
    }

    let local_party: u16 = args[1].parse()?;
    let peer_party: u16 = args[2].parse()?;
    let address = SocketAddr::from_str(&args[3])?;
    let pki_root = PathBuf::from(&args[4]);
    let context_hash = B256::from_str(&args[5])?;

    if local_party >= PARTY_COUNT
        || peer_party >= PARTY_COUNT
        || local_party == peer_party
        || context_hash == B256::ZERO
    {
        return Err("Invalid party IDs or DKG context hash".into());
    }

    // M9 development mapping:
    // MP-SPDZ party 0 -> FROST Identifier 1
    // MP-SPDZ party 1 -> FROST Identifier 2
    // MP-SPDZ party 2 -> FROST Identifier 3
    let local_identifier = frost::Identifier::try_from(local_party + 1)?;
    let peer_identifier = frost::Identifier::try_from(peer_party + 1)?;

    let local_bundle = pki_root
        .join(format!("party-{local_party}"))
        .join("Player-Data");

    let ca_certificate = local_bundle.join("ca.pem");
    let local_certificate = local_bundle.join(format!("P{local_party}.pem"));
    let local_private_key = local_bundle.join(format!("P{local_party}.key"));
    let peer_certificate = local_bundle.join(format!("P{peer_party}.pem"));

    let expected_peer_fingerprint = certificate_fingerprint(&peer_certificate)?;

    let mut peers = BTreeMap::new();
    peers.insert(peer_identifier, expected_peer_fingerprint);

    let config = PeerTlsConfig {
        local_identifier,
        ca_certificate,
        certificate_chain: local_certificate,
        private_key: local_private_key,
        peers,
        connect_timeout: Duration::from_secs(10),
        io_timeout: Duration::from_secs(15),
    };

    config.validate()?;

    println!("Starting TLS peer: local=P{local_party}, expected_peer=P{peer_party}");

    // The lower participant is the sole dialer.
    let mut channel = if local_party < peer_party {
        let server_name = format!("pbta-mpc-p{peer_party}.local");

        println!("TLS role: client");
        println!("Connecting to {address}");

        TlsPeerChannel::connect(
            &config,
            peer_identifier,
            address,
            &server_name,
            context_hash,
        )?
    } else {
        println!("TLS role: server");
        println!("Listening on {address}");

        let listener = TcpListener::bind(address)?;

        TlsPeerChannel::accept(&config, &listener, peer_identifier, context_hash)?
    };

    // Derive the DKG pairwise key from this authenticated TLS session.
    // Only the hash is printed; the key itself is never logged.
    let exporter_key = channel.export_dkg_pairwise_key()?;
    let exporter_key_hash = keccak256(&exporter_key[..]);

    println!("Authenticated peer: P{peer_party}");
    println!("Peer certificate pin: {expected_peer_fingerprint:#x}");
    println!("TLS exporter key hash: {exporter_key_hash:#x}");

    if local_party < peer_party {
        // Lower participant sends the first frame.
        channel.send(PeerMessageKind::DkgRound1, REQUEST_PAYLOAD)?;

        let response = channel.receive(PeerMessageKind::DkgTranscriptVote)?;

        if response.payload.as_slice() != RESPONSE_PAYLOAD {
            return Err("Peer returned an unexpected response payload".into());
        }
    } else {
        // Higher participant receives and validates the first frame.
        let request = channel.receive(PeerMessageKind::DkgRound1)?;

        if request.payload.as_slice() != REQUEST_PAYLOAD {
            return Err("Peer sent an unexpected request payload".into());
        }

        channel.send(PeerMessageKind::DkgTranscriptVote, RESPONSE_PAYLOAD)?;
    }

    println!("Bidirectional peer message exchange: PASS");
    println!("TLS mutual authentication: PASS");
    println!("TLS exporter key derivation: PASS");
    println!("exporter_key_hash={exporter_key_hash:#x}");
    println!("PBTA_M9_MTLS_SMOKE_V1: PASS");

    Ok(())
}
