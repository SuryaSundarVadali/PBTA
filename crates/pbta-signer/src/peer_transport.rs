#![forbid(unsafe_code)]

//! Mutually-authenticated TLS channels for PBTA signer-to-signer traffic.
//!
//! Each pair of participants establishes exactly one TLS connection: the
//! participant with the lower FROST identifier dials the participant with the
//! higher identifier. Both sides derive the same DKG round-two AEAD key from
//! that TLS session's exporter. The TLS peer certificate is checked against a
//! locally pinned certificate fingerprint after chain validation.
//!
//! This module deliberately does not implement a DKG coordinator or reliable
//! broadcast algorithm. Callers must exchange every round-one package with the
//! full roster, exchange transcript votes with every roster member, and abort
//! unless all participants approve the same transcript hash.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{keccak256, B256};
use frost_secp256k1 as frost;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use zeroize::Zeroizing;

const FRAME_MAGIC: &[u8; 8] = b"PBTA-M9\0";
const FRAME_VERSION: u16 = 1;
const FRAME_HEADER_BYTES: usize = 8 + 2 + 1 + 32 + 32 + 32 + 8 + 4;
const MAX_PEER_PAYLOAD_BYTES: usize = 64 * 1024 + 512;
const DKG_EXPORTER_LABEL: &[u8] = b"EXPORTER-PBTA-DKG-R2-v1";
const DKG_EXPORTER_CONTEXT_TAG: &[u8] = b"PBTA-DKG-TLS-EXPORTER-v1\0";
const PEER_ALPN: &[u8] = b"pbta-peer/1";

/// Local TLS identity and the complete allow-listed peer certificate set.
/// Every signer must maintain its own copy with its own private key; never
/// copy one participant's private key to another host.
#[derive(Clone, Debug)]
pub struct PeerTlsConfig {
    pub local_identifier: frost::Identifier,
    pub ca_certificate: PathBuf,
    pub certificate_chain: PathBuf,
    pub private_key: PathBuf,
    pub peers: BTreeMap<frost::Identifier, B256>,
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
}

impl PeerTlsConfig {
    pub fn validate(&self) -> Result<(), PeerTransportError> {
        if self.peers.is_empty()
            || self.peers.contains_key(&self.local_identifier)
            || self
                .peers
                .values()
                .any(|fingerprint| *fingerprint == B256::ZERO)
            || self.connect_timeout.is_zero()
            || self.io_timeout.is_zero()
        {
            return Err(PeerTransportError::InvalidConfiguration);
        }

        let key_metadata = std::fs::symlink_metadata(&self.private_key)
            .map_err(|_| PeerTransportError::InvalidPrivateKey)?;
        if !key_metadata.file_type().is_file() {
            return Err(PeerTransportError::InvalidPrivateKey);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if key_metadata.permissions().mode() & 0o077 != 0 {
                return Err(PeerTransportError::InvalidPrivateKey);
            }
        }

        let mut fingerprints = BTreeSet::new();
        if self
            .peers
            .values()
            .any(|fingerprint| !fingerprints.insert(*fingerprint))
        {
            return Err(PeerTransportError::DuplicatePeerFingerprint);
        }
        Ok(())
    }

    fn expected_fingerprint(&self, peer: frost::Identifier) -> Result<B256, PeerTransportError> {
        self.peers
            .get(&peer)
            .copied()
            .ok_or(PeerTransportError::UnknownPeer)
    }
}

/// Computes the pin value for a PEM leaf certificate using Keccak-256 over
/// its DER bytes. This matches the fingerprint computation during handshake.
pub fn certificate_fingerprint(path: impl AsRef<Path>) -> Result<B256, PeerTransportError> {
    let certificates = load_certificates(path.as_ref())?;
    let leaf = certificates
        .first()
        .ok_or(PeerTransportError::InvalidCertificate)?;
    Ok(keccak256(leaf.as_ref()))
}

#[derive(Debug)]
pub enum PeerTransportError {
    Io(io::Error),
    Tls(rustls::Error),
    Frost(frost::Error),
    InvalidConfiguration,
    InvalidCertificate,
    InvalidPrivateKey,
    DuplicatePeerFingerprint,
    UnknownPeer,
    UnknownPeerCertificate,
    PeerCertificateMismatch,
    MissingPeerCertificate,
    InvalidFrame,
    FrameTooLarge,
    ContextMismatch,
    SenderRecipientMismatch,
    SequenceMismatch,
    UnexpectedMessageKind,
    SequenceExhausted,
    InvalidRoster,
    UnknownTranscriptVoter,
    DuplicateTranscriptVote,
    TranscriptEquivocation,
    MissingTranscriptVotes,
}

impl std::fmt::Display for PeerTransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for PeerTransportError {}

impl From<io::Error> for PeerTransportError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<rustls::Error> for PeerTransportError {
    fn from(value: rustls::Error) -> Self {
        Self::Tls(value)
    }
}

impl From<frost::Error> for PeerTransportError {
    fn from(value: frost::Error) -> Self {
        Self::Frost(value)
    }
}

fn load_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, PeerTransportError> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let certificates = rustls_pemfile::certs(&mut reader).collect::<Result<Vec<_>, _>>()?;
    if certificates.is_empty() {
        return Err(PeerTransportError::InvalidCertificate);
    }
    Ok(certificates)
}

fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, PeerTransportError> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    rustls_pemfile::private_key(&mut reader)?.ok_or(PeerTransportError::InvalidPrivateKey)
}

fn load_root_store(path: &Path) -> Result<RootCertStore, PeerTransportError> {
    let certificates = load_certificates(path)?;
    let mut roots = RootCertStore::empty();
    for certificate in certificates {
        roots
            .add(certificate)
            .map_err(|_| PeerTransportError::InvalidCertificate)?;
    }
    Ok(roots)
}

fn build_client_config(config: &PeerTlsConfig) -> Result<Arc<ClientConfig>, PeerTransportError> {
    let roots = load_root_store(&config.ca_certificate)?;
    let certificates = load_certificates(&config.certificate_chain)?;
    let private_key = load_private_key(&config.private_key)?;
    let mut client = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(certificates, private_key)?;
    client.alpn_protocols = vec![PEER_ALPN.to_vec()];
    Ok(Arc::new(client))
}

fn build_server_config(config: &PeerTlsConfig) -> Result<Arc<ServerConfig>, PeerTransportError> {
    let roots = Arc::new(load_root_store(&config.ca_certificate)?);
    let verifier = rustls::server::WebPkiClientVerifier::builder(roots)
        .build()
        .map_err(|_| PeerTransportError::InvalidCertificate)?;
    let certificates = load_certificates(&config.certificate_chain)?;
    let private_key = load_private_key(&config.private_key)?;
    let mut server = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certificates, private_key)?;
    server.alpn_protocols = vec![PEER_ALPN.to_vec()];
    Ok(Arc::new(server))
}

enum PeerStream {
    Client(StreamOwned<ClientConnection, TcpStream>),
    Server(StreamOwned<ServerConnection, TcpStream>),
}

impl PeerStream {
    fn read_exact(&mut self, output: &mut [u8]) -> io::Result<()> {
        match self {
            Self::Client(stream) => stream.read_exact(output),
            Self::Server(stream) => stream.read_exact(output),
        }
    }

    fn write_all(&mut self, input: &[u8]) -> io::Result<()> {
        match self {
            Self::Client(stream) => stream.write_all(input),
            Self::Server(stream) => stream.write_all(input),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Client(stream) => stream.flush(),
            Self::Server(stream) => stream.flush(),
        }
    }

    fn alpn_protocol(&self) -> Option<&[u8]> {
        match self {
            Self::Client(stream) => stream.conn.alpn_protocol(),
            Self::Server(stream) => stream.conn.alpn_protocol(),
        }
    }

    fn close_notify(&mut self) -> io::Result<()> {
        match self {
            Self::Client(stream) => {
                stream.conn.send_close_notify();
                while stream.conn.wants_write() {
                    if stream.conn.write_tls(&mut stream.sock)? == 0 {
                        break;
                    }
                }
                stream.sock.flush()
            }
            Self::Server(stream) => {
                stream.conn.send_close_notify();
                while stream.conn.wants_write() {
                    if stream.conn.write_tls(&mut stream.sock)? == 0 {
                        break;
                    }
                }
                stream.sock.flush()
            }
        }
    }

    fn peer_fingerprint(&self) -> Result<B256, PeerTransportError> {
        let certificates = match self {
            Self::Client(stream) => stream.conn.peer_certificates(),
            Self::Server(stream) => stream.conn.peer_certificates(),
        }
        .ok_or(PeerTransportError::MissingPeerCertificate)?;
        let leaf = certificates
            .first()
            .ok_or(PeerTransportError::MissingPeerCertificate)?;
        Ok(keccak256(leaf.as_ref()))
    }

    fn export_key(&self, context: &[u8]) -> Result<[u8; 32], PeerTransportError> {
        let output = [0u8; 32];
        match self {
            Self::Client(stream) => {
                stream
                    .conn
                    .export_keying_material(output, DKG_EXPORTER_LABEL, Some(context))
            }
            Self::Server(stream) => {
                stream
                    .conn
                    .export_keying_material(output, DKG_EXPORTER_LABEL, Some(context))
            }
        }
        .map_err(PeerTransportError::Tls)
    }
}

/// An authenticated bidirectional channel for exactly one signer pair.
/// The TLS handshake, CA chain, hostname (on the dialing side), and pinned
/// leaf-certificate fingerprint must all validate before a channel is returned.
pub struct TlsPeerChannel {
    stream: PeerStream,
    local_identifier: frost::Identifier,
    peer_identifier: frost::Identifier,
    context_hash: B256,
    send_sequence: u64,
    receive_sequence: u64,
    closed: bool,
}

impl TlsPeerChannel {
    /// The lower FROST identifier is the sole dialer for a participant pair.
    pub fn connect(
        config: &PeerTlsConfig,
        peer_identifier: frost::Identifier,
        address: SocketAddr,
        server_name: &str,
        context_hash: B256,
    ) -> Result<Self, PeerTransportError> {
        config.validate()?;
        if config.local_identifier >= peer_identifier || context_hash == B256::ZERO {
            return Err(PeerTransportError::InvalidConfiguration);
        }
        let expected_fingerprint = config.expected_fingerprint(peer_identifier)?;
        let socket = TcpStream::connect_timeout(&address, config.connect_timeout)?;
        socket.set_nodelay(true)?;
        socket.set_read_timeout(Some(config.io_timeout))?;
        socket.set_write_timeout(Some(config.io_timeout))?;

        let server_name = ServerName::try_from(server_name.to_owned())
            .map_err(|_| PeerTransportError::InvalidConfiguration)?;
        let connection = ClientConnection::new(build_client_config(config)?, server_name)?;
        let mut stream = StreamOwned::new(connection, socket);
        while stream.conn.is_handshaking() {
            stream.conn.complete_io(&mut stream.sock)?;
        }
        let peer_stream = PeerStream::Client(stream);
        if peer_stream.peer_fingerprint()? != expected_fingerprint {
            return Err(PeerTransportError::PeerCertificateMismatch);
        }
        if peer_stream.alpn_protocol() != Some(PEER_ALPN) {
            return Err(PeerTransportError::InvalidConfiguration);
        }

        Ok(Self {
            stream: peer_stream,
            local_identifier: config.local_identifier,
            peer_identifier,
            context_hash,
            send_sequence: 0,
            receive_sequence: 0,
            closed: false,
        })
    }

    /// The higher FROST identifier accepts the one connection initiated by its
    /// lower-identifier peer. The caller must supply that peer's roster ID.
    pub fn accept(
        config: &PeerTlsConfig,
        listener: &TcpListener,
        expected_peer: frost::Identifier,
        context_hash: B256,
    ) -> Result<Self, PeerTransportError> {
        config.validate()?;
        if config.local_identifier <= expected_peer || context_hash == B256::ZERO {
            return Err(PeerTransportError::InvalidConfiguration);
        }
        let expected_fingerprint = config.expected_fingerprint(expected_peer)?;
        let (socket, _) = listener.accept()?;
        socket.set_nodelay(true)?;
        socket.set_read_timeout(Some(config.io_timeout))?;
        socket.set_write_timeout(Some(config.io_timeout))?;

        let connection = ServerConnection::new(build_server_config(config)?)?;
        let mut stream = StreamOwned::new(connection, socket);
        while stream.conn.is_handshaking() {
            stream.conn.complete_io(&mut stream.sock)?;
        }
        let peer_stream = PeerStream::Server(stream);
        if peer_stream.peer_fingerprint()? != expected_fingerprint {
            return Err(PeerTransportError::PeerCertificateMismatch);
        }
        if peer_stream.alpn_protocol() != Some(PEER_ALPN) {
            return Err(PeerTransportError::InvalidConfiguration);
        }

        Ok(Self {
            stream: peer_stream,
            local_identifier: config.local_identifier,
            peer_identifier: expected_peer,
            context_hash,
            send_sequence: 0,
            receive_sequence: 0,
            closed: false,
        })
    }

    /// Accepts the next lower-identifier participant from the locally pinned
    /// peer set. This is intended for a shared listener in a full-mesh DKG
    /// process; the authenticated certificate fingerprint, not a payload
    /// sender field, selects the peer identity.
    pub fn accept_any(
        config: &PeerTlsConfig,
        listener: &TcpListener,
        context_hash: B256,
    ) -> Result<Self, PeerTransportError> {
        config.validate()?;
        if context_hash == B256::ZERO {
            return Err(PeerTransportError::InvalidConfiguration);
        }
        let (socket, _) = listener.accept()?;
        socket.set_nodelay(true)?;
        socket.set_read_timeout(Some(config.io_timeout))?;
        socket.set_write_timeout(Some(config.io_timeout))?;

        let connection = ServerConnection::new(build_server_config(config)?)?;
        let mut stream = StreamOwned::new(connection, socket);
        while stream.conn.is_handshaking() {
            stream.conn.complete_io(&mut stream.sock)?;
        }
        let peer_stream = PeerStream::Server(stream);
        let actual_fingerprint = peer_stream.peer_fingerprint()?;
        let peer_identifier = config
            .peers
            .iter()
            .find_map(|(identifier, fingerprint)| {
                (*fingerprint == actual_fingerprint).then_some(*identifier)
            })
            .ok_or(PeerTransportError::UnknownPeerCertificate)?;

        // The lower FROST identifier is the only side allowed to dial.
        if config.local_identifier <= peer_identifier {
            return Err(PeerTransportError::InvalidConfiguration);
        }
        if peer_stream.alpn_protocol() != Some(PEER_ALPN) {
            return Err(PeerTransportError::InvalidConfiguration);
        }

        Ok(Self {
            stream: peer_stream,
            local_identifier: config.local_identifier,
            peer_identifier,
            context_hash,
            send_sequence: 0,
            receive_sequence: 0,
            closed: false,
        })
    }

    /// Sends TLS close_notify. Drop also attempts a best-effort close_notify;
    /// call this explicitly when graceful shutdown errors need to be observed.
    pub fn close(&mut self) -> Result<(), PeerTransportError> {
        if !self.closed {
            self.stream.close_notify()?;
            self.closed = true;
        }
        Ok(())
    }

    pub fn peer_identifier(&self) -> frost::Identifier {
        self.peer_identifier
    }

    pub fn context_hash(&self) -> B256 {
        self.context_hash
    }

    /// Derive the 32-byte key used by the existing DKG round-two XChaCha20-
    /// Poly1305 envelope. Both endpoints must use this same TLS connection and
    /// the same DKG context; reconnecting creates a different exporter key.
    pub fn export_dkg_pairwise_key(&self) -> Result<Zeroizing<[u8; 32]>, PeerTransportError> {
        let (first, second) = if self.local_identifier < self.peer_identifier {
            (self.local_identifier, self.peer_identifier)
        } else {
            (self.peer_identifier, self.local_identifier)
        };
        let mut context = Vec::with_capacity(DKG_EXPORTER_CONTEXT_TAG.len() + 96);
        context.extend_from_slice(DKG_EXPORTER_CONTEXT_TAG);
        context.extend_from_slice(self.context_hash.as_slice());
        context.extend_from_slice(&first.serialize());
        context.extend_from_slice(&second.serialize());
        Ok(Zeroizing::new(self.stream.export_key(&context)?))
    }

    pub fn send(
        &mut self,
        kind: PeerMessageKind,
        payload: &[u8],
    ) -> Result<(), PeerTransportError> {
        if payload.len() > MAX_PEER_PAYLOAD_BYTES {
            return Err(PeerTransportError::FrameTooLarge);
        }
        let sequence = self
            .send_sequence
            .checked_add(1)
            .ok_or(PeerTransportError::SequenceExhausted)?;
        let message = PeerMessage {
            kind,
            sender: self.local_identifier,
            recipient: self.peer_identifier,
            context_hash: self.context_hash,
            sequence,
            payload: payload.to_vec(),
        };
        let frame = message.encode()?;
        let frame_len =
            u32::try_from(frame.len()).map_err(|_| PeerTransportError::FrameTooLarge)?;
        self.stream.write_all(&frame_len.to_be_bytes())?;
        self.stream.write_all(&frame)?;
        self.stream.flush()?;
        self.send_sequence = sequence;
        Ok(())
    }

    pub fn receive(
        &mut self,
        expected_kind: PeerMessageKind,
    ) -> Result<PeerMessage, PeerTransportError> {
        let mut length_bytes = [0u8; 4];
        self.stream.read_exact(&mut length_bytes)?;
        let frame_len = u32::from_be_bytes(length_bytes) as usize;
        if !(FRAME_HEADER_BYTES..=FRAME_HEADER_BYTES + MAX_PEER_PAYLOAD_BYTES).contains(&frame_len)
        {
            return Err(PeerTransportError::FrameTooLarge);
        }
        let mut frame = vec![0u8; frame_len];
        self.stream.read_exact(&mut frame)?;
        let message = PeerMessage::decode(&frame)?;

        if message.context_hash != self.context_hash {
            return Err(PeerTransportError::ContextMismatch);
        }
        if message.sender != self.peer_identifier || message.recipient != self.local_identifier {
            return Err(PeerTransportError::SenderRecipientMismatch);
        }
        let expected_sequence = self
            .receive_sequence
            .checked_add(1)
            .ok_or(PeerTransportError::SequenceExhausted)?;
        if message.sequence != expected_sequence {
            return Err(PeerTransportError::SequenceMismatch);
        }
        if message.kind != expected_kind {
            return Err(PeerTransportError::UnexpectedMessageKind);
        }
        self.receive_sequence = message.sequence;
        Ok(message)
    }
}

impl Drop for TlsPeerChannel {
    fn drop(&mut self) {
        if !self.closed {
            let _ = self.stream.close_notify();
            self.closed = true;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PeerMessageKind {
    DkgRound1 = 1,
    DkgTranscriptVote = 2,
    DkgRound2 = 3,
    DkgOutputVote = 4,
    FrostSigningCommitment = 5,
    FrostSignatureShare = 6,
}

impl TryFrom<u8> for PeerMessageKind {
    type Error = PeerTransportError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::DkgRound1),
            2 => Ok(Self::DkgTranscriptVote),
            3 => Ok(Self::DkgRound2),
            4 => Ok(Self::DkgOutputVote),
            5 => Ok(Self::FrostSigningCommitment),
            6 => Ok(Self::FrostSignatureShare),
            _ => Err(PeerTransportError::InvalidFrame),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerMessage {
    pub kind: PeerMessageKind,
    pub sender: frost::Identifier,
    pub recipient: frost::Identifier,
    pub context_hash: B256,
    pub sequence: u64,
    pub payload: Vec<u8>,
}

impl PeerMessage {
    pub fn encode(&self) -> Result<Vec<u8>, PeerTransportError> {
        if self.sender == self.recipient
            || self.context_hash == B256::ZERO
            || self.sequence == 0
            || self.payload.len() > MAX_PEER_PAYLOAD_BYTES
        {
            return Err(PeerTransportError::InvalidFrame);
        }
        let payload_len =
            u32::try_from(self.payload.len()).map_err(|_| PeerTransportError::FrameTooLarge)?;
        let mut output = Vec::with_capacity(FRAME_HEADER_BYTES + self.payload.len());
        output.extend_from_slice(FRAME_MAGIC);
        output.extend_from_slice(&FRAME_VERSION.to_be_bytes());
        output.push(self.kind as u8);
        output.extend_from_slice(&self.sender.serialize());
        output.extend_from_slice(&self.recipient.serialize());
        output.extend_from_slice(self.context_hash.as_slice());
        output.extend_from_slice(&self.sequence.to_be_bytes());
        output.extend_from_slice(&payload_len.to_be_bytes());
        output.extend_from_slice(&self.payload);
        Ok(output)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PeerTransportError> {
        if bytes.len() < FRAME_HEADER_BYTES
            || bytes.len() > FRAME_HEADER_BYTES + MAX_PEER_PAYLOAD_BYTES
        {
            return Err(PeerTransportError::InvalidFrame);
        }
        if &bytes[..8] != FRAME_MAGIC || u16::from_be_bytes([bytes[8], bytes[9]]) != FRAME_VERSION {
            return Err(PeerTransportError::InvalidFrame);
        }
        let kind = PeerMessageKind::try_from(bytes[10])?;
        let sender = frost::Identifier::deserialize(&bytes[11..43])?;
        let recipient = frost::Identifier::deserialize(&bytes[43..75])?;
        let context_hash = B256::from_slice(&bytes[75..107]);
        let sequence = u64::from_be_bytes(
            bytes[107..115]
                .try_into()
                .map_err(|_| PeerTransportError::InvalidFrame)?,
        );
        let payload_len = u32::from_be_bytes(
            bytes[115..119]
                .try_into()
                .map_err(|_| PeerTransportError::InvalidFrame)?,
        ) as usize;
        if payload_len > MAX_PEER_PAYLOAD_BYTES
            || bytes.len() != FRAME_HEADER_BYTES + payload_len
            || sender == recipient
            || context_hash == B256::ZERO
            || sequence == 0
        {
            return Err(PeerTransportError::InvalidFrame);
        }
        Ok(Self {
            kind,
            sender,
            recipient,
            context_hash,
            sequence,
            payload: bytes[FRAME_HEADER_BYTES..].to_vec(),
        })
    }
}

/// All roster members must approve the exact same round-one transcript hash.
/// `record_authenticated_vote` may only be called after the sender identity is
/// taken from a successfully pinned `TlsPeerChannel`, not from message bytes.
pub struct TranscriptAgreement {
    context_hash: B256,
    roster: BTreeSet<frost::Identifier>,
    votes: BTreeMap<frost::Identifier, B256>,
}

impl TranscriptAgreement {
    pub fn new(
        context_hash: B256,
        participants: impl IntoIterator<Item = frost::Identifier>,
    ) -> Result<Self, PeerTransportError> {
        let roster: BTreeSet<_> = participants.into_iter().collect();
        if context_hash == B256::ZERO || roster.len() < 2 || roster.len() > 255 {
            return Err(PeerTransportError::InvalidRoster);
        }
        Ok(Self {
            context_hash,
            roster,
            votes: BTreeMap::new(),
        })
    }

    /// Records this process's own vote. The participant identity is supplied
    /// by local configuration, not by a network message.
    pub fn record_local_vote(
        &mut self,
        local_identifier: frost::Identifier,
        context_hash: B256,
        transcript_hash: B256,
    ) -> Result<(), PeerTransportError> {
        self.record_vote(local_identifier, context_hash, transcript_hash)
    }

    /// Records a remote vote. The caller must pass the identity returned by a
    /// successfully authenticated and pinned `TlsPeerChannel`.
    pub fn record_authenticated_vote(
        &mut self,
        authenticated_sender: frost::Identifier,
        context_hash: B256,
        transcript_hash: B256,
    ) -> Result<(), PeerTransportError> {
        self.record_vote(authenticated_sender, context_hash, transcript_hash)
    }

    fn record_vote(
        &mut self,
        sender: frost::Identifier,
        context_hash: B256,
        transcript_hash: B256,
    ) -> Result<(), PeerTransportError> {
        if context_hash != self.context_hash || transcript_hash == B256::ZERO {
            return Err(PeerTransportError::ContextMismatch);
        }
        if !self.roster.contains(&sender) {
            return Err(PeerTransportError::UnknownTranscriptVoter);
        }
        if self.votes.contains_key(&sender) {
            return Err(PeerTransportError::DuplicateTranscriptVote);
        }
        if self
            .votes
            .values()
            .any(|existing| *existing != transcript_hash)
        {
            return Err(PeerTransportError::TranscriptEquivocation);
        }
        self.votes.insert(sender, transcript_hash);
        Ok(())
    }

    pub fn finalize(&self) -> Result<B256, PeerTransportError> {
        if self.votes.len() != self.roster.len() {
            return Err(PeerTransportError::MissingTranscriptVotes);
        }
        self.votes
            .values()
            .next()
            .copied()
            .filter(|first| self.votes.values().all(|vote| vote == first))
            .ok_or(PeerTransportError::TranscriptEquivocation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(value: u16) -> frost::Identifier {
        value.try_into().expect("small non-zero FROST identifier")
    }

    #[test]
    fn peer_message_round_trips_canonical_frame() {
        let message = PeerMessage {
            kind: PeerMessageKind::DkgRound1,
            sender: id(1),
            recipient: id(2),
            context_hash: B256::from([0x11; 32]),
            sequence: 1,
            payload: b"round-one-package".to_vec(),
        };
        assert_eq!(
            PeerMessage::decode(&message.encode().unwrap()).unwrap(),
            message
        );
    }

    #[test]
    fn peer_message_rejects_trailing_bytes_and_bad_magic() {
        let message = PeerMessage {
            kind: PeerMessageKind::DkgRound2,
            sender: id(1),
            recipient: id(2),
            context_hash: B256::from([0x22; 32]),
            sequence: 2,
            payload: vec![1, 2, 3],
        };
        let mut encoded = message.encode().unwrap();
        encoded.push(0);
        assert!(matches!(
            PeerMessage::decode(&encoded),
            Err(PeerTransportError::InvalidFrame)
        ));

        let mut encoded = message.encode().unwrap();
        encoded[0] ^= 0xff;
        assert!(matches!(
            PeerMessage::decode(&encoded),
            Err(PeerTransportError::InvalidFrame)
        ));
    }

    #[test]
    fn transcript_requires_every_roster_member_to_approve() {
        let context = B256::from([0x31; 32]);
        let transcript = B256::from([0x32; 32]);
        let mut agreement = TranscriptAgreement::new(context, [id(1), id(2), id(3)]).unwrap();
        agreement
            .record_authenticated_vote(id(1), context, transcript)
            .unwrap();
        agreement
            .record_authenticated_vote(id(2), context, transcript)
            .unwrap();
        assert!(matches!(
            agreement.finalize(),
            Err(PeerTransportError::MissingTranscriptVotes)
        ));
        agreement
            .record_authenticated_vote(id(3), context, transcript)
            .unwrap();
        assert_eq!(agreement.finalize().unwrap(), transcript);
    }

    #[test]
    fn transcript_equivocation_fails_closed() {
        let context = B256::from([0x41; 32]);
        let mut agreement = TranscriptAgreement::new(context, [id(1), id(2), id(3)]).unwrap();
        agreement
            .record_authenticated_vote(id(1), context, B256::from([0x51; 32]))
            .unwrap();
        assert!(matches!(
            agreement.record_authenticated_vote(id(2), context, B256::from([0x52; 32])),
            Err(PeerTransportError::TranscriptEquivocation)
        ));
        assert!(matches!(
            agreement.finalize(),
            Err(PeerTransportError::MissingTranscriptVotes)
        ));
    }

    #[test]
    fn transcript_rejects_duplicate_and_unknown_voters() {
        let context = B256::from([0x61; 32]);
        let transcript = B256::from([0x62; 32]);
        let mut agreement = TranscriptAgreement::new(context, [id(1), id(2)]).unwrap();
        agreement
            .record_authenticated_vote(id(1), context, transcript)
            .unwrap();
        assert!(matches!(
            agreement.record_authenticated_vote(id(1), context, transcript),
            Err(PeerTransportError::DuplicateTranscriptVote)
        ));
        assert!(matches!(
            agreement.record_authenticated_vote(id(3), context, transcript),
            Err(PeerTransportError::UnknownTranscriptVoter)
        ));
    }
}
