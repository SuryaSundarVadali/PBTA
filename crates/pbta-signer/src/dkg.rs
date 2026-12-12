#![forbid(unsafe_code)]

//! Participant-local FROST DKG orchestration and PBTA group-key identity.
//!
//! This module wraps `frost-secp256k1` 3.0.0's three DKG computation steps.
//! It does not implement a network. Callers MUST deliver one consistent,
//! authenticated round-one broadcast view and send round-two envelopes over
//! authenticated peer channels. Round-two payloads are additionally protected
//! with XChaCha20-Poly1305 using pairwise keys supplied by the host.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{keccak256, Address, B256, U256};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use frost_secp256k1 as frost;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use rand::RngCore;
use zeroize::Zeroizing;

const CONTEXT_TAG: &[u8] = b"PBTA-FROST-DKG-CONTEXT-v1\0";
const ROSTER_TAG: &[u8] = b"PBTA-FROST-ROSTER-v1\0";
const TRANSCRIPT_TAG: &[u8] = b"PBTA-FROST-DKG-TRANSCRIPT-v1\0";
const GROUP_KEY_TAG: &[u8] = b"PBTA-FROST-GROUP-v1";
const ROUND2_AAD_TAG: &[u8] = b"PBTA-FROST-DKG-R2-v1\0";
const ROUND1_SERIALIZATION_TAG: &[u8] = b"PBTA-FROST-SECP256K1-SHA256-3.0.0-DKG-R1\0";
const ROUND2_SERIALIZATION_TAG: &[u8] = b"PBTA-FROST-SECP256K1-SHA256-3.0.0-DKG-R2\0";
const KEY_PACKAGE_AAD_TAG: &[u8] = b"PBTA-FROST-KEY-PACKAGE-v1\0";
const KEY_PACKAGE_SERIALIZATION_TAG: &[u8] = b"PBTA-FROST-SECP256K1-SHA256-3.0.0-KEYPACKAGE\0";
const AEAD_NONCE_LEN: usize = 24;

/// PBTA limits each DKG ceremony to at most 255 participants.
pub const MAX_DKG_PARTICIPANTS: u16 = 255;
/// Maximum serialized size for one FROST DKG package (before AEAD overhead).
pub const MAX_DKG_PACKAGE_BYTES: usize = 64 * 1024;
const ROUND2_ENVELOPE_HEADER_BYTES: usize = 152;
const AEAD_TAG_BYTES: usize = 16;

/// Errors produced by the PBTA DKG wrapper.
#[derive(Debug)]
pub enum DkgError {
    Frost(frost::Error),
    InvalidContext,
    InvalidRoster,
    MissingParticipant,
    UnexpectedParticipant,
    SenderMismatch,
    ContextMismatch,
    TranscriptMismatch,
    MissingPairwiseKey,
    InvalidEnvelope,
    EncryptionFailed,
    AuthenticationFailed,
    InvalidSerialization,
    InvalidGroupPublicKey,
    GroupKeyIdMismatch,
}

impl std::fmt::Display for DkgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for DkgError {}

impl From<frost::Error> for DkgError {
    fn from(value: frost::Error) -> Self {
        Self::Frost(value)
    }
}

/// Public context agreed by every participant before DKG starts.
///
/// `participant_ids` MUST be unique and sorted in strictly ascending order.
/// The application must bind these identifiers to authenticated participant
/// identities outside this module.
#[derive(Clone, Debug)]
pub struct DkgContext {
    pub chain_id: U256,
    pub executor_contract: Address,
    pub ceremony_id: B256,
    pub previous_group_key_id: B256,
    pub epoch: u64,
    pub min_signers: u16,
    pub max_signers: u16,
    pub participant_ids: Vec<frost::Identifier>,
}

impl DkgContext {
    pub fn validate(&self) -> Result<(), DkgError> {
        if self.chain_id.is_zero()
            || self.executor_contract.is_zero()
            || self.ceremony_id == B256::ZERO
            || self.epoch == 0
            || self.min_signers < 2
            || self.min_signers > self.max_signers
            || self.max_signers as usize != self.participant_ids.len()
            || self.max_signers > MAX_DKG_PARTICIPANTS
        {
            return Err(DkgError::InvalidContext);
        }

        if (self.epoch == 1 && self.previous_group_key_id != B256::ZERO)
            || (self.epoch > 1 && self.previous_group_key_id == B256::ZERO)
        {
            return Err(DkgError::InvalidContext);
        }

        if self
            .participant_ids
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        {
            return Err(DkgError::InvalidRoster);
        }

        let unique: BTreeSet<_> = self.participant_ids.iter().copied().collect();
        if unique.len() != self.participant_ids.len() {
            return Err(DkgError::InvalidRoster);
        }

        if self
            .participant_ids
            .iter()
            .any(|identifier| identifier.serialize().len() != 32)
        {
            return Err(DkgError::InvalidRoster);
        }

        Ok(())
    }

    pub fn contains(&self, identifier: &frost::Identifier) -> bool {
        self.participant_ids.binary_search(identifier).is_ok()
    }

    pub fn roster_hash(&self) -> Result<B256, DkgError> {
        self.validate()?;
        let mut preimage =
            Vec::with_capacity(ROSTER_TAG.len() + 32 * (1 + self.participant_ids.len()));
        preimage.extend_from_slice(ROSTER_TAG);
        preimage.extend_from_slice(&abi_word_u16(self.max_signers));
        for identifier in &self.participant_ids {
            preimage.extend_from_slice(&identifier.serialize());
        }
        Ok(keccak256(preimage))
    }

    /// Hashes the ceremony parameters using a canonical, ABI-word encoding.
    pub fn context_hash(&self) -> Result<B256, DkgError> {
        let roster_hash = self.roster_hash()?;
        let mut preimage = Vec::with_capacity(CONTEXT_TAG.len() + 8 * 32);
        preimage.extend_from_slice(CONTEXT_TAG);
        preimage.extend_from_slice(&self.chain_id.to_be_bytes::<32>());
        preimage.extend_from_slice(&abi_word_address(self.executor_contract));
        preimage.extend_from_slice(self.ceremony_id.as_slice());
        preimage.extend_from_slice(self.previous_group_key_id.as_slice());
        preimage.extend_from_slice(&abi_word_u64(self.epoch));
        preimage.extend_from_slice(&abi_word_u16(self.min_signers));
        preimage.extend_from_slice(&abi_word_u16(self.max_signers));
        preimage.extend_from_slice(roster_hash.as_slice());
        Ok(keccak256(preimage))
    }
}

/// Public round-one package. It is broadcast to every other participant.
///
/// `serialized_package` is the FROST library's validated wire representation.
/// The transport must authenticate `sender` and provide a consistent
/// reliable-broadcast view to every participant.
#[derive(Clone, Debug)]
pub struct DkgRound1Broadcast {
    pub sender: frost::Identifier,
    pub context_hash: B256,
    pub serialized_package: Vec<u8>,
}

impl DkgRound1Broadcast {
    /// sender(32) || context_hash(32) || FROST serialization-version tag || package.
    pub fn encode(&self) -> Result<Vec<u8>, DkgError> {
        if self.context_hash == B256::ZERO
            || self.serialized_package.is_empty()
            || self.serialized_package.len() > MAX_DKG_PACKAGE_BYTES
        {
            return Err(DkgError::InvalidSerialization);
        }
        let mut encoded =
            Vec::with_capacity(64 + ROUND1_SERIALIZATION_TAG.len() + self.serialized_package.len());
        encoded.extend_from_slice(&self.sender.serialize());
        encoded.extend_from_slice(self.context_hash.as_slice());
        encoded.extend_from_slice(ROUND1_SERIALIZATION_TAG);
        encoded.extend_from_slice(&self.serialized_package);
        Ok(encoded)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DkgError> {
        let package_start = 64 + ROUND1_SERIALIZATION_TAG.len();
        if bytes.len() <= package_start || bytes.len() > package_start + MAX_DKG_PACKAGE_BYTES {
            return Err(DkgError::InvalidSerialization);
        }
        let sender = frost::Identifier::deserialize(&bytes[..32])?;
        let context_hash = B256::from_slice(&bytes[32..64]);
        if context_hash == B256::ZERO || bytes[64..package_start] != ROUND1_SERIALIZATION_TAG[..] {
            return Err(DkgError::InvalidSerialization);
        }
        Ok(Self {
            sender,
            context_hash,
            serialized_package: bytes[package_start..].to_vec(),
        })
    }
}

/// Participant-local secret state between DKG round one and round two.
///
/// This value MUST stay on its owning participant. It is intentionally not
/// Clone and is not exposed through a serialization API in this wrapper.
pub struct DkgRound1State {
    context: DkgContext,
    participant_id: frost::Identifier,
    secret_package: frost::keys::dkg::round1::SecretPackage,
    own_broadcast_package: Vec<u8>,
}

impl DkgRound1State {
    /// Starts DKG part one for one participant.
    pub fn start<R>(
        context: DkgContext,
        participant_id: frost::Identifier,
        rng: &mut R,
    ) -> Result<(Self, DkgRound1Broadcast), DkgError>
    where
        R: rand::CryptoRng + rand::RngCore,
    {
        context.validate()?;
        if !context.contains(&participant_id) {
            return Err(DkgError::UnexpectedParticipant);
        }

        let (secret_package, public_package) = frost::keys::dkg::part1(
            participant_id,
            context.max_signers,
            context.min_signers,
            rng,
        )?;
        let serialized_package = public_package.serialize()?;
        let broadcast = DkgRound1Broadcast {
            sender: participant_id,
            context_hash: context.context_hash()?,
            serialized_package: serialized_package.clone(),
        };

        Ok((
            Self {
                context,
                participant_id,
                secret_package,
                own_broadcast_package: serialized_package,
            },
            broadcast,
        ))
    }

    /// Completes DKG part two and creates recipient-specific encrypted
    /// round-two envelopes.
    ///
    /// `broadcasts` must contain exactly one package from every roster member,
    /// including this participant. `pairwise_keys` contains the independently
    /// provisioned 32-byte encryption key shared with each other participant.
    ///
    /// The caller is responsible for authenticating the broadcast senders and
    /// ensuring all participants received the same round-one transcript.
    pub fn complete_round1(
        self,
        broadcasts: &BTreeMap<frost::Identifier, DkgRound1Broadcast>,
        pairwise_keys: &BTreeMap<frost::Identifier, [u8; 32]>,
    ) -> Result<
        (
            DkgRound2State,
            BTreeMap<frost::Identifier, DkgRound2Envelope>,
        ),
        DkgError,
    > {
        self.context.validate()?;
        if broadcasts.len() != self.context.max_signers as usize {
            return Err(DkgError::MissingParticipant);
        }

        let expected_context_hash = self.context.context_hash()?;
        let mut all_round1_packages = BTreeMap::new();
        let mut serialized_in_roster_order = BTreeMap::new();

        for identifier in &self.context.participant_ids {
            let broadcast = broadcasts
                .get(identifier)
                .ok_or(DkgError::MissingParticipant)?;
            if broadcast.sender != *identifier {
                return Err(DkgError::SenderMismatch);
            }
            if broadcast.context_hash != expected_context_hash {
                return Err(DkgError::ContextMismatch);
            }
            if broadcast.serialized_package.is_empty()
                || broadcast.serialized_package.len() > MAX_DKG_PACKAGE_BYTES
            {
                return Err(DkgError::InvalidSerialization);
            }
            if *identifier == self.participant_id
                && broadcast.serialized_package != self.own_broadcast_package
            {
                return Err(DkgError::SenderMismatch);
            }

            let package =
                frost::keys::dkg::round1::Package::deserialize(&broadcast.serialized_package)?;
            serialized_in_roster_order.insert(*identifier, broadcast.serialized_package.clone());
            all_round1_packages.insert(*identifier, package);
        }

        if all_round1_packages.len() != self.context.max_signers as usize {
            return Err(DkgError::InvalidRoster);
        }

        let transcript_hash = compute_transcript_hash(&self.context, &serialized_in_roster_order)?;

        // FROST part2 expects only the other participants' broadcast packages.
        let mut other_round1_packages = all_round1_packages;
        other_round1_packages.remove(&self.participant_id);

        let (round2_secret_package, outgoing_packages) =
            frost::keys::dkg::part2(self.secret_package, &other_round1_packages)?;

        if outgoing_packages.len() != (self.context.max_signers - 1) as usize {
            return Err(DkgError::InvalidRoster);
        }

        let context_hash = self.context.context_hash()?;
        let mut envelopes = BTreeMap::new();

        for (recipient, package) in outgoing_packages {
            if !self.context.contains(&recipient) || recipient == self.participant_id {
                return Err(DkgError::UnexpectedParticipant);
            }
            let pairwise_key = pairwise_keys
                .get(&recipient)
                .ok_or(DkgError::MissingPairwiseKey)?;
            let serialized = Zeroizing::new(package.serialize()?);
            let mut tagged_plaintext = Zeroizing::new(Vec::with_capacity(
                ROUND2_SERIALIZATION_TAG.len() + serialized.len(),
            ));
            tagged_plaintext.extend_from_slice(ROUND2_SERIALIZATION_TAG);
            tagged_plaintext.extend_from_slice(serialized.as_slice());
            let envelope = DkgRound2Envelope::seal(
                self.participant_id,
                recipient,
                context_hash,
                transcript_hash,
                pairwise_key,
                tagged_plaintext.as_slice(),
            )?;
            envelopes.insert(recipient, envelope);
        }

        Ok((
            DkgRound2State {
                context: self.context,
                participant_id: self.participant_id,
                transcript_hash,
                round1_packages: other_round1_packages,
                secret_package: round2_secret_package,
            },
            envelopes,
        ))
    }
}

/// Round-two package envelope for one recipient.
///
/// The encrypted payload contains the FROST DKG round-two package, which
/// includes a secret signing share. Do not broadcast it.
#[derive(Clone, Debug)]
pub struct DkgRound2Envelope {
    pub sender: frost::Identifier,
    pub recipient: frost::Identifier,
    pub context_hash: B256,
    pub transcript_hash: B256,
    pub nonce: [u8; AEAD_NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl DkgRound2Envelope {
    fn seal(
        sender: frost::Identifier,
        recipient: frost::Identifier,
        context_hash: B256,
        transcript_hash: B256,
        pairwise_key: &[u8; 32],
        plaintext: &[u8],
    ) -> Result<Self, DkgError> {
        if sender == recipient
            || context_hash == B256::ZERO
            || transcript_hash == B256::ZERO
            || plaintext.len() <= ROUND2_SERIALIZATION_TAG.len()
            || plaintext.len() > MAX_DKG_PACKAGE_BYTES + ROUND2_SERIALIZATION_TAG.len()
        {
            return Err(DkgError::InvalidEnvelope);
        }
        let cipher = XChaCha20Poly1305::new_from_slice(pairwise_key)
            .map_err(|_| DkgError::EncryptionFailed)?;
        let mut nonce = [0u8; AEAD_NONCE_LEN];
        let mut rng = rand::rngs::OsRng;
        rng.try_fill_bytes(&mut nonce)
            .map_err(|_| DkgError::EncryptionFailed)?;
        let aad = round2_aad(sender, recipient, context_hash, transcript_hash);
        let xnonce = XNonce::from(nonce);
        let ciphertext = cipher
            .encrypt(
                &xnonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| DkgError::EncryptionFailed)?;
        Ok(Self {
            sender,
            recipient,
            context_hash,
            transcript_hash,
            nonce,
            ciphertext,
        })
    }

    /// Binary envelope encoding for transport adapters:
    /// sender(32) || recipient(32) || context(32) || transcript(32) ||
    /// XChaCha nonce(24) || ciphertext.
    pub fn encode(&self) -> Result<Vec<u8>, DkgError> {
        if self.sender == self.recipient
            || self.context_hash == B256::ZERO
            || self.transcript_hash == B256::ZERO
            || self.ciphertext.len() < AEAD_TAG_BYTES
            || self.ciphertext.len()
                > MAX_DKG_PACKAGE_BYTES + ROUND2_SERIALIZATION_TAG.len() + AEAD_TAG_BYTES
        {
            return Err(DkgError::InvalidEnvelope);
        }
        let mut output = Vec::with_capacity(152 + self.ciphertext.len());
        output.extend_from_slice(&self.sender.serialize());
        output.extend_from_slice(&self.recipient.serialize());
        output.extend_from_slice(self.context_hash.as_slice());
        output.extend_from_slice(self.transcript_hash.as_slice());
        output.extend_from_slice(&self.nonce);
        output.extend_from_slice(&self.ciphertext);
        Ok(output)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DkgError> {
        if bytes.len() < ROUND2_ENVELOPE_HEADER_BYTES + AEAD_TAG_BYTES
            || bytes.len()
                > ROUND2_ENVELOPE_HEADER_BYTES
                    + MAX_DKG_PACKAGE_BYTES
                    + ROUND2_SERIALIZATION_TAG.len()
                    + AEAD_TAG_BYTES
        {
            return Err(DkgError::InvalidEnvelope);
        }
        let sender = frost::Identifier::deserialize(&bytes[..32])?;
        let recipient = frost::Identifier::deserialize(&bytes[32..64])?;
        let context_hash = B256::from_slice(&bytes[64..96]);
        let transcript_hash = B256::from_slice(&bytes[96..128]);
        if sender == recipient || context_hash == B256::ZERO || transcript_hash == B256::ZERO {
            return Err(DkgError::InvalidEnvelope);
        }
        let mut nonce = [0u8; AEAD_NONCE_LEN];
        nonce.copy_from_slice(&bytes[128..152]);
        Ok(Self {
            sender,
            recipient,
            context_hash,
            transcript_hash,
            nonce,
            ciphertext: bytes[152..].to_vec(),
        })
    }

    fn open(&self, pairwise_key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, DkgError> {
        if self.ciphertext.len() < AEAD_TAG_BYTES
            || self.ciphertext.len()
                > MAX_DKG_PACKAGE_BYTES + ROUND2_SERIALIZATION_TAG.len() + AEAD_TAG_BYTES
        {
            return Err(DkgError::InvalidEnvelope);
        }
        let cipher = XChaCha20Poly1305::new_from_slice(pairwise_key)
            .map_err(|_| DkgError::EncryptionFailed)?;
        let aad = round2_aad(
            self.sender,
            self.recipient,
            self.context_hash,
            self.transcript_hash,
        );
        let xnonce = XNonce::from(self.nonce);
        let plaintext = cipher
            .decrypt(
                &xnonce,
                Payload {
                    msg: &self.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| DkgError::AuthenticationFailed)?;
        Ok(Zeroizing::new(plaintext))
    }
}

/// Participant-local secret state between DKG parts two and three.
pub struct DkgRound2State {
    context: DkgContext,
    participant_id: frost::Identifier,
    transcript_hash: B256,
    round1_packages: BTreeMap<frost::Identifier, frost::keys::dkg::round1::Package>,
    secret_package: frost::keys::dkg::round2::SecretPackage,
}

impl DkgRound2State {
    /// Completes DKG part three using one encrypted round-two package from
    /// every other participant.
    pub fn complete_round2(
        self,
        incoming: &BTreeMap<frost::Identifier, DkgRound2Envelope>,
        pairwise_keys: &BTreeMap<frost::Identifier, [u8; 32]>,
    ) -> Result<DkgOutput, DkgError> {
        if incoming.len() != (self.context.max_signers - 1) as usize {
            return Err(DkgError::MissingParticipant);
        }

        let expected_context_hash = self.context.context_hash()?;
        let mut round2_packages = BTreeMap::new();

        for sender in &self.context.participant_ids {
            if *sender == self.participant_id {
                continue;
            }
            let envelope = incoming.get(sender).ok_or(DkgError::MissingParticipant)?;
            if envelope.sender != *sender || envelope.recipient != self.participant_id {
                return Err(DkgError::SenderMismatch);
            }
            if envelope.context_hash != expected_context_hash {
                return Err(DkgError::ContextMismatch);
            }
            if envelope.transcript_hash != self.transcript_hash {
                return Err(DkgError::TranscriptMismatch);
            }
            let pairwise_key = pairwise_keys
                .get(sender)
                .ok_or(DkgError::MissingPairwiseKey)?;
            let plaintext = envelope.open(pairwise_key)?;
            let serialized_package = plaintext
                .strip_prefix(ROUND2_SERIALIZATION_TAG)
                .ok_or(DkgError::InvalidSerialization)?;
            let package = frost::keys::dkg::round2::Package::deserialize(serialized_package)?;
            round2_packages.insert(*sender, package);
        }

        let (key_package, public_key_package) = frost::keys::dkg::part3(
            &self.secret_package,
            &self.round1_packages,
            &round2_packages,
        )?;

        if public_key_package.min_signers() != Some(self.context.min_signers)
            || public_key_package.max_signers() != self.context.max_signers
        {
            return Err(DkgError::InvalidRoster);
        }

        if key_package.identifier() != &self.participant_id {
            return Err(DkgError::UnexpectedParticipant);
        }

        let verifying_key_bytes = public_key_package.verifying_key().serialize()?;
        let parsed_public_key = k256::PublicKey::from_sec1_bytes(&verifying_key_bytes)
            .map_err(|_| DkgError::InvalidGroupPublicKey)?;
        let uncompressed = parsed_public_key.to_encoded_point(false);

        let x_coordinate: &[u8] = uncompressed
            .x()
            .ok_or(DkgError::InvalidGroupPublicKey)?
            .as_ref();

        let y_coordinate: &[u8] = uncompressed
            .y()
            .ok_or(DkgError::InvalidGroupPublicKey)?
            .as_ref();

        let x_bytes: [u8; 32] = x_coordinate
            .try_into()
            .map_err(|_| DkgError::InvalidGroupPublicKey)?;

        let y_bytes: [u8; 32] = y_coordinate
            .try_into()
            .map_err(|_| DkgError::InvalidGroupPublicKey)?;

        let public_key_x = B256::from(x_bytes);
        let public_key_y = B256::from(y_bytes);
        let roster_hash = self.context.roster_hash()?;
        let group_key_id = derive_group_key_id(
            &self.context,
            roster_hash,
            self.transcript_hash,
            public_key_x,
            public_key_y,
        )?;

        let descriptor = GroupKeyDescriptor {
            chain_id: self.context.chain_id,
            executor_contract: self.context.executor_contract,
            ceremony_id: self.context.ceremony_id,
            previous_group_key_id: self.context.previous_group_key_id,
            epoch: self.context.epoch,
            min_signers: self.context.min_signers,
            max_signers: self.context.max_signers,
            roster_hash,
            transcript_hash: self.transcript_hash,
            participant_ids: self
                .context
                .participant_ids
                .iter()
                .map(|identifier| B256::from_slice(&identifier.serialize()))
                .collect(),
            group_public_key_compressed: verifying_key_bytes,
            group_public_key_x: public_key_x,
            group_public_key_y: public_key_y,
            group_key_id,
        };

        Ok(DkgOutput {
            key_package,
            public_key_package,
            descriptor,
        })
    }
}

/// Public metadata for a completed DKG key.
///
/// `transcript_hash` commits to the canonical, sorted round-one public-package
/// broadcast set. It is not a hash of confidential round-two payload bytes;
/// each recipient validates those packages through FROST `part3`.
///
/// The key ID is deterministic and must match the Solidity
/// `PBTA-FROST-GROUP-v1` derivation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupKeyDescriptor {
    pub chain_id: U256,
    pub executor_contract: Address,
    pub ceremony_id: B256,
    pub previous_group_key_id: B256,
    pub epoch: u64,
    pub min_signers: u16,
    pub max_signers: u16,
    pub roster_hash: B256,
    pub transcript_hash: B256,
    /// Ordered FROST participant identifiers committed by `roster_hash`.
    pub participant_ids: Vec<B256>,
    pub group_public_key_compressed: Vec<u8>,
    pub group_public_key_x: B256,
    pub group_public_key_y: B256,
    pub group_key_id: B256,
}

impl GroupKeyDescriptor {
    pub fn verify_group_key_id(&self) -> Result<(), DkgError> {
        if self.group_key_id == B256::ZERO
            || self.roster_hash == B256::ZERO
            || self.transcript_hash == B256::ZERO
            || self.group_public_key_compressed.len() != 33
            || !self
                .group_public_key_compressed
                .first()
                .is_some_and(|prefix| *prefix == 0x02 || *prefix == 0x03)
            || self.participant_ids.len() != self.max_signers as usize
        {
            return Err(DkgError::InvalidRoster);
        }
        let identifiers = self
            .participant_ids
            .iter()
            .map(|bytes| frost::Identifier::deserialize(bytes.as_slice()).map_err(DkgError::Frost))
            .collect::<Result<Vec<_>, _>>()?;
        let context = DkgContext {
            chain_id: self.chain_id,
            executor_contract: self.executor_contract,
            ceremony_id: self.ceremony_id,
            previous_group_key_id: self.previous_group_key_id,
            epoch: self.epoch,
            min_signers: self.min_signers,
            max_signers: self.max_signers,
            participant_ids: identifiers,
        };
        if context.roster_hash()? != self.roster_hash {
            return Err(DkgError::GroupKeyIdMismatch);
        }
        let expected = derive_group_key_id(
            &context,
            self.roster_hash,
            self.transcript_hash,
            self.group_public_key_x,
            self.group_public_key_y,
        )?;
        if expected != self.group_key_id {
            return Err(DkgError::GroupKeyIdMismatch);
        }
        let parsed = k256::PublicKey::from_sec1_bytes(&self.group_public_key_compressed)
            .map_err(|_| DkgError::InvalidGroupPublicKey)?;
        let canonical_compressed = parsed.to_encoded_point(true);
        if canonical_compressed.as_bytes() != self.group_public_key_compressed.as_slice() {
            return Err(DkgError::InvalidGroupPublicKey);
        }
        let encoded = parsed.to_encoded_point(false);

        let x_coordinate: &[u8] = encoded.x().ok_or(DkgError::InvalidGroupPublicKey)?.as_ref();

        let y_coordinate: &[u8] = encoded.y().ok_or(DkgError::InvalidGroupPublicKey)?.as_ref();

        let x: [u8; 32] = x_coordinate
            .try_into()
            .map_err(|_| DkgError::InvalidGroupPublicKey)?;

        let y: [u8; 32] = y_coordinate
            .try_into()
            .map_err(|_| DkgError::InvalidGroupPublicKey)?;
        if B256::from(x) != self.group_public_key_x || B256::from(y) != self.group_public_key_y {
            return Err(DkgError::InvalidGroupPublicKey);
        }
        Ok(())
    }

    pub fn matches_key_package(
        &self,
        key_package: &frost::keys::KeyPackage,
    ) -> Result<(), DkgError> {
        self.verify_group_key_id()?;
        let participant_id = B256::from_slice(&key_package.identifier().serialize());
        if !self.participant_ids.contains(&participant_id) {
            return Err(DkgError::UnexpectedParticipant);
        }
        if *key_package.min_signers() != self.min_signers {
            return Err(DkgError::GroupKeyIdMismatch);
        }
        let verifying_key = key_package.verifying_key().serialize()?;
        if verifying_key != self.group_public_key_compressed {
            return Err(DkgError::GroupKeyIdMismatch);
        }
        Ok(())
    }
}

/// Output of a completed participant-local DKG.
pub struct DkgOutput {
    pub key_package: frost::keys::KeyPackage,
    pub public_key_package: frost::keys::PublicKeyPackage,
    pub descriptor: GroupKeyDescriptor,
}

impl DkgOutput {
    /// Checks that the local share and common public package match the descriptor.
    pub fn validate(&self) -> Result<(), DkgError> {
        self.descriptor.matches_key_package(&self.key_package)?;
        if self.public_key_package.min_signers() != Some(self.descriptor.min_signers)
            || self.public_key_package.max_signers() != self.descriptor.max_signers
            || self.public_key_package.verifying_key().serialize()?
                != self.descriptor.group_public_key_compressed
        {
            return Err(DkgError::InvalidGroupPublicKey);
        }
        Ok(())
    }

    /// Encrypts the participant's long-lived key share for local persistence.
    /// The returned ciphertext is bound to its group ID and participant ID.
    pub fn encrypt_key_package(
        &self,
        encryption_key: &[u8; 32],
    ) -> Result<EncryptedKeyPackage, DkgError> {
        self.validate()?;
        seal_key_package(
            &self.key_package,
            self.descriptor.group_key_id,
            encryption_key,
        )
    }
}

/// Encrypted at-rest representation of one participant's long-lived FROST key.
#[derive(Clone, Debug)]
pub struct EncryptedKeyPackage {
    pub group_key_id: B256,
    pub participant_id: Vec<u8>,
    pub nonce: [u8; AEAD_NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl EncryptedKeyPackage {
    /// group_key_id(32) || participant_id(32) || nonce(24) || ciphertext.
    pub fn encode(&self) -> Result<Vec<u8>, DkgError> {
        if self.group_key_id == B256::ZERO
            || self.participant_id.len() != 32
            || self.ciphertext.len() < AEAD_TAG_BYTES
            || self.ciphertext.len()
                > MAX_DKG_PACKAGE_BYTES + KEY_PACKAGE_SERIALIZATION_TAG.len() + AEAD_TAG_BYTES
        {
            return Err(DkgError::InvalidSerialization);
        }
        let mut output = Vec::with_capacity(88 + self.ciphertext.len());
        output.extend_from_slice(self.group_key_id.as_slice());
        output.extend_from_slice(&self.participant_id);
        output.extend_from_slice(&self.nonce);
        output.extend_from_slice(&self.ciphertext);
        Ok(output)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DkgError> {
        let header_len = 32 + 32 + AEAD_NONCE_LEN;
        let max_len = header_len
            + MAX_DKG_PACKAGE_BYTES
            + KEY_PACKAGE_SERIALIZATION_TAG.len()
            + AEAD_TAG_BYTES;
        if bytes.len() < header_len + AEAD_TAG_BYTES || bytes.len() > max_len {
            return Err(DkgError::InvalidSerialization);
        }
        let group_key_id = B256::from_slice(&bytes[..32]);
        if group_key_id == B256::ZERO {
            return Err(DkgError::InvalidSerialization);
        }
        let participant_id = bytes[32..64].to_vec();
        frost::Identifier::deserialize(&participant_id)
            .map_err(|_| DkgError::InvalidSerialization)?;
        let mut nonce = [0u8; AEAD_NONCE_LEN];
        nonce.copy_from_slice(&bytes[64..88]);
        Ok(Self {
            group_key_id,
            participant_id,
            nonce,
            ciphertext: bytes[88..].to_vec(),
        })
    }
}

fn seal_key_package(
    key_package: &frost::keys::KeyPackage,
    group_key_id: B256,
    encryption_key: &[u8; 32],
) -> Result<EncryptedKeyPackage, DkgError> {
    if group_key_id == B256::ZERO {
        return Err(DkgError::GroupKeyIdMismatch);
    }
    let participant_id = key_package.identifier().serialize();
    let serialized_key_package = Zeroizing::new(key_package.serialize()?);
    if serialized_key_package.len() > MAX_DKG_PACKAGE_BYTES {
        return Err(DkgError::InvalidSerialization);
    }
    let mut plaintext = Zeroizing::new(Vec::with_capacity(
        KEY_PACKAGE_SERIALIZATION_TAG.len() + serialized_key_package.len(),
    ));
    plaintext.extend_from_slice(KEY_PACKAGE_SERIALIZATION_TAG);
    plaintext.extend_from_slice(serialized_key_package.as_slice());
    let cipher = XChaCha20Poly1305::new_from_slice(encryption_key)
        .map_err(|_| DkgError::EncryptionFailed)?;
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    let mut rng = rand::rngs::OsRng;
    rng.try_fill_bytes(&mut nonce)
        .map_err(|_| DkgError::EncryptionFailed)?;
    let aad = key_package_aad(group_key_id, &participant_id);
    let xnonce = XNonce::from(nonce);
    let ciphertext = cipher
        .encrypt(
            &xnonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| DkgError::EncryptionFailed)?;
    Ok(EncryptedKeyPackage {
        group_key_id,
        participant_id,
        nonce,
        ciphertext,
    })
}

pub fn open_key_package(
    encrypted: &EncryptedKeyPackage,
    expected_descriptor: &GroupKeyDescriptor,
    encryption_key: &[u8; 32],
) -> Result<frost::keys::KeyPackage, DkgError> {
    expected_descriptor.verify_group_key_id()?;
    if encrypted.group_key_id != expected_descriptor.group_key_id {
        return Err(DkgError::GroupKeyIdMismatch);
    }
    if encrypted.participant_id.len() != 32 {
        return Err(DkgError::InvalidSerialization);
    }
    if encrypted.ciphertext.len() < AEAD_TAG_BYTES
        || encrypted.ciphertext.len()
            > MAX_DKG_PACKAGE_BYTES + KEY_PACKAGE_SERIALIZATION_TAG.len() + AEAD_TAG_BYTES
    {
        return Err(DkgError::InvalidSerialization);
    }
    let cipher = XChaCha20Poly1305::new_from_slice(encryption_key)
        .map_err(|_| DkgError::EncryptionFailed)?;
    let aad = key_package_aad(encrypted.group_key_id, &encrypted.participant_id);
    let xnonce = XNonce::from(encrypted.nonce);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &xnonce,
                Payload {
                    msg: &encrypted.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| DkgError::AuthenticationFailed)?,
    );
    let serialized_key_package = plaintext
        .strip_prefix(KEY_PACKAGE_SERIALIZATION_TAG)
        .ok_or(DkgError::InvalidSerialization)?;
    let key_package = frost::keys::KeyPackage::deserialize(serialized_key_package)?;
    if key_package.identifier().serialize() != encrypted.participant_id {
        return Err(DkgError::UnexpectedParticipant);
    }
    expected_descriptor.matches_key_package(&key_package)?;
    Ok(key_package)
}

/// Computes the group-key identifier shared by Rust and PBTAExecutor.
///
/// Exact Solidity equivalent:
/// `keccak256(bytes.concat(bytes("PBTA-FROST-GROUP-v1"), abi.encode(
///   chainId, executor, ceremonyId, previousGroupKeyId, epoch,
///   threshold, participantCount, rosterHash, transcriptHash, publicKeyX, publicKeyY)))`.
pub fn derive_group_key_id(
    context: &DkgContext,
    roster_hash: B256,
    transcript_hash: B256,
    public_key_x: B256,
    public_key_y: B256,
) -> Result<B256, DkgError> {
    context.validate()?;
    if roster_hash == B256::ZERO || transcript_hash == B256::ZERO {
        return Err(DkgError::InvalidContext);
    }
    let mut preimage = Vec::with_capacity(GROUP_KEY_TAG.len() + 11 * 32);
    preimage.extend_from_slice(GROUP_KEY_TAG);
    preimage.extend_from_slice(&context.chain_id.to_be_bytes::<32>());
    preimage.extend_from_slice(&abi_word_address(context.executor_contract));
    preimage.extend_from_slice(context.ceremony_id.as_slice());
    preimage.extend_from_slice(context.previous_group_key_id.as_slice());
    preimage.extend_from_slice(&abi_word_u64(context.epoch));
    preimage.extend_from_slice(&abi_word_u16(context.min_signers));
    preimage.extend_from_slice(&abi_word_u16(context.max_signers));
    preimage.extend_from_slice(roster_hash.as_slice());
    preimage.extend_from_slice(transcript_hash.as_slice());
    preimage.extend_from_slice(public_key_x.as_slice());
    preimage.extend_from_slice(public_key_y.as_slice());
    Ok(keccak256(preimage))
}

fn compute_transcript_hash(
    context: &DkgContext,
    packages: &BTreeMap<frost::Identifier, Vec<u8>>,
) -> Result<B256, DkgError> {
    if packages.len() != context.max_signers as usize {
        return Err(DkgError::MissingParticipant);
    }
    let context_hash = context.context_hash()?;
    let mut preimage = Vec::new();
    preimage.extend_from_slice(TRANSCRIPT_TAG);
    preimage.extend_from_slice(ROUND1_SERIALIZATION_TAG);
    preimage.extend_from_slice(context_hash.as_slice());
    preimage.extend_from_slice(context.roster_hash()?.as_slice());
    for identifier in &context.participant_ids {
        let package = packages
            .get(identifier)
            .ok_or(DkgError::MissingParticipant)?;
        preimage.extend_from_slice(&identifier.serialize());
        preimage.extend_from_slice(&abi_word_u64(package.len() as u64));
        preimage.extend_from_slice(package);
    }
    Ok(keccak256(preimage))
}

fn round2_aad(
    sender: frost::Identifier,
    recipient: frost::Identifier,
    context_hash: B256,
    transcript_hash: B256,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(ROUND2_AAD_TAG.len() + 32 * 4);
    aad.extend_from_slice(ROUND2_AAD_TAG);
    aad.extend_from_slice(&sender.serialize());
    aad.extend_from_slice(&recipient.serialize());
    aad.extend_from_slice(context_hash.as_slice());
    aad.extend_from_slice(transcript_hash.as_slice());
    aad
}

fn key_package_aad(group_key_id: B256, participant_id: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(KEY_PACKAGE_AAD_TAG.len() + 32 + participant_id.len());
    aad.extend_from_slice(KEY_PACKAGE_AAD_TAG);
    aad.extend_from_slice(group_key_id.as_slice());
    aad.extend_from_slice(participant_id);
    aad
}

fn abi_word_address(address: Address) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(address.as_slice());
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use rand::rngs::OsRng;

    fn identifier(value: u16) -> frost::Identifier {
        value.try_into().expect("valid test identifier")
    }

    fn context(epoch: u64, previous: B256, ceremony_byte: u8) -> DkgContext {
        DkgContext {
            chain_id: U256::from(31337u64),
            executor_contract: Address::from([0x11; 20]),
            ceremony_id: B256::from([ceremony_byte; 32]),
            previous_group_key_id: previous,
            epoch,
            min_signers: 2,
            max_signers: 3,
            participant_ids: vec![identifier(1), identifier(2), identifier(3)],
        }
    }

    fn pairwise_key(a: frost::Identifier, b: frost::Identifier) -> [u8; 32] {
        let (first, second) = if a < b { (a, b) } else { (b, a) };
        let mut input = b"PBTA-TEST-PAIRWISE-KEY".to_vec();
        input.extend_from_slice(&first.serialize());
        input.extend_from_slice(&second.serialize());
        let hash = keccak256(input);
        let mut key = [0u8; 32];
        key.copy_from_slice(hash.as_slice());
        key
    }

    fn pairwise_keys_for(id: frost::Identifier) -> BTreeMap<frost::Identifier, [u8; 32]> {
        [identifier(1), identifier(2), identifier(3)]
            .into_iter()
            .filter(|other| *other != id)
            .map(|other| (other, pairwise_key(id, other)))
            .collect()
    }

    fn run_three_party_dkg() -> Vec<DkgOutput> {
        let context = context(1, B256::ZERO, 0xA1);
        let mut rng = OsRng;
        let mut states = BTreeMap::new();
        let mut broadcasts = BTreeMap::new();

        for id in context.participant_ids.iter().copied() {
            let (state, broadcast) =
                DkgRound1State::start(context.clone(), id, &mut rng).expect("DKG round one failed");
            let wire = broadcast.encode().expect("round-one encode failed");
            let decoded = DkgRound1Broadcast::decode(&wire).expect("round-one decode failed");
            assert_eq!(decoded.sender, id);
            assert_eq!(decoded.context_hash, context.context_hash().unwrap());
            assert_eq!(decoded.serialized_package, broadcast.serialized_package);
            states.insert(id, state);
            broadcasts.insert(id, decoded);
        }

        let mut round2_states = BTreeMap::new();
        let mut round2_incoming: BTreeMap<
            frost::Identifier,
            BTreeMap<frost::Identifier, DkgRound2Envelope>,
        > = BTreeMap::new();

        for (id, state) in states {
            let (round2_state, outgoing) = state
                .complete_round1(&broadcasts, &pairwise_keys_for(id))
                .expect("DKG round two preparation failed");
            round2_states.insert(id, round2_state);
            for (recipient, envelope) in outgoing {
                round2_incoming
                    .entry(recipient)
                    .or_default()
                    .insert(id, envelope);
            }
        }

        let mut outputs = Vec::new();
        for (id, state) in round2_states {
            let incoming = round2_incoming
                .remove(&id)
                .expect("round two messages missing");
            let output = state
                .complete_round2(&incoming, &pairwise_keys_for(id))
                .expect("DKG part three failed");
            outputs.push(output);
        }
        outputs
    }

    #[test]
    fn dkg_two_of_three_produces_identical_group_keys_and_valid_signature() {
        let outputs = run_three_party_dkg();
        assert_eq!(outputs.len(), 3);

        let descriptor = &outputs[0].descriptor;
        for output in &outputs {
            output
                .validate()
                .expect("DKG key package and public package must match descriptor");
        }

        // Bind an actual participant share to the descriptor before allowing
        // the application policy/MPC gate to authorize signing.
        struct AllowAllGate;
        impl crate::authorization_gate::LocalAuthorizationGate for AllowAllGate {
            fn verify_approval(
                &self,
                _binding: &crate::authorization_gate::AuthorizationBinding,
                _signer_identifier: &[u8],
            ) -> Result<(), crate::authorization_gate::AuthorizationGateError> {
                Ok(())
            }
        }
        let allow_gate = AllowAllGate;
        let _bound_gate = crate::group_key::GroupBoundAuthorizationGate::new_for_key_package(
            &outputs[0].descriptor,
            &outputs[0].key_package,
            &allow_gate,
        )
        .expect("DKG output should produce a group-bound signer gate");
        for output in outputs.iter().skip(1) {
            assert_eq!(output.descriptor.group_key_id, descriptor.group_key_id);
            assert_eq!(
                output.descriptor.group_public_key_x,
                descriptor.group_public_key_x
            );
            assert_eq!(
                output.descriptor.group_public_key_y,
                descriptor.group_public_key_y
            );
            assert_eq!(
                output.public_key_package.verifying_key(),
                outputs[0].public_key_package.verifying_key()
            );
        }

        // Exercise an actual 2-of-3 signing round using DKG-generated shares.
        let mut rng = OsRng;
        let selected = [0usize, 2usize];
        let mut nonces = BTreeMap::new();
        let mut commitments = BTreeMap::new();
        for index in selected {
            let key_package = &outputs[index].key_package;
            let (signing_nonces, signing_commitments) =
                frost::round1::commit(key_package.signing_share(), &mut rng);
            nonces.insert(*key_package.identifier(), signing_nonces);
            commitments.insert(*key_package.identifier(), signing_commitments);
        }
        let message = b"PBTA DKG integration test";
        let signing_package = frost::SigningPackage::new(commitments, message);
        let mut shares = BTreeMap::new();
        for index in selected {
            let key_package = &outputs[index].key_package;
            let share = frost::round2::sign(
                &signing_package,
                nonces.get(key_package.identifier()).expect("nonce missing"),
                key_package,
            )
            .expect("FROST signing share failed");
            shares.insert(*key_package.identifier(), share);
        }
        let signature = frost::aggregate(&signing_package, &shares, &outputs[0].public_key_package)
            .expect("FROST aggregation failed");
        outputs[0]
            .public_key_package
            .verifying_key()
            .verify(message, &signature)
            .expect("DKG group signature verification failed");
    }

    #[test]
    fn invalid_signature_share_rejection() {
        let outputs = run_three_party_dkg();
        let selected = [0usize, 2usize];
        let mut rng = OsRng;
        let mut nonces = BTreeMap::new();
        let mut commitments = BTreeMap::new();

        for index in selected {
            let key_package = &outputs[index].key_package;
            let (signing_nonces, signing_commitments) =
                frost::round1::commit(key_package.signing_share(), &mut rng);
            nonces.insert(*key_package.identifier(), signing_nonces);
            commitments.insert(*key_package.identifier(), signing_commitments);
        }

        let message = b"PBTA invalid signature-share rejection";
        let signing_package = frost::SigningPackage::new(commitments, message);
        let mut signature_shares = BTreeMap::new();

        for index in selected {
            let key_package = &outputs[index].key_package;
            let share = frost::round2::sign(
                &signing_package,
                nonces.get(key_package.identifier()).expect("nonce missing"),
                key_package,
            )
            .expect("valid FROST share generation failed");
            signature_shares.insert(*key_package.identifier(), share);
        }

        assert!(
            frost::aggregate(
                &signing_package,
                &signature_shares,
                &outputs[0].public_key_package
            )
            .is_ok(),
            "the unmodified two-share fixture must aggregate successfully"
        );

        let culprit = *signature_shares
            .keys()
            .next()
            .expect("signer share missing");
        let mut corrupted_bytes = signature_shares
            .get(&culprit)
            .expect("signature share missing")
            .serialize();
        assert_eq!(
            corrupted_bytes.len(),
            32,
            "FROST scalar share encoding must be 32 bytes"
        );
        // Zero is a canonical scalar encoding but is not the valid share
        // generated above, so deserialization succeeds and share verification
        // must identify the signer during aggregation.
        corrupted_bytes.fill(0);
        let corrupted_share = frost::round2::SignatureShare::deserialize(&corrupted_bytes)
            .expect("zero scalar must be a canonical signature-share encoding");
        signature_shares.insert(culprit, corrupted_share);

        match frost::aggregate(
            &signing_package,
            &signature_shares,
            &outputs[0].public_key_package,
        ) {
            Err(frost::Error::InvalidSignatureShare { culprits }) => {
                assert!(
                    culprits.contains(&culprit),
                    "aggregator must identify the participant with the corrupted share"
                );
            }
            Err(other) => panic!("expected InvalidSignatureShare, received {other:?}"),
            Ok(_) => panic!("aggregation accepted a corrupted FROST signature share"),
        }
    }

    #[test]
    fn single_signer_only_rejection() {
        let outputs = run_three_party_dkg();
        let selected = [0usize, 2usize];
        let mut rng = OsRng;
        let mut nonces = BTreeMap::new();
        let mut commitments = BTreeMap::new();

        for index in selected {
            let key_package = &outputs[index].key_package;
            let (signing_nonces, signing_commitments) =
                frost::round1::commit(key_package.signing_share(), &mut rng);
            nonces.insert(*key_package.identifier(), signing_nonces);
            commitments.insert(*key_package.identifier(), signing_commitments);
        }

        let message = b"PBTA single signer threshold rejection";
        let signing_package = frost::SigningPackage::new(commitments, message);
        let mut signature_shares = BTreeMap::new();

        for index in selected {
            let key_package = &outputs[index].key_package;
            let share = frost::round2::sign(
                &signing_package,
                nonces.get(key_package.identifier()).expect("nonce missing"),
                key_package,
            )
            .expect("valid two-of-three share generation failed");
            signature_shares.insert(*key_package.identifier(), share);
        }

        let signer_index = selected[0];
        let key_package = &outputs[signer_index].key_package;
        let signer_id = *key_package.identifier();
        let one_commitment = signing_package
            .signing_commitments()
            .get(&signer_id)
            .expect("selected signer commitment missing")
            .clone();
        let one_signer_package =
            frost::SigningPackage::new(BTreeMap::from([(signer_id, one_commitment)]), message);

        assert!(matches!(
            frost::round2::sign(
                &one_signer_package,
                nonces
                    .get(&signer_id)
                    .expect("selected signer nonce missing"),
                key_package
            ),
            Err(frost::Error::IncorrectNumberOfCommitments)
        ));

        // Exercise the aggregator's independent count check. FROST round two
        // has already rejected the one-commitment package above; this one-share
        // map is paired with that package so the aggregator must reject it
        // before it reaches individual share verification.
        let one_share = signature_shares
            .get(&signer_id)
            .expect("selected signer share missing")
            .clone();
        let one_signature_share = BTreeMap::from([(signer_id, one_share)]);
        assert!(matches!(
            frost::aggregate(
                &one_signer_package,
                &one_signature_share,
                &outputs[0].public_key_package
            ),
            Err(frost::Error::IncorrectNumberOfShares)
        ));
    }

    #[test]
    fn round_two_envelope_detects_tampering_and_wrong_pairwise_key() {
        // Build one direct AEAD envelope to exercise authenticated metadata.
        let sender = identifier(1);
        let recipient = identifier(2);
        let key = [0xA5; 32];
        let mut test_plaintext = ROUND2_SERIALIZATION_TAG.to_vec();
        test_plaintext.extend_from_slice(b"secret share package");
        let sealed = DkgRound2Envelope::seal(
            sender,
            recipient,
            B256::from([1; 32]),
            B256::from([2; 32]),
            &key,
            &test_plaintext,
        )
        .expect("envelope encryption failed");
        let opened = sealed.open(&key).expect("envelope decryption failed");
        assert_eq!(opened.as_slice(), test_plaintext.as_slice());
        assert!(matches!(
            sealed.open(&[0x5A; 32]),
            Err(DkgError::AuthenticationFailed)
        ));
        let mut tampered = sealed.clone();
        tampered.ciphertext[0] ^= 1;
        assert!(matches!(
            tampered.open(&key),
            Err(DkgError::AuthenticationFailed)
        ));
        let encoded = sealed.encode().expect("encode failed");
        let decoded = DkgRound2Envelope::decode(&encoded).expect("decode failed");
        assert_eq!(decoded.sender, sender);
        assert_eq!(decoded.recipient, recipient);
        assert_eq!(
            decoded.open(&key).unwrap().as_slice(),
            test_plaintext.as_slice()
        );
    }

    #[test]
    fn encrypted_key_package_round_trips_and_binds_group_id() {
        let output = run_three_party_dkg().remove(0);
        let key = [0xC3; 32];
        let encrypted = output
            .encrypt_key_package(&key)
            .expect("key encryption failed");
        let wire = encrypted.encode().expect("key package encoding failed");
        let decoded = EncryptedKeyPackage::decode(&wire).expect("key package decoding failed");
        let reopened = open_key_package(&decoded, &output.descriptor, &key)
            .expect("key package decrypt failed");
        assert_eq!(reopened.identifier(), output.key_package.identifier());
        assert_eq!(reopened.verifying_key(), output.key_package.verifying_key());
        let mut wrong_descriptor = output.descriptor.clone();
        wrong_descriptor.group_key_id = B256::from([0xDD; 32]);
        assert!(open_key_package(&encrypted, &wrong_descriptor, &key).is_err());
    }

    #[test]
    fn group_key_id_matches_cross_language_known_answer_vector() {
        let context = DkgContext {
            chain_id: U256::from(31337u64),
            executor_contract: Address::from([0x11; 20]),
            ceremony_id: B256::from([0x22; 32]),
            previous_group_key_id: B256::from([0x11; 32]),
            epoch: 2,
            min_signers: 2,
            max_signers: 3,
            participant_ids: vec![identifier(1), identifier(2), identifier(3)],
        };
        let roster_hash = context.roster_hash().unwrap();
        assert_eq!(
            roster_hash,
            "0xc71cb8ec36293f5de9b41e0a9e6b8c38521eecf379c43565d02d55a64d0b0182"
                .parse::<B256>()
                .unwrap()
        );
        let x = "0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
            .parse::<B256>()
            .unwrap();
        let y = "0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
            .parse::<B256>()
            .unwrap();
        let actual =
            derive_group_key_id(&context, roster_hash, B256::from([0x55; 32]), x, y).unwrap();
        assert_eq!(
            actual,
            "0x2bc52b4f0b6c48bc9e605dba25a368507287c5ffb9eb2d26375dae11967601e0"
                .parse::<B256>()
                .unwrap()
        );
    }

    #[test]
    fn context_and_group_key_id_change_when_ceremony_or_epoch_changes() {
        let first = context(1, B256::ZERO, 0x11);
        let second = context(1, B256::ZERO, 0x12);
        assert_ne!(
            first.context_hash().unwrap(),
            second.context_hash().unwrap()
        );

        let roster = first.roster_hash().unwrap();
        let transcript = B256::from([0x22; 32]);
        let x = B256::from([0x33; 32]);
        let y = B256::from([0x44; 32]);
        let first_id = derive_group_key_id(&first, roster, transcript, x, y).unwrap();
        let rotated = context(2, first_id, 0x13);
        let second_id = derive_group_key_id(
            &rotated,
            rotated.roster_hash().unwrap(),
            B256::from([0x55; 32]),
            x,
            y,
        )
        .unwrap();
        assert_ne!(first_id, second_id);
    }

    #[test]
    fn dkg_rejects_incomplete_round_one_roster() {
        let context = context(1, B256::ZERO, 0xA2);
        let mut rng = OsRng;
        let (state, broadcast) =
            DkgRound1State::start(context.clone(), identifier(1), &mut rng).expect("start failed");
        let broadcasts = BTreeMap::from([(identifier(1), broadcast)]);
        assert!(matches!(
            state.complete_round1(&broadcasts, &pairwise_keys_for(identifier(1))),
            Err(DkgError::MissingParticipant)
        ));
    }
}
