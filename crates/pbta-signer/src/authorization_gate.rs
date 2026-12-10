#![forbid(unsafe_code)]

//! Persistent signer-side authorization and FROST nonce enforcement.

use alloy_primitives::{Address, B256, U256};
use frost_secp256k1 as frost;
use pbta_types::{authorization_digest, derive_input_precommit_context, AuthorizationV1};

use crate::nonce_store::{NonceStore, NonceStoreError};

/// Authorization context evaluated independently by each signer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorizationBinding {
    digest: B256,
    chain_id: U256,
    executor_contract: Address,
    group_key_id: B256,
    epoch: u64,
    policy_id: B256,
    input_commitment_root: B256,
    input_precommit_context: B256,
    session_id: B256,
    protocol_version: u16,
    action_hash: B256,
    expiry: u64,
}

impl AuthorizationBinding {
    pub fn from_authorization(auth: &AuthorizationV1) -> Self {
        Self {
            digest: authorization_digest(auth),
            chain_id: auth.chain_id,
            executor_contract: auth.executor_contract,
            group_key_id: auth.group_key_id,
            epoch: auth.epoch,
            policy_id: auth.policy_id,
            input_commitment_root: auth.input_commitment_root,
            input_precommit_context: derive_input_precommit_context(auth),
            session_id: auth.session_id,
            protocol_version: auth.protocol_version,
            action_hash: auth.action_hash,
            expiry: auth.expiry,
        }
    }

    pub fn digest(&self) -> B256 {
        self.digest
    }

    pub fn chain_id(&self) -> U256 {
        self.chain_id
    }

    pub fn executor_contract(&self) -> Address {
        self.executor_contract
    }

    pub fn group_key_id(&self) -> B256 {
        self.group_key_id
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn policy_id(&self) -> B256 {
        self.policy_id
    }

    pub fn input_commitment_root(&self) -> B256 {
        self.input_commitment_root
    }

    /// Root-independent PBTA-in-v1 context derived from the complete
    /// authorization with `input_commitment_root` set to zero.
    pub fn input_precommit_context(&self) -> B256 {
        self.input_precommit_context
    }

    pub fn session_id(&self) -> B256 {
        self.session_id
    }

    pub fn protocol_version(&self) -> u16 {
        self.protocol_version
    }

    pub fn action_hash(&self) -> B256 {
        self.action_hash
    }

    pub fn expiry(&self) -> u64 {
        self.expiry
    }
}

/// Fail-closed outcomes from a signer's local authorization gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationGateError {
    Denied,
    IntegrityCheckFailed,
    Unavailable,
}

/// Interface to the authorization decision made locally by each signer.
///
/// Production implementations must connect this interface to the
/// signer's actual MPC evaluation and integrity/MAC checks.
pub trait LocalAuthorizationGate {
    fn verify_approval(
        &self,
        binding: &AuthorizationBinding,
        signer_identifier: &[u8],
    ) -> Result<(), AuthorizationGateError>;
}

/// Persistent signing-session handle.
///
/// Contains only public metadata and commitments. It never contains
/// the signer's secret FROST nonce.
pub struct PersistentAuthorizedSigningSession {
    binding: AuthorizationBinding,
    participant_identifier: frost::Identifier,
    commitments: frost::round1::SigningCommitments,
}

impl PersistentAuthorizedSigningSession {
    pub fn commitments(&self) -> &frost::round1::SigningCommitments {
        &self.commitments
    }
}

/// Errors from the persistent PBTA signer.
#[derive(Debug)]
pub enum SignerError {
    Gate(AuthorizationGateError),
    NonceStore(NonceStoreError),
    AuthorizationChangedBetweenRounds,
    ParticipantChangedBetweenRounds,
    SigningPackageMessageMismatch,
    SigningPackageCommitmentMismatch,
    Frost(frost::Error),
}

/// Checks local authorization, generates fresh FROST nonces, and durably
/// persists them before making the round-one commitment available.
///
/// If persistence fails, the commitment is not returned.
pub fn begin_persistent_authorized_signing<R, G>(
    authorization: &AuthorizationV1,
    gate: &G,
    key_package: &frost::keys::KeyPackage,
    store: &mut NonceStore,
    rng: &mut R,
) -> Result<PersistentAuthorizedSigningSession, SignerError>
where
    R: rand::CryptoRng + rand::RngCore,
    G: LocalAuthorizationGate + ?Sized,
{
    let binding = AuthorizationBinding::from_authorization(authorization);

    let signer_identifier = key_package.identifier().serialize();
    gate.verify_approval(&binding, &signer_identifier)
        .map_err(SignerError::Gate)?;

    let (nonces, _) = frost::round1::commit(key_package.signing_share(), rng);

    let commitments = store
        .store_pending(
            binding.session_id(),
            binding.digest(),
            key_package.identifier(),
            &nonces,
        )
        .map_err(SignerError::NonceStore)?;

    // Drop and zeroize the in-memory nonce after durable persistence.
    drop(nonces);

    Ok(PersistentAuthorizedSigningSession {
        binding,
        participant_identifier: *key_package.identifier(),
        commitments,
    })
}

/// Restores a pending signing session after a process restart.
///
/// Only public commitments are recovered. Secret nonce material stays
/// encrypted until the durable consumption operation.
pub fn resume_persistent_authorized_signing<G>(
    authorization: &AuthorizationV1,
    gate: &G,
    key_package: &frost::keys::KeyPackage,
    store: &NonceStore,
) -> Result<PersistentAuthorizedSigningSession, SignerError>
where
    G: LocalAuthorizationGate + ?Sized,
{
    let binding = AuthorizationBinding::from_authorization(authorization);

    let signer_identifier = key_package.identifier().serialize();
    gate.verify_approval(&binding, &signer_identifier)
        .map_err(SignerError::Gate)?;

    let commitments = store
        .pending_commitments(
            binding.session_id(),
            binding.digest(),
            key_package.identifier(),
        )
        .map_err(SignerError::NonceStore)?;

    Ok(PersistentAuthorizedSigningSession {
        binding,
        participant_identifier: *key_package.identifier(),
        commitments,
    })
}

/// Rechecks authorization and the coordinator's package, then permanently
/// consumes the stored nonce before producing a FROST signature share.
///
/// If the process crashes or signing fails after consumption, the nonce
/// remains burned and must never be reused.
pub fn complete_persistent_authorized_signing<G>(
    authorization: &AuthorizationV1,
    gate: &G,
    session: PersistentAuthorizedSigningSession,
    signing_package: &frost::SigningPackage,
    key_package: &frost::keys::KeyPackage,
    store: &mut NonceStore,
) -> Result<frost::round2::SignatureShare, SignerError>
where
    G: LocalAuthorizationGate + ?Sized,
{
    let expected_binding = AuthorizationBinding::from_authorization(authorization);

    if session.binding != expected_binding {
        return Err(SignerError::AuthorizationChangedBetweenRounds);
    }

    if key_package.identifier() != &session.participant_identifier {
        return Err(SignerError::ParticipantChangedBetweenRounds);
    }

    // Revalidate local authorization before consuming the nonce.
    let signer_identifier = key_package.identifier().serialize();
    gate.verify_approval(&expected_binding, &signer_identifier)
        .map_err(SignerError::Gate)?;

    // The coordinator cannot substitute another message.
    if signing_package.message().as_slice() != expected_binding.digest().as_slice() {
        return Err(SignerError::SigningPackageMessageMismatch);
    }

    // The coordinator must include this signer's original commitment.
    if signing_package.signing_commitment(&session.participant_identifier)
        != Some(session.commitments)
    {
        return Err(SignerError::SigningPackageCommitmentMismatch);
    }

    // This commits PENDING -> CONSUMED before returning secret nonces.
    let nonces = store
        .consume_pending(
            expected_binding.session_id(),
            expected_binding.digest(),
            &session.participant_identifier,
        )
        .map_err(SignerError::NonceStore)?;

    // Defense in depth against corrupted or substituted stored material.
    if nonces.commitments() != &session.commitments {
        return Err(SignerError::NonceStore(NonceStoreError::InvalidRecord));
    }

    // SigningNonces is zeroized when dropped by the FROST implementation.
    frost::round2::sign(signing_package, &nonces, key_package).map_err(SignerError::Frost)
}
