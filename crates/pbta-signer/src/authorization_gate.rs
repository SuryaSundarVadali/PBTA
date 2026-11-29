#![forbid(unsafe_code)]

//! Signer-side authorization enforcement for PBTA.
//!
//! A local authorization gate must approve the exact authorization binding
//! before a signer generates nonce commitments and again before it releases
//! its FROST signature share.

use alloy_primitives::B256;
use frost_secp256k1 as frost;
use pbta_types::{authorization_digest, AuthorizationV1};

/// The authorization context that an individual signer must approve.
///
/// The digest binds all 13 fields of AuthorizationV1.
/// The other fields are exposed separately so that a local MPC gate can
/// explicitly compare its evaluated context with the signing request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorizationBinding {
    digest: B256,
    policy_id: B256,
    input_commitment_root: B256,
    session_id: B256,
}

impl AuthorizationBinding {
    /// Constructs the binding from the canonical PBTA authorization.
    pub fn from_authorization(auth: &AuthorizationV1) -> Self {
        Self {
            digest: authorization_digest(auth),
            policy_id: auth.policy_id,
            input_commitment_root: auth.input_commitment_root,
            session_id: auth.session_id,
        }
    }

    pub fn digest(&self) -> B256 {
        self.digest
    }

    pub fn policy_id(&self) -> B256 {
        self.policy_id
    }

    pub fn input_commitment_root(&self) -> B256 {
        self.input_commitment_root
    }

    pub fn session_id(&self) -> B256 {
        self.session_id
    }
}

/// Fail-closed outcomes from the signer's local authorization gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationGateError {
    /// The local authorization decision rejected this request.
    Denied,

    /// MPC integrity, MAC, or other local verification failed.
    IntegrityCheckFailed,

    /// The local authorization result could not be obtained.
    Unavailable,
}

/// Interface to the authorization decision made locally by each signer.
///
/// An implementation must verify that its locally evaluated authorization
/// matches every field in the supplied binding. In particular, it must not
/// treat a matching digest as proof that private MPC inputs were evaluated
/// correctly.
pub trait LocalAuthorizationGate {
    fn verify_approval(&self, binding: &AuthorizationBinding)
        -> Result<(), AuthorizationGateError>;
}

/// Holds a signer's round-one state.
///
/// The nonce and participant commitment are intentionally private.
/// This type is not Clone, and the round-two operation consumes it, reducing
/// opportunities for accidental nonce reuse within one process.
pub struct AuthorizedSigningSession {
    binding: AuthorizationBinding,
    participant_identifier: frost::Identifier,
    nonces: frost::round1::SigningNonces,
    commitments: frost::round1::SigningCommitments,
}

impl AuthorizedSigningSession {
    /// Returns the round-one commitments that may be sent to the coordinator.
    pub fn commitments(&self) -> &frost::round1::SigningCommitments {
        &self.commitments
    }
}

/// Errors returned by the PBTA signer wrapper.
#[derive(Debug)]
pub enum SignerError {
    Gate(AuthorizationGateError),
    AuthorizationChangedBetweenRounds,
    ParticipantChangedBetweenRounds,
    SigningPackageMessageMismatch,
    SigningPackageCommitmentMismatch,
    Frost(frost::Error),
}

/// Performs the local authorization check and generates FROST round-one
/// nonce commitments.
///
/// The gate is called before nonce generation. A rejected authorization
/// therefore cannot obtain a commitment through this API.
pub fn begin_authorized_signing<R, G>(
    authorization: &AuthorizationV1,
    gate: &G,
    key_package: &frost::keys::KeyPackage,
    rng: &mut R,
) -> Result<AuthorizedSigningSession, SignerError>
where
    R: rand::CryptoRng + rand::RngCore,
    G: LocalAuthorizationGate + ?Sized,
{
    let binding = AuthorizationBinding::from_authorization(authorization);

    gate.verify_approval(&binding).map_err(SignerError::Gate)?;

    let (nonces, commitments) = frost::round1::commit(key_package.signing_share(), rng);

    Ok(AuthorizedSigningSession {
        binding,
        participant_identifier: key_package.identifier().clone(),
        nonces,
        commitments,
    })
}

/// Revalidates the authorization and produces a FROST signature share.
///
/// The signer checks:
/// 1. The authorization is unchanged since round one.
/// 2. The local authorization gate still approves the binding.
/// 3. The coordinator's signing package contains the approved digest.
/// 4. The signing package contains this participant's exact round-one
///    commitment.
///
/// The session is consumed, so the same in-memory nonce state cannot
/// accidentally be passed to this function twice.
pub fn complete_authorized_signing<G>(
    authorization: &AuthorizationV1,
    gate: &G,
    session: AuthorizedSigningSession,
    signing_package: &frost::SigningPackage,
    key_package: &frost::keys::KeyPackage,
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

    // Recheck local authorization immediately before releasing a share.
    gate.verify_approval(&expected_binding)
        .map_err(SignerError::Gate)?;

    // A coordinator cannot substitute another message in the SigningPackage.
    if signing_package.message().as_slice() != expected_binding.digest.as_slice() {
        return Err(SignerError::SigningPackageMessageMismatch);
    }

    // Ensure the coordinator selected the exact commitment generated by
    // this signer for this authorization session.
    if signing_package.signing_commitment(&session.participant_identifier)
        != Some(session.commitments)
    {
        return Err(SignerError::SigningPackageCommitmentMismatch);
    }

    frost::round2::sign(signing_package, &session.nonces, key_package).map_err(SignerError::Frost)
}
