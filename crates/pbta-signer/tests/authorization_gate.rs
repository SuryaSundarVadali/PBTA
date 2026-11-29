use std::cell::Cell;
use std::collections::BTreeMap;

use alloy_primitives::{Address, B256, U256};
use frost_secp256k1 as frost;
use pbta_signer::{
    begin_authorized_signing, complete_authorized_signing, AuthorizationBinding,
    AuthorizationGateError, AuthorizedSigningSession, LocalAuthorizationGate, SignerError,
};
use pbta_types::AuthorizationV1;

fn sample_authorization() -> AuthorizationV1 {
    AuthorizationV1 {
        protocol_version: 1,
        chain_id: U256::from(31337_u64),
        executor_contract: Address::from([0x11; 20]),
        group_key_id: B256::from([0x22; 32]),
        epoch: 1,
        workflow_root: B256::from([0x33; 32]),
        step_index: 0,
        action_hash: B256::from([0x44; 32]),
        policy_id: B256::from([0x55; 32]),
        input_commitment_root: B256::from([0x66; 32]),
        session_id: B256::from([0x77; 32]),
        expected_state_version: 0,
        expiry: u64::MAX,
    }
}

struct ExactApprovalGate {
    approved: AuthorizationBinding,
}

impl ExactApprovalGate {
    fn new(auth: &AuthorizationV1) -> Self {
        Self {
            approved: AuthorizationBinding::from_authorization(auth),
        }
    }
}

impl LocalAuthorizationGate for ExactApprovalGate {
    fn verify_approval(
        &self,
        binding: &AuthorizationBinding,
    ) -> Result<(), AuthorizationGateError> {
        if *binding == self.approved {
            Ok(())
        } else {
            Err(AuthorizationGateError::Denied)
        }
    }
}

struct RejectGate;

impl LocalAuthorizationGate for RejectGate {
    fn verify_approval(
        &self,
        _binding: &AuthorizationBinding,
    ) -> Result<(), AuthorizationGateError> {
        Err(AuthorizationGateError::Denied)
    }
}

/// Allows both round-one authorization checks, then rejects round two.
struct ApproveTwiceThenRejectGate {
    calls: Cell<usize>,
}

impl ApproveTwiceThenRejectGate {
    fn new() -> Self {
        Self {
            calls: Cell::new(0),
        }
    }
}

impl LocalAuthorizationGate for ApproveTwiceThenRejectGate {
    fn verify_approval(
        &self,
        _binding: &AuthorizationBinding,
    ) -> Result<(), AuthorizationGateError> {
        let calls = self.calls.get();
        self.calls.set(calls + 1);

        if calls < 2 {
            Ok(())
        } else {
            Err(AuthorizationGateError::Denied)
        }
    }
}

type KeyPackages = BTreeMap<frost::Identifier, frost::keys::KeyPackage>;

type SigningSessions = BTreeMap<frost::Identifier, AuthorizedSigningSession>;

type SigningFixture = (
    KeyPackages,
    frost::keys::PublicKeyPackage,
    SigningSessions,
    frost::SigningPackage,
);

/// Creates a real 2-of-2 FROST signing session.
///
/// Both participants must generate commitments before the
/// signing package can be constructed.
fn prepare_signing<G: LocalAuthorizationGate>(auth: &AuthorizationV1, gate: &G) -> SigningFixture {
    let mut rng = rand::rngs::OsRng;

    let (secret_shares, public_key_package) =
        frost::keys::generate_with_dealer(2, 2, frost::keys::IdentifierList::Default, &mut rng)
            .expect("FROST key generation failed");

    let mut key_packages = KeyPackages::new();

    for (identifier, secret_share) in secret_shares {
        let key_package =
            frost::keys::KeyPackage::try_from(secret_share).expect("Key package conversion failed");

        key_packages.insert(identifier, key_package);
    }

    assert_eq!(key_packages.len(), 2);

    let mut sessions = SigningSessions::new();
    let mut commitments = BTreeMap::new();

    // Each participant independently passes the local gate
    // before generating their round-one commitment.
    for (identifier, key_package) in &key_packages {
        let session = begin_authorized_signing(auth, gate, key_package, &mut rng)
            .expect("Authorized round one failed");

        commitments.insert(identifier.clone(), session.commitments().clone());

        sessions.insert(identifier.clone(), session);
    }

    assert_eq!(commitments.len(), 2);

    let digest = AuthorizationBinding::from_authorization(auth).digest();

    let signing_package = frost::SigningPackage::new(commitments, digest.as_slice());

    (key_packages, public_key_package, sessions, signing_package)
}

#[test]
fn authorized_signers_complete_frost_signature() {
    let auth = sample_authorization();
    let gate = ExactApprovalGate::new(&auth);

    let (key_packages, public_key_package, sessions, signing_package) =
        prepare_signing(&auth, &gate);

    let mut signature_shares = BTreeMap::new();

    // Both participants must independently pass the second gate
    // before releasing their respective signature shares.
    for (identifier, session) in sessions {
        let key_package = key_packages
            .get(&identifier)
            .expect("Key package not found");

        let signature_share =
            complete_authorized_signing(&auth, &gate, session, &signing_package, key_package)
                .expect("Authorized round two failed");

        signature_shares.insert(identifier, signature_share);
    }

    assert_eq!(signature_shares.len(), 2);

    let signature = frost::aggregate(&signing_package, &signature_shares, &public_key_package)
        .expect("FROST aggregation failed");

    let digest = AuthorizationBinding::from_authorization(&auth).digest();

    public_key_package
        .verifying_key()
        .verify(digest.as_slice(), &signature)
        .expect("Aggregated FROST signature verification failed");
}

#[test]
fn rejected_authorization_cannot_generate_nonce_commitment() {
    let auth = sample_authorization();
    let gate = RejectGate;

    let mut rng = rand::rngs::OsRng;

    let (secret_shares, _) =
        frost::keys::generate_with_dealer(2, 2, frost::keys::IdentifierList::Default, &mut rng)
            .expect("FROST key generation failed");

    let (_, secret_share) = secret_shares
        .into_iter()
        .next()
        .expect("Missing FROST secret share");

    let key_package =
        frost::keys::KeyPackage::try_from(secret_share).expect("Key package conversion failed");

    let result = begin_authorized_signing(&auth, &gate, &key_package, &mut rng);

    assert!(matches!(
        result,
        Err(SignerError::Gate(AuthorizationGateError::Denied))
    ));
}

#[test]
fn authorization_gate_is_rechecked_before_signature_share() {
    let auth = sample_authorization();
    let gate = ApproveTwiceThenRejectGate::new();

    // Both participants pass their round-one checks.
    let (key_packages, _public_key_package, sessions, signing_package) =
        prepare_signing(&auth, &gate);

    assert_eq!(gate.calls.get(), 2);

    // Attempt round two for one participant.
    let (identifier, session) = sessions
        .into_iter()
        .next()
        .expect("Missing signing session");

    let key_package = key_packages
        .get(&identifier)
        .expect("Key package not found");

    let result = complete_authorized_signing(&auth, &gate, session, &signing_package, key_package);

    assert!(matches!(
        result,
        Err(SignerError::Gate(AuthorizationGateError::Denied))
    ));

    // Third gate invocation was rejected.
    assert_eq!(gate.calls.get(), 3);
}

#[test]
fn modified_authorization_is_rejected_between_rounds() {
    let auth = sample_authorization();
    let gate = ExactApprovalGate::new(&auth);

    let (key_packages, _public_key_package, sessions, signing_package) =
        prepare_signing(&auth, &gate);

    let (identifier, session) = sessions
        .into_iter()
        .next()
        .expect("Missing signing session");

    let key_package = key_packages
        .get(&identifier)
        .expect("Key package not found");

    let mut modified_auth = auth.clone();
    modified_auth.policy_id = B256::from([0x99; 32]);

    let result = complete_authorized_signing(
        &modified_auth,
        &gate,
        session,
        &signing_package,
        key_package,
    );

    assert!(matches!(
        result,
        Err(SignerError::AuthorizationChangedBetweenRounds)
    ));
}

#[test]
fn signing_package_with_different_digest_is_rejected() {
    let auth = sample_authorization();
    let gate = ExactApprovalGate::new(&auth);

    let (key_packages, _public_key_package, sessions, _signing_package) =
        prepare_signing(&auth, &gate);

    // Preserve both participants' original commitments but replace
    // the message supplied by the coordinator.
    let modified_commitments: BTreeMap<_, _> = sessions
        .iter()
        .map(|(identifier, session)| (identifier.clone(), session.commitments().clone()))
        .collect();

    let (identifier, session) = sessions
        .into_iter()
        .next()
        .expect("Missing signing session");

    let key_package = key_packages
        .get(&identifier)
        .expect("Key package not found");

    let wrong_message = [0x99_u8; 32];

    let modified_signing_package = frost::SigningPackage::new(modified_commitments, &wrong_message);

    let result = complete_authorized_signing(
        &auth,
        &gate,
        session,
        &modified_signing_package,
        key_package,
    );

    assert!(matches!(
        result,
        Err(SignerError::SigningPackageMessageMismatch)
    ));
}

#[test]
fn modified_input_commitment_root_is_rejected_between_rounds() {
    let auth = sample_authorization();
    let gate = ExactApprovalGate::new(&auth);

    let (key_packages, _public_key_package, sessions, signing_package) =
        prepare_signing(&auth, &gate);

    let (identifier, session) = sessions
        .into_iter()
        .next()
        .expect("Missing signing session");

    let key_package = key_packages
        .get(&identifier)
        .expect("Key package not found");

    let mut modified_auth = auth.clone();
    modified_auth.input_commitment_root = B256::from([0x88; 32]);

    let result = complete_authorized_signing(
        &modified_auth,
        &gate,
        session,
        &signing_package,
        key_package,
    );

    assert!(matches!(
        result,
        Err(SignerError::AuthorizationChangedBetweenRounds)
    ));
}

#[test]
fn modified_session_id_is_rejected_between_rounds() {
    let auth = sample_authorization();
    let gate = ExactApprovalGate::new(&auth);

    let (key_packages, _public_key_package, sessions, signing_package) =
        prepare_signing(&auth, &gate);

    let (identifier, session) = sessions
        .into_iter()
        .next()
        .expect("Missing signing session");

    let key_package = key_packages
        .get(&identifier)
        .expect("Key package not found");

    let mut modified_auth = auth.clone();
    modified_auth.session_id = B256::from([0x99; 32]);

    let result = complete_authorized_signing(
        &modified_auth,
        &gate,
        session,
        &signing_package,
        key_package,
    );

    assert!(matches!(
        result,
        Err(SignerError::AuthorizationChangedBetweenRounds)
    ));
}

#[test]
fn signing_package_with_substituted_participant_commitment_is_rejected() {
    let auth = sample_authorization();
    let gate = ExactApprovalGate::new(&auth);

    let (key_packages, _public_key_package, sessions, _signing_package) =
        prepare_signing(&auth, &gate);

    let first_identifier = sessions
        .keys()
        .next()
        .expect("Missing first participant")
        .clone();

    let second_identifier = sessions
        .keys()
        .nth(1)
        .expect("Missing second participant")
        .clone();

    // Obtain the second participant's commitment.
    let second_commitment = sessions
        .get(&second_identifier)
        .expect("Second signing session missing")
        .commitments()
        .clone();

    // Substitute that commitment under the first participant's identity.
    let mut substituted_commitments = BTreeMap::new();

    substituted_commitments.insert(first_identifier.clone(), second_commitment.clone());

    substituted_commitments.insert(second_identifier, second_commitment);

    let digest = AuthorizationBinding::from_authorization(&auth).digest();

    let modified_signing_package =
        frost::SigningPackage::new(substituted_commitments, digest.as_slice());

    let session = sessions
        .into_iter()
        .find(|(identifier, _)| identifier == &first_identifier)
        .expect("First signing session missing")
        .1;

    let key_package = key_packages
        .get(&first_identifier)
        .expect("First key package missing");

    let result = complete_authorized_signing(
        &auth,
        &gate,
        session,
        &modified_signing_package,
        key_package,
    );

    assert!(matches!(
        result,
        Err(SignerError::SigningPackageCommitmentMismatch)
    ));
}
