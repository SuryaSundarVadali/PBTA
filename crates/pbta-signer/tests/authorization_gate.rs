use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use alloy_primitives::{Address, B256, U256};
use frost_secp256k1 as frost;
use pbta_signer::{
    begin_persistent_authorized_signing, complete_persistent_authorized_signing,
    resume_persistent_authorized_signing, AuthorizationBinding, AuthorizationGateError,
    LocalAuthorizationGate, NonceStore, NonceStoreError, PersistentAuthorizedSigningSession,
    SignerError,
};
use pbta_types::AuthorizationV1;
use zeroize::Zeroizing;

static NEXT_DATABASE_ID: AtomicU64 = AtomicU64::new(1);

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
        _signer_identifier: &[u8],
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
        _signer_identifier: &[u8],
    ) -> Result<(), AuthorizationGateError> {
        Err(AuthorizationGateError::Denied)
    }
}

/// Approves round one, then rejects the round-two recheck.
struct ApproveOnceGate {
    calls: Cell<usize>,
}

impl ApproveOnceGate {
    fn new() -> Self {
        Self {
            calls: Cell::new(0),
        }
    }
}

impl LocalAuthorizationGate for ApproveOnceGate {
    fn verify_approval(
        &self,
        _binding: &AuthorizationBinding,
        _signer_identifier: &[u8],
    ) -> Result<(), AuthorizationGateError> {
        let calls = self.calls.get();
        self.calls.set(calls + 1);

        if calls == 0 {
            Ok(())
        } else {
            Err(AuthorizationGateError::Denied)
        }
    }
}

fn test_encryption_key() -> Zeroizing<[u8; 32]> {
    Zeroizing::new([0xA5; 32])
}

fn temporary_database_path() -> PathBuf {
    let id = NEXT_DATABASE_ID.fetch_add(1, Ordering::Relaxed);

    std::env::temp_dir().join(format!(
        "pbta-persistent-signer-{}-{id}.sqlite3",
        std::process::id(),
    ))
}

fn cleanup_database(path: &Path) {
    let _ = std::fs::remove_file(path);

    let wal = PathBuf::from(format!("{}-wal", path.display()));
    let shm = PathBuf::from(format!("{}-shm", path.display()));

    let _ = std::fs::remove_file(wal);
    let _ = std::fs::remove_file(shm);
}

fn generate_two_of_two_key_packages() -> (
    BTreeMap<frost::Identifier, frost::keys::KeyPackage>,
    frost::keys::PublicKeyPackage,
) {
    let rng = rand::rngs::OsRng;

    let (secret_shares, public_key_package) =
        frost::keys::generate_with_dealer(2, 2, frost::keys::IdentifierList::Default, rng)
            .expect("FROST key generation failed");

    let mut key_packages = BTreeMap::new();

    for (identifier, secret_share) in secret_shares {
        let package =
            frost::keys::KeyPackage::try_from(secret_share).expect("Key package conversion failed");

        key_packages.insert(identifier, package);
    }

    assert_eq!(key_packages.len(), 2);

    (key_packages, public_key_package)
}

/// Prepares one participant's persistent session.
///
/// The one-entry signing package is used only in tests that reject a request
/// before FROST round two. The successful end-to-end test uses both signers.
fn prepare_one_pending_session<G: LocalAuthorizationGate>(
    authorization: &AuthorizationV1,
    gate: &G,
    path: &Path,
) -> (
    frost::Identifier,
    frost::keys::KeyPackage,
    NonceStore,
    PersistentAuthorizedSigningSession,
    frost::SigningPackage,
) {
    let (key_packages, _) = generate_two_of_two_key_packages();

    let (identifier, key_package) = key_packages
        .into_iter()
        .next()
        .expect("Missing FROST participant");

    let mut store =
        NonceStore::open(path, test_encryption_key()).expect("Nonce database creation failed");

    let mut rng = rand::rngs::OsRng;

    let session = begin_persistent_authorized_signing(
        authorization,
        gate,
        &key_package,
        &mut store,
        &mut rng,
    )
    .expect("Persistent round one failed");

    let mut commitments = BTreeMap::new();

    commitments.insert(identifier, *session.commitments());

    let digest = AuthorizationBinding::from_authorization(authorization).digest();

    let signing_package = frost::SigningPackage::new(commitments, digest.as_slice());

    (identifier, key_package, store, session, signing_package)
}

fn assert_authorization_mutation_rejected<F>(mutate: F)
where
    F: FnOnce(&mut AuthorizationV1),
{
    let authorization = sample_authorization();
    let gate = ExactApprovalGate::new(&authorization);
    let path = temporary_database_path();

    let (identifier, key_package, mut store, session, signing_package) =
        prepare_one_pending_session(&authorization, &gate, &path);

    let expected_commitment = signing_package
        .signing_commitment(&identifier)
        .expect("Original participant commitment missing");

    let mut modified_authorization = authorization.clone();
    mutate(&mut modified_authorization);

    let result = complete_persistent_authorized_signing(
        &modified_authorization,
        &gate,
        session,
        &signing_package,
        &key_package,
        &mut store,
    );

    assert!(matches!(
        result,
        Err(SignerError::AuthorizationChangedBetweenRounds)
    ));

    // The failed authorization check must not consume the nonce.
    let resumed = resume_persistent_authorized_signing(&authorization, &gate, &key_package, &store)
        .expect("Original pending nonce should remain recoverable");

    assert_eq!(resumed.commitments(), &expected_commitment);

    drop(store);
    cleanup_database(&path);
}

#[test]
fn persistent_two_of_two_signing_survives_both_signers_restarting() {
    let authorization = sample_authorization();
    let gate = ExactApprovalGate::new(&authorization);

    let (key_packages, public_key_package) = generate_two_of_two_key_packages();

    let digest = AuthorizationBinding::from_authorization(&authorization).digest();

    let mut paths = BTreeMap::new();
    let mut initial_stores = BTreeMap::new();
    let mut initial_sessions = BTreeMap::new();
    let mut commitments = BTreeMap::new();

    // Round one: each participant writes its nonce to its own database.
    for (identifier, key_package) in &key_packages {
        let path = temporary_database_path();

        let mut store = NonceStore::open(&path, test_encryption_key())
            .expect("Participant nonce database creation failed");

        let mut rng = rand::rngs::OsRng;

        let session = begin_persistent_authorized_signing(
            &authorization,
            &gate,
            key_package,
            &mut store,
            &mut rng,
        )
        .expect("Persistent round one failed");

        commitments.insert(*identifier, *session.commitments());

        paths.insert(*identifier, path);
        initial_sessions.insert(*identifier, session);
        initial_stores.insert(*identifier, store);
    }

    assert_eq!(commitments.len(), 2);

    // Simulate both signer processes terminating.
    drop(initial_sessions);
    drop(initial_stores);

    // The coordinator constructs its signing package from the commitments.
    let signing_package = frost::SigningPackage::new(commitments, digest.as_slice());

    // Simulate both signer processes restarting with the same secure keys.
    let mut reopened_stores = BTreeMap::new();
    let mut recovered_sessions = BTreeMap::new();

    for (identifier, key_package) in &key_packages {
        let path = paths
            .get(identifier)
            .expect("Participant database path missing");

        let store = NonceStore::open(path, test_encryption_key())
            .expect("Participant database reopen failed");

        let session =
            resume_persistent_authorized_signing(&authorization, &gate, key_package, &store)
                .expect("Persistent session recovery failed");

        recovered_sessions.insert(*identifier, session);
        reopened_stores.insert(*identifier, store);
    }

    // Round two: every signer consumes its own nonce exactly once.
    let mut signature_shares = BTreeMap::new();

    for (identifier, session) in recovered_sessions {
        let key_package = key_packages
            .get(&identifier)
            .expect("Participant key package missing");

        let store = reopened_stores
            .get_mut(&identifier)
            .expect("Participant nonce store missing");

        let signature_share = complete_persistent_authorized_signing(
            &authorization,
            &gate,
            session,
            &signing_package,
            key_package,
            store,
        )
        .expect("Persistent FROST round two failed");

        signature_shares.insert(identifier, signature_share);

        // Even after the process restarted, the consumed record cannot
        // be resumed or used a second time.
        let repeated_resume =
            resume_persistent_authorized_signing(&authorization, &gate, key_package, store);

        assert!(matches!(
            repeated_resume,
            Err(SignerError::NonceStore(NonceStoreError::AlreadyConsumed))
        ));
    }

    assert_eq!(signature_shares.len(), 2);

    let signature = frost::aggregate(&signing_package, &signature_shares, &public_key_package)
        .expect("FROST aggregation failed");

    public_key_package
        .verifying_key()
        .verify(digest.as_slice(), &signature)
        .expect("Final persistent FROST signature is invalid");

    drop(reopened_stores);

    for path in paths.values() {
        cleanup_database(path);
    }
}

#[test]
fn rejected_authorization_does_not_persist_a_nonce() {
    let authorization = sample_authorization();
    let gate = RejectGate;
    let path = temporary_database_path();

    let (key_packages, _) = generate_two_of_two_key_packages();

    let (_, key_package) = key_packages
        .into_iter()
        .next()
        .expect("Missing FROST participant");

    let mut store =
        NonceStore::open(&path, test_encryption_key()).expect("Nonce database creation failed");

    let mut rng = rand::rngs::OsRng;

    let result = begin_persistent_authorized_signing(
        &authorization,
        &gate,
        &key_package,
        &mut store,
        &mut rng,
    );

    assert!(matches!(
        result,
        Err(SignerError::Gate(AuthorizationGateError::Denied))
    ));

    // A valid gate cannot recover a session that was never persisted.
    let valid_gate = ExactApprovalGate::new(&authorization);

    let resume_result =
        resume_persistent_authorized_signing(&authorization, &valid_gate, &key_package, &store);

    assert!(matches!(
        resume_result,
        Err(SignerError::NonceStore(NonceStoreError::NotFound))
    ));

    drop(store);
    cleanup_database(&path);
}

#[test]
fn local_gate_is_rechecked_before_nonce_consumption() {
    let authorization = sample_authorization();
    let gate = ApproveOnceGate::new();
    let path = temporary_database_path();

    let (identifier, key_package, mut store, session, signing_package) =
        prepare_one_pending_session(&authorization, &gate, &path);

    let result = complete_persistent_authorized_signing(
        &authorization,
        &gate,
        session,
        &signing_package,
        &key_package,
        &mut store,
    );

    assert!(matches!(
        result,
        Err(SignerError::Gate(AuthorizationGateError::Denied))
    ));

    // The local gate rejected round two before the nonce was consumed.
    let valid_gate = ExactApprovalGate::new(&authorization);

    let resumed =
        resume_persistent_authorized_signing(&authorization, &valid_gate, &key_package, &store)
            .expect("Pending nonce should remain recoverable");

    assert_eq!(
        resumed.commitments(),
        &signing_package
            .signing_commitment(&identifier)
            .expect("Commitment missing")
    );

    drop(store);
    cleanup_database(&path);
}

#[test]
fn modified_policy_id_is_rejected_without_consuming_nonce() {
    assert_authorization_mutation_rejected(|auth| {
        auth.policy_id = B256::from([0x91; 32]);
    });
}

#[test]
fn modified_input_commitment_root_is_rejected_without_consuming_nonce() {
    assert_authorization_mutation_rejected(|auth| {
        auth.input_commitment_root = B256::from([0x92; 32]);
    });
}

#[test]
fn modified_session_id_is_rejected_without_consuming_nonce() {
    assert_authorization_mutation_rejected(|auth| {
        auth.session_id = B256::from([0x93; 32]);
    });
}

#[test]
fn coordinator_message_substitution_is_rejected_without_consuming_nonce() {
    let authorization = sample_authorization();
    let gate = ExactApprovalGate::new(&authorization);
    let path = temporary_database_path();

    let (identifier, key_package, mut store, session, _correct_package) =
        prepare_one_pending_session(&authorization, &gate, &path);

    let mut commitments = BTreeMap::new();

    commitments.insert(identifier, *session.commitments());

    let wrong_message = [0x99_u8; 32];

    let modified_package = frost::SigningPackage::new(commitments, &wrong_message);

    let result = complete_persistent_authorized_signing(
        &authorization,
        &gate,
        session,
        &modified_package,
        &key_package,
        &mut store,
    );

    assert!(matches!(
        result,
        Err(SignerError::SigningPackageMessageMismatch)
    ));

    let resumed = resume_persistent_authorized_signing(&authorization, &gate, &key_package, &store)
        .expect("Pending nonce should remain recoverable");

    assert_eq!(
        resumed.commitments(),
        &modified_package
            .signing_commitment(&identifier)
            .expect("Commitment missing")
    );

    drop(store);
    cleanup_database(&path);
}

#[test]
fn substituted_participant_commitment_is_rejected_without_consuming_nonce() {
    let authorization = sample_authorization();
    let gate = ExactApprovalGate::new(&authorization);
    let (key_packages, _) = generate_two_of_two_key_packages();

    let mut paths = BTreeMap::new();
    let mut stores = BTreeMap::new();
    let mut sessions = BTreeMap::new();

    for (identifier, key_package) in &key_packages {
        let path = temporary_database_path();

        let mut store =
            NonceStore::open(&path, test_encryption_key()).expect("Nonce database creation failed");

        let mut rng = rand::rngs::OsRng;

        let session = begin_persistent_authorized_signing(
            &authorization,
            &gate,
            key_package,
            &mut store,
            &mut rng,
        )
        .expect("Persistent round one failed");

        paths.insert(*identifier, path);
        stores.insert(*identifier, store);
        sessions.insert(*identifier, session);
    }

    let identifiers: Vec<_> = sessions.keys().copied().collect();

    let first = identifiers[0];
    let second = identifiers[1];

    // Preserve both original commitments for the post-rejection checks.
    let first_commitment = *sessions
        .get(&first)
        .expect("First session missing")
        .commitments();

    let second_commitment = *sessions
        .get(&second)
        .expect("Second session missing")
        .commitments();

    // Deliberately substitute participant two's commitment under both IDs.
    let mut substituted_commitments = BTreeMap::new();

    substituted_commitments.insert(first, second_commitment);
    substituted_commitments.insert(second, second_commitment);

    let digest = AuthorizationBinding::from_authorization(&authorization).digest();

    let modified_package = frost::SigningPackage::new(substituted_commitments, digest.as_slice());

    let first_session = sessions.remove(&first).expect("First session missing");

    let first_key_package = key_packages.get(&first).expect("First key package missing");

    let first_store = stores.get_mut(&first).expect("First nonce store missing");

    let result = complete_persistent_authorized_signing(
        &authorization,
        &gate,
        first_session,
        &modified_package,
        first_key_package,
        first_store,
    );

    assert!(matches!(
        result,
        Err(SignerError::SigningPackageCommitmentMismatch)
    ));

    // The rejected substitution must not consume participant one's nonce.
    let resumed =
        resume_persistent_authorized_signing(&authorization, &gate, first_key_package, first_store)
            .expect("First participant's pending nonce should remain recoverable");

    // Compare against participant one's ORIGINAL commitment.
    assert_eq!(resumed.commitments(), &first_commitment);

    drop(stores);

    for path in paths.values() {
        cleanup_database(path);
    }
}
