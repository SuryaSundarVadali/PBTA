#![forbid(unsafe_code)]

//! Encrypted, durable storage for one-time FROST signing nonces.
//!
//! IMPORTANT:
//! - Encryption keys must be supplied by an external secure key manager.
//! - Nonce records are never deleted by this API.
//! - A nonce is marked consumed durably before it is returned.
//! - SQLite backup rollback is not prevented by this module.
/// Encrypted persistent storage for one FROST participant.
///
/// Each participant must use a separate database file and an independently
/// provisioned encryption key. The current schema uses session_id as its
/// primary key.
///
/// The encryption key must come from an external secure key manager.
use std::fs::OpenOptions;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::B256;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use frost_secp256k1 as frost;
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use zeroize::Zeroizing;

use crate::tpm_anchor::{
    advance_sqlite_anchor, initialize_sqlite_anchor, verify_sqlite_anchor, MonotonicAnchor,
    TpmAnchorError, NONCE_ANCHOR_TABLE,
};

/// Domain separation for encrypted nonce-record associated data.
const NONCE_STORE_AAD_TAG: &[u8] = b"PBTA-FROST-NONCE-v1";

/// Format tag for the encrypted FROST nonce payload.
///
/// Changing the pinned FROST serialization version requires a new tag.
const NONCE_SERIALIZATION_TAG: &[u8] = b"PBTA-FROST-SECP256K1-SHA256-3.0.0\0";

/// Nonce record state: available for a signing operation.
const STATE_PENDING: i64 = 0;

/// Nonce record state: permanently unavailable for another signing operation.
const STATE_CONSUMED: i64 = 1;

/// Length of an XChaCha20-Poly1305 encryption nonce.
const ENCRYPTION_NONCE_LENGTH: usize = 24;

/// Errors returned by the persistent nonce store.
#[derive(Debug)]
pub enum NonceStoreError {
    Database(rusqlite::Error),
    Io(std::io::Error),
    Frost(frost::Error),

    /// An existing session ID or nonce commitment was encountered.
    DuplicateRecord,

    /// The requested session ID does not exist.
    NotFound,

    /// The nonce has already been consumed.
    AlreadyConsumed,

    /// The digest or signer identity does not match the stored record.
    BindingMismatch,

    /// Encryption or decryption could not be completed.
    EncryptionFailed,

    /// The AEAD authentication tag did not verify.
    AuthenticationFailed,

    /// The stored record has an invalid structure.
    InvalidRecord,

    /// The external monotonic counter and SQLite state disagree.
    Anchor(TpmAnchorError),
}

impl std::fmt::Display for NonceStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for NonceStoreError {}

impl From<rusqlite::Error> for NonceStoreError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Database(error)
    }
}

impl From<std::io::Error> for NonceStoreError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<TpmAnchorError> for NonceStoreError {
    fn from(error: TpmAnchorError) -> Self {
        Self::Anchor(error)
    }
}

struct StoredNonceRecord {
    authorization_digest: Vec<u8>,
    signer_identifier: Vec<u8>,
    encryption_nonce: Vec<u8>,
    commitments: Vec<u8>,
    ciphertext: Vec<u8>,
    state: i64,
}

/// Encrypted persistent storage for one signer's FROST nonces.
///
/// The encryption key is held in zeroizing memory. It must not be stored
/// in this SQLite database or hardcoded into the application.
pub struct NonceStore {
    connection: Connection,
    encryption_key: Zeroizing<[u8; 32]>,
    anchor: Option<Arc<dyn MonotonicAnchor>>,
}

impl NonceStore {
    /// Opens or creates a persistent nonce database.
    ///
    /// `encryption_key` must be a securely provisioned 32-byte key.
    /// The caller transfers ownership of the zeroizing key buffer.
    pub fn open(
        path: impl AsRef<Path>,
        encryption_key: Zeroizing<[u8; 32]>,
    ) -> Result<Self, NonceStoreError> {
        let path = path.as_ref();

        // Create the database file with restrictive permissions.
        let mut options = OpenOptions::new();

        options.create(true).truncate(false).read(true).write(true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }

        let file = options.open(path)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }

        drop(file);

        let connection = Connection::open(path)?;

        connection.busy_timeout(Duration::from_secs(5))?;

        // FULL synchronous mode requests durable WAL commits.
        // WAL mode permits safe SQLite reader/writer coordination.
        connection.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA trusted_schema = OFF;
            ",
        )?;

        connection.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS frost_nonce_records (
                session_id BLOB NOT NULL PRIMARY KEY
                    CHECK(length(session_id) = 32),

                authorization_digest BLOB NOT NULL
                    CHECK(length(authorization_digest) = 32),

                signer_identifier BLOB NOT NULL,

                encryption_nonce BLOB NOT NULL
                    CHECK(length(encryption_nonce) = 24),

                commitments BLOB NOT NULL UNIQUE,

                ciphertext BLOB NOT NULL,

                state INTEGER NOT NULL
                    CHECK(state IN (0, 1))
            ) WITHOUT ROWID;

            -- Permit only PENDING -> CONSUMED transitions.
            CREATE TRIGGER IF NOT EXISTS frost_nonce_state_monotonic
            BEFORE UPDATE OF state ON frost_nonce_records
            WHEN NOT (
                (OLD.state = 0 AND NEW.state = 1)
                OR OLD.state = NEW.state
            )
            BEGIN
                SELECT RAISE(ABORT, 'invalid nonce state transition');
            END;

            -- Prevent deletion of nonce tombstones through this database.
            CREATE TRIGGER IF NOT EXISTS frost_nonce_no_delete
            BEFORE DELETE ON frost_nonce_records
            BEGIN
                SELECT RAISE(ABORT, 'nonce records cannot be deleted');
            END;

            -- Nonce record metadata and encrypted payload are immutable.
            CREATE TRIGGER IF NOT EXISTS frost_nonce_immutable_fields
            BEFORE UPDATE OF
                session_id,
                authorization_digest,
                signer_identifier,
                encryption_nonce,
                commitments,
                ciphertext
            ON frost_nonce_records
            BEGIN
                SELECT RAISE(ABORT, 'nonce record payload is immutable');
            END;
            ",
        )?;

        Ok(Self {
            connection,
            encryption_key,
            anchor: None,
        })
    }

    /// Opens a nonce store anchored to a hardware or externally managed
    /// monotonic counter. Use a dedicated NV counter for this nonce database;
    /// do not reuse the MPC receipt database's counter.
    pub fn open_anchored(
        path: impl AsRef<Path>,
        encryption_key: Zeroizing<[u8; 32]>,
        anchor: Arc<dyn MonotonicAnchor>,
    ) -> Result<Self, NonceStoreError> {
        let mut store = Self::open(path, encryption_key)?;
        initialize_sqlite_anchor(&store.connection, NONCE_ANCHOR_TABLE, anchor.as_ref())?;
        store.anchor = Some(anchor);
        Ok(store)
    }

    fn verify_anchor(&self) -> Result<(), NonceStoreError> {
        if let Some(anchor) = self.anchor.as_ref() {
            verify_sqlite_anchor(&self.connection, NONCE_ANCHOR_TABLE, anchor.as_ref())?;
        }
        Ok(())
    }

    /// Encrypts and durably stores a new pending nonce.
    ///
    /// The returned commitment is safe to publish only after this method
    /// returns successfully.
    ///
    /// Both the session ID and the serialized nonce commitment are unique
    /// within this database.
    pub(crate) fn store_pending(
        &mut self,
        session_id: B256,
        authorization_digest: B256,
        signer_identifier: &frost::Identifier,
        nonces: &frost::round1::SigningNonces,
    ) -> Result<frost::round1::SigningCommitments, NonceStoreError> {
        let signer_bytes = signer_identifier.serialize();

        let serialized_nonces = Zeroizing::new(nonces.serialize().map_err(NonceStoreError::Frost)?);

        let mut plaintext = Zeroizing::new(Vec::with_capacity(
            NONCE_SERIALIZATION_TAG.len() + serialized_nonces.len(),
        ));

        plaintext.extend_from_slice(NONCE_SERIALIZATION_TAG);
        plaintext.extend_from_slice(serialized_nonces.as_slice());

        let commitments = nonces
            .commitments()
            .serialize()
            .map_err(NonceStoreError::Frost)?;

        let mut encryption_nonce = [0u8; ENCRYPTION_NONCE_LENGTH];

        let mut rng = rand::rngs::OsRng;
        rng.fill_bytes(&mut encryption_nonce);

        let aad = associated_data(
            session_id,
            authorization_digest,
            &signer_bytes,
            &commitments,
        );

        let cipher = XChaCha20Poly1305::new_from_slice(&self.encryption_key[..])
            .map_err(|_| NonceStoreError::EncryptionFailed)?;

        let xnonce = XNonce::from(encryption_nonce);

        let ciphertext = cipher
            .encrypt(
                &xnonce,
                Payload {
                    msg: plaintext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| NonceStoreError::EncryptionFailed)?;

        // The insertion is committed before the commitment is returned.
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(anchor) = self.anchor.as_ref() {
            verify_sqlite_anchor(&transaction, NONCE_ANCHOR_TABLE, anchor.as_ref())?;
        }

        let inserted = transaction.execute(
            "
            INSERT INTO frost_nonce_records (
                session_id,
                authorization_digest,
                signer_identifier,
                encryption_nonce,
                commitments,
                ciphertext,
                state
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT DO NOTHING
            ",
            params![
                session_id.as_slice(),
                authorization_digest.as_slice(),
                signer_bytes,
                encryption_nonce.as_slice(),
                commitments,
                ciphertext,
                STATE_PENDING,
            ],
        )?;

        if inserted != 1 {
            return Err(NonceStoreError::DuplicateRecord);
        }
        if let Some(anchor) = self.anchor.as_ref() {
            advance_sqlite_anchor(&transaction, NONCE_ANCHOR_TABLE, anchor.as_ref())?;
        }

        transaction.commit()?;

        Ok(*nonces.commitments())
    }

    /// Recovers a pending public commitment after a process restart.
    ///
    /// This method does not consume the nonce or return secret nonce
    /// material. It decrypts the record internally, checks the recovered
    /// commitment against the stored public commitment, then drops the
    /// secret nonce object.
    pub(crate) fn pending_commitments(
        &self,
        session_id: B256,
        authorization_digest: B256,
        signer_identifier: &frost::Identifier,
    ) -> Result<frost::round1::SigningCommitments, NonceStoreError> {
        self.verify_anchor()?;
        let record = read_record(&self.connection, session_id)?;

        validate_pending_record(&record, authorization_digest, signer_identifier)?;

        let commitments = frost::round1::SigningCommitments::deserialize(&record.commitments)
            .map_err(NonceStoreError::Frost)?;

        Ok(commitments)
    }

    /// Atomically consumes a pending nonce and returns its secret material.
    ///
    /// The state transition is committed before decryption and before the
    /// caller can invoke FROST round two.
    ///
    /// If decryption or deserialization subsequently fails, the nonce
    /// remains consumed. It must never be retried.
    pub(crate) fn consume_pending(
        &mut self,
        session_id: B256,
        authorization_digest: B256,
        signer_identifier: &frost::Identifier,
    ) -> Result<frost::round1::SigningNonces, NonceStoreError> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(anchor) = self.anchor.as_ref() {
            verify_sqlite_anchor(&transaction, NONCE_ANCHOR_TABLE, anchor.as_ref())?;
        }

        let record = read_record(&transaction, session_id)?;

        validate_pending_record(&record, authorization_digest, signer_identifier)?;

        let updated = transaction.execute(
            "
            UPDATE frost_nonce_records
            SET state = ?1
            WHERE session_id = ?2 AND state = ?3
            ",
            params![STATE_CONSUMED, session_id.as_slice(), STATE_PENDING,],
        )?;

        if updated != 1 {
            return Err(NonceStoreError::AlreadyConsumed);
        }
        if let Some(anchor) = self.anchor.as_ref() {
            advance_sqlite_anchor(&transaction, NONCE_ANCHOR_TABLE, anchor.as_ref())?;
        }

        // This commit is the one-time consumption boundary. The external
        // monotonic counter is advanced first; a crash before this commit
        // leaves a detectable mismatch and the store fails closed on reopen.
        transaction.commit()?;

        // Do not decrypt or expose nonce material before the durable
        // consumption transition has completed.
        let nonces = self.decrypt_record(session_id, authorization_digest, &record)?;

        let recovered_commitments = nonces
            .commitments()
            .serialize()
            .map_err(NonceStoreError::Frost)?;

        if recovered_commitments != record.commitments {
            return Err(NonceStoreError::InvalidRecord);
        }

        Ok(nonces)
    }

    fn decrypt_record(
        &self,
        session_id: B256,
        authorization_digest: B256,
        record: &StoredNonceRecord,
    ) -> Result<frost::round1::SigningNonces, NonceStoreError> {
        let encryption_nonce: [u8; ENCRYPTION_NONCE_LENGTH] = record
            .encryption_nonce
            .as_slice()
            .try_into()
            .map_err(|_| NonceStoreError::InvalidRecord)?;

        let aad = associated_data(
            session_id,
            authorization_digest,
            &record.signer_identifier,
            &record.commitments,
        );

        let cipher = XChaCha20Poly1305::new_from_slice(&self.encryption_key[..])
            .map_err(|_| NonceStoreError::EncryptionFailed)?;

        let xnonce = XNonce::from(encryption_nonce);

        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    &xnonce,
                    Payload {
                        msg: &record.ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| NonceStoreError::AuthenticationFailed)?,
        );

        let serialized_nonces = plaintext
            .strip_prefix(NONCE_SERIALIZATION_TAG)
            .ok_or(NonceStoreError::InvalidRecord)?;

        frost::round1::SigningNonces::deserialize(serialized_nonces).map_err(NonceStoreError::Frost)
    }
}

fn associated_data(
    session_id: B256,
    authorization_digest: B256,
    signer_identifier: &[u8],
    commitments: &[u8],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        NONCE_STORE_AAD_TAG.len() + 32 + 32 + signer_identifier.len() + commitments.len(),
    );

    aad.extend_from_slice(NONCE_STORE_AAD_TAG);
    aad.extend_from_slice(session_id.as_slice());
    aad.extend_from_slice(authorization_digest.as_slice());
    aad.extend_from_slice(signer_identifier);
    aad.extend_from_slice(commitments);

    aad
}

fn read_record(
    connection: &Connection,
    session_id: B256,
) -> Result<StoredNonceRecord, NonceStoreError> {
    connection
        .query_row(
            "
            SELECT
                authorization_digest,
                signer_identifier,
                encryption_nonce,
                commitments,
                ciphertext,
                state
            FROM frost_nonce_records
            WHERE session_id = ?1
            ",
            params![session_id.as_slice()],
            |row| {
                Ok(StoredNonceRecord {
                    authorization_digest: row.get(0)?,
                    signer_identifier: row.get(1)?,
                    encryption_nonce: row.get(2)?,
                    commitments: row.get(3)?,
                    ciphertext: row.get(4)?,
                    state: row.get(5)?,
                })
            },
        )
        .optional()?
        .ok_or(NonceStoreError::NotFound)
}

fn validate_pending_record(
    record: &StoredNonceRecord,
    authorization_digest: B256,
    signer_identifier: &frost::Identifier,
) -> Result<(), NonceStoreError> {
    if record.authorization_digest.as_slice() != authorization_digest.as_slice()
        || record.signer_identifier != signer_identifier.serialize()
    {
        return Err(NonceStoreError::BindingMismatch);
    }

    match record.state {
        STATE_PENDING => Ok(()),
        STATE_CONSUMED => Err(NonceStoreError::AlreadyConsumed),
        _ => Err(NonceStoreError::InvalidRecord),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::{Path, PathBuf};

    use alloy_primitives::B256;
    use frost_secp256k1 as frost;
    use rand::RngCore;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct TestMonotonicAnchor(Mutex<[u8; 32]>);

    impl MonotonicAnchor for TestMonotonicAnchor {
        fn read(&self) -> Result<[u8; 32], TpmAnchorError> {
            Ok(*self.0.lock().unwrap())
        }
        fn extend(&self, value: &[u8; 32]) -> Result<(), TpmAnchorError> {
            use sha2::Digest;
            let mut current = self.0.lock().unwrap();
            let mut hasher = sha2::Sha256::new();
            hasher.update(*current);
            hasher.update(value);
            *current = hasher.finalize().into();
            Ok(())
        }
    }

    const TEST_KEY: [u8; 32] = [0xA5; 32];

    fn test_key() -> Zeroizing<[u8; 32]> {
        Zeroizing::new(TEST_KEY)
    }

    fn temporary_database_path() -> PathBuf {
        let mut rng = rand::rngs::OsRng;
        let suffix = rng.next_u64();

        std::env::temp_dir().join(format!(
            "pbta-nonce-store-{}-{suffix}.sqlite3",
            std::process::id()
        ))
    }

    fn cleanup_database(path: &Path) {
        let _ = std::fs::remove_file(path);

        let wal = PathBuf::from(format!("{}-wal", path.display()));
        let shm = PathBuf::from(format!("{}-shm", path.display()));

        let _ = std::fs::remove_file(wal);
        let _ = std::fs::remove_file(shm);
    }

    fn fresh_frost_nonce() -> (
        frost::Identifier,
        frost::round1::SigningNonces,
        frost::round1::SigningCommitments,
    ) {
        let mut rng = rand::rngs::OsRng;

        let (secret_shares, _) =
            frost::keys::generate_with_dealer(2, 2, frost::keys::IdentifierList::Default, rng)
                .expect("FROST key generation failed");

        let (identifier, secret_share) = secret_shares
            .into_iter()
            .next()
            .expect("Missing FROST secret share");

        let key_package =
            frost::keys::KeyPackage::try_from(secret_share).expect("Key package conversion failed");

        let (nonces, commitments) = frost::round1::commit(key_package.signing_share(), &mut rng);

        (identifier, nonces, commitments)
    }

    #[test]
    fn nonce_survives_reopen_and_can_only_be_consumed_once() {
        let path = temporary_database_path();

        let session_id = B256::from([0x11; 32]);
        let digest = B256::from([0x22; 32]);

        let (identifier, nonces, expected_commitments) = fresh_frost_nonce();

        {
            let mut store =
                NonceStore::open(&path, test_key()).expect("Nonce database creation failed");

            let stored_commitments = store
                .store_pending(session_id, digest, &identifier, &nonces)
                .expect("Nonce persistence failed");

            assert_eq!(stored_commitments, expected_commitments);
        }

        // Simulate process restart by dropping and reopening the store.
        let mut reopened =
            NonceStore::open(&path, test_key()).expect("Nonce database reopen failed");

        let recovered_commitments = reopened
            .pending_commitments(session_id, digest, &identifier)
            .expect("Pending commitment recovery failed");

        assert_eq!(recovered_commitments, expected_commitments);

        let recovered_nonces = reopened
            .consume_pending(session_id, digest, &identifier)
            .expect("Nonce consumption failed");

        assert_eq!(recovered_nonces.commitments(), &expected_commitments);

        let second_attempt = reopened.consume_pending(session_id, digest, &identifier);

        assert!(matches!(
            second_attempt,
            Err(NonceStoreError::AlreadyConsumed)
        ));

        drop(reopened);
        cleanup_database(&path);
    }

    #[test]
    fn tpm_anchored_nonce_store_detects_restored_database_snapshot() {
        let path = temporary_database_path();
        let counter = Arc::new(TestMonotonicAnchor::default());
        let anchor: Arc<dyn MonotonicAnchor> = counter.clone();
        let session_id = B256::from([0xD1; 32]);
        let digest = B256::from([0xD2; 32]);
        let (identifier, nonces, expected_commitments) = fresh_frost_nonce();

        {
            let mut store = NonceStore::open_anchored(&path, test_key(), Arc::clone(&anchor))
                .expect("anchored nonce store opens at counter zero");
            let commitments = store
                .store_pending(session_id, digest, &identifier, &nonces)
                .expect("anchored nonce reservation commits");
            assert_eq!(commitments, expected_commitments);
            let after_reserve = counter.read().unwrap();
            assert_ne!(after_reserve, [0u8; 32]);
            store
                .consume_pending(session_id, digest, &identifier)
                .expect("anchored nonce consumption commits");
            let after_consume = counter.read().unwrap();
            assert_ne!(after_consume, after_reserve);
        }

        // Emulate restoring a database snapshot taken after reservation but
        // before nonce consumption. The TPM NV Extend anchor remains at 2.
        let connection = Connection::open(&path).unwrap();
        connection
            .execute(
                "UPDATE pbta_nonce_anchor_state SET sequence = 1 WHERE id = 1",
                [],
            )
            .unwrap();
        drop(connection);

        let reopened = NonceStore::open_anchored(&path, test_key(), Arc::clone(&anchor));
        assert!(matches!(
            reopened,
            Err(NonceStoreError::Anchor(TpmAnchorError::AnchorMismatch))
        ));
        cleanup_database(&path);
    }

    #[test]
    fn duplicate_session_id_is_rejected() {
        let path = temporary_database_path();

        let session_id = B256::from([0x31; 32]);
        let digest = B256::from([0x32; 32]);

        let (identifier, first_nonces, _) = fresh_frost_nonce();
        let (_, second_nonces, _) = fresh_frost_nonce();

        let mut store =
            NonceStore::open(&path, test_key()).expect("Nonce database creation failed");

        store
            .store_pending(session_id, digest, &identifier, &first_nonces)
            .expect("First nonce persistence failed");

        let duplicate = store.store_pending(session_id, digest, &identifier, &second_nonces);

        assert!(matches!(duplicate, Err(NonceStoreError::DuplicateRecord)));

        drop(store);
        cleanup_database(&path);
    }

    #[test]
    fn duplicate_nonce_commitment_is_rejected() {
        let path = temporary_database_path();

        let first_session_id = B256::from([0x41; 32]);
        let second_session_id = B256::from([0x42; 32]);
        let digest = B256::from([0x43; 32]);

        let (identifier, nonces, _) = fresh_frost_nonce();

        let mut store =
            NonceStore::open(&path, test_key()).expect("Nonce database creation failed");

        store
            .store_pending(first_session_id, digest, &identifier, &nonces)
            .expect("First nonce persistence failed");

        let duplicate = store.store_pending(second_session_id, digest, &identifier, &nonces);

        assert!(matches!(duplicate, Err(NonceStoreError::DuplicateRecord)));

        drop(store);
        cleanup_database(&path);
    }

    #[test]
    fn incorrect_digest_or_signer_does_not_consume_nonce() {
        let path = temporary_database_path();

        let session_id = B256::from([0x51; 32]);
        let digest = B256::from([0x52; 32]);

        let (identifier, nonces, _) = fresh_frost_nonce();

        let wrong_digest = B256::from([0x99; 32]);
        let wrong_identifier =
            frost::Identifier::try_from(99_u16).expect("Invalid test identifier");

        let mut store =
            NonceStore::open(&path, test_key()).expect("Nonce database creation failed");

        store
            .store_pending(session_id, digest, &identifier, &nonces)
            .expect("Nonce persistence failed");

        assert!(matches!(
            store.consume_pending(session_id, wrong_digest, &identifier),
            Err(NonceStoreError::BindingMismatch)
        ));

        assert!(matches!(
            store.consume_pending(session_id, digest, &wrong_identifier),
            Err(NonceStoreError::BindingMismatch)
        ));

        // The failed binding attempts did not consume the legitimate record.
        assert!(store
            .consume_pending(session_id, digest, &identifier)
            .is_ok());

        drop(store);
        cleanup_database(&path);
    }

    #[cfg(unix)]
    #[test]
    fn database_file_is_created_with_restrictive_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let path = temporary_database_path();

        let store = NonceStore::open(&path, test_key()).expect("Nonce database creation failed");

        let metadata = std::fs::metadata(&path).expect("Database metadata unavailable");

        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

        drop(store);
        cleanup_database(&path);
    }
}

#[cfg(test)]
mod persistent_failure_tests {
    use super::*;

    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use zeroize::Zeroizing;

    static NEXT_ID: AtomicU64 = AtomicU64::new(1);

    fn test_key() -> Zeroizing<[u8; 32]> {
        Zeroizing::new([0xA5; 32])
    }

    fn temporary_path() -> PathBuf {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);

        std::env::temp_dir().join(format!(
            "pbta-nonce-failure-{}-{id}.sqlite3",
            std::process::id(),
        ))
    }

    fn cleanup(path: &std::path::Path) {
        let _ = std::fs::remove_file(path);

        let wal = PathBuf::from(format!("{}-wal", path.display()));
        let shm = PathBuf::from(format!("{}-shm", path.display()));

        let _ = std::fs::remove_file(wal);
        let _ = std::fs::remove_file(shm);
    }

    fn fresh_nonce() -> (frost::Identifier, frost::round1::SigningNonces) {
        let mut rng = rand::rngs::OsRng;

        let (secret_shares, _) =
            frost::keys::generate_with_dealer(2, 2, frost::keys::IdentifierList::Default, rng)
                .expect("FROST key generation failed");

        let (identifier, secret_share) = secret_shares
            .into_iter()
            .next()
            .expect("Missing FROST secret share");

        let key_package =
            frost::keys::KeyPackage::try_from(secret_share).expect("Key package conversion failed");

        let (nonces, _) = frost::round1::commit(key_package.signing_share(), &mut rng);

        (identifier, nonces)
    }

    #[test]
    fn wrong_encryption_key_burns_nonce_fail_closed() {
        let path = temporary_path();

        let session_id = B256::from([0xB1; 32]);
        let digest = B256::from([0xB2; 32]);

        let (identifier, nonces) = fresh_nonce();

        // Persist with the correct key.
        let mut correct_store =
            NonceStore::open(&path, test_key()).expect("Database creation failed");

        correct_store
            .store_pending(session_id, digest, &identifier, &nonces)
            .expect("Nonce persistence failed");

        drop(correct_store);

        // Simulate a wrong or unavailable key after restart.
        let mut wrong_key =
            NonceStore::open(&path, Zeroizing::new([0x5A; 32])).expect("Database reopen failed");

        let result = wrong_key.consume_pending(session_id, digest, &identifier);

        // Consumption is committed before decryption.
        assert!(matches!(result, Err(NonceStoreError::AuthenticationFailed)));

        drop(wrong_key);

        // Even the correct key cannot consume the already-burned nonce.
        let mut correct_again =
            NonceStore::open(&path, test_key()).expect("Database reopen failed");

        let retry = correct_again.consume_pending(session_id, digest, &identifier);

        assert!(matches!(retry, Err(NonceStoreError::AlreadyConsumed)));

        drop(correct_again);
        cleanup(&path);
    }

    #[test]
    fn separate_connections_cannot_consume_the_same_nonce_twice() {
        let path = temporary_path();

        let session_id = B256::from([0xC1; 32]);
        let digest = B256::from([0xC2; 32]);

        let (identifier, nonces) = fresh_nonce();

        // Two independent database connections.
        let mut first = NonceStore::open(&path, test_key()).expect("First connection failed");

        let mut second = NonceStore::open(&path, test_key()).expect("Second connection failed");

        first
            .store_pending(session_id, digest, &identifier, &nonces)
            .expect("Nonce persistence failed");

        // First connection wins the one-time consumption.
        first
            .consume_pending(session_id, digest, &identifier)
            .expect("First consumption failed");

        // Second connection sees the committed CONSUMED state.
        let second_attempt = second.consume_pending(session_id, digest, &identifier);

        assert!(matches!(
            second_attempt,
            Err(NonceStoreError::AlreadyConsumed)
        ));

        drop(first);
        drop(second);
        cleanup(&path);
    }
}
