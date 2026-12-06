#![forbid(unsafe_code)]

//! Durable DKG ceremony reservation and completion ledger.
//!
//! A ceremony ID is reserved before any network round begins and can never be
//! reused in this local ledger. An optional TPM NV-Extend/external monotonic
//! anchor detects restoration of an older SQLite snapshot. Interrupted
//! ceremonies remain PENDING and require a fresh ceremony ID.

use std::fs::{self, OpenOptions};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::B256;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

use crate::tpm_anchor::{
    advance_sqlite_anchor, initialize_sqlite_anchor, verify_sqlite_anchor, MonotonicAnchor,
    TpmAnchorError, DKG_ANCHOR_TABLE,
};

const STATE_PENDING: i64 = 0;
const STATE_COMPLETE: i64 = 1;

#[derive(Debug)]
pub enum DkgCeremonyStoreError {
    Io(std::io::Error),
    Database(rusqlite::Error),
    Anchor(TpmAnchorError),
    InvalidCeremony,
    AlreadyReserved,
    ContextMismatch,
    InvalidState,
}

impl std::fmt::Display for DkgCeremonyStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for DkgCeremonyStoreError {}
impl From<std::io::Error> for DkgCeremonyStoreError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}
impl From<rusqlite::Error> for DkgCeremonyStoreError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Database(value)
    }
}
impl From<TpmAnchorError> for DkgCeremonyStoreError {
    fn from(value: TpmAnchorError) -> Self {
        Self::Anchor(value)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DkgCeremonyState {
    Pending,
    Complete,
}

pub struct DkgCeremonyStore {
    connection: Connection,
    anchor: Option<Arc<dyn MonotonicAnchor>>,
}

impl DkgCeremonyStore {
    /// Development/test-only ledger without rollback detection.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, DkgCeremonyStoreError> {
        Self::open_inner(path.as_ref(), None)
    }

    /// Opens a ledger protected by its own hardware/external monotonic anchor.
    pub fn open_anchored(
        path: impl AsRef<Path>,
        anchor: Arc<dyn MonotonicAnchor>,
    ) -> Result<Self, DkgCeremonyStoreError> {
        Self::open_inner(path.as_ref(), Some(anchor))
    }

    fn open_inner(
        path: &Path,
        anchor: Option<Arc<dyn MonotonicAnchor>>,
    ) -> Result<Self, DkgCeremonyStoreError> {
        if let Some(parent) = path.parent() {
            let parent_existed = parent.exists();
            fs::create_dir_all(parent)?;

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;

                // Restrict only a newly created database directory.
                // Never change permissions on an existing shared directory
                // such as /tmp or a user's home directory.
                if !parent_existed {
                    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
                }

                let metadata = fs::symlink_metadata(parent)?;

                if !metadata.file_type().is_dir() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "DKG ceremony database parent must be a directory",
                    )
                    .into());
                }

                // Reject directories accessible by group or other users.
                if metadata.permissions().mode() & 0o077 != 0 {
                    return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "DKG ceremony database directory must have private permissions (0700 or stricter)",
                )
                .into());
                }
            }
        }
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
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        drop(file);

        let connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA trusted_schema = OFF;
             CREATE TABLE IF NOT EXISTS pbta_dkg_ceremonies (
                 ceremony_id BLOB NOT NULL PRIMARY KEY CHECK(length(ceremony_id) = 32),
                 context_hash BLOB NOT NULL CHECK(length(context_hash) = 32),
                 state INTEGER NOT NULL CHECK(state IN (0, 1)),
                 created_at INTEGER NOT NULL,
                 completed_at INTEGER
             ) WITHOUT ROWID;
             CREATE TRIGGER IF NOT EXISTS pbta_dkg_ceremonies_no_delete
             BEFORE DELETE ON pbta_dkg_ceremonies
             BEGIN SELECT RAISE(ABORT, 'DKG ceremony records cannot be deleted'); END;
             CREATE TRIGGER IF NOT EXISTS pbta_dkg_ceremonies_metadata_immutable
             BEFORE UPDATE OF ceremony_id, context_hash, created_at ON pbta_dkg_ceremonies
             BEGIN SELECT RAISE(ABORT, 'DKG ceremony metadata is immutable'); END;
             CREATE TRIGGER IF NOT EXISTS pbta_dkg_ceremonies_state_monotonic
             BEFORE UPDATE OF state ON pbta_dkg_ceremonies
             WHEN NOT (OLD.state = 0 AND NEW.state = 1)
             BEGIN SELECT RAISE(ABORT, 'invalid DKG ceremony state transition'); END;",
        )?;

        if let Some(counter) = anchor.as_ref() {
            initialize_sqlite_anchor(&connection, DKG_ANCHOR_TABLE, counter.as_ref())?;
        }
        Ok(Self { connection, anchor })
    }

    /// Reserves a ceremony before DKG starts. Duplicate IDs always fail,
    /// including IDs for incomplete ceremonies.
    pub fn reserve(
        &mut self,
        ceremony_id: B256,
        context_hash: B256,
    ) -> Result<(), DkgCeremonyStoreError> {
        if ceremony_id == B256::ZERO || context_hash == B256::ZERO {
            return Err(DkgCeremonyStoreError::InvalidCeremony);
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(anchor) = self.anchor.as_ref() {
            verify_sqlite_anchor(&transaction, DKG_ANCHOR_TABLE, anchor.as_ref())?;
        }
        let inserted = transaction.execute(
            "INSERT INTO pbta_dkg_ceremonies (ceremony_id, context_hash, state, created_at, completed_at) VALUES (?1, ?2, ?3, unixepoch(), NULL) ON CONFLICT DO NOTHING",
            params![ceremony_id.as_slice(), context_hash.as_slice(), STATE_PENDING],
        )?;
        if inserted != 1 {
            return Err(DkgCeremonyStoreError::AlreadyReserved);
        }
        if let Some(anchor) = self.anchor.as_ref() {
            advance_sqlite_anchor(&transaction, DKG_ANCHOR_TABLE, anchor.as_ref())?;
        }
        transaction.commit()?;
        Ok(())
    }

    /// Marks the exact reserved ceremony complete after the encrypted private
    /// package and public descriptor have been durably written.
    pub fn complete(
        &mut self,
        ceremony_id: B256,
        context_hash: B256,
    ) -> Result<(), DkgCeremonyStoreError> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(anchor) = self.anchor.as_ref() {
            verify_sqlite_anchor(&transaction, DKG_ANCHOR_TABLE, anchor.as_ref())?;
        }
        let stored_context: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT context_hash FROM pbta_dkg_ceremonies WHERE ceremony_id = ?1 AND state = ?2",
                params![ceremony_id.as_slice(), STATE_PENDING],
                |row| row.get(0),
            )
            .optional()?;
        let stored_context = stored_context.ok_or(DkgCeremonyStoreError::InvalidState)?;
        if stored_context.as_slice() != context_hash.as_slice() {
            return Err(DkgCeremonyStoreError::ContextMismatch);
        }
        let updated = transaction.execute(
            "UPDATE pbta_dkg_ceremonies SET state = ?1, completed_at = unixepoch() WHERE ceremony_id = ?2 AND state = ?3",
            params![STATE_COMPLETE, ceremony_id.as_slice(), STATE_PENDING],
        )?;
        if updated != 1 {
            return Err(DkgCeremonyStoreError::InvalidState);
        }
        if let Some(anchor) = self.anchor.as_ref() {
            advance_sqlite_anchor(&transaction, DKG_ANCHOR_TABLE, anchor.as_ref())?;
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn state(
        &self,
        ceremony_id: B256,
    ) -> Result<Option<DkgCeremonyState>, DkgCeremonyStoreError> {
        if let Some(anchor) = self.anchor.as_ref() {
            verify_sqlite_anchor(&self.connection, DKG_ANCHOR_TABLE, anchor.as_ref())?;
        }
        let state: Option<i64> = self
            .connection
            .query_row(
                "SELECT state FROM pbta_dkg_ceremonies WHERE ceremony_id = ?1",
                params![ceremony_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        match state {
            None => Ok(None),
            Some(STATE_PENDING) => Ok(Some(DkgCeremonyState::Pending)),
            Some(STATE_COMPLETE) => Ok(Some(DkgCeremonyState::Complete)),
            Some(_) => Err(DkgCeremonyStoreError::InvalidState),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[derive(Default)]
    struct MemoryAnchor(Mutex<[u8; 32]>);
    impl MonotonicAnchor for MemoryAnchor {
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

    fn path(label: &str) -> std::path::PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();

        let directory = std::env::temp_dir().join(format!(
            "pbta-m9-dkg-store-{label}-{}-{nonce}",
            std::process::id()
        ));

        fs::create_dir(&directory).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        }

        directory.join("ceremonies.sqlite3")
    }

    fn clean(path: &Path) {
        if let Some(parent) = path.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn anchored_ceremony_reservation_and_completion_are_monotonic() {
        let path = path("monotonic");
        let counter = Arc::new(MemoryAnchor::default());
        let ceremony = B256::from([0x31; 32]);
        let context = B256::from([0x32; 32]);
        let mut store = DkgCeremonyStore::open_anchored(&path, counter.clone()).unwrap();
        store.reserve(ceremony, context).unwrap();
        let after_reserve = counter.read().unwrap();
        assert_ne!(after_reserve, [0u8; 32]);
        assert_eq!(
            store.state(ceremony).unwrap(),
            Some(DkgCeremonyState::Pending)
        );
        assert!(matches!(
            store.reserve(ceremony, context),
            Err(DkgCeremonyStoreError::AlreadyReserved)
        ));
        store.complete(ceremony, context).unwrap();
        assert_ne!(counter.read().unwrap(), after_reserve);
        assert_eq!(
            store.state(ceremony).unwrap(),
            Some(DkgCeremonyState::Complete)
        );
        drop(store);
        clean(&path);
    }

    #[test]
    fn restored_ceremony_database_snapshot_is_detected() {
        let path = path("rollback");
        let counter = Arc::new(MemoryAnchor::default());
        let ceremony = B256::from([0x41; 32]);
        let context = B256::from([0x42; 32]);
        {
            let mut store = DkgCeremonyStore::open_anchored(&path, counter.clone()).unwrap();
            store.reserve(ceremony, context).unwrap();
            let after_reserve = counter.read().unwrap();
            assert_ne!(after_reserve, [0u8; 32]);
            store.complete(ceremony, context).unwrap();
            assert_ne!(counter.read().unwrap(), after_reserve);
        }
        let connection = Connection::open(&path).unwrap();
        connection
            .execute(
                "UPDATE pbta_dkg_anchor_state SET sequence = 1 WHERE id = 1",
                [],
            )
            .unwrap();
        drop(connection);
        assert!(matches!(
            DkgCeremonyStore::open_anchored(&path, counter),
            Err(DkgCeremonyStoreError::Anchor(
                TpmAnchorError::AnchorMismatch
            ))
        ));
        clean(&path);
    }

    #[test]
    fn pending_ceremony_cannot_be_reused_or_completed_under_another_context() {
        let path = path("pending");
        let ceremony = B256::from([0x51; 32]);
        let context = B256::from([0x52; 32]);
        let mut store = DkgCeremonyStore::open(&path).unwrap();
        store.reserve(ceremony, context).unwrap();
        assert!(matches!(
            store.complete(ceremony, B256::from([0x53; 32])),
            Err(DkgCeremonyStoreError::ContextMismatch)
        ));
        assert!(matches!(
            store.reserve(ceremony, context),
            Err(DkgCeremonyStoreError::AlreadyReserved)
        ));
        assert_eq!(
            store.state(ceremony).unwrap(),
            Some(DkgCeremonyState::Pending)
        );
        drop(store);
        clean(&path);
    }
}
