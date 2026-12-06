#![forbid(unsafe_code)]

//! TPM 2.0 NV-Extend-backed rollback detection for signer-local SQLite state.
//!
//! Each database maintains an append-only event journal. After a database
//! mutation, the signer hashes the complete post-mutation state of the
//! protected table and extends that digest into a TPM NV Extend index. The
//! journal records each state digest and the expected SHA-256 extend chain.
//! On open/use, the application replays the journal, hashes the current table,
//! and compares the result with the TPM value.
//!
//! Restoring an older SQLite snapshot (including changing its sequence field)
//! cannot recreate the later TPM extend value without finding a SHA-256
//! preimage. A crash after TPM extend but before SQLite commit intentionally
//! quarantines the store. This is rollback detection, not automatic recovery.
//!
//! IMPORTANT TRUST BOUNDARY: protect the TPM NV index and its authorizing
//! hierarchy/policy from the signer process's general-purpose compromise.
//! An attacker who can undefine/reprovision the NV index or authorize arbitrary
//! NV extends can defeat the anchor or cause denial of service. Production
//! deployments should use a policy-controlled TPM index or an external HSM/KMS
//! monotonic-anchor service.

use std::io::Write;
use std::process::{Command, Stdio};

use rusqlite::{params, Connection, OptionalExtension, Transaction};
use sha2::{Digest, Sha256};

pub const NONCE_ANCHOR_TABLE: &str = "pbta_nonce_anchor_state";
pub const RECEIPT_ANCHOR_TABLE: &str = "pbta_receipt_anchor_state";
pub const DKG_ANCHOR_TABLE: &str = "pbta_dkg_anchor_state";

#[derive(Debug)]
pub enum TpmAnchorError {
    InvalidNvIndex,
    ToolUnavailable,
    CommandFailed(String),
    InvalidAnchorValue,
    AnchorMismatch,
    MissingDatabaseAnchor,
    Database(rusqlite::Error),
    Io(std::io::Error),
}

impl std::fmt::Display for TpmAnchorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for TpmAnchorError {}
impl From<rusqlite::Error> for TpmAnchorError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Database(value)
    }
}
impl From<std::io::Error> for TpmAnchorError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

/// A monotonic append-only cryptographic anchor. `extend(x)` must change the
/// protected value to SHA-256(old_value || x), and it must be impossible to
/// set the old value to an earlier state.
pub trait MonotonicAnchor: Send + Sync {
    fn read(&self) -> Result<[u8; 32], TpmAnchorError>;
    fn extend(&self, value: &[u8; 32]) -> Result<(), TpmAnchorError>;
}

/// TPM 2.0 NV Extend index accessed with tpm2-tools. The index must be
/// provisioned with `nt=extend` and SHA-256, size 32 bytes.
#[derive(Clone, Debug)]
pub struct Tpm2NvExtendAnchor {
    index: String,
}

impl Tpm2NvExtendAnchor {
    pub fn new(index: impl Into<String>) -> Result<Self, TpmAnchorError> {
        let index = index.into();
        let raw = index.strip_prefix("0x").unwrap_or(&index);
        if raw.len() != 8
            || !raw.bytes().all(|byte| byte.is_ascii_hexdigit())
            || u32::from_str_radix(raw, 16)
                .map(|value| !(0x0100_0000..=0x01ff_ffff).contains(&value))
                .unwrap_or(true)
        {
            return Err(TpmAnchorError::InvalidNvIndex);
        }
        Ok(Self {
            index: format!("0x{}", raw.to_ascii_lowercase()),
        })
    }

    pub fn index(&self) -> &str {
        &self.index
    }

    fn read_raw(&self) -> Result<[u8; 32], TpmAnchorError> {
        let output = Command::new("tpm2_nvread")
            .args(["-C", "o", "-s", "32", self.index.as_str()])
            .output()
            .map_err(|_| TpmAnchorError::ToolUnavailable)?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();

            // TPM_RC_NV_UNINITIALIZED (0x14A) means the NV Extend index
            // exists but has not yet received its first extend operation.
            // Its logical initial value for NV Extend is 32 zero bytes.
            if stderr.contains("0x0000014a")
                || stderr.contains("0x14a")
                || stderr.contains("tpm_rc_nv_uninitialized")
                || stderr.contains("used before being initialized")
            {
                return Ok([0u8; 32]);
            }

            return Err(TpmAnchorError::CommandFailed(format!(
                "tpm2_nvread exited with status {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }

        output
            .stdout
            .as_slice()
            .try_into()
            .map_err(|_| TpmAnchorError::InvalidAnchorValue)
    }
}

impl MonotonicAnchor for Tpm2NvExtendAnchor {
    fn read(&self) -> Result<[u8; 32], TpmAnchorError> {
        self.read_raw()
    }

    fn extend(&self, value: &[u8; 32]) -> Result<(), TpmAnchorError> {
        let mut child = Command::new("tpm2_nvextend")
            .args(["-C", "o", "-i-", self.index.as_str()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| TpmAnchorError::ToolUnavailable)?;
        {
            let mut stdin = child
                .stdin
                .take()
                .ok_or(TpmAnchorError::InvalidAnchorValue)?;
            stdin.write_all(value)?;
        }
        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(TpmAnchorError::CommandFailed(format!(
                "tpm2_nvextend exited with status {}",
                output.status
            )));
        }
        Ok(())
    }
}

/// Initializes an anchor state only when both the TPM and protected table are
/// fresh. Existing stores are fully replay-verified before use.
pub fn initialize_sqlite_anchor(
    connection: &Connection,
    table: &'static str,
    anchor: &dyn MonotonicAnchor,
) -> Result<(), TpmAnchorError> {
    let (state_table, event_table, _) = table_names(table)?;
    connection.execute_batch(&format!(
        "CREATE TABLE IF NOT EXISTS {state_table} (
             id INTEGER PRIMARY KEY CHECK(id = 1),
             sequence INTEGER NOT NULL CHECK(sequence >= 0),
             anchor_hash BLOB NOT NULL CHECK(length(anchor_hash) = 32)
         );
         CREATE TABLE IF NOT EXISTS {event_table} (
             sequence INTEGER NOT NULL PRIMARY KEY CHECK(sequence > 0),
             state_digest BLOB NOT NULL CHECK(length(state_digest) = 32),
             anchor_hash BLOB NOT NULL CHECK(length(anchor_hash) = 32)
         ) WITHOUT ROWID;
         CREATE TRIGGER IF NOT EXISTS {event_table}_no_update
         BEFORE UPDATE ON {event_table}
         BEGIN SELECT RAISE(ABORT, 'anchor journal events are immutable'); END;
         CREATE TRIGGER IF NOT EXISTS {event_table}_no_delete
         BEFORE DELETE ON {event_table}
         BEGIN SELECT RAISE(ABORT, 'anchor journal events cannot be deleted'); END;"
    ))?;

    let hardware = anchor.read()?;
    let stored: Option<(i64, Vec<u8>)> = connection
        .query_row(
            &format!("SELECT sequence, anchor_hash FROM {state_table} WHERE id = 1"),
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;

    match stored {
        Some(_) => verify_sqlite_anchor(connection, table, anchor),
        None => {
            let event_count: i64 = connection.query_row(
                &format!("SELECT COUNT(*) FROM {event_table}"),
                [],
                |row| row.get(0),
            )?;
            if hardware != [0u8; 32]
                || event_count != 0
                || !protected_table_is_empty(connection, table)?
            {
                return Err(TpmAnchorError::MissingDatabaseAnchor);
            }
            let zero_hash = [0u8; 32];
            connection.execute(
                &format!("INSERT INTO {state_table} (id, sequence, anchor_hash) VALUES (1, 0, ?1)"),
                params![zero_hash.as_slice()],
            )?;
            Ok(())
        }
    }
}

/// Verifies the full hardware hash chain, append-only event journal, sequence,
/// and current protected-table contents. This catches snapshot rollback even
/// if an old SQLite anchor sequence field is manually edited.
pub fn verify_sqlite_anchor(
    connection: &Connection,
    table: &'static str,
    anchor: &dyn MonotonicAnchor,
) -> Result<(), TpmAnchorError> {
    let (state_table, event_table, _) = table_names(table)?;
    let (stored_sequence, stored_hash): (i64, Vec<u8>) = connection.query_row(
        &format!("SELECT sequence, anchor_hash FROM {state_table} WHERE id = 1"),
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if stored_sequence < 0 || stored_hash.len() != 32 {
        return Err(TpmAnchorError::InvalidAnchorValue);
    }

    let mut expected_hash = [0u8; 32];
    let mut expected_sequence = 0i64;
    let mut last_state_digest: Option<[u8; 32]> = None;
    {
        let mut statement = connection.prepare(&format!(
            "SELECT sequence, state_digest, anchor_hash FROM {event_table} ORDER BY sequence"
        ))?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        for row in rows {
            let (sequence, state_digest, recorded_hash) = row?;
            expected_sequence = expected_sequence
                .checked_add(1)
                .ok_or(TpmAnchorError::InvalidAnchorValue)?;
            if sequence != expected_sequence
                || state_digest.len() != 32
                || recorded_hash.len() != 32
            {
                return Err(TpmAnchorError::AnchorMismatch);
            }
            let state_digest: [u8; 32] = state_digest
                .as_slice()
                .try_into()
                .map_err(|_| TpmAnchorError::InvalidAnchorValue)?;
            expected_hash = nv_extend_hash(expected_hash, state_digest);
            if recorded_hash.as_slice() != &expected_hash[..] {
                return Err(TpmAnchorError::AnchorMismatch);
            }
            last_state_digest = Some(state_digest);
        }
    }

    let stored_hash: [u8; 32] = stored_hash
        .as_slice()
        .try_into()
        .map_err(|_| TpmAnchorError::InvalidAnchorValue)?;
    if expected_sequence != stored_sequence || expected_hash != stored_hash {
        return Err(TpmAnchorError::AnchorMismatch);
    }
    if anchor.read()? != expected_hash {
        return Err(TpmAnchorError::AnchorMismatch);
    }

    match last_state_digest {
        Some(expected_state) if protected_table_digest(connection, table)? == expected_state => {
            Ok(())
        }
        None if protected_table_is_empty(connection, table)? => Ok(()),
        _ => Err(TpmAnchorError::AnchorMismatch),
    }
}

/// Extends the hardware anchor after the protected table has been mutated in
/// the caller's IMMEDIATE SQLite transaction. The caller must have verified
/// the prior anchor before performing that mutation.
pub fn advance_sqlite_anchor(
    transaction: &Transaction<'_>,
    table: &'static str,
    anchor: &dyn MonotonicAnchor,
) -> Result<[u8; 32], TpmAnchorError> {
    let (state_table, event_table, _) = table_names(table)?;
    let (stored_sequence, stored_hash): (i64, Vec<u8>) = transaction.query_row(
        &format!("SELECT sequence, anchor_hash FROM {state_table} WHERE id = 1"),
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if stored_sequence < 0 || stored_hash.len() != 32 {
        return Err(TpmAnchorError::InvalidAnchorValue);
    }
    let stored_hash: [u8; 32] = stored_hash
        .as_slice()
        .try_into()
        .map_err(|_| TpmAnchorError::InvalidAnchorValue)?;
    let hardware = anchor.read()?;
    if hardware != stored_hash {
        return Err(TpmAnchorError::AnchorMismatch);
    }

    let sequence = stored_sequence
        .checked_add(1)
        .ok_or(TpmAnchorError::InvalidAnchorValue)?;
    let state_digest = protected_table_digest(transaction, table)?;
    let expected_hash = nv_extend_hash(hardware, state_digest);
    anchor.extend(&state_digest)?;
    if anchor.read()? != expected_hash {
        return Err(TpmAnchorError::AnchorMismatch);
    }

    let updated = transaction.execute(
        &format!("UPDATE {state_table} SET sequence = ?1, anchor_hash = ?2 WHERE id = 1 AND sequence = ?3"),
        params![sequence, expected_hash.as_slice(), stored_sequence],
    )?;
    if updated != 1 {
        return Err(TpmAnchorError::AnchorMismatch);
    }
    transaction.execute(
        &format!(
            "INSERT INTO {event_table} (sequence, state_digest, anchor_hash) VALUES (?1, ?2, ?3)"
        ),
        params![sequence, state_digest.as_slice(), expected_hash.as_slice()],
    )?;
    Ok(expected_hash)
}

fn table_names(table: &str) -> Result<(&'static str, &'static str, &'static str), TpmAnchorError> {
    match table {
        NONCE_ANCHOR_TABLE => Ok((
            NONCE_ANCHOR_TABLE,
            "pbta_nonce_anchor_events",
            "frost_nonce_records",
        )),
        RECEIPT_ANCHOR_TABLE => Ok((
            RECEIPT_ANCHOR_TABLE,
            "pbta_receipt_anchor_events",
            "pbta_mpc_receipts",
        )),
        DKG_ANCHOR_TABLE => Ok((
            DKG_ANCHOR_TABLE,
            "pbta_dkg_anchor_events",
            "pbta_dkg_ceremonies",
        )),
        _ => Err(TpmAnchorError::InvalidNvIndex),
    }
}

fn protected_table_is_empty(connection: &Connection, table: &str) -> Result<bool, TpmAnchorError> {
    let (_, _, data_table) = table_names(table)?;
    let count: i64 =
        connection.query_row(&format!("SELECT COUNT(*) FROM {data_table}"), [], |row| {
            row.get(0)
        })?;
    Ok(count == 0)
}

fn protected_table_digest(
    connection: &Connection,
    table: &str,
) -> Result<[u8; 32], TpmAnchorError> {
    let mut hasher = Sha256::new();
    match table {
        NONCE_ANCHOR_TABLE => {
            hasher.update(b"PBTA-M9-NONCE-DB-STATE-v1\0");
            let mut statement = connection.prepare(
                "SELECT session_id, authorization_digest, signer_identifier, encryption_nonce, commitments, ciphertext, state FROM frost_nonce_records ORDER BY session_id"
            )?;
            let rows = statement.query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            })?;
            let mut count = 0u64;
            for row in rows {
                let (session, digest, signer, nonce, commitments, ciphertext, state) = row?;
                count = count
                    .checked_add(1)
                    .ok_or(TpmAnchorError::InvalidAnchorValue)?;
                for bytes in [
                    &session,
                    &digest,
                    &signer,
                    &nonce,
                    &commitments,
                    &ciphertext,
                ] {
                    hash_length_prefixed(&mut hasher, bytes);
                }
                hasher.update(state.to_be_bytes());
            }
            hasher.update(count.to_be_bytes());
        }
        RECEIPT_ANCHOR_TABLE => {
            hasher.update(b"PBTA-M9-RECEIPT-DB-STATE-v1\0");
            let mut statement = connection.prepare(
                "SELECT session_id, context_id, encryption_nonce, ciphertext, created_at FROM pbta_mpc_receipts ORDER BY session_id"
            )?;
            let rows = statement.query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })?;
            let mut count = 0u64;
            for row in rows {
                let (session, context, nonce, ciphertext, created_at) = row?;
                count = count
                    .checked_add(1)
                    .ok_or(TpmAnchorError::InvalidAnchorValue)?;
                for bytes in [&session, &context, &nonce, &ciphertext] {
                    hash_length_prefixed(&mut hasher, bytes);
                }
                hasher.update(created_at.to_be_bytes());
            }
            hasher.update(count.to_be_bytes());
        }
        DKG_ANCHOR_TABLE => {
            hasher.update(b"PBTA-M9-DKG-DB-STATE-v1\0");
            let mut statement = connection.prepare(
                "SELECT ceremony_id, context_hash, state, created_at, completed_at FROM pbta_dkg_ceremonies ORDER BY ceremony_id"
            )?;
            let rows = statement.query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                ))
            })?;
            let mut count = 0u64;
            for row in rows {
                let (ceremony, context, state, created_at, completed_at) = row?;
                count = count
                    .checked_add(1)
                    .ok_or(TpmAnchorError::InvalidAnchorValue)?;
                hash_length_prefixed(&mut hasher, &ceremony);
                hash_length_prefixed(&mut hasher, &context);
                hasher.update(state.to_be_bytes());
                hasher.update(created_at.to_be_bytes());
                match completed_at {
                    Some(value) => {
                        hasher.update([1]);
                        hasher.update(value.to_be_bytes());
                    }
                    None => hasher.update([0]),
                }
            }
            hasher.update(count.to_be_bytes());
        }
        _ => return Err(TpmAnchorError::InvalidNvIndex),
    }
    Ok(hasher.finalize().into())
}

fn hash_length_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

fn nv_extend_hash(previous: [u8; 32], event: [u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(previous);
    hasher.update(event);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct MemoryAnchor(Mutex<[u8; 32]>);
    impl MonotonicAnchor for MemoryAnchor {
        fn read(&self) -> Result<[u8; 32], TpmAnchorError> {
            Ok(*self.0.lock().unwrap())
        }
        fn extend(&self, value: &[u8; 32]) -> Result<(), TpmAnchorError> {
            let current = *self.0.lock().unwrap();
            *self.0.lock().unwrap() = nv_extend_hash(current, *value);
            Ok(())
        }
    }

    fn create_nonce_table(connection: &Connection) {
        connection
            .execute_batch(
                "CREATE TABLE frost_nonce_records (
                session_id BLOB PRIMARY KEY,
                authorization_digest BLOB NOT NULL,
                signer_identifier BLOB NOT NULL,
                encryption_nonce BLOB NOT NULL,
                commitments BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                state INTEGER NOT NULL
            );",
            )
            .unwrap();
    }

    #[test]
    fn anchor_journal_detects_rollback_even_if_sequence_is_patched() {
        let connection = Connection::open_in_memory().unwrap();
        create_nonce_table(&connection);
        let anchor = MemoryAnchor::default();
        initialize_sqlite_anchor(&connection, NONCE_ANCHOR_TABLE, &anchor).unwrap();

        let tx = connection.unchecked_transaction().unwrap();
        tx.execute(
            "INSERT INTO frost_nonce_records VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)",
            params![
                vec![1u8; 32],
                vec![2u8; 32],
                vec![3u8; 32],
                vec![4u8; 24],
                vec![5u8; 32],
                vec![6u8; 64]
            ],
        )
        .unwrap();
        advance_sqlite_anchor(&tx, NONCE_ANCHOR_TABLE, &anchor).unwrap();
        tx.commit().unwrap();
        verify_sqlite_anchor(&connection, NONCE_ANCHOR_TABLE, &anchor).unwrap();

        // Patch the plaintext sequence field as an attacker restoring an older
        // snapshot might try. The event journal and TPM hash chain disagree.
        connection
            .execute("UPDATE pbta_nonce_anchor_state SET sequence = 0", [])
            .unwrap();
        assert!(matches!(
            verify_sqlite_anchor(&connection, NONCE_ANCHOR_TABLE, &anchor),
            Err(TpmAnchorError::AnchorMismatch)
        ));
    }

    #[test]
    fn anchor_detects_modified_protected_rows() {
        let connection = Connection::open_in_memory().unwrap();
        create_nonce_table(&connection);
        let anchor = MemoryAnchor::default();
        initialize_sqlite_anchor(&connection, NONCE_ANCHOR_TABLE, &anchor).unwrap();
        let tx = connection.unchecked_transaction().unwrap();
        tx.execute(
            "INSERT INTO frost_nonce_records VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)",
            params![
                vec![1u8; 32],
                vec![2u8; 32],
                vec![3u8; 32],
                vec![4u8; 24],
                vec![5u8; 32],
                vec![6u8; 64]
            ],
        )
        .unwrap();
        advance_sqlite_anchor(&tx, NONCE_ANCHOR_TABLE, &anchor).unwrap();
        tx.commit().unwrap();
        connection
            .execute("UPDATE frost_nonce_records SET state = 1", [])
            .unwrap();
        assert!(matches!(
            verify_sqlite_anchor(&connection, NONCE_ANCHOR_TABLE, &anchor),
            Err(TpmAnchorError::AnchorMismatch)
        ));
    }

    #[test]
    fn initialization_refuses_existing_data_without_a_hardware_anchor() {
        let connection = Connection::open_in_memory().unwrap();
        create_nonce_table(&connection);
        connection
            .execute(
                "INSERT INTO frost_nonce_records VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)",
                params![
                    vec![1u8; 32],
                    vec![2u8; 32],
                    vec![3u8; 32],
                    vec![4u8; 24],
                    vec![5u8; 32],
                    vec![6u8; 64]
                ],
            )
            .unwrap();
        assert!(matches!(
            initialize_sqlite_anchor(&connection, NONCE_ANCHOR_TABLE, &MemoryAnchor::default()),
            Err(TpmAnchorError::MissingDatabaseAnchor)
        ));
    }

    #[test]
    fn extend_anchor_index_validation_is_strict() {
        assert!(Tpm2NvExtendAnchor::new("0x00000001").is_err());
        assert!(Tpm2NvExtendAnchor::new("not-an-index").is_err());
        assert!(Tpm2NvExtendAnchor::new("0x01500020").is_ok());
    }
}
