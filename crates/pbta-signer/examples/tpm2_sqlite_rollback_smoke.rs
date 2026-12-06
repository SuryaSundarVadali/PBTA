#![forbid(unsafe_code)]

//! Real TPM/swtpm-backed SQLite snapshot rollback test for the shared anchor engine.
//!
//! Uses one fresh, dedicated NV Extend index and a disposable nonce-shaped table.
//! The first state is snapshotted, a second state is committed and TPM-extended,
//! then the older SQLite snapshot is restored. Reopening must detect the stale
//! database because the TPM NV value is ahead of the restored journal.

use std::error::Error;
use std::fs::{self, OpenOptions};

use pbta_signer::tpm_anchor::{
    advance_sqlite_anchor, initialize_sqlite_anchor, verify_sqlite_anchor, MonotonicAnchor,
    Tpm2NvExtendAnchor, TpmAnchorError, NONCE_ANCHOR_TABLE,
};
use rand::RngCore;
use rusqlite::{params, Connection, TransactionBehavior};

fn main() {
    match run() {
        Ok(()) => {}
        Err(error) => {
            eprintln!("PBTA_M9_TPM_SQLITE_ROLLBACK_V1: FAIL: {error}");
            std::process::exit(1);
        }
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 {
        return Err("Usage: tpm2_sqlite_rollback_smoke FRESH_NV_EXTEND_INDEX".into());
    }

    let anchor = Tpm2NvExtendAnchor::new(args[1].clone())?;
    let mut random = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut random);
    let suffix = random
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let directory = std::env::temp_dir().join(format!("pbta-tpm-sqlite-rollback-{suffix}"));
    fs::create_dir_all(&directory)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
    }

    let database = directory.join("nonce-state.sqlite3");
    let snapshot = directory.join("nonce-state-snapshot.sqlite3");
    // Pre-create the database with owner-only permissions before SQLite opens it.
    let mut database_options = OpenOptions::new();
    database_options.create_new(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        database_options.mode(0o600);
    }
    drop(database_options.open(&database)?);
    println!("test_database_dir={}", directory.display());
    println!("nv_index={}", anchor.index());

    // Phase 1: create the fresh store and commit its first protected mutation.
    let first_hash;
    {
        let mut connection = Connection::open(&database)?;
        connection.execute_batch(
            "CREATE TABLE frost_nonce_records (
                session_id BLOB PRIMARY KEY,
                authorization_digest BLOB NOT NULL,
                signer_identifier BLOB NOT NULL,
                encryption_nonce BLOB NOT NULL,
                commitments BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                state INTEGER NOT NULL
            );",
        )?;

        initialize_sqlite_anchor(&connection, NONCE_ANCHOR_TABLE, &anchor)?;
        if anchor.read()? != [0u8; 32] {
            return Err("fresh NV Extend index did not expose the logical zero value".into());
        }

        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "INSERT INTO frost_nonce_records VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)",
            params![
                vec![0x11u8; 32],
                vec![0x22u8; 32],
                vec![0x33u8; 32],
                vec![0x44u8; 24],
                vec![0x55u8; 32],
                vec![0x66u8; 64],
            ],
        )?;
        advance_sqlite_anchor(&transaction, NONCE_ANCHOR_TABLE, &anchor)?;
        transaction.commit()?;
        verify_sqlite_anchor(&connection, NONCE_ANCHOR_TABLE, &anchor)?;
        first_hash = anchor.read()?;
    }

    // A closed standalone SQLite file is copied as the rollback snapshot.
    fs::copy(&database, &snapshot)?;

    // Phase 2: commit a second protected mutation, advancing the TPM again.
    let second_hash;
    {
        let mut connection = Connection::open(&database)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = transaction.execute(
            "UPDATE frost_nonce_records SET state = 1 WHERE session_id = ?1",
            params![vec![0x11u8; 32]],
        )?;
        if changed != 1 {
            return Err("expected one protected nonce row to change".into());
        }
        advance_sqlite_anchor(&transaction, NONCE_ANCHOR_TABLE, &anchor)?;
        transaction.commit()?;
        verify_sqlite_anchor(&connection, NONCE_ANCHOR_TABLE, &anchor)?;
        second_hash = anchor.read()?;
    }

    if first_hash == second_hash {
        return Err("second TPM extend did not advance the hardware anchor".into());
    }

    // Phase 3: restore the earlier SQLite snapshot while leaving the TPM ahead.
    fs::copy(&snapshot, &database)?;
    {
        let connection = Connection::open(&database)?;
        match initialize_sqlite_anchor(&connection, NONCE_ANCHOR_TABLE, &anchor) {
            Err(TpmAnchorError::AnchorMismatch) => {}
            Err(other) => return Err(format!("unexpected rollback rejection: {other}").into()),
            Ok(()) => return Err("restored SQLite snapshot was incorrectly accepted".into()),
        }
    }

    println!("PBTA_M9_TPM_SQLITE_ROLLBACK_V1: PASS");
    println!("restored_snapshot_rejected=1");
    println!("first_anchor_hash={}", hex(&first_hash));
    println!("current_anchor_hash={}", hex(&second_hash));

    fs::remove_dir_all(&directory)?;
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
