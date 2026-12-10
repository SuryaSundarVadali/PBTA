#![forbid(unsafe_code)]

//! Signer-local MP-SPDZ/MASCOT execution gate for PBTA.
//!
//! A successful gate result is accepted only after the local MASCOT process
//! exits successfully and the local party's private output is parsed. A
//! durable, AEAD-protected receipt prevents a second MASCOT execution for the
//! same session and allows the existing persistent FROST flow to re-check the
//! exact authorization after a restart.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use alloy_primitives::{keccak256, Address, B256, U256};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use pbta_types::authorization::PBTA_PROTOCOL_VERSION;
use pbta_types::{input_commitment_leaf_hash, input_commitment_root_from_leaf_hashes};
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use zeroize::Zeroizing;

use crate::authorization_gate::{
    AuthorizationBinding, AuthorizationGateError, LocalAuthorizationGate,
};
use crate::tpm_anchor::{
    advance_sqlite_anchor, initialize_sqlite_anchor, verify_sqlite_anchor, MonotonicAnchor,
    TpmAnchorError, RECEIPT_ANCHOR_TABLE,
};

const MPC_CONTEXT_TAG: &[u8] = b"PBTA-MPC-CTX-v1";
const RECEIPT_AAD_TAG: &[u8] = b"PBTA-MPC-RECEIPT-AAD-v1\0";
const RECEIPT_PAYLOAD_TAG: &[u8] = b"PBTA-MPC-RECEIPT-v1\0";
const RECEIPT_NONCE_LENGTH: usize = 24;
const POLICY_SECURITY_PARAMETER: u16 = 40;
const MAX_OUTPUT_BYTES: u64 = 512;

const RECEIPT_PENDING: u8 = 0;
const RECEIPT_ACCEPTED: u8 = 1;
const RECEIPT_DENIED: u8 = 2;

/// One party's private PolicyV1 inputs and PBTA-in-v1 salt. These values are
/// written only to a mode-0600, run-scoped MP-SPDZ input file; they are never
/// command arguments. `Zeroizing` clears the salt when this object is dropped.
#[derive(Clone)]
pub struct PrivatePolicyInput {
    pub capacity: i128,
    pub compliant: i128,
    pub risk: i128,
    pub salt: Zeroizing<[u8; 32]>,
}

/// Local, signer-controlled execution configuration. Every signer must load
/// its own copy from trusted local configuration, not from the coordinator.
pub struct MpcGateConfig {
    pub repository_root: PathBuf,
    pub mp_spdz_home: PathBuf,
    pub run_root: PathBuf,
    pub party_id: u16,
    pub party_count: u16,
    pub requested_amount: u64,
    pub max_total_risk: u64,
    pub first_party_host: String,
    /// Enable MP-SPDZ TLS transport (`mascot-party.x -e`). This must be true
    /// for multi-host deployments unless an independently authenticated,
    /// integrity-protected network tunnel protects every party channel.
    pub encrypted_transport: bool,
    pub port_base: u16,
    pub timeout: Duration,
    pub approved_policy_id: B256,
    /// Locally active execution domain. These must come from trusted deployment configuration.
    pub expected_chain_id: U256,
    pub expected_executor_contract: Address,
    /// Action hash that the locally derived requested_amount was checked against.
    /// The application must derive both from the validated action, not coordinator metadata.
    pub expected_action_hash: B256,
    /// Locally active group configuration; must match AuthorizationV1.
    pub expected_group_key_id: B256,
    pub expected_epoch: u64,
    /// Canonical serialized FROST Identifier expected for this MP-SPDZ party.
    /// This binds `party_id` to the local key package before any nonce is made.
    pub expected_frost_identifier: Vec<u8>,
    /// Complete DKG-committed roster in strict lexicographic serialized-ID order.
    /// PBTA-in-v1 leaf position `i` is defined by this exact roster position.
    pub canonical_roster: Vec<Vec<u8>>,
    pub private_input: PrivatePolicyInput,
    /// Public roster-ordered PBTA-in-v1 leaf hashes. Each signer independently
    /// checks this manifest against the root in its authorization before
    /// reserving a receipt or starting MPC.
    pub input_commitment_leaf_hashes: Vec<B256>,
}

/// Initialization failures for the MASCOT authorization gate.
#[derive(Debug)]
pub enum MpcGateInitError {
    Io(std::io::Error),
    Database(rusqlite::Error),
    InvalidConfiguration(&'static str),
    InvalidReceiptKey,
    Anchor(TpmAnchorError),
}

impl std::fmt::Display for MpcGateInitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for MpcGateInitError {}

impl From<std::io::Error> for MpcGateInitError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<rusqlite::Error> for MpcGateInitError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Database(error)
    }
}

impl From<TpmAnchorError> for MpcGateInitError {
    fn from(error: TpmAnchorError) -> Self {
        Self::Anchor(error)
    }
}

/// Read a separately provisioned 32-byte gate-receipt key. The key file must
/// be a regular file with restrictive permissions; it is never auto-created.
pub fn load_local_key_32(path: impl AsRef<Path>) -> Result<Zeroizing<[u8; 32]>, MpcGateInitError> {
    let path = path.as_ref();
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err(MpcGateInitError::InvalidReceiptKey);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(MpcGateInitError::InvalidReceiptKey);
        }
    }

    let mut file = File::open(path)?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.read_to_end(&mut bytes)?;
    let key: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| MpcGateInitError::InvalidReceiptKey)?;
    Ok(Zeroizing::new(key))
}

/// Durable local receipt-backed implementation of `LocalAuthorizationGate`.
///
/// The receipt is a local integrity record, not a portable cryptographic proof
/// for another machine. A signer must keep this process, database, key, and
/// private input under its own administrative control.
pub struct MpcLocalAuthorizationGate {
    config: MpcGateConfig,
    receipts: MpcReceiptStore,
    executor: Box<dyn MpcPartyExecutor + Send + Sync>,
}

impl MpcLocalAuthorizationGate {
    /// Open the production process-backed gate. The receipt key must be
    /// independently provisioned for this signer and distinct from the FROST
    /// nonce-store encryption key.
    pub fn open(
        config: MpcGateConfig,
        receipt_database: impl AsRef<Path>,
        receipt_key: Zeroizing<[u8; 32]>,
    ) -> Result<Self, MpcGateInitError> {
        validate_config(&config)?;
        let receipts = MpcReceiptStore::open(receipt_database, receipt_key)?;
        Ok(Self {
            config,
            receipts,
            executor: Box::new(ProcessMpcPartyExecutor),
        })
    }

    /// Opens an M9 production gate with a separate monotonic counter for the
    /// receipt database. Encrypted MP-SPDZ transport is mandatory in this
    /// anchored deployment constructor.
    pub fn open_anchored(
        config: MpcGateConfig,
        receipt_database: impl AsRef<Path>,
        receipt_key: Zeroizing<[u8; 32]>,
        receipt_anchor: Arc<dyn MonotonicAnchor>,
    ) -> Result<Self, MpcGateInitError> {
        validate_config(&config)?;
        if !config.encrypted_transport {
            return Err(MpcGateInitError::InvalidConfiguration(
                "anchored multi-host gate requires encrypted_transport = true",
            ));
        }
        let receipts =
            MpcReceiptStore::open_anchored(receipt_database, receipt_key, receipt_anchor)?;
        Ok(Self {
            config,
            receipts,
            executor: Box::new(ProcessMpcPartyExecutor),
        })
    }

    fn verify_bound_approval(
        &self,
        binding: &AuthorizationBinding,
    ) -> Result<(), AuthorizationGateError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuthorizationGateError::Unavailable)?
            .as_secs();
        if binding.protocol_version() != PBTA_PROTOCOL_VERSION || now > binding.expiry() {
            return Err(AuthorizationGateError::IntegrityCheckFailed);
        }

        if binding.policy_id() != self.config.approved_policy_id
            || binding.chain_id() != self.config.expected_chain_id
            || binding.executor_contract() != self.config.expected_executor_contract
            || binding.action_hash() != self.config.expected_action_hash
            || binding.group_key_id() != self.config.expected_group_key_id
            || binding.epoch() != self.config.expected_epoch
        {
            return Err(AuthorizationGateError::IntegrityCheckFailed);
        }

        // Validate the public leaf manifest locally against the exact
        // authorization root before reserving a durable receipt. The MPC
        // circuit independently recomputes every leaf from the private
        // values and salts that it actually evaluates.
        let manifest_root = input_commitment_root_from_leaf_hashes(
            binding.input_precommit_context(),
            &self.config.input_commitment_leaf_hashes,
        )
        .map_err(|_| AuthorizationGateError::IntegrityCheckFailed)?;
        if manifest_root != binding.input_commitment_root() {
            return Err(AuthorizationGateError::IntegrityCheckFailed);
        }

        // This local check detects a misconfigured party-to-roster mapping or
        // stale private input early. It is defense in depth only; the same
        // relation is enforced inside MASCOT to defeat input substitution
        // between host-side validation and MPC input consumption.
        let local_leaf = input_commitment_leaf_hash(
            binding.input_precommit_context(),
            self.config.party_id,
            self.config.private_input.capacity as u64,
            self.config.private_input.compliant as u8,
            self.config.private_input.risk as u64,
            &*self.config.private_input.salt,
        );
        if self
            .config
            .input_commitment_leaf_hashes
            .get(usize::from(self.config.party_id))
            != Some(&local_leaf)
        {
            return Err(AuthorizationGateError::IntegrityCheckFailed);
        }

        let context_id = derive_mpc_context_id(binding);
        let receipt_context_id = derive_receipt_context_id(context_id, &self.config);
        match self
            .receipts
            .get_or_reserve(binding, receipt_context_id)
            .map_err(|_| AuthorizationGateError::IntegrityCheckFailed)?
        {
            ReceiptState::Accepted => return Ok(()),
            ReceiptState::Denied => return Err(AuthorizationGateError::Denied),
            ReceiptState::Pending => return Err(AuthorizationGateError::Unavailable),
            ReceiptState::Reserved => {}
        }

        // The PENDING receipt was committed before invoking MP-SPDZ. If this
        // process crashes or the MPC run aborts, this session cannot be retried.
        let accepted = self.executor.execute(&self.config, binding, context_id)?;

        self.receipts
            .complete(binding, receipt_context_id, accepted)
            .map_err(|_| AuthorizationGateError::IntegrityCheckFailed)?;

        if accepted {
            Ok(())
        } else {
            Err(AuthorizationGateError::Denied)
        }
    }
}

impl LocalAuthorizationGate for MpcLocalAuthorizationGate {
    fn verify_approval(
        &self,
        binding: &AuthorizationBinding,
        signer_identifier: &[u8],
    ) -> Result<(), AuthorizationGateError> {
        // Bind the MP-SPDZ party to the actual FROST participant.
        // This check must happen before receipt reservation or MPC execution.
        if signer_identifier != self.config.expected_frost_identifier.as_slice() {
            return Err(AuthorizationGateError::IntegrityCheckFailed);
        }

        self.verify_bound_approval(binding)
    }
}

fn validate_config(config: &MpcGateConfig) -> Result<(), MpcGateInitError> {
    if !(2..=16).contains(&config.party_count) || config.party_id >= config.party_count {
        return Err(MpcGateInitError::InvalidConfiguration(
            "invalid MP-SPDZ party mapping",
        ));
    }
    if config.requested_amount == 0
        || config.requested_amount > u64::from(config.party_count) * 1_000_000_000
        || config.max_total_risk > u64::from(config.party_count) * 10_000
    {
        return Err(MpcGateInitError::InvalidConfiguration(
            "PolicyV1 public parameter out of range",
        ));
    }
    if config.first_party_host.is_empty()
        || config.first_party_host.len() > 255
        || config.port_base == 0
        || u32::from(config.port_base) + u32::from(config.party_count) > u32::from(u16::MAX)
    {
        return Err(MpcGateInitError::InvalidConfiguration(
            "invalid MP-SPDZ network configuration",
        ));
    }
    if config.timeout.is_zero() || config.expected_frost_identifier.is_empty() {
        return Err(MpcGateInitError::InvalidConfiguration(
            "invalid timeout or FROST identifier mapping",
        ));
    }
    if config.canonical_roster.len() != usize::from(config.party_count)
        || config
            .canonical_roster
            .iter()
            .any(|identifier| identifier.len() != 32)
        || config
            .canonical_roster
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        || config.canonical_roster.get(usize::from(config.party_id))
            != Some(&config.expected_frost_identifier)
    {
        return Err(MpcGateInitError::InvalidConfiguration(
            "party_id must map to its exact position in the strictly sorted DKG roster",
        ));
    }
    if config.input_commitment_leaf_hashes.len() != usize::from(config.party_count) {
        return Err(MpcGateInitError::InvalidConfiguration(
            "PBTA-in-v1 manifest must contain exactly one leaf per MPC party",
        ));
    }
    if config.private_input.capacity < 0
        || config.private_input.capacity > 1_000_000_000
        || !(0..=1).contains(&config.private_input.compliant)
        || config.private_input.risk < 0
        || config.private_input.risk > 10_000
    {
        return Err(MpcGateInitError::InvalidConfiguration(
            "local private input is outside PolicyV1 bounds",
        ));
    }
    if !config.mp_spdz_home.join("mascot-party.x").is_file() {
        return Err(MpcGateInitError::InvalidConfiguration(
            "mascot-party.x is missing",
        ));
    }
    if !config
        .repository_root
        .join("mpc/scripts/prepare-policy.sh")
        .is_file()
    {
        return Err(MpcGateInitError::InvalidConfiguration(
            "prepare-policy.sh is missing",
        ));
    }
    Ok(())
}

fn derive_receipt_context_id(mpc_context_id: B256, config: &MpcGateConfig) -> B256 {
    let mut preimage =
        Vec::with_capacity(28 + 32 + 2 + 8 + 8 + 2 + config.expected_frost_identifier.len());
    preimage.extend_from_slice(b"PBTA-MPC-RECEIPT-CTX-v1");
    preimage.extend_from_slice(mpc_context_id.as_slice());
    preimage.extend_from_slice(&config.party_count.to_be_bytes());
    preimage.extend_from_slice(&config.requested_amount.to_be_bytes());
    preimage.extend_from_slice(&config.max_total_risk.to_be_bytes());
    preimage.extend_from_slice(config.expected_action_hash.as_slice());
    preimage.extend_from_slice(config.expected_group_key_id.as_slice());
    preimage.extend_from_slice(&config.expected_epoch.to_be_bytes());
    preimage.extend_from_slice(&config.party_id.to_be_bytes());
    preimage.push(u8::from(config.encrypted_transport));
    preimage.extend_from_slice(&config.expected_frost_identifier);
    let mut roster_preimage =
        Vec::with_capacity(b"PBTA-MPC-DKG-ROSTER-v1".len() + config.canonical_roster.len() * 34);
    roster_preimage.extend_from_slice(b"PBTA-MPC-DKG-ROSTER-v1");
    for identifier in &config.canonical_roster {
        roster_preimage.extend_from_slice(&(identifier.len() as u16).to_be_bytes());
        roster_preimage.extend_from_slice(identifier);
    }
    preimage.extend_from_slice(keccak256(roster_preimage).as_slice());
    preimage.extend_from_slice(&config.private_input.capacity.to_be_bytes());
    preimage.extend_from_slice(&config.private_input.compliant.to_be_bytes());
    preimage.extend_from_slice(&config.private_input.risk.to_be_bytes());
    preimage.extend_from_slice(keccak256(&*config.private_input.salt).as_slice());
    let mut manifest_preimage = Vec::with_capacity(
        b"PBTA-MPC-INPUT-MANIFEST-v1".len() + config.input_commitment_leaf_hashes.len() * 32,
    );
    manifest_preimage.extend_from_slice(b"PBTA-MPC-INPUT-MANIFEST-v1");
    for leaf in &config.input_commitment_leaf_hashes {
        manifest_preimage.extend_from_slice(leaf.as_slice());
    }
    preimage.extend_from_slice(keccak256(manifest_preimage).as_slice());
    keccak256(preimage)
}

fn derive_mpc_context_id(binding: &AuthorizationBinding) -> B256 {
    let mut preimage = Vec::with_capacity(MPC_CONTEXT_TAG.len() + 32 * 4);
    preimage.extend_from_slice(MPC_CONTEXT_TAG);
    preimage.extend_from_slice(binding.session_id().as_slice());
    preimage.extend_from_slice(binding.digest().as_slice());
    preimage.extend_from_slice(binding.policy_id().as_slice());
    preimage.extend_from_slice(binding.input_commitment_root().as_slice());
    keccak256(preimage)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReceiptState {
    Reserved,
    Pending,
    Accepted,
    Denied,
}

struct ReceiptRow {
    context_id: Vec<u8>,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
}

struct MpcReceiptStore {
    connection: Mutex<Connection>,
    encryption_key: Zeroizing<[u8; 32]>,
    anchor: Option<Arc<dyn MonotonicAnchor>>,
}

impl MpcReceiptStore {
    fn open(
        path: impl AsRef<Path>,
        encryption_key: Zeroizing<[u8; 32]>,
    ) -> Result<Self, MpcGateInitError> {
        let path = path.as_ref();
        let parent = path.parent().ok_or(MpcGateInitError::InvalidConfiguration(
            "receipt database requires a parent directory",
        ))?;
        fs::create_dir_all(parent)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let metadata = fs::metadata(parent)?;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err(MpcGateInitError::InvalidConfiguration(
                    "receipt database directory must be private (mode 0700)",
                ));
            }
        }

        if let Ok(metadata) = fs::symlink_metadata(path) {
            if !metadata.file_type().is_file() {
                return Err(MpcGateInitError::InvalidConfiguration(
                    "receipt database must be a regular file",
                ));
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
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA trusted_schema = OFF;

            CREATE TABLE IF NOT EXISTS pbta_mpc_receipts (
                session_id BLOB NOT NULL PRIMARY KEY CHECK(length(session_id) = 32),
                context_id BLOB NOT NULL CHECK(length(context_id) = 32),
                encryption_nonce BLOB NOT NULL CHECK(length(encryption_nonce) = 24),
                ciphertext BLOB NOT NULL,
                created_at INTEGER NOT NULL
            ) WITHOUT ROWID;

            CREATE TRIGGER IF NOT EXISTS pbta_mpc_receipts_no_delete
            BEFORE DELETE ON pbta_mpc_receipts
            BEGIN
                SELECT RAISE(ABORT, 'MPC receipts cannot be deleted');
            END;

            CREATE TRIGGER IF NOT EXISTS pbta_mpc_receipts_metadata_immutable
            BEFORE UPDATE OF session_id, context_id, created_at ON pbta_mpc_receipts
            BEGIN
                SELECT RAISE(ABORT, 'MPC receipt metadata is immutable');
            END;
            ",
        )?;

        Ok(Self {
            connection: Mutex::new(connection),
            encryption_key,
            anchor: None,
        })
    }

    fn open_anchored(
        path: impl AsRef<Path>,
        encryption_key: Zeroizing<[u8; 32]>,
        anchor: Arc<dyn MonotonicAnchor>,
    ) -> Result<Self, MpcGateInitError> {
        let mut store = Self::open(path, encryption_key)?;
        {
            let connection = store.connection.lock().map_err(|_| {
                MpcGateInitError::InvalidConfiguration("receipt database lock poisoned")
            })?;
            initialize_sqlite_anchor(&connection, RECEIPT_ANCHOR_TABLE, anchor.as_ref())?;
        }
        store.anchor = Some(anchor);
        Ok(store)
    }

    /// Atomically reserve the session before the MPC process starts. An
    /// interrupted PENDING record is never silently re-executed.
    fn get_or_reserve(
        &self,
        binding: &AuthorizationBinding,
        context_id: B256,
    ) -> Result<ReceiptState, rusqlite::Error> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| rusqlite::Error::InvalidQuery)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(anchor) = self.anchor.as_ref() {
            verify_sqlite_anchor(&transaction, RECEIPT_ANCHOR_TABLE, anchor.as_ref())
                .map_err(|_| rusqlite::Error::InvalidQuery)?;
        }
        let existing = transaction
            .query_row(
                "SELECT context_id, encryption_nonce, ciphertext FROM pbta_mpc_receipts WHERE session_id = ?1",
                params![binding.session_id().as_slice()],
                |row| {
                    Ok(ReceiptRow {
                        context_id: row.get(0)?,
                        nonce: row.get(1)?,
                        ciphertext: row.get(2)?,
                    })
                },
            )
            .optional()?;

        if let Some(row) = existing {
            if row.context_id.as_slice() != context_id.as_slice() {
                return Err(rusqlite::Error::InvalidQuery);
            }
            let state = self
                .decrypt_state(binding, context_id, &row)
                .map_err(|_| rusqlite::Error::InvalidQuery)?;
            transaction.commit()?;
            return Ok(match state {
                RECEIPT_PENDING => ReceiptState::Pending,
                RECEIPT_ACCEPTED => ReceiptState::Accepted,
                RECEIPT_DENIED => ReceiptState::Denied,
                _ => return Err(rusqlite::Error::InvalidQuery),
            });
        }

        let (nonce, ciphertext) = self
            .encrypt_state(binding, context_id, RECEIPT_PENDING)
            .map_err(|_| rusqlite::Error::InvalidQuery)?;
        transaction.execute(
            "INSERT INTO pbta_mpc_receipts (session_id, context_id, encryption_nonce, ciphertext, created_at) VALUES (?1, ?2, ?3, ?4, unixepoch())",
            params![
                binding.session_id().as_slice(),
                context_id.as_slice(),
                nonce.as_slice(),
                ciphertext,
            ],
        )?;
        if let Some(anchor) = self.anchor.as_ref() {
            advance_sqlite_anchor(&transaction, RECEIPT_ANCHOR_TABLE, anchor.as_ref())
                .map_err(|_| rusqlite::Error::InvalidQuery)?;
        }
        transaction.commit()?;
        Ok(ReceiptState::Reserved)
    }

    fn complete(
        &self,
        binding: &AuthorizationBinding,
        context_id: B256,
        accepted: bool,
    ) -> Result<(), rusqlite::Error> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| rusqlite::Error::InvalidQuery)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(anchor) = self.anchor.as_ref() {
            verify_sqlite_anchor(&transaction, RECEIPT_ANCHOR_TABLE, anchor.as_ref())
                .map_err(|_| rusqlite::Error::InvalidQuery)?;
        }
        let row = transaction.query_row(
            "SELECT context_id, encryption_nonce, ciphertext FROM pbta_mpc_receipts WHERE session_id = ?1",
            params![binding.session_id().as_slice()],
            |row| {
                Ok(ReceiptRow {
                    context_id: row.get(0)?,
                    nonce: row.get(1)?,
                    ciphertext: row.get(2)?,
                })
            },
        )?;
        if row.context_id.as_slice() != context_id.as_slice()
            || self
                .decrypt_state(binding, context_id, &row)
                .map_err(|_| rusqlite::Error::InvalidQuery)?
                != RECEIPT_PENDING
        {
            return Err(rusqlite::Error::InvalidQuery);
        }
        let final_state = if accepted {
            RECEIPT_ACCEPTED
        } else {
            RECEIPT_DENIED
        };
        let (nonce, ciphertext) = self
            .encrypt_state(binding, context_id, final_state)
            .map_err(|_| rusqlite::Error::InvalidQuery)?;
        let changed = transaction.execute(
            "UPDATE pbta_mpc_receipts SET encryption_nonce = ?1, ciphertext = ?2 WHERE session_id = ?3 AND context_id = ?4",
            params![nonce.as_slice(), ciphertext, binding.session_id().as_slice(), context_id.as_slice()],
        )?;
        if changed != 1 {
            return Err(rusqlite::Error::InvalidQuery);
        }
        if let Some(anchor) = self.anchor.as_ref() {
            advance_sqlite_anchor(&transaction, RECEIPT_ANCHOR_TABLE, anchor.as_ref())
                .map_err(|_| rusqlite::Error::InvalidQuery)?;
        }
        transaction.commit()
    }

    fn encrypt_state(
        &self,
        binding: &AuthorizationBinding,
        context_id: B256,
        state: u8,
    ) -> Result<([u8; RECEIPT_NONCE_LENGTH], Vec<u8>), ()> {
        let mut nonce = [0u8; RECEIPT_NONCE_LENGTH];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let cipher = XChaCha20Poly1305::new_from_slice(&self.encryption_key[..]).map_err(|_| ())?;
        let mut plaintext = Vec::with_capacity(RECEIPT_PAYLOAD_TAG.len() + 1);
        plaintext.extend_from_slice(RECEIPT_PAYLOAD_TAG);
        plaintext.push(state);
        let aad = receipt_aad(binding, context_id);
        let xnonce = XNonce::from(nonce);
        let ciphertext = cipher
            .encrypt(
                &xnonce,
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| ())?;
        Ok((nonce, ciphertext))
    }

    fn decrypt_state(
        &self,
        binding: &AuthorizationBinding,
        context_id: B256,
        row: &ReceiptRow,
    ) -> Result<u8, ()> {
        let nonce: [u8; RECEIPT_NONCE_LENGTH] = row.nonce.as_slice().try_into().map_err(|_| ())?;
        let cipher = XChaCha20Poly1305::new_from_slice(&self.encryption_key[..]).map_err(|_| ())?;
        let aad = receipt_aad(binding, context_id);
        let xnonce = XNonce::from(nonce);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    &xnonce,
                    Payload {
                        msg: &row.ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| ())?,
        );
        if !plaintext.starts_with(RECEIPT_PAYLOAD_TAG)
            || plaintext.len() != RECEIPT_PAYLOAD_TAG.len() + 1
        {
            return Err(());
        }
        Ok(plaintext[RECEIPT_PAYLOAD_TAG.len()])
    }
}

fn receipt_aad(binding: &AuthorizationBinding, context_id: B256) -> Vec<u8> {
    let mut aad = Vec::with_capacity(RECEIPT_AAD_TAG.len() + 32 * 5);
    aad.extend_from_slice(RECEIPT_AAD_TAG);
    aad.extend_from_slice(binding.session_id().as_slice());
    aad.extend_from_slice(binding.digest().as_slice());
    aad.extend_from_slice(binding.policy_id().as_slice());
    aad.extend_from_slice(binding.input_commitment_root().as_slice());
    aad.extend_from_slice(context_id.as_slice());
    aad
}

trait MpcPartyExecutor {
    fn execute(
        &self,
        config: &MpcGateConfig,
        binding: &AuthorizationBinding,
        context_id: B256,
    ) -> Result<bool, AuthorizationGateError>;
}

fn remove_private_input_environment(command: &mut Command) {
    command.env_remove("PBTA_PRIVATE_INPUT_FILE");
    for party in 0..16 {
        command.env_remove(format!("PBTA_PRIVATE_CAPACITY_{party}"));
        command.env_remove(format!("PBTA_PRIVATE_COMPLIANT_{party}"));
        command.env_remove(format!("PBTA_PRIVATE_RISK_{party}"));
        command.env_remove(format!("PBTA_PRIVATE_SALT_HEX_{party}"));
    }
}

fn emit_bounded_diagnostic(label: &str, bytes: &[u8]) {
    const MAX_DIAGNOSTIC_BYTES: usize = 8 * 1024;

    if bytes.is_empty() {
        eprintln!("[PBTA-MPC] {label}: stderr/stdout was empty");
        return;
    }

    let start = bytes.len().saturating_sub(MAX_DIAGNOSTIC_BYTES);
    let truncated = &bytes[start..];

    eprintln!(
        "[PBTA-MPC] {label}: showing last {} of {} bytes",
        truncated.len(),
        bytes.len()
    );

    eprintln!("{}", String::from_utf8_lossy(truncated));
}

fn report_preserved_diagnostics(
    party_id: u16,
    diagnostic_path: &Path,
    preserve_result: std::io::Result<()>,
) {
    match preserve_result {
        Ok(()) => {
            eprintln!(
                "[PBTA-MPC][party={}] failure diagnostics retained in private directory: {}",
                party_id,
                diagnostic_path.display()
            );
        }
        Err(error) => {
            eprintln!(
                "[PBTA-MPC][party={}] could not preserve diagnostics: {}. The temporary directory will be removed.",
                party_id, error
            );
        }
    }
}

struct ProcessMpcPartyExecutor;

impl MpcPartyExecutor for ProcessMpcPartyExecutor {
    fn execute(
        &self,
        config: &MpcGateConfig,
        binding: &AuthorizationBinding,
        context_id: B256,
    ) -> Result<bool, AuthorizationGateError> {
        let prepare_script = config.repository_root.join("mpc/scripts/prepare-policy.sh");
        let expected_policy_id = config.approved_policy_id.to_string();

        // Stage 1: validate and compile the exact context-specific MPC program.
        let mut prepare_command = Command::new("bash");
        prepare_command
            .arg(&prepare_script)
            .arg(config.party_count.to_string())
            .arg(config.requested_amount.to_string())
            .arg(config.max_total_risk.to_string())
            .arg(context_id.to_string())
            .arg(expected_policy_id)
            .arg(binding.input_precommit_context().to_string())
            .arg(binding.input_commitment_root().to_string())
            .arg(
                config
                    .input_commitment_leaf_hashes
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            )
            .env("MP_SPDZ_HOME", &config.mp_spdz_home);
        remove_private_input_environment(&mut prepare_command);
        let prepared = match prepare_command.output() {
            Ok(output) => output,
            Err(error) => {
                eprintln!(
                    "[PBTA-MPC][party={}] failed to launch prepare-policy.sh: {}",
                    config.party_id, error
                );
                return Err(AuthorizationGateError::Unavailable);
            }
        };

        if !prepared.status.success() {
            eprintln!(
                "[PBTA-MPC][party={}] policy preparation failed: status={:?}, exit_code={:?}",
                config.party_id,
                prepared.status,
                prepared.status.code()
            );
            emit_bounded_diagnostic(
                &format!("party {} prepare-policy.sh stderr", config.party_id),
                &prepared.stderr,
            );
            return Err(AuthorizationGateError::Unavailable);
        }

        let prepared_stdout = match String::from_utf8(prepared.stdout) {
            Ok(stdout) => stdout,
            Err(error) => {
                eprintln!(
                    "[PBTA-MPC][party={}] prepare-policy.sh returned invalid UTF-8: {}",
                    config.party_id, error
                );
                return Err(AuthorizationGateError::IntegrityCheckFailed);
            }
        };

        let program_name = match parse_prepared_program_name(
            &prepared_stdout,
            context_id,
            config.approved_policy_id,
        ) {
            Some(name) => name,
            None => {
                eprintln!(
                    "[PBTA-MPC][party={}] preparation succeeded, but its output did not contain a valid program name",
                    config.party_id
                );
                emit_bounded_diagnostic(
                    &format!("party {} prepare-policy.sh stdout", config.party_id),
                    prepared_stdout.as_bytes(),
                );
                return Err(AuthorizationGateError::IntegrityCheckFailed);
            }
        };

        eprintln!(
            "[PBTA-MPC][party={}] prepared program successfully: {}",
            config.party_id, program_name
        );

        // Stage 2: create an isolated, private run directory.
        let mut run_dir = create_private_run_dir(&config.run_root, context_id, config.party_id)
            .map_err(|error| {
                eprintln!(
                    "[PBTA-MPC][party={}] failed to create run directory: {}",
                    config.party_id, error
                );
                AuthorizationGateError::Unavailable
            })?;

        let input_prefix = run_dir.join("Input");
        let output_prefix = run_dir.join("Output");
        let input_path = run_dir.join(format!("Input-P{}-0", config.party_id));

        write_private_input(&input_path, &config.private_input).map_err(|error| {
            eprintln!(
                "[PBTA-MPC][party={}] failed to stage private MPC input: {}",
                config.party_id, error
            );
            AuthorizationGateError::Unavailable
        })?;

        let stdout_path = run_dir.join("mascot.stdout");
        let stderr_path = run_dir.join("mascot.stderr");

        let stdout = create_private_file(&stdout_path).map_err(|error| {
            eprintln!(
                "[PBTA-MPC][party={}] failed to create MASCOT stdout log: {}",
                config.party_id, error
            );
            AuthorizationGateError::Unavailable
        })?;

        let stderr = create_private_file(&stderr_path).map_err(|error| {
            eprintln!(
                "[PBTA-MPC][party={}] failed to create MASCOT stderr log: {}",
                config.party_id, error
            );
            AuthorizationGateError::Unavailable
        })?;

        // Stage 3: launch the participant's own MASCOT runtime.
        let binary = config.mp_spdz_home.join("mascot-party.x");

        let mut command = Command::new(binary);
        command
            .arg(config.party_id.to_string())
            .arg(&program_name)
            .arg("-N")
            .arg(config.party_count.to_string())
            .arg("-S")
            .arg(POLICY_SECURITY_PARAMETER.to_string())
            .arg("-IF")
            .arg(&input_prefix)
            .arg("-OF")
            .arg(&output_prefix)
            .arg("-pn")
            .arg(config.port_base.to_string())
            .arg("-h")
            .arg(&config.first_party_host);
        remove_private_input_environment(&mut command);

        if config.encrypted_transport {
            command.arg("-e");
        }

        let mut child = match command
            .current_dir(&config.mp_spdz_home)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .spawn()
        {
            Ok(child) => child,
            Err(error) => {
                let diagnostic_path = run_dir.path().to_path_buf();
                let preserve_result = run_dir.preserve_diagnostics();

                eprintln!(
                    "[PBTA-MPC][party={}] failed to launch mascot-party.x: {}",
                    config.party_id, error
                );

                report_preserved_diagnostics(config.party_id, &diagnostic_path, preserve_result);

                return Err(AuthorizationGateError::Unavailable);
            }
        };

        eprintln!(
            "[PBTA-MPC][party={}] MASCOT process started; encrypted_transport={}",
            config.party_id, config.encrypted_transport
        );

        // Stage 4: wait for MASCOT, preserving logs on failure.
        let status = match wait_with_timeout(&mut child, config.timeout) {
            Ok(status) => status,
            Err(error) => {
                let diagnostic_path = run_dir.path().to_path_buf();
                let preserve_result = run_dir.preserve_diagnostics();

                eprintln!(
                    "[PBTA-MPC][party={}] MASCOT did not complete successfully; it timed out or process monitoring failed: {:?}",
                    config.party_id, error
                );

                report_preserved_diagnostics(config.party_id, &diagnostic_path, preserve_result);

                return Err(AuthorizationGateError::Unavailable);
            }
        };

        if !status.success() {
            let diagnostic_path = run_dir.path().to_path_buf();
            let preserve_result = run_dir.preserve_diagnostics();

            eprintln!(
                "[PBTA-MPC][party={}] MASCOT exited unsuccessfully: status={:?}, exit_code={:?}",
                config.party_id,
                status,
                status.code()
            );

            report_preserved_diagnostics(config.party_id, &diagnostic_path, preserve_result);

            return Err(AuthorizationGateError::Unavailable);
        }

        eprintln!(
            "[PBTA-MPC][party={}] MASCOT process exited successfully",
            config.party_id
        );

        // Stage 5: validate the local decision output.
        let output_path = run_dir.join(format!("Output-P{}-0", config.party_id));

        match read_local_decision(&output_path, context_id) {
            Some(decision) => Ok(decision),
            None => {
                let diagnostic_path = run_dir.path().to_path_buf();
                let preserve_result = run_dir.preserve_diagnostics();

                eprintln!(
                    "[PBTA-MPC][party={}] MASCOT completed, but the expected decision output failed validation",
                    config.party_id
                );

                report_preserved_diagnostics(config.party_id, &diagnostic_path, preserve_result);

                Err(AuthorizationGateError::IntegrityCheckFailed)
            }
        }
    }
}

struct PrivateRunDirectory {
    path: PathBuf,
    retain_diagnostics: bool,
}

impl PrivateRunDirectory {
    fn join(&self, path: impl AsRef<Path>) -> PathBuf {
        self.path.join(path)
    }

    fn path(&self) -> &Path {
        &self.path
    }

    /// Preserve only MASCOT stdout/stderr logs.
    ///
    /// Private MPC inputs and generated outputs are removed before the
    /// directory is retained for operational diagnosis.
    fn preserve_diagnostics(&mut self) -> std::io::Result<()> {
        for entry in fs::read_dir(&self.path)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();

            if name == "mascot.stdout" || name == "mascot.stderr" {
                continue;
            }

            let entry_path = entry.path();
            let file_type = entry.file_type()?;

            if file_type.is_dir() {
                fs::remove_dir_all(entry_path)?;
            } else {
                fs::remove_file(entry_path)?;
            }
        }

        self.retain_diagnostics = true;
        Ok(())
    }
}

impl Drop for PrivateRunDirectory {
    fn drop(&mut self) {
        if !self.retain_diagnostics {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn create_private_run_dir(
    root: &Path,
    context_id: B256,
    party_id: u16,
) -> std::io::Result<PrivateRunDirectory> {
    fs::create_dir_all(root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(root, fs::Permissions::from_mode(0o700))?;
    }
    let mut random = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut random);
    let name = format!(
        "pbta-mpc-{}-p{}-{}",
        context_id,
        party_id,
        hex_bytes(&random)
    );
    let path = root.join(name);
    fs::create_dir(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(PrivateRunDirectory {
        path,
        retain_diagnostics: false,
    })
}

fn create_private_file(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn write_private_input(path: &Path, input: &PrivatePolicyInput) -> std::io::Result<()> {
    let mut file = create_private_file(path)?;
    let mut salt_limbs = Zeroizing::new([0u64; 4]);
    for (index, chunk) in input.salt.chunks_exact(8).enumerate() {
        salt_limbs[index] = u64::from_be_bytes(
            chunk
                .try_into()
                .expect("chunks_exact(8) always yields eight bytes"),
        );
    }
    let line = Zeroizing::new(format!(
        "{} {} {} {} {} {} {}\n",
        input.capacity,
        input.compliant,
        input.risk,
        salt_limbs[0],
        salt_limbs[1],
        salt_limbs[2],
        salt_limbs[3],
    ));
    file.write_all(line.as_bytes())?;
    file.sync_all()
}

fn wait_with_timeout(
    child: &mut std::process::Child,
    timeout: Duration,
) -> Result<std::process::ExitStatus, AuthorizationGateError> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(100)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(AuthorizationGateError::Unavailable);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(AuthorizationGateError::Unavailable);
            }
        }
    }
}

fn parse_prepared_program_name(
    output: &str,
    expected_context: B256,
    expected_policy_id: B256,
) -> Option<String> {
    let mut policy_id = None;
    let mut context_id = None;
    let mut config_id = None;
    let mut source_name = None;
    let mut program_name = None;
    for line in output.lines() {
        let (key, value) = line.split_once('=')?;
        match key {
            "policy_id" => policy_id = Some(value.to_ascii_lowercase()),
            "context_id" => context_id = Some(value.to_ascii_lowercase()),
            "config_id" => config_id = Some(value.to_ascii_lowercase()),
            "source_name" => source_name = Some(value.to_string()),
            "program_name" => program_name = Some(value.to_string()),
            _ => {}
        }
    }
    let program_name = program_name?;
    let config_id = config_id?;
    let source_name = source_name?;
    let expected_context = expected_context.to_string().to_ascii_lowercase();
    let expected_policy_id = expected_policy_id.to_string().to_ascii_lowercase();
    let source_prefix = "pbta_policy_in_v1_";
    let source_suffix = source_name.strip_prefix(source_prefix)?;
    if config_id.len() != 64
        || !config_id.bytes().all(|byte| byte.is_ascii_hexdigit())
        || source_suffix.len() != 16
        || !source_suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
        || program_name != format!("{source_name}-{config_id}")
        || context_id.as_deref() != Some(expected_context.as_str())
        || policy_id.as_deref() != Some(expected_policy_id.as_str())
    {
        return None;
    }
    Some(program_name)
}

fn read_local_decision(path: &Path, expected_context: B256) -> Option<bool> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.file_type().is_file() || metadata.len() > MAX_OUTPUT_BYTES {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    let mut lines = text.lines();
    let line = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    let expected_context = expected_context.to_string().to_ascii_lowercase();
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() != 3 || parts[0] != "PBTA_MPC_RESULT_V1" || parts[1] != expected_context {
        return None;
    }
    match parts[2] {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Address, U256};
    use pbta_types::AuthorizationV1;
    use std::sync::atomic::{AtomicUsize, Ordering};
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

    struct FakeExecutor {
        calls: Arc<AtomicUsize>,
        decision: Result<bool, AuthorizationGateError>,
    }

    impl MpcPartyExecutor for FakeExecutor {
        fn execute(
            &self,
            _config: &MpcGateConfig,
            _binding: &AuthorizationBinding,
            _context_id: B256,
        ) -> Result<bool, AuthorizationGateError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.decision
        }
    }

    fn test_frost_identifier(value: u8) -> Vec<u8> {
        let mut identifier = vec![0u8; 32];
        identifier[31] = value;
        identifier
    }

    fn test_config() -> MpcGateConfig {
        let authorization = test_authorization();
        let precommit_context = pbta_types::derive_input_precommit_context(&authorization);
        let input_commitment_leaf_hashes = test_leaf_hashes(precommit_context);
        MpcGateConfig {
            repository_root: PathBuf::from("/unused"),
            mp_spdz_home: PathBuf::from("/unused"),
            run_root: PathBuf::from("/unused"),
            party_id: 0,
            party_count: 3,
            requested_amount: 100,
            max_total_risk: 100,
            first_party_host: "localhost".to_string(),
            encrypted_transport: false,
            port_base: 28000,
            timeout: Duration::from_secs(10),
            approved_policy_id: B256::from([0x44; 32]),
            expected_chain_id: U256::from(31337_u64),
            expected_executor_contract: Address::ZERO,
            expected_action_hash: B256::from([0x22; 32]),
            expected_group_key_id: B256::ZERO,
            expected_epoch: 1,
            expected_frost_identifier: test_frost_identifier(1),
            canonical_roster: vec![
                test_frost_identifier(1),
                test_frost_identifier(2),
                test_frost_identifier(3),
            ],
            private_input: PrivatePolicyInput {
                capacity: 10,
                compliant: 1,
                risk: 2,
                salt: Zeroizing::new([0x11; 32]),
            },
            input_commitment_leaf_hashes,
        }
    }

    fn test_authorization() -> AuthorizationV1 {
        let mut authorization = AuthorizationV1 {
            protocol_version: 1,
            chain_id: U256::from(31337_u64),
            executor_contract: Address::ZERO,
            group_key_id: B256::ZERO,
            epoch: 1,
            workflow_root: B256::from([0x11; 32]),
            step_index: 0,
            action_hash: B256::from([0x22; 32]),
            policy_id: B256::from([0x44; 32]),
            input_commitment_root: B256::ZERO,
            session_id: B256::from([0x66; 32]),
            expected_state_version: 0,
            expiry: 4_000_000_000,
        };
        let precommit_context = pbta_types::derive_input_precommit_context(&authorization);
        let leaves = test_leaf_hashes(precommit_context);
        authorization.input_commitment_root =
            input_commitment_root_from_leaf_hashes(precommit_context, &leaves)
                .expect("test manifest has a valid party count");
        authorization
    }

    fn test_leaf_hashes(precommit_context: B256) -> Vec<B256> {
        vec![
            input_commitment_leaf_hash(precommit_context, 0, 10, 1, 2, &[0x11; 32]),
            input_commitment_leaf_hash(precommit_context, 1, 20, 1, 3, &[0x22; 32]),
            input_commitment_leaf_hash(precommit_context, 2, 30, 1, 4, &[0x33; 32]),
        ]
    }

    fn test_directory(label: &str) -> PathBuf {
        let mut random = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut random);
        let path = std::env::temp_dir().join(format!(
            "pbta-mpc-{label}-{}-{}",
            std::process::id(),
            hex_bytes(&random),
        ));
        fs::create_dir(&path).expect("create private test directory");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .expect("restrict test directory");
        }
        path
    }

    fn test_gate(path: &Path, executor: FakeExecutor) -> MpcLocalAuthorizationGate {
        test_gate_with_config(path, test_config(), executor)
    }

    fn test_gate_with_config(
        path: &Path,
        config: MpcGateConfig,
        executor: FakeExecutor,
    ) -> MpcLocalAuthorizationGate {
        MpcLocalAuthorizationGate {
            config,
            receipts: MpcReceiptStore::open(path, Zeroizing::new([0xA5; 32]))
                .expect("receipt store"),
            executor: Box::new(executor),
        }
    }

    #[test]
    fn validate_config_rejects_noncanonical_dkg_roster_order() {
        let mut config = test_config();
        config.canonical_roster.swap(0, 1);
        assert!(matches!(
            validate_config(&config),
            Err(MpcGateInitError::InvalidConfiguration(
                "party_id must map to its exact position in the strictly sorted DKG roster"
            ))
        ));
    }

    #[test]
    fn validate_config_rejects_local_identifier_at_wrong_roster_position() {
        let mut config = test_config();
        config.party_id = 1;
        assert!(matches!(
            validate_config(&config),
            Err(MpcGateInitError::InvalidConfiguration(
                "party_id must map to its exact position in the strictly sorted DKG roster"
            ))
        ));
    }

    #[test]
    fn prepared_program_name_must_bind_policy_context_and_content_ids() {
        let context = B256::from([0xA1; 32]);
        let policy = B256::from([0xB2; 32]);
        let config_id = "c".repeat(64);
        let source_name = format!("pbta_policy_in_v1_{}", "d".repeat(16));
        let output = format!(
            "policy_id={policy}\ncontext_id={context}\nconfig_id={config_id}\nsource_name={source_name}\nprogram_name={source_name}-{config_id}\n"
        );
        assert_eq!(
            parse_prepared_program_name(&output, context, policy),
            Some(format!("{source_name}-{config_id}"))
        );
        let changed_config_id = output.replacen(
            &format!("config_id={config_id}\n"),
            &format!("config_id={}\n", "e".repeat(64)),
            1,
        );
        assert!(parse_prepared_program_name(&changed_config_id, context, policy).is_none());

        let changed_program_name = output.replacen(
            &format!("program_name={source_name}-{config_id}"),
            &format!("program_name={source_name}-{}", "e".repeat(64)),
            1,
        );
        assert!(parse_prepared_program_name(&changed_program_name, context, policy).is_none());
    }

    #[test]
    fn invalid_leaf_manifest_is_rejected_before_receipt_reservation() {
        let directory = test_directory("invalid-manifest");
        let path = directory.join("receipt.sqlite3");
        let calls = Arc::new(AtomicUsize::new(0));
        let mut config = test_config();
        config.input_commitment_leaf_hashes[1] = B256::from([0x99; 32]);
        let gate = test_gate_with_config(
            &path,
            config,
            FakeExecutor {
                calls: Arc::clone(&calls),
                decision: Ok(true),
            },
        );
        let binding = AuthorizationBinding::from_authorization(&test_authorization());
        assert!(matches!(
            gate.verify_approval(&binding, &test_frost_identifier(1)),
            Err(AuthorizationGateError::IntegrityCheckFailed)
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let receipt_count: i64 = gate
            .receipts
            .connection
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM pbta_mpc_receipts", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(receipt_count, 0);
        drop(gate);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn local_private_input_must_match_its_roster_leaf_before_mpc() {
        let directory = test_directory("local-leaf-mismatch");
        let path = directory.join("receipt.sqlite3");
        let calls = Arc::new(AtomicUsize::new(0));
        let mut config = test_config();
        config.private_input.salt = Zeroizing::new([0xFE; 32]);
        let gate = test_gate_with_config(
            &path,
            config,
            FakeExecutor {
                calls: Arc::clone(&calls),
                decision: Ok(true),
            },
        );
        let binding = AuthorizationBinding::from_authorization(&test_authorization());
        assert!(matches!(
            gate.verify_approval(&binding, &test_frost_identifier(1)),
            Err(AuthorizationGateError::IntegrityCheckFailed)
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        drop(gate);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn accepted_receipt_is_reused_after_restart_without_rerunning_mascot() {
        let directory = test_directory("receipt");
        let path = directory.join("receipt.sqlite3");
        let calls = Arc::new(AtomicUsize::new(0));
        let auth = test_authorization();
        let binding = AuthorizationBinding::from_authorization(&auth);
        {
            let gate = test_gate(
                &path,
                FakeExecutor {
                    calls: Arc::clone(&calls),
                    decision: Ok(true),
                },
            );
            gate.verify_approval(&binding, &test_frost_identifier(1))
                .expect("accepted");
            // This is the second signer-gate check in FROST round two.
            gate.verify_approval(&binding, &test_frost_identifier(1))
                .expect("cached accepted receipt");
        }
        // A new gate/store instance models the signer restarting between FROST rounds.
        let reopened = test_gate(
            &path,
            FakeExecutor {
                calls: Arc::clone(&calls),
                decision: Ok(false),
            },
        );
        reopened
            .verify_approval(&binding, &test_frost_identifier(1))
            .expect("durable accepted receipt");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        drop(reopened);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn tpm_anchored_receipt_store_detects_restored_database_snapshot() {
        let directory = test_directory("anchored-receipt");
        let path = directory.join("receipt.sqlite3");
        let counter = Arc::new(TestMonotonicAnchor::default());
        let anchor: Arc<dyn MonotonicAnchor> = counter.clone();
        let binding = AuthorizationBinding::from_authorization(&test_authorization());
        let context_id = B256::from([0xA9; 32]);

        {
            let store = MpcReceiptStore::open_anchored(
                &path,
                Zeroizing::new([0xA5; 32]),
                Arc::clone(&anchor),
            )
            .expect("receipt anchor initializes at zero");
            assert_eq!(
                store
                    .get_or_reserve(&binding, context_id)
                    .expect("reserve receipt"),
                ReceiptState::Reserved
            );
            let after_reserve = counter.read().unwrap();
            assert_ne!(after_reserve, [0u8; 32]);
            store
                .complete(&binding, context_id, true)
                .expect("complete receipt");
            let after_complete = counter.read().unwrap();
            assert_ne!(after_complete, after_reserve);
        }

        // Roll the SQLite sequence back while leaving the monotonic anchor
        // unchanged. Reopen must quarantine the signer instead of trusting
        // the stale ACCEPTED receipt.
        let connection = Connection::open(&path).unwrap();
        connection
            .execute(
                "UPDATE pbta_receipt_anchor_state SET sequence = 1 WHERE id = 1",
                [],
            )
            .unwrap();
        drop(connection);

        let reopened =
            MpcReceiptStore::open_anchored(&path, Zeroizing::new([0xA5; 32]), Arc::clone(&anchor));
        assert!(matches!(
            reopened,
            Err(MpcGateInitError::Anchor(TpmAnchorError::AnchorMismatch))
        ));
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn wrong_frost_identifier_fails_before_mpc_execution() {
        let directory = test_directory("identifier");
        let path = directory.join("receipt.sqlite3");
        let calls = Arc::new(AtomicUsize::new(0));
        let gate = test_gate(
            &path,
            FakeExecutor {
                calls: Arc::clone(&calls),
                decision: Ok(true),
            },
        );
        let binding = AuthorizationBinding::from_authorization(&test_authorization());
        assert!(matches!(
            gate.verify_approval(&binding, &[0xFF; 32]),
            Err(AuthorizationGateError::IntegrityCheckFailed)
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        drop(gate);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn interrupted_mpc_attempt_leaves_pending_receipt_and_cannot_be_retried() {
        let directory = test_directory("pending");
        let path = directory.join("receipt.sqlite3");
        let calls = Arc::new(AtomicUsize::new(0));
        let auth = test_authorization();
        let binding = AuthorizationBinding::from_authorization(&auth);
        let gate = test_gate(
            &path,
            FakeExecutor {
                calls: Arc::clone(&calls),
                decision: Err(AuthorizationGateError::Unavailable),
            },
        );
        assert!(matches!(
            gate.verify_approval(&binding, &test_frost_identifier(1)),
            Err(AuthorizationGateError::Unavailable)
        ));
        // An uncertain result remains PENDING and cannot launch another run.
        assert!(matches!(
            gate.verify_approval(&binding, &test_frost_identifier(1)),
            Err(AuthorizationGateError::Unavailable)
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        drop(gate);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn denied_receipt_is_persisted_and_cannot_be_retried() {
        let directory = test_directory("denied");
        let path = directory.join("receipt.sqlite3");
        let calls = Arc::new(AtomicUsize::new(0));
        let auth = test_authorization();
        let binding = AuthorizationBinding::from_authorization(&auth);
        let gate = test_gate(
            &path,
            FakeExecutor {
                calls: Arc::clone(&calls),
                decision: Ok(false),
            },
        );
        assert!(matches!(
            gate.verify_approval(&binding, &test_frost_identifier(1)),
            Err(AuthorizationGateError::Denied)
        ));
        assert!(matches!(
            gate.verify_approval(&binding, &test_frost_identifier(1)),
            Err(AuthorizationGateError::Denied)
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        drop(gate);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn domain_action_group_or_epoch_mismatch_fails_before_mpc_execution() {
        let directory = test_directory("auth-config");
        let path = directory.join("receipt.sqlite3");
        let calls = Arc::new(AtomicUsize::new(0));
        let gate = test_gate(
            &path,
            FakeExecutor {
                calls: Arc::clone(&calls),
                decision: Ok(true),
            },
        );

        let mut auth = test_authorization();
        auth.chain_id = U256::from(1_u64);
        assert!(matches!(
            gate.verify_approval(
                &AuthorizationBinding::from_authorization(&auth),
                &test_frost_identifier(1)
            ),
            Err(AuthorizationGateError::IntegrityCheckFailed)
        ));

        auth = test_authorization();
        auth.executor_contract = Address::from([0x01; 20]);
        assert!(matches!(
            gate.verify_approval(
                &AuthorizationBinding::from_authorization(&auth),
                &test_frost_identifier(1)
            ),
            Err(AuthorizationGateError::IntegrityCheckFailed)
        ));

        auth = test_authorization();
        auth.action_hash = B256::from([0x23; 32]);
        assert!(matches!(
            gate.verify_approval(
                &AuthorizationBinding::from_authorization(&auth),
                &test_frost_identifier(1)
            ),
            Err(AuthorizationGateError::IntegrityCheckFailed)
        ));

        auth = test_authorization();
        auth.group_key_id = B256::from([0x33; 32]);
        assert!(matches!(
            gate.verify_approval(
                &AuthorizationBinding::from_authorization(&auth),
                &test_frost_identifier(1)
            ),
            Err(AuthorizationGateError::IntegrityCheckFailed)
        ));

        auth = test_authorization();
        auth.epoch = 2;
        assert!(matches!(
            gate.verify_approval(
                &AuthorizationBinding::from_authorization(&auth),
                &test_frost_identifier(1)
            ),
            Err(AuthorizationGateError::IntegrityCheckFailed)
        ));

        assert_eq!(calls.load(Ordering::SeqCst), 0);
        drop(gate);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn unsupported_version_and_expired_authorization_fail_before_mpc() {
        let directory = test_directory("version-expiry");
        let path = directory.join("receipt.sqlite3");
        let calls = Arc::new(AtomicUsize::new(0));
        let gate = test_gate(
            &path,
            FakeExecutor {
                calls: Arc::clone(&calls),
                decision: Ok(true),
            },
        );

        let mut auth = test_authorization();
        auth.protocol_version = PBTA_PROTOCOL_VERSION + 1;
        assert!(matches!(
            gate.verify_approval(
                &AuthorizationBinding::from_authorization(&auth),
                &test_frost_identifier(1)
            ),
            Err(AuthorizationGateError::IntegrityCheckFailed)
        ));

        auth = test_authorization();
        auth.expiry = 1;
        assert!(matches!(
            gate.verify_approval(
                &AuthorizationBinding::from_authorization(&auth),
                &test_frost_identifier(1)
            ),
            Err(AuthorizationGateError::IntegrityCheckFailed)
        ));

        assert_eq!(calls.load(Ordering::SeqCst), 0);
        drop(gate);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn a_different_context_cannot_reuse_the_same_session_receipt() {
        let directory = test_directory("binding");
        let path = directory.join("receipt.sqlite3");
        let calls = Arc::new(AtomicUsize::new(0));
        let gate = test_gate(
            &path,
            FakeExecutor {
                calls: Arc::clone(&calls),
                decision: Ok(true),
            },
        );
        let auth = test_authorization();
        let original = AuthorizationBinding::from_authorization(&auth);
        gate.verify_approval(&original, &test_frost_identifier(1))
            .expect("first context accepted");
        let mut changed = auth;
        changed.input_commitment_root = B256::from([0x99; 32]);
        let changed_binding = AuthorizationBinding::from_authorization(&changed);
        assert!(matches!(
            gate.verify_approval(&changed_binding, &test_frost_identifier(1)),
            Err(AuthorizationGateError::IntegrityCheckFailed)
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        drop(gate);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn malformed_or_context_substituted_party_output_is_rejected() {
        let directory = test_directory("output");
        let path = directory.join("output");
        let context = B256::from([0x77; 32]);
        fs::write(
            &path,
            format!("PBTA_MPC_RESULT_V1 {} 1\n", B256::from([0x78; 32])),
        )
        .expect("write output");
        assert_eq!(read_local_decision(&path, context), None);
        fs::write(&path, format!("PBTA_MPC_RESULT_V1 {} 2\n", context)).expect("write output");
        assert_eq!(read_local_decision(&path, context), None);
        fs::write(&path, format!("PBTA_MPC_RESULT_V1 {} 1\nEXTRA\n", context))
            .expect("write output");
        assert_eq!(read_local_decision(&path, context), None);
        fs::write(&path, format!("PBTA_MPC_RESULT_V1 {} 0\n", context)).expect("write output");
        assert_eq!(read_local_decision(&path, context), Some(false));
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn receipt_context_also_binds_public_policy_parameters_and_party_mapping() {
        let config = test_config();
        let base = B256::from([0x88; 32]);
        let original = derive_receipt_context_id(base, &config);

        let mut changed = test_config();
        changed.max_total_risk += 1;
        assert_ne!(original, derive_receipt_context_id(base, &changed));

        changed = test_config();
        changed.party_id = 1;
        assert_ne!(original, derive_receipt_context_id(base, &changed));

        changed = test_config();
        changed.expected_frost_identifier = vec![3, 2, 1];
        assert_ne!(original, derive_receipt_context_id(base, &changed));

        changed = test_config();
        changed.private_input.risk += 1;
        assert_ne!(original, derive_receipt_context_id(base, &changed));

        changed = test_config();
        changed.encrypted_transport = true;
        assert_ne!(original, derive_receipt_context_id(base, &changed));
    }

    #[test]
    fn context_binds_session_digest_policy_and_input_root() {
        let auth = test_authorization();
        let binding = AuthorizationBinding::from_authorization(&auth);
        let original = derive_mpc_context_id(&binding);
        let mut changed = auth.clone();
        changed.session_id = B256::from([0x67; 32]);
        assert_ne!(
            original,
            derive_mpc_context_id(&AuthorizationBinding::from_authorization(&changed))
        );
        changed = auth.clone();
        changed.input_commitment_root = B256::from([0x56; 32]);
        assert_ne!(
            original,
            derive_mpc_context_id(&AuthorizationBinding::from_authorization(&changed))
        );
        changed = auth.clone();
        changed.policy_id = B256::from([0x45; 32]);
        assert_ne!(
            original,
            derive_mpc_context_id(&AuthorizationBinding::from_authorization(&changed))
        );
    }
}
