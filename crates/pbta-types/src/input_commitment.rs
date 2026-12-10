//! Canonical PBTA-in-v1 private-input commitment construction.
//!
//! The Merkle tree is built from public per-party leaf hashes. The MPC
//! opening check must recompute each leaf from the same secret variables
//! subsequently used by PolicyV1 and compare it to the corresponding public
//! leaf hash. This module provides the reference encoding and tree logic; it
//! does not itself prove that an MPC execution checked an opening.

use alloy_primitives::{keccak256, B256};
use sha2::{Digest, Sha256};

use crate::{encode_authorization_body, AuthorizationV1};

/// Domain separator for the authorization context used by PBTA-in-v1.
pub const INPUT_PRECOMMIT_CONTEXT_TAG: &[u8] = b"PBTA-in-context-v1";
/// Domain separator for a party's private-input leaf.
pub const INPUT_COMMITMENT_LEAF_TAG: &[u8] = b"PBTA-in-v1/leaf";
/// Domain separator for deterministic tree-padding leaves.
pub const INPUT_COMMITMENT_PADDING_TAG: &[u8] = b"PBTA-in-v1/pad";
/// Domain separator for positional internal Merkle nodes.
pub const INPUT_COMMITMENT_NODE_TAG: &[u8] = b"PBTA-in-v1/node";
/// Domain separator for the final party-count-bound root.
pub const INPUT_COMMITMENT_ROOT_TAG: &[u8] = b"PBTA-in-v1/root";

pub const MIN_INPUT_COMMITMENT_PARTIES: usize = 2;
pub const MAX_INPUT_COMMITMENT_PARTIES: usize = 16;
pub const INPUT_COMMITMENT_SALT_BYTES: usize = 32;

/// Private values and salt for one party, ordered by canonical roster index.
///
/// `party_index` is the zero-based position in the sorted participant roster
/// committed by the active DKG group descriptor. It is not an arbitrary
/// coordinator-selected index.
pub struct InputCommitmentOpening<'a> {
    pub party_index: u16,
    pub capacity: u64,
    pub compliant: u8,
    pub risk: u64,
    pub salt: &'a [u8; INPUT_COMMITMENT_SALT_BYTES],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputCommitmentError {
    InvalidPartyCount(usize),
    NonCanonicalPartyIndex { expected: u16, actual: u16 },
}

impl std::fmt::Display for InputCommitmentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPartyCount(count) => write!(
                f,
                "PBTA-in-v1 requires between {MIN_INPUT_COMMITMENT_PARTIES} and {MAX_INPUT_COMMITMENT_PARTIES} parties; got {count}"
            ),
            Self::NonCanonicalPartyIndex { expected, actual } => write!(
                f,
                "PBTA-in-v1 openings must be in canonical roster order: expected party index {expected}, got {actual}"
            ),
        }
    }
}

impl std::error::Error for InputCommitmentError {}

/// Derive the root-independent context shared by all commitment leaves.
///
/// Construction order:
/// 1. Set `AuthorizationV1.input_commitment_root` to zero.
/// 2. Encode the complete 13-word canonical authorization ABI body.
/// 3. Hash `INPUT_PRECOMMIT_CONTEXT_TAG || body` with Ethereum Keccak-256.
///
/// The authorization digest is deliberately not used: it already includes
/// the commitment root, which would create a circular construction.
pub fn derive_input_precommit_context(auth: &AuthorizationV1) -> B256 {
    let mut context_auth = auth.clone();
    context_auth.input_commitment_root = B256::ZERO;
    let body = encode_authorization_body(&context_auth);

    let mut preimage = Vec::with_capacity(INPUT_PRECOMMIT_CONTEXT_TAG.len() + body.len());
    preimage.extend_from_slice(INPUT_PRECOMMIT_CONTEXT_TAG);
    preimage.extend_from_slice(&body);
    keccak256(preimage)
}

/// Hash one canonical private-input leaf using SHA-256.
///
/// Encoded message:
/// `tag || context || uint16_be(index) || uint64_be(capacity) ||
/// uint8(compliant) || uint64_be(risk) || salt[32]`.
///
/// `compliant` is encoded as an unrestricted byte so that malformed values
/// such as 2 can still be committed and then rejected by PolicyV1 itself.
pub fn input_commitment_leaf_hash(
    precommit_context: B256,
    party_index: u16,
    capacity: u64,
    compliant: u8,
    risk: u64,
    salt: &[u8; INPUT_COMMITMENT_SALT_BYTES],
) -> B256 {
    let mut preimage = Vec::with_capacity(
        INPUT_COMMITMENT_LEAF_TAG.len() + 32 + 2 + 8 + 1 + 8 + INPUT_COMMITMENT_SALT_BYTES,
    );
    preimage.extend_from_slice(INPUT_COMMITMENT_LEAF_TAG);
    preimage.extend_from_slice(precommit_context.as_slice());
    preimage.extend_from_slice(&party_index.to_be_bytes());
    preimage.extend_from_slice(&capacity.to_be_bytes());
    preimage.push(compliant);
    preimage.extend_from_slice(&risk.to_be_bytes());
    preimage.extend_from_slice(salt);
    sha256_hash(&preimage)
}

/// Compute the deterministic padding leaf for an unused roster position.
pub fn input_commitment_padding_leaf_hash(precommit_context: B256, party_index: u16) -> B256 {
    let mut preimage = Vec::with_capacity(INPUT_COMMITMENT_PADDING_TAG.len() + 32 + 2);
    preimage.extend_from_slice(INPUT_COMMITMENT_PADDING_TAG);
    preimage.extend_from_slice(precommit_context.as_slice());
    preimage.extend_from_slice(&party_index.to_be_bytes());
    sha256_hash(&preimage)
}

/// Hash a positional internal node. Left/right order is significant.
pub fn input_commitment_node_hash(left: B256, right: B256) -> B256 {
    let mut preimage = Vec::with_capacity(INPUT_COMMITMENT_NODE_TAG.len() + 64);
    preimage.extend_from_slice(INPUT_COMMITMENT_NODE_TAG);
    preimage.extend_from_slice(left.as_slice());
    preimage.extend_from_slice(right.as_slice());
    sha256_hash(&preimage)
}

/// Build the party-count-bound root from ordered public leaf hashes.
///
/// The caller must supply exactly one leaf per participant, in canonical
/// sorted DKG roster order. Leaves are padded to the next power of two using
/// deterministic index-bound padding leaves. Pairs are never sorted.
pub fn input_commitment_root_from_leaf_hashes(
    precommit_context: B256,
    leaf_hashes: &[B256],
) -> Result<B256, InputCommitmentError> {
    validate_party_count(leaf_hashes.len())?;

    let party_count = leaf_hashes.len();
    let tree_width = party_count.next_power_of_two();
    let mut level = Vec::with_capacity(tree_width);
    level.extend_from_slice(leaf_hashes);

    for index in party_count..tree_width {
        level.push(input_commitment_padding_leaf_hash(
            precommit_context,
            index as u16,
        ));
    }

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(input_commitment_node_hash(pair[0], pair[1]));
        }
        level = next;
    }

    let tree_root = level[0];
    let mut root_preimage = Vec::with_capacity(INPUT_COMMITMENT_ROOT_TAG.len() + 32 + 2 + 32);
    root_preimage.extend_from_slice(INPUT_COMMITMENT_ROOT_TAG);
    root_preimage.extend_from_slice(precommit_context.as_slice());
    root_preimage.extend_from_slice(&(party_count as u16).to_be_bytes());
    root_preimage.extend_from_slice(tree_root.as_slice());
    Ok(sha256_hash(&root_preimage))
}

/// Compute the PBTA-in-v1 root directly from openings in canonical order.
///
/// This is a reference/convenience helper for fixtures and local testing.
/// Operational participants should compute their own leaf locally and share
/// only that digest; a coordinator must never collect all salts or openings.
pub fn input_commitment_root_from_openings(
    auth: &AuthorizationV1,
    openings: &[InputCommitmentOpening<'_>],
) -> Result<B256, InputCommitmentError> {
    validate_party_count(openings.len())?;
    let precommit_context = derive_input_precommit_context(auth);

    let mut leaves = Vec::with_capacity(openings.len());
    for (expected_index, opening) in openings.iter().enumerate() {
        let expected_index = expected_index as u16;
        if opening.party_index != expected_index {
            return Err(InputCommitmentError::NonCanonicalPartyIndex {
                expected: expected_index,
                actual: opening.party_index,
            });
        }
        leaves.push(input_commitment_leaf_hash(
            precommit_context,
            opening.party_index,
            opening.capacity,
            opening.compliant,
            opening.risk,
            opening.salt,
        ));
    }

    input_commitment_root_from_leaf_hashes(precommit_context, &leaves)
}

/// Verify a public, roster-ordered leaf manifest against the authorization.
///
/// This check is suitable for each signer to perform locally before MPC. It
/// does not replace the in-MPC recomputation of the same leaves from secret
/// policy inputs and salts.
pub fn verify_input_commitment_leaf_manifest(
    auth: &AuthorizationV1,
    leaf_hashes: &[B256],
) -> Result<bool, InputCommitmentError> {
    let calculated =
        input_commitment_root_from_leaf_hashes(derive_input_precommit_context(auth), leaf_hashes)?;
    Ok(calculated == auth.input_commitment_root)
}

/// Return whether the supplied openings reconstruct the root in `auth`.
///
/// Reference/convenience helper only; do not aggregate operational openings
/// or salts at a coordinator.
pub fn verify_input_commitment_openings(
    auth: &AuthorizationV1,
    openings: &[InputCommitmentOpening<'_>],
) -> Result<bool, InputCommitmentError> {
    Ok(input_commitment_root_from_openings(auth, openings)? == auth.input_commitment_root)
}

fn validate_party_count(count: usize) -> Result<(), InputCommitmentError> {
    if !(MIN_INPUT_COMMITMENT_PARTIES..=MAX_INPUT_COMMITMENT_PARTIES).contains(&count) {
        return Err(InputCommitmentError::InvalidPartyCount(count));
    }
    Ok(())
}

fn sha256_hash(preimage: &[u8]) -> B256 {
    let digest = Sha256::digest(preimage);
    let bytes: [u8; 32] = digest.into();
    B256::from(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Address, U256};
    use std::str::FromStr;

    fn fixture_authorization() -> AuthorizationV1 {
        AuthorizationV1 {
            protocol_version: 1,
            chain_id: U256::from(31_337_u64),
            executor_contract: Address::from_str("0x0000000000000000000000000000000000001234")
                .unwrap(),
            group_key_id: B256::from([0x11; 32]),
            epoch: 7,
            workflow_root: B256::from([0x22; 32]),
            step_index: 3,
            action_hash: B256::from([0x33; 32]),
            policy_id: B256::from([0x44; 32]),
            input_commitment_root: B256::ZERO,
            session_id: B256::from([0x55; 32]),
            expected_state_version: 9,
            expiry: 1_893_456_000,
        }
    }

    fn expected(hex: &str) -> B256 {
        B256::from_str(hex).unwrap()
    }

    fn fixture_openings<'a>(
        salt0: &'a [u8; 32],
        salt1: &'a [u8; 32],
        salt2: &'a [u8; 32],
    ) -> [InputCommitmentOpening<'a>; 3] {
        [
            InputCommitmentOpening {
                party_index: 0,
                capacity: 500_000_000,
                compliant: 1,
                risk: 40,
                salt: salt0,
            },
            InputCommitmentOpening {
                party_index: 1,
                capacity: 400_000_000,
                compliant: 1,
                risk: 30,
                salt: salt1,
            },
            InputCommitmentOpening {
                party_index: 2,
                capacity: 300_000_000,
                compliant: 1,
                risk: 20,
                salt: salt2,
            },
        ]
    }

    #[test]
    fn matches_pbta_in_v1_known_answer_vector() {
        let auth = fixture_authorization();
        let mut salt0 = [0_u8; 32];
        salt0[31] = 1;
        let salt1 = [0x11; 32];
        let salt2 = [0x22; 32];
        let context = derive_input_precommit_context(&auth);

        assert_eq!(
            context,
            expected("0x67d0c43e795a171a380e524456f2b62bb57e11cf556f33af6af0c75ef2c1d719")
        );

        let openings = fixture_openings(&salt0, &salt1, &salt2);
        let leaves: Vec<_> = openings
            .iter()
            .map(|opening| {
                input_commitment_leaf_hash(
                    context,
                    opening.party_index,
                    opening.capacity,
                    opening.compliant,
                    opening.risk,
                    opening.salt,
                )
            })
            .collect();

        assert_eq!(
            leaves[0],
            expected("0x048b91c751b4756bce8079fdf5b081a21a5945594ece13e81f88385680b31d9e")
        );
        assert_eq!(
            leaves[1],
            expected("0x8ebae6f7318417cb15f9fe5f821e6ffaacb1db2a3c3051ee919822fa36d87239")
        );
        assert_eq!(
            leaves[2],
            expected("0xe8e04ac924b127dd136b45a47cb74e41327188c8e5928212ca4030a36ec734ba")
        );
        assert_eq!(
            input_commitment_padding_leaf_hash(context, 3),
            expected("0x25e6fb21b954ca6b6d1c9626c05b21d3bdfcb9f8bd002e1228204aa6fc824725")
        );
        assert_eq!(
            input_commitment_node_hash(leaves[0], leaves[1]),
            expected("0xf4b97b4a4b041d38b92a8424277305e4bf9d309fba2dd055f588e0448c6441c9")
        );
        assert_eq!(
            input_commitment_node_hash(leaves[2], input_commitment_padding_leaf_hash(context, 3)),
            expected("0x1d6f64b0af742ccfb09c26fa903951293ce3a6146265b52e0d63964c5d178988")
        );

        let root = input_commitment_root_from_openings(&auth, &openings).unwrap();
        assert_eq!(
            root,
            expected("0x3e56b08c6490375b6c45c3fbccfbdcc5822f936505abc80e04735b944f18d757")
        );
    }

    #[test]
    fn public_leaf_manifest_reconstructs_the_signed_root() {
        let mut auth = fixture_authorization();
        let salt0 = [1; 32];
        let salt1 = [2; 32];
        let salt2 = [3; 32];
        let openings = fixture_openings(&salt0, &salt1, &salt2);
        let root = input_commitment_root_from_openings(&auth, &openings).unwrap();
        auth.input_commitment_root = root;

        let context = derive_input_precommit_context(&auth);
        let leaves: Vec<_> = openings
            .iter()
            .map(|opening| {
                input_commitment_leaf_hash(
                    context,
                    opening.party_index,
                    opening.capacity,
                    opening.compliant,
                    opening.risk,
                    opening.salt,
                )
            })
            .collect();
        assert!(verify_input_commitment_leaf_manifest(&auth, &leaves).unwrap());

        let mut reordered = leaves;
        reordered.swap(0, 1);
        assert!(!verify_input_commitment_leaf_manifest(&auth, &reordered).unwrap());
    }

    #[test]
    fn root_is_independent_of_the_root_field_it_populates() {
        let mut auth = fixture_authorization();
        let salt0 = [1; 32];
        let salt1 = [2; 32];
        let salt2 = [3; 32];
        let openings = fixture_openings(&salt0, &salt1, &salt2);
        let first = input_commitment_root_from_openings(&auth, &openings).unwrap();
        auth.input_commitment_root = first;
        let second = input_commitment_root_from_openings(&auth, &openings).unwrap();
        assert_eq!(first, second);
        assert!(verify_input_commitment_openings(&auth, &openings).unwrap());
    }

    #[test]
    fn context_binds_authorization_fields_except_input_root() {
        let auth = fixture_authorization();
        let original = derive_input_precommit_context(&auth);

        let mut changed = auth.clone();
        changed.input_commitment_root = B256::from([0x99; 32]);
        assert_eq!(original, derive_input_precommit_context(&changed));

        changed = auth.clone();
        changed.policy_id = B256::from([0x98; 32]);
        assert_ne!(original, derive_input_precommit_context(&changed));
    }

    #[test]
    fn changed_private_value_or_salt_changes_leaf() {
        let context = derive_input_precommit_context(&fixture_authorization());
        let salt = [7; 32];
        let original = input_commitment_leaf_hash(context, 0, 10, 1, 20, &salt);
        assert_ne!(
            original,
            input_commitment_leaf_hash(context, 0, 11, 1, 20, &salt)
        );
        assert_ne!(
            original,
            input_commitment_leaf_hash(context, 0, 10, 1, 21, &salt)
        );
        assert_ne!(
            original,
            input_commitment_leaf_hash(context, 0, 10, 0, 20, &salt)
        );
        assert_ne!(
            original,
            input_commitment_leaf_hash(context, 1, 10, 1, 20, &salt)
        );
        let changed_salt = [8; 32];
        assert_ne!(
            original,
            input_commitment_leaf_hash(context, 0, 10, 1, 20, &changed_salt)
        );
    }

    #[test]
    fn rejects_noncanonical_party_order_and_party_counts() {
        let auth = fixture_authorization();
        let salt0 = [1; 32];
        let salt1 = [2; 32];
        let salt2 = [3; 32];
        let mut openings = fixture_openings(&salt0, &salt1, &salt2);
        openings.swap(0, 1);
        assert_eq!(
            input_commitment_root_from_openings(&auth, &openings),
            Err(InputCommitmentError::NonCanonicalPartyIndex {
                expected: 0,
                actual: 1
            })
        );
        assert_eq!(
            input_commitment_root_from_leaf_hashes(B256::ZERO, &[]),
            Err(InputCommitmentError::InvalidPartyCount(0))
        );
        assert_eq!(
            input_commitment_root_from_leaf_hashes(B256::ZERO, &[B256::ZERO]),
            Err(InputCommitmentError::InvalidPartyCount(1))
        );
    }
}
