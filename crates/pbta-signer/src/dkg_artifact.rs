#![forbid(unsafe_code)]

//! Canonical binary storage format for public PBTA DKG group descriptors.
//!
//! The descriptor is public protocol metadata. The participant's encrypted
//! FROST KeyPackage is stored separately and remains encrypted under its own
//! participant-local DKG-at-rest key.

use alloy_primitives::{Address, B256, U256};
use frost_secp256k1 as frost;

use crate::dkg::{DkgError, GroupKeyDescriptor};

const MAGIC: &[u8] = b"PBTA-M9-GROUP-DESCRIPTOR-V1\0";
const FIXED_BYTES: usize = 32 + 20 + 32 + 32 + 8 + 2 + 2 + 32 + 32 + 32 + 32 + 32 + 2;
const MAX_PARTICIPANTS: usize = 255;
const MAX_COMPRESSED_KEY_BYTES: usize = 65;

#[derive(Debug)]
pub enum DkgArtifactError {
    InvalidFormat,
    Dkg(DkgError),
}

impl std::fmt::Display for DkgArtifactError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for DkgArtifactError {}
impl From<DkgError> for DkgArtifactError {
    fn from(value: DkgError) -> Self {
        Self::Dkg(value)
    }
}

/// Encodes a checked descriptor in a canonical, fixed-width binary format.
///
/// Layout: magic || chain_id(32) || executor(20) || ceremony(32) ||
/// previous_group(32) || epoch(8) || min(2) || max(2) || roster(32) ||
/// transcript(32) || group_key_id(32) || public_x(32) || public_y(32) ||
/// participant_count(2) || participant_ids(32 each) || compressed_key_len(2)
/// || compressed_key.
pub fn encode_group_key_descriptor(
    descriptor: &GroupKeyDescriptor,
) -> Result<Vec<u8>, DkgArtifactError> {
    descriptor.verify_group_key_id()?;
    if descriptor.participant_ids.is_empty()
        || descriptor.participant_ids.len() > MAX_PARTICIPANTS
        || descriptor.group_public_key_compressed.len() > MAX_COMPRESSED_KEY_BYTES
    {
        return Err(DkgArtifactError::InvalidFormat);
    }

    let mut output = Vec::with_capacity(
        MAGIC.len()
            + FIXED_BYTES
            + descriptor.participant_ids.len() * 32
            + descriptor.group_public_key_compressed.len(),
    );
    output.extend_from_slice(MAGIC);
    output.extend_from_slice(&descriptor.chain_id.to_be_bytes::<32>());
    output.extend_from_slice(descriptor.executor_contract.as_slice());
    output.extend_from_slice(descriptor.ceremony_id.as_slice());
    output.extend_from_slice(descriptor.previous_group_key_id.as_slice());
    output.extend_from_slice(&descriptor.epoch.to_be_bytes());
    output.extend_from_slice(&descriptor.min_signers.to_be_bytes());
    output.extend_from_slice(&descriptor.max_signers.to_be_bytes());
    output.extend_from_slice(descriptor.roster_hash.as_slice());
    output.extend_from_slice(descriptor.transcript_hash.as_slice());
    output.extend_from_slice(descriptor.group_key_id.as_slice());
    output.extend_from_slice(descriptor.group_public_key_x.as_slice());
    output.extend_from_slice(descriptor.group_public_key_y.as_slice());
    let participant_count = u16::try_from(descriptor.participant_ids.len())
        .map_err(|_| DkgArtifactError::InvalidFormat)?;
    output.extend_from_slice(&participant_count.to_be_bytes());
    for identifier in &descriptor.participant_ids {
        output.extend_from_slice(identifier.as_slice());
    }
    let compressed_len = u16::try_from(descriptor.group_public_key_compressed.len())
        .map_err(|_| DkgArtifactError::InvalidFormat)?;
    output.extend_from_slice(&compressed_len.to_be_bytes());
    output.extend_from_slice(&descriptor.group_public_key_compressed);
    Ok(output)
}

/// Decodes and cryptographically verifies a persisted public group descriptor.
pub fn decode_group_key_descriptor(encoded: &[u8]) -> Result<GroupKeyDescriptor, DkgArtifactError> {
    if !encoded.starts_with(MAGIC) || encoded.len() < MAGIC.len() + FIXED_BYTES {
        return Err(DkgArtifactError::InvalidFormat);
    }
    let mut cursor = MAGIC.len();
    let chain_id = U256::from_be_bytes::<32>(
        take(encoded, &mut cursor, 32)?
            .try_into()
            .map_err(|_| DkgArtifactError::InvalidFormat)?,
    );
    let executor_contract = Address::from_slice(take(encoded, &mut cursor, 20)?);
    let ceremony_id = B256::from_slice(take(encoded, &mut cursor, 32)?);
    let previous_group_key_id = B256::from_slice(take(encoded, &mut cursor, 32)?);
    let epoch = u64::from_be_bytes(
        take(encoded, &mut cursor, 8)?
            .try_into()
            .map_err(|_| DkgArtifactError::InvalidFormat)?,
    );
    let min_signers = u16::from_be_bytes(
        take(encoded, &mut cursor, 2)?
            .try_into()
            .map_err(|_| DkgArtifactError::InvalidFormat)?,
    );
    let max_signers = u16::from_be_bytes(
        take(encoded, &mut cursor, 2)?
            .try_into()
            .map_err(|_| DkgArtifactError::InvalidFormat)?,
    );
    let roster_hash = B256::from_slice(take(encoded, &mut cursor, 32)?);
    let transcript_hash = B256::from_slice(take(encoded, &mut cursor, 32)?);
    let group_key_id = B256::from_slice(take(encoded, &mut cursor, 32)?);
    let group_public_key_x = B256::from_slice(take(encoded, &mut cursor, 32)?);
    let group_public_key_y = B256::from_slice(take(encoded, &mut cursor, 32)?);
    let participant_count = usize::from(u16::from_be_bytes(
        take(encoded, &mut cursor, 2)?
            .try_into()
            .map_err(|_| DkgArtifactError::InvalidFormat)?,
    ));
    if !(2..=MAX_PARTICIPANTS).contains(&participant_count)
        || participant_count != usize::from(max_signers)
    {
        return Err(DkgArtifactError::InvalidFormat);
    }
    let mut participant_ids = Vec::with_capacity(participant_count);
    for _ in 0..participant_count {
        let bytes = take(encoded, &mut cursor, 32)?;
        let identifier =
            frost::Identifier::deserialize(bytes).map_err(|_| DkgArtifactError::InvalidFormat)?;
        participant_ids.push(B256::from_slice(&identifier.serialize()));
    }
    let compressed_len = usize::from(u16::from_be_bytes(
        take(encoded, &mut cursor, 2)?
            .try_into()
            .map_err(|_| DkgArtifactError::InvalidFormat)?,
    ));
    if compressed_len == 0 || compressed_len > MAX_COMPRESSED_KEY_BYTES {
        return Err(DkgArtifactError::InvalidFormat);
    }
    let group_public_key_compressed = take(encoded, &mut cursor, compressed_len)?.to_vec();
    if cursor != encoded.len() {
        return Err(DkgArtifactError::InvalidFormat);
    }

    let descriptor = GroupKeyDescriptor {
        chain_id,
        executor_contract,
        ceremony_id,
        previous_group_key_id,
        epoch,
        min_signers,
        max_signers,
        roster_hash,
        transcript_hash,
        participant_ids,
        group_public_key_compressed,
        group_public_key_x,
        group_public_key_y,
        group_key_id,
    };
    descriptor.verify_group_key_id()?;
    Ok(descriptor)
}

fn take<'a>(
    encoded: &'a [u8],
    cursor: &mut usize,
    length: usize,
) -> Result<&'a [u8], DkgArtifactError> {
    let end = cursor
        .checked_add(length)
        .ok_or(DkgArtifactError::InvalidFormat)?;
    let slice = encoded
        .get(*cursor..end)
        .ok_or(DkgArtifactError::InvalidFormat)?;
    *cursor = end;
    Ok(slice)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_decoder_rejects_truncation_and_wrong_magic() {
        assert!(matches!(
            decode_group_key_descriptor(&[]),
            Err(DkgArtifactError::InvalidFormat)
        ));
        assert!(matches!(
            decode_group_key_descriptor(b"NOT-PBTA"),
            Err(DkgArtifactError::InvalidFormat)
        ));
    }
}
