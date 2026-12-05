#![forbid(unsafe_code)]

//! Off-chain group-key lifecycle checks mirroring PBTAExecutor's epoch rules.
//!
//! The on-chain executor is the durable authority. This registry is a local
//! validation helper and must be initialized from trusted on-chain state.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256, U256};
use k256::elliptic_curve::sec1::ToEncodedPoint;

use crate::authorization_gate::{
    AuthorizationBinding, AuthorizationGateError, LocalAuthorizationGate,
};
use crate::dkg::GroupKeyDescriptor;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupKeyStatus {
    Active,
    Retired,
}

/// Trusted on-chain configuration for a legacy/bootstrap signing group.
///
/// All values must be read from and verified against the active executor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootstrapGroupConfig {
    pub chain_id: U256,
    pub executor_contract: Address,
    pub group_key_id: B256,
    pub epoch: u64,
    pub public_key_x: B256,
    pub public_key_y: B256,
}

#[derive(Clone, Debug)]
pub struct GroupKeyRecord {
    pub group_key_id: B256,
    pub epoch: u64,
    pub status: GroupKeyStatus,
    pub descriptor: Option<GroupKeyDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupKeyRegistryError {
    InvalidBootstrap,
    WrongChainOrExecutor,
    PreviousGroupMismatch,
    InvalidEpochTransition,
    DuplicateGroupKey,
    CeremonyAlreadyUsed,
    InvalidDescriptor,
}

/// Local mirror of the executor's active group-key pointer and key history.
pub struct GroupKeyRegistry {
    chain_id: U256,
    executor_contract: Address,
    active_group_key_id: B256,
    active_epoch: u64,
    records: BTreeMap<B256, GroupKeyRecord>,
    used_ceremonies: BTreeSet<B256>,
}

impl GroupKeyRegistry {
    /// Initializes from a trusted, already-deployed executor configuration.
    ///
    /// The bootstrap record has no DKG descriptor because pre-existing
    /// deployments may have used a trusted-dealer or legacy key identifier.
    pub fn bootstrap(
        chain_id: U256,
        executor_contract: Address,
        active_group_key_id: B256,
        active_epoch: u64,
    ) -> Result<Self, GroupKeyRegistryError> {
        if chain_id.is_zero()
            || executor_contract.is_zero()
            || active_group_key_id == B256::ZERO
            || active_epoch == 0
        {
            return Err(GroupKeyRegistryError::InvalidBootstrap);
        }

        let record = GroupKeyRecord {
            group_key_id: active_group_key_id,
            epoch: active_epoch,
            status: GroupKeyStatus::Active,
            descriptor: None,
        };

        Ok(Self {
            chain_id,
            executor_contract,
            active_group_key_id,
            active_epoch,
            records: BTreeMap::from([(active_group_key_id, record)]),
            used_ceremonies: BTreeSet::new(),
        })
    }

    pub fn active_group_key_id(&self) -> B256 {
        self.active_group_key_id
    }

    pub fn active_epoch(&self) -> u64 {
        self.active_epoch
    }

    pub fn record(&self, group_key_id: B256) -> Option<&GroupKeyRecord> {
        self.records.get(&group_key_id)
    }

    /// Returns the descriptor for the current group when it was activated
    /// through this registry. A bootstrap key may have no DKG descriptor.
    pub fn active_descriptor(&self) -> Option<&GroupKeyDescriptor> {
        self.records
            .get(&self.active_group_key_id)
            .and_then(|record| record.descriptor.as_ref())
    }

    /// Validates and activates a DKG result for exactly the next epoch.
    pub fn activate(
        &mut self,
        descriptor: GroupKeyDescriptor,
    ) -> Result<(), GroupKeyRegistryError> {
        if descriptor.chain_id != self.chain_id
            || descriptor.executor_contract != self.executor_contract
        {
            return Err(GroupKeyRegistryError::WrongChainOrExecutor);
        }
        if descriptor.previous_group_key_id != self.active_group_key_id {
            return Err(GroupKeyRegistryError::PreviousGroupMismatch);
        }

        let next_epoch = self
            .active_epoch
            .checked_add(1)
            .ok_or(GroupKeyRegistryError::InvalidEpochTransition)?;
        if descriptor.epoch != next_epoch {
            return Err(GroupKeyRegistryError::InvalidEpochTransition);
        }

        descriptor
            .verify_group_key_id()
            .map_err(|_| GroupKeyRegistryError::InvalidDescriptor)?;

        if self.records.contains_key(&descriptor.group_key_id) {
            return Err(GroupKeyRegistryError::DuplicateGroupKey);
        }
        if self.used_ceremonies.contains(&descriptor.ceremony_id) {
            return Err(GroupKeyRegistryError::CeremonyAlreadyUsed);
        }

        // The in-memory registry mirrors the on-chain one-time ceremony guard.
        self.used_ceremonies.insert(descriptor.ceremony_id);

        if let Some(previous) = self.records.get_mut(&self.active_group_key_id) {
            previous.status = GroupKeyStatus::Retired;
        }

        let new_id = descriptor.group_key_id;
        self.records.insert(
            new_id,
            GroupKeyRecord {
                group_key_id: new_id,
                epoch: descriptor.epoch,
                status: GroupKeyStatus::Active,
                descriptor: Some(descriptor.clone()),
            },
        );
        self.active_group_key_id = new_id;
        self.active_epoch = descriptor.epoch;
        Ok(())
    }
}

/// Wraps a local policy/MPC gate with active group context checks.
///
/// Construct this wrapper from the active descriptor for a DKG-managed group,
/// or use `new_for_bootstrap` for a trusted legacy key before the first DKG
/// rotation. The active group values must be read from trusted on-chain state.
pub struct GroupBoundAuthorizationGate<'a, G: LocalAuthorizationGate + ?Sized> {
    chain_id: U256,
    executor_contract: Address,
    group_key_id: B256,
    epoch: u64,
    inner: &'a G,
}

impl<'a, G: LocalAuthorizationGate + ?Sized> GroupBoundAuthorizationGate<'a, G> {
    pub fn new(
        descriptor: &'a GroupKeyDescriptor,
        inner: &'a G,
    ) -> Result<Self, GroupKeyRegistryError> {
        descriptor
            .verify_group_key_id()
            .map_err(|_| GroupKeyRegistryError::InvalidDescriptor)?;
        Ok(Self {
            chain_id: descriptor.chain_id,
            executor_contract: descriptor.executor_contract,
            group_key_id: descriptor.group_key_id,
            epoch: descriptor.epoch,
            inner,
        })
    }

    /// Also verifies that the signer's long-lived share belongs to this DKG
    /// descriptor. Use this constructor when opening a DKG KeyPackage.
    pub fn new_for_key_package(
        descriptor: &'a GroupKeyDescriptor,
        key_package: &frost_secp256k1::keys::KeyPackage,
        inner: &'a G,
    ) -> Result<Self, GroupKeyRegistryError> {
        descriptor
            .matches_key_package(key_package)
            .map_err(|_| GroupKeyRegistryError::InvalidDescriptor)?;
        Self::new(descriptor, inner)
    }

    /// Binds a legacy/bootstrap FROST share to the active on-chain config.
    ///
    /// This is for the constructor-installed group before it has been
    /// replaced by a DKG-derived descriptor. The caller must source these
    /// values from the active executor and verify the KeyPackage locally.
    pub fn new_for_bootstrap(
        config: BootstrapGroupConfig,
        key_package: &frost_secp256k1::keys::KeyPackage,
        inner: &'a G,
    ) -> Result<Self, GroupKeyRegistryError> {
        if config.chain_id.is_zero()
            || config.executor_contract.is_zero()
            || config.group_key_id == B256::ZERO
            || config.epoch == 0
            || *key_package.min_signers() < 2
        {
            return Err(GroupKeyRegistryError::InvalidDescriptor);
        }

        let encoded_key = key_package
            .verifying_key()
            .serialize()
            .map_err(|_| GroupKeyRegistryError::InvalidDescriptor)?;

        let parsed = k256::PublicKey::from_sec1_bytes(&encoded_key)
            .map_err(|_| GroupKeyRegistryError::InvalidDescriptor)?;

        let point = parsed.to_encoded_point(false);

        let x_coordinate: &[u8] = point
            .x()
            .ok_or(GroupKeyRegistryError::InvalidDescriptor)?
            .as_ref();

        let y_coordinate: &[u8] = point
            .y()
            .ok_or(GroupKeyRegistryError::InvalidDescriptor)?
            .as_ref();

        let x: [u8; 32] = x_coordinate
            .try_into()
            .map_err(|_| GroupKeyRegistryError::InvalidDescriptor)?;

        let y: [u8; 32] = y_coordinate
            .try_into()
            .map_err(|_| GroupKeyRegistryError::InvalidDescriptor)?;

        if B256::from(x) != config.public_key_x || B256::from(y) != config.public_key_y {
            return Err(GroupKeyRegistryError::InvalidDescriptor);
        }

        Ok(Self {
            chain_id: config.chain_id,
            executor_contract: config.executor_contract,
            group_key_id: config.group_key_id,
            epoch: config.epoch,
            inner,
        })
    }
}

impl<G: LocalAuthorizationGate + ?Sized> LocalAuthorizationGate
    for GroupBoundAuthorizationGate<'_, G>
{
    fn verify_approval(
        &self,
        binding: &AuthorizationBinding,
        signer_identifier: &[u8],
    ) -> Result<(), AuthorizationGateError> {
        if binding.chain_id() != self.chain_id
            || binding.executor_contract() != self.executor_contract
            || binding.group_key_id() != self.group_key_id
            || binding.epoch() != self.epoch
        {
            return Err(AuthorizationGateError::Denied);
        }

        self.inner.verify_approval(binding, signer_identifier)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::authorization_gate::{AuthorizationBinding, AuthorizationGateError};
    use crate::dkg::{derive_group_key_id, DkgContext};
    use frost_secp256k1 as frost;
    use pbta_types::AuthorizationV1;

    struct AllowAllGate;

    impl LocalAuthorizationGate for AllowAllGate {
        fn verify_approval(
            &self,
            _binding: &AuthorizationBinding,
            _signer_identifier: &[u8],
        ) -> Result<(), AuthorizationGateError> {
            Ok(())
        }
    }

    fn id(value: u16) -> frost::Identifier {
        value.try_into().expect("valid test identifier")
    }

    fn descriptor(
        chain_id: U256,
        executor_contract: Address,
        previous_group_key_id: B256,
        epoch: u64,
    ) -> GroupKeyDescriptor {
        descriptor_with_ceremony(
            chain_id,
            executor_contract,
            previous_group_key_id,
            epoch,
            epoch as u8,
        )
    }

    fn descriptor_with_ceremony(
        chain_id: U256,
        executor_contract: Address,
        previous_group_key_id: B256,
        epoch: u64,
        ceremony_byte: u8,
    ) -> GroupKeyDescriptor {
        let context = DkgContext {
            chain_id,
            executor_contract,
            ceremony_id: B256::from([ceremony_byte; 32]),
            previous_group_key_id,
            epoch,
            min_signers: 2,
            max_signers: 3,
            participant_ids: vec![id(1), id(2), id(3)],
        };
        let roster_hash = context.roster_hash().unwrap();
        let transcript_hash = B256::from([0x55; 32]);
        let x = "0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
            .parse::<B256>()
            .unwrap();
        let y = "0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
            .parse::<B256>()
            .unwrap();
        let group_key_id =
            derive_group_key_id(&context, roster_hash, transcript_hash, x, y).unwrap();

        let mut compressed = vec![0x02];
        compressed.extend_from_slice(&[
            0x79, 0xBE, 0x66, 0x7E, 0xF9, 0xDC, 0xBB, 0xAC, 0x55, 0xA0, 0x62, 0x95, 0xCE, 0x87,
            0x0B, 0x07, 0x02, 0x9B, 0xFC, 0xDB, 0x2D, 0xCE, 0x28, 0xD9, 0x59, 0xF2, 0x81, 0x5B,
            0x16, 0xF8, 0x17, 0x98,
        ]);

        GroupKeyDescriptor {
            chain_id,
            executor_contract,
            ceremony_id: context.ceremony_id,
            previous_group_key_id,
            epoch,
            min_signers: 2,
            max_signers: 3,
            roster_hash,
            transcript_hash,
            participant_ids: vec![
                B256::from_slice(&id(1).serialize()),
                B256::from_slice(&id(2).serialize()),
                B256::from_slice(&id(3).serialize()),
            ],
            group_public_key_compressed: compressed,
            group_public_key_x: x,
            group_public_key_y: y,
            group_key_id,
        }
    }

    fn authorization_for(descriptor: &GroupKeyDescriptor) -> AuthorizationV1 {
        AuthorizationV1 {
            protocol_version: 1,
            chain_id: descriptor.chain_id,
            executor_contract: descriptor.executor_contract,
            group_key_id: descriptor.group_key_id,
            epoch: descriptor.epoch,
            workflow_root: B256::from([0x31; 32]),
            step_index: 0,
            action_hash: B256::from([0x32; 32]),
            policy_id: B256::from([0x33; 32]),
            input_commitment_root: B256::from([0x34; 32]),
            session_id: B256::from([0x35; 32]),
            expected_state_version: 0,
            expiry: u64::MAX,
        }
    }

    #[test]
    fn activates_only_next_epoch_and_retires_previous_group() {
        let chain = U256::from(31337u64);
        let executor = Address::from([0x11; 20]);
        let genesis = B256::from([0x01; 32]);
        let mut registry = GroupKeyRegistry::bootstrap(chain, executor, genesis, 1).unwrap();
        let next = descriptor(chain, executor, genesis, 2);
        let next_id = next.group_key_id;
        registry.activate(next).unwrap();
        assert_eq!(registry.active_group_key_id(), next_id);
        assert_eq!(registry.active_epoch(), 2);
        assert_eq!(
            registry.record(genesis).unwrap().status,
            GroupKeyStatus::Retired
        );
        assert_eq!(
            registry.record(next_id).unwrap().status,
            GroupKeyStatus::Active
        );
        assert_eq!(registry.active_descriptor().unwrap().group_key_id, next_id);
    }

    #[test]
    fn rejects_wrong_previous_group_and_skipped_epoch() {
        let chain = U256::from(31337u64);
        let executor = Address::from([0x11; 20]);
        let genesis = B256::from([0x01; 32]);
        let mut registry = GroupKeyRegistry::bootstrap(chain, executor, genesis, 1).unwrap();
        let wrong_previous = descriptor(chain, executor, B256::from([0x02; 32]), 2);
        assert_eq!(
            registry.activate(wrong_previous),
            Err(GroupKeyRegistryError::PreviousGroupMismatch)
        );
        let skipped = descriptor(chain, executor, genesis, 3);
        assert_eq!(
            registry.activate(skipped),
            Err(GroupKeyRegistryError::InvalidEpochTransition)
        );
    }

    #[test]
    fn rejects_reusing_a_dkg_ceremony_identifier() {
        let chain = U256::from(31337u64);
        let executor = Address::from([0x11; 20]);
        let genesis = B256::from([0x01; 32]);
        let mut registry = GroupKeyRegistry::bootstrap(chain, executor, genesis, 1).unwrap();

        let next = descriptor_with_ceremony(chain, executor, genesis, 2, 0xA2);
        let next_id = next.group_key_id;
        registry.activate(next).unwrap();

        let reused = descriptor_with_ceremony(chain, executor, next_id, 3, 0xA2);
        assert_eq!(
            registry.activate(reused),
            Err(GroupKeyRegistryError::CeremonyAlreadyUsed)
        );
    }

    #[test]
    fn bootstrap_gate_binds_trusted_legacy_group_configuration() {
        let rng = rand::rngs::OsRng;
        let (shares, _) =
            frost::keys::generate_with_dealer(2, 2, frost::keys::IdentifierList::Default, rng)
                .unwrap();
        let (_, share) = shares.into_iter().next().unwrap();
        let key_package = frost::keys::KeyPackage::try_from(share).unwrap();
        let encoded = key_package.verifying_key().serialize().unwrap();
        let point = k256::PublicKey::from_sec1_bytes(&encoded)
            .unwrap()
            .to_encoded_point(false);
        let x = B256::from_slice(point.x().unwrap().as_ref());
        let y = B256::from_slice(point.y().unwrap().as_ref());
        let chain_id = U256::from(31337u64);
        let executor = Address::from([0x11; 20]);
        let group_id = B256::from([0x77; 32]);
        let inner = AllowAllGate;
        let gate = GroupBoundAuthorizationGate::new_for_bootstrap(
            BootstrapGroupConfig {
                chain_id,
                executor_contract: executor,
                group_key_id: group_id,
                epoch: 1,
                public_key_x: x,
                public_key_y: y,
            },
            &key_package,
            &inner,
        )
        .unwrap();

        let authorization = AuthorizationV1 {
            protocol_version: 1,
            chain_id,
            executor_contract: executor,
            group_key_id: group_id,
            epoch: 1,
            workflow_root: B256::from([0x31; 32]),
            step_index: 0,
            action_hash: B256::from([0x32; 32]),
            policy_id: B256::from([0x33; 32]),
            input_commitment_root: B256::from([0x34; 32]),
            session_id: B256::from([0x35; 32]),
            expected_state_version: 0,
            expiry: u64::MAX,
        };
        let binding = AuthorizationBinding::from_authorization(&authorization);
        assert!(gate.verify_approval(&binding, &[1, 2, 3]).is_ok());

        let mut wrong_group = authorization;
        wrong_group.group_key_id = B256::from([0x99; 32]);
        assert_eq!(
            gate.verify_approval(
                &AuthorizationBinding::from_authorization(&wrong_group),
                &[1, 2, 3],
            ),
            Err(AuthorizationGateError::Denied)
        );
    }

    #[test]
    fn group_bound_gate_rejects_wrong_chain_executor_group_and_epoch() {
        let chain = U256::from(31337u64);
        let executor = Address::from([0x11; 20]);
        let genesis = B256::from([0x01; 32]);
        let descriptor = descriptor(chain, executor, genesis, 2);
        let inner = AllowAllGate;
        let gate = GroupBoundAuthorizationGate::new(&descriptor, &inner).unwrap();

        let authorization = authorization_for(&descriptor);
        let binding = AuthorizationBinding::from_authorization(&authorization);
        assert!(gate.verify_approval(&binding, &[1, 2, 3]).is_ok());

        let mut wrong_group = authorization.clone();
        wrong_group.group_key_id = B256::from([0x99; 32]);
        assert_eq!(
            gate.verify_approval(
                &AuthorizationBinding::from_authorization(&wrong_group),
                &[1, 2, 3],
            ),
            Err(AuthorizationGateError::Denied)
        );

        let mut wrong_epoch = authorization.clone();
        wrong_epoch.epoch += 1;
        assert_eq!(
            gate.verify_approval(
                &AuthorizationBinding::from_authorization(&wrong_epoch),
                &[1, 2, 3],
            ),
            Err(AuthorizationGateError::Denied)
        );

        let mut wrong_chain = authorization.clone();
        wrong_chain.chain_id = U256::from(1u64);
        assert_eq!(
            gate.verify_approval(
                &AuthorizationBinding::from_authorization(&wrong_chain),
                &[1, 2, 3],
            ),
            Err(AuthorizationGateError::Denied)
        );

        let mut wrong_executor = authorization;
        wrong_executor.executor_contract = Address::from([0x22; 20]);
        assert_eq!(
            gate.verify_approval(
                &AuthorizationBinding::from_authorization(&wrong_executor),
                &[1, 2, 3],
            ),
            Err(AuthorizationGateError::Denied)
        );
    }
}
