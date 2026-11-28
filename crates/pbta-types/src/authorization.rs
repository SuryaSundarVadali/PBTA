use alloy_primitives::{Address, B256, U256};

/// Current supported PBTA protocol version.
pub const PBTA_PROTOCOL_VERSION: u16 = 1;

/// Represents a version-1 PBTA authorization.
///
/// This structure binds a workflow request, its action,
/// policy evaluation context, signing configuration,
/// and execution state.
///
/// All fields correspond to the canonical ordering
/// defined in spec/authorization.md.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationV1 {
    /// PBTA protocol version.
    pub protocol_version: u16,

    /// Blockchain network identifier.
    ///
    /// Uses U256 to support the complete Solidity uint256 range.
    pub chain_id: U256,

    /// Address of the PBTA executor contract.
    pub executor_contract: Address,

    /// Identifier of the active FROST signing group.
    pub group_key_id: B256,

    /// Active signing configuration epoch.
    pub epoch: u64,

    /// Commitment to the workflow.
    pub workflow_root: B256,

    /// Zero-based workflow step index.
    pub step_index: u32,

    /// Hash of the exact requested action.
    pub action_hash: B256,

    /// Identifier of the evaluated MPC policy.
    pub policy_id: B256,

    /// Root of the private-input commitments.
    pub input_commitment_root: B256,

    /// Unique identifier of the authorization session.
    pub session_id: B256,

    /// Expected workflow state version.
    pub expected_state_version: u64,

    /// Authorization expiration timestamp in Unix seconds.
    pub expiry: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorization_v1_stores_all_protocol_fields() {
        let auth = AuthorizationV1 {
            protocol_version: PBTA_PROTOCOL_VERSION,
            chain_id: U256::from(31337_u64),
            executor_contract: Address::ZERO,
            group_key_id: B256::ZERO,
            epoch: 2,
            workflow_root: B256::ZERO,
            step_index: 3,
            action_hash: B256::ZERO,
            policy_id: B256::ZERO,
            input_commitment_root: B256::ZERO,
            session_id: B256::ZERO,
            expected_state_version: 4,
            expiry: 1_800_000_000,
        };

        assert_eq!(auth.protocol_version, 1);
        assert_eq!(auth.chain_id, U256::from(31337_u64));
        assert_eq!(auth.epoch, 2);
        assert_eq!(auth.step_index, 3);
        assert_eq!(auth.expected_state_version, 4);
        assert_eq!(auth.expiry, 1_800_000_000);
    }
}
