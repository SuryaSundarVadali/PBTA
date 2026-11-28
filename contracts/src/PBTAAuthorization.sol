// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title PBTAAuthorization
/// @notice Implements canonical PBTA AuthorizationV1 encoding
///         and Ethereum Keccak-256 digest generation.
///
/// @dev This is a stateless authorization-encoding component.
///      It is not the workflow executor or FROST verifier.
contract PBTAAuthorization {
    // -----------------------------------------------------
    // Constants
    // -----------------------------------------------------

    /// @notice Exact PBTA authorization domain-separation tag.
    string internal constant AUTHORIZATION_DOMAIN_TAG = "PBTA-v1";

    /// @notice Number of bytes in the ABI authorization body.
    uint256 public constant AUTHORIZATION_BODY_LENGTH = 416;

    /// @notice Length of the complete authorization preimage.
    uint256 public constant AUTHORIZATION_PREIMAGE_LENGTH = 423;

    // -----------------------------------------------------
    // Authorization Structure
    // -----------------------------------------------------

    /// @notice Version 1 PBTA authorization structure.
    ///
    /// Field ordering must remain identical to:
    /// spec/authorization.md
    struct AuthorizationV1 {


        // 1. PBTA protocol version
        uint16 protocolVersion;

        // 2. Blockchain network identifier
        uint256 chainId;

        // 3. PBTA executor contract address
        address executorContract;

        // 4. FROST group configuration identifier
        bytes32 groupKeyId;

        // 5. Signing configuration epoch
        uint64 epoch;

        // 6. Workflow commitment
        bytes32 workflowRoot;

        // 7. Zero-based workflow step
        uint32 stepIndex;

        // 8. Requested action hash
        bytes32 actionHash;

        // 9. MPC policy identifier
        bytes32 policyId;

        // 10. Private-input commitment root
        bytes32 inputCommitmentRoot;

        // 11. Authorization session identifier
        bytes32 sessionId;

        // 12. Expected workflow state version
        uint64 expectedStateVersion;

        // 13. Authorization expiry timestamp
        uint64 expiry;
    }

    // -----------------------------------------------------
    // Authorization Body Encoding
    // -----------------------------------------------------

    /// @notice Encodes AuthorizationV1 using standard ABI encoding.
    ///
    /// @param auth Authorization structure.
    /// @return body Exactly 416 bytes.
    ///
    /// @dev Every static field occupies one 32-byte ABI word.
    ///      Field ordering is fixed by the protocol specification.
    function encodeAuthorizationBody(AuthorizationV1 calldata auth) external pure returns (bytes memory body) {
        body = _encodeAuthorizationBody(auth);
    }

    // -----------------------------------------------------
    // Authorization Preimage
    // -----------------------------------------------------

    /// @notice Constructs the complete PBTA authorization preimage.
    ///
    /// @param auth Authorization structure.
    /// @return preimage Exactly 423 bytes.
    ///
    /// Format:
    /// PBTA-v1 || ABI_ENCODED_AUTHORIZATION
    function encodeAuthorizationPreimage(AuthorizationV1 calldata auth) external pure returns (bytes memory preimage) {
        bytes memory body = _encodeAuthorizationBody(auth);

        preimage = bytes.concat(bytes(AUTHORIZATION_DOMAIN_TAG), body);
    }

    // -----------------------------------------------------
    // Authorization Digest
    // -----------------------------------------------------

    /// @notice Calculates the PBTA authorization digest.
    ///
    /// @param auth Authorization structure.
    /// @return digest 32-byte Ethereum Keccak-256 digest.
    ///
    /// Formula:
    /// keccak256("PBTA-v1" || abi.encode(auth fields))
    function authorizationDigest(AuthorizationV1 calldata auth) external pure returns (bytes32 digest) {
        bytes memory body = _encodeAuthorizationBody(auth);

        bytes memory preimage = bytes.concat(bytes(AUTHORIZATION_DOMAIN_TAG), body);

        digest = keccak256(preimage);
    }

    // -----------------------------------------------------
    // Internal Encoding Function
    // -----------------------------------------------------

    /// @dev Constructs the canonical 416-byte ABI body.
    ///
    /// This function must not use abi.encodePacked.
    /// Standard ABI encoding is required.
    function _encodeAuthorizationBody(AuthorizationV1 memory auth) private pure returns (bytes memory) {
        return abi.encode(
            // 1. protocol_version
            auth.protocolVersion,
            // 2. chain_id
            auth.chainId,
            // 3. executor_contract
            auth.executorContract,
            // 4. group_key_id
            auth.groupKeyId,
            // 5. epoch
            auth.epoch,
            // 6. workflow_root
            auth.workflowRoot,
            // 7. step_index
            auth.stepIndex,
            // 8. action_hash
            auth.actionHash,
            // 9. policy_id
            auth.policyId,
            // 10. input_commitment_root
            auth.inputCommitmentRoot,
            // 11. session_id
            auth.sessionId,
            // 12. expected_state_version
            auth.expectedStateVersion,
            // 13. expiry
            auth.expiry
        );
    }
}
