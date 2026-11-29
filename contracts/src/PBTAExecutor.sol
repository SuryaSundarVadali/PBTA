// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {PBTAWorkflow} from "./PBTAWorkflow.sol";
import {FROSTVerifier} from "./FROSTVerifier.sol";

/// @title PBTAExecutor
/// @notice PBTA deployment configuration, workflow state,
///         replay protection and authorization validation.
///
/// @dev Stage 2 adds a read-only validation pipeline.
///      It does not execute external actions or consume authorizations.
contract PBTAExecutor {
    // -----------------------------------------------------
    // secp256k1 Parameters
    // -----------------------------------------------------

    uint256 internal constant FIELD_MODULUS = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;

    uint256 internal constant GROUP_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    // -----------------------------------------------------
    // Protocol Configuration
    // -----------------------------------------------------

    uint16 public constant SUPPORTED_PROTOCOL_VERSION = 1;

    // Keep camelCase to preserve the existing public getter ABI.
    // forge-lint: disable-next-line(screaming-snake-case-immutable)
    bytes32 public immutable activeGroupKeyId;

    // forge-lint: disable-next-line(screaming-snake-case-immutable)
    uint64 public immutable activeEpoch;

    // forge-lint: disable-next-line(screaming-snake-case-immutable)
    uint256 public immutable groupPublicKeyX;

    // forge-lint: disable-next-line(screaming-snake-case-immutable)
    uint256 public immutable groupPublicKeyY;

    // forge-lint: disable-next-line(screaming-snake-case-immutable)
    uint256 public immutable deploymentChainId;

    // -----------------------------------------------------
    // Authorization Structure
    // -----------------------------------------------------

    struct AuthorizationV1 {
        uint16 protocolVersion;
        uint256 chainId;
        address executorContract;
        bytes32 groupKeyId;
        uint64 epoch;
        bytes32 workflowRoot;
        uint32 stepIndex;
        bytes32 actionHash;
        bytes32 policyId;
        bytes32 inputCommitmentRoot;
        bytes32 sessionId;
        uint64 expectedStateVersion;
        uint64 expiry;
    }

    // -----------------------------------------------------
    // Action Structure
    // -----------------------------------------------------

    struct Action {
        address target;
        uint256 value;
        bytes data;
    }

    // -----------------------------------------------------
    // Workflow State
    // -----------------------------------------------------

    struct WorkflowState {
        uint32 stepCount;
        uint32 nextStepIndex;
        uint64 stateVersion;
        bool initialized;
    }

    mapping(bytes32 => WorkflowState) public workflowStates;

    // -----------------------------------------------------
    // Replay Protection
    // -----------------------------------------------------

    mapping(bytes32 => bool) public executedAuthorization;

    mapping(bytes32 => mapping(uint32 => bool)) public executedWorkflowStep;

    // -----------------------------------------------------
    // Action Allowlist
    // -----------------------------------------------------

    mapping(address => mapping(bytes4 => bool)) public allowedActions;

    // -----------------------------------------------------
    // Errors
    // -----------------------------------------------------

    error InvalidGroupKeyId();
    error InvalidGroupPublicKey();
    error InvalidAllowlist();
    error InvalidAllowedTarget();
    error InvalidAllowedSelector();

    error UnsupportedProtocolVersion(uint16 provided);
    error WrongChainId(uint256 provided);
    error WrongExecutorAddress(address provided);
    error AuthorizationExpired(uint64 expiry);
    error InactiveGroupKey();
    error InactiveEpoch(uint64 provided);

    error ActionHashMismatch(bytes32 expected, bytes32 actual);
    error ActionNotAllowed(address target, bytes4 selector);
    error MalformedActionData();

    error InvalidWorkflowProof();
    error WorkflowStepCountMismatch(uint32 expected, uint32 provided);
    error UnexpectedWorkflowStep(uint32 expected, uint32 provided);
    error StaleWorkflowState(uint64 expected, uint64 current);
    error InvalidInitialWorkflowState();

    error AuthorizationAlreadyExecuted(bytes32 digest);
    error WorkflowStepAlreadyExecuted(bytes32 workflowRoot, uint32 stepIndex);

    error MalformedFrostSignature();
    error InvalidFrostCommitmentPoint();
    error InvalidFrostSignature();

    // -----------------------------------------------------
    // Events
    // -----------------------------------------------------

    event GroupConfigurationInstalled(bytes32 indexed groupKeyId, uint64 epoch, uint256 publicKeyX, uint256 publicKeyY);

    event AllowedActionConfigured(address indexed target, bytes4 indexed selector);

    // -----------------------------------------------------
    // Constructor
    // -----------------------------------------------------

    constructor(
        bytes32 groupKeyId_,
        uint64 epoch_,
        uint256 publicKeyX_,
        uint256 publicKeyY_,
        address[] memory allowedTargets_,
        bytes4[] memory allowedSelectors_
    ) {
        if (groupKeyId_ == bytes32(0)) {
            revert InvalidGroupKeyId();
        }

        if (!_isValidGroupPublicKey(publicKeyX_, publicKeyY_)) {
            revert InvalidGroupPublicKey();
        }

        if (allowedTargets_.length == 0 || allowedTargets_.length != allowedSelectors_.length) {
            revert InvalidAllowlist();
        }

        activeGroupKeyId = groupKeyId_;
        activeEpoch = epoch_;

        groupPublicKeyX = publicKeyX_;
        groupPublicKeyY = publicKeyY_;

        deploymentChainId = block.chainid;

        for (uint256 i = 0; i < allowedTargets_.length; ++i) {
            address target = allowedTargets_[i];
            bytes4 selector = allowedSelectors_[i];

            if (target == address(0)) {
                revert InvalidAllowedTarget();
            }

            if (selector == bytes4(0)) {
                revert InvalidAllowedSelector();
            }

            allowedActions[target][selector] = true;

            emit AllowedActionConfigured(target, selector);
        }

        emit GroupConfigurationInstalled(groupKeyId_, epoch_, publicKeyX_, publicKeyY_);
    }

    // -----------------------------------------------------
    // Stage 2: Public Read-Only Validation Interface
    // -----------------------------------------------------

    /// @notice Validate an authorization without executing its action.
    ///
    /// @return authorizationDigest The canonical PBTA-v1 digest.
    ///
    /// @dev This function does not consume an authorization,
    ///      initialize workflow state or modify any storage.
    function validateAuthorization(
        AuthorizationV1 calldata auth,
        Action calldata action,
        bytes32 workflowInstanceId,
        uint32 stepCount,
        bytes32[] calldata workflowProof
    ) external view returns (bytes32 authorizationDigest) {
        return _validateAuthorization(auth, action, workflowInstanceId, stepCount, workflowProof);
    }

    // -----------------------------------------------------
    // Stage 3: Authorization + FROST Signature Validation
    // -----------------------------------------------------

    /// @notice Validate an authorization and its FROST signature.
    ///
    /// @param auth AuthorizationV1 structure.
    /// @param action Submitted action.
    /// @param workflowInstanceId Unique workflow instance.
    /// @param stepCount Number of workflow steps.
    /// @param workflowProof Merkle membership proof.
    /// @param signature Serialized FROST signature:
    ///        compressed R (33 bytes) || z (32 bytes).
    ///
    /// @return authorizationDigest Canonical PBTA authorization digest.
    ///
    /// @dev This function is read-only. It does not execute an action
    ///      or consume authorization state.
    function validateAuthorizationWithSignature(
        AuthorizationV1 calldata auth,
        Action calldata action,
        bytes32 workflowInstanceId,
        uint32 stepCount,
        bytes32[] calldata workflowProof,
        bytes calldata signature
    ) external view returns (bytes32 authorizationDigest) {
        // 1. Perform all Stage 2 authorization checks.
        authorizationDigest = _validateAuthorization(auth, action, workflowInstanceId, stepCount, workflowProof);

        // 2. Verify the threshold signature against the exact digest.
        if (!_verifyFrostSignature(authorizationDigest, signature)) {
            revert InvalidFrostSignature();
        }
    }

    // -----------------------------------------------------
    // Authorization Validation Pipeline
    // -----------------------------------------------------

    function _validateAuthorization(
        AuthorizationV1 calldata auth,
        Action calldata action,
        bytes32 workflowInstanceId,
        uint32 stepCount,
        bytes32[] calldata workflowProof
    ) internal view returns (bytes32 authorizationDigest) {
        // 1. Validate the protocol version.
        if (auth.protocolVersion != SUPPORTED_PROTOCOL_VERSION) {
            revert UnsupportedProtocolVersion(auth.protocolVersion);
        }

        // 2. Validate the deployment chain.
        if (auth.chainId != deploymentChainId || block.chainid != deploymentChainId) {
            revert WrongChainId(auth.chainId);
        }

        // 3. Validate the executor contract address.
        if (auth.executorContract != address(this)) {
            revert WrongExecutorAddress(auth.executorContract);
        }

        // 4. Validate authorization expiry.
        if (block.timestamp > auth.expiry) {
            revert AuthorizationExpired(auth.expiry);
        }

        // 5. Validate the active FROST group configuration.
        if (auth.groupKeyId != activeGroupKeyId) {
            revert InactiveGroupKey();
        }

        if (auth.epoch != activeEpoch) {
            revert InactiveEpoch(auth.epoch);
        }

        // 6. Reconstruct the submitted action hash.
        bytes32 calculatedActionHash = keccak256(abi.encode(action.target, action.value, keccak256(action.data)));

        if (calculatedActionHash != auth.actionHash) {
            revert ActionHashMismatch(auth.actionHash, calculatedActionHash);
        }

        // 7. Validate action selector and target allowlist.
        bytes4 selector = _extractSelector(action.data);

        if (!allowedActions[action.target][selector]) {
            revert ActionNotAllowed(action.target, selector);
        }

        // 8. Verify workflow membership.
        if (!PBTAWorkflow.verifyMembership(
                workflowInstanceId, stepCount, auth.stepIndex, calculatedActionHash, workflowProof, auth.workflowRoot
            )) {
            revert InvalidWorkflowProof();
        }

        // 9. Validate sequential workflow state.
        WorkflowState storage state = workflowStates[auth.workflowRoot];

        if (!state.initialized) {
            // A new workflow must begin at step zero and state version zero.
            if (auth.stepIndex != 0 || auth.expectedStateVersion != 0) {
                revert InvalidInitialWorkflowState();
            }
        } else {
            if (state.stepCount != stepCount) {
                revert WorkflowStepCountMismatch(state.stepCount, stepCount);
            }

            if (auth.stepIndex != state.nextStepIndex) {
                revert UnexpectedWorkflowStep(state.nextStepIndex, auth.stepIndex);
            }

            if (auth.expectedStateVersion != state.stateVersion) {
                revert StaleWorkflowState(auth.expectedStateVersion, state.stateVersion);
            }
        }

        // 10. Reconstruct the canonical AuthorizationV1 digest.
        authorizationDigest = _authorizationDigest(auth);

        // 11. Check authorization-level replay protection.
        if (executedAuthorization[authorizationDigest]) {
            revert AuthorizationAlreadyExecuted(authorizationDigest);
        }

        // 12. Check workflow-level replay protection.
        if (executedWorkflowStep[auth.workflowRoot][auth.stepIndex]) {
            revert WorkflowStepAlreadyExecuted(auth.workflowRoot, auth.stepIndex);
        }
    }

    // -----------------------------------------------------
    // Authorization Digest
    // -----------------------------------------------------

    /// @dev Reproduces the exact PBTA-v1 authorization preimage:
    ///
    ///     ASCII("PBTA-v1") || abi.encode(13 authorization fields)
    ///
    /// The resulting digest uses Ethereum Keccak-256.
    function _authorizationDigest(AuthorizationV1 calldata auth) internal pure returns (bytes32) {
        bytes memory authorizationBody = abi.encode(
            auth.protocolVersion,
            auth.chainId,
            auth.executorContract,
            auth.groupKeyId,
            auth.epoch,
            auth.workflowRoot,
            auth.stepIndex,
            auth.actionHash,
            auth.policyId,
            auth.inputCommitmentRoot,
            auth.sessionId,
            auth.expectedStateVersion,
            auth.expiry
        );

        bytes memory authorizationPreimage = bytes.concat(bytes("PBTA-v1"), authorizationBody);

        return keccak256(authorizationPreimage);
    }

    // -----------------------------------------------------
    // Action Selector Extraction
    // -----------------------------------------------------

    /// @dev Extract the first four bytes of calldata.
    function _extractSelector(bytes calldata data) private pure returns (bytes4 selector) {
        if (data.length < 4) {
            revert MalformedActionData();
        }

        assembly ("memory-safe") {
            selector := calldataload(data.offset)
        }
    }

    // -----------------------------------------------------
    // FROST Signature Verification
    // -----------------------------------------------------

    /// @dev Verify a serialized FROST signature.
    ///
    /// Signature layout:
    ///     [0]      : SEC1 compressed-point prefix (02 or 03)
    ///     [1..32]  : R.x
    ///     [33..64] : z
    ///
    /// The Y coordinate is reconstructed using the EVM
    /// modular-exponentiation precompile at address 0x05.
    function _verifyFrostSignature(bytes32 digest, bytes calldata signature) internal view returns (bool) {
        if (signature.length != 65) {
            revert MalformedFrostSignature();
        }

        uint8 prefix;
        uint256 rx;
        uint256 z;

        assembly ("memory-safe") {
            prefix := byte(0, calldataload(signature.offset))
            rx := calldataload(add(signature.offset, 1))
            z := calldataload(add(signature.offset, 33))
        }

        if (prefix != 0x02 && prefix != 0x03) {
            revert MalformedFrostSignature();
        }

        if (rx >= FIELD_MODULUS) {
            revert InvalidFrostCommitmentPoint();
        }

        bool oddY = prefix == 0x03;

        (bool success, uint256 ry) = _recoverCompressedPointY(rx, oddY);

        if (!success) {
            revert InvalidFrostCommitmentPoint();
        }

        // Verify against the active group public key.
        return FROSTVerifier.verify(digest, groupPublicKeyX, groupPublicKeyY, rx, ry, z);
    }

    // -----------------------------------------------------
    // SEC1 Compressed Point Decompression
    // -----------------------------------------------------

    /// @dev Recover the Y coordinate from a compressed
    ///      secp256k1 point.
    ///
    /// Curve equation:
    ///
    ///     y² = x³ + 7 mod FIELD_MODULUS
    ///
    /// Since secp256k1's field modulus satisfies:
    ///
    ///     p mod 4 = 3
    ///
    /// A square root can be calculated using:
    ///
    ///     y = (x³ + 7)^((p + 1) / 4) mod p
    ///
    /// The parity prefix selects between the two roots.
    function _recoverCompressedPointY(uint256 x, bool oddY) private view returns (bool success, uint256 y) {
        uint256 xSquared = mulmod(x, x, FIELD_MODULUS);

        uint256 xCubed = mulmod(xSquared, x, FIELD_MODULUS);

        uint256 rhs = addmod(xCubed, 7, FIELD_MODULUS);

        uint256 exponent = (FIELD_MODULUS + 1) / 4;

        // EVM MODEXP precompile input:
        // base length || exponent length || modulus length
        // || base || exponent || modulus
        bytes memory input = abi.encode(uint256(32), uint256(32), uint256(32), rhs, exponent, FIELD_MODULUS);

        (bool callSuccess, bytes memory output) = address(5).staticcall(input);

        if (!callSuccess || output.length != 32) {
            return (false, 0);
        }

        y = abi.decode(output, (uint256));

        // Verify that a valid square root was returned.
        if (mulmod(y, y, FIELD_MODULUS) != rhs) {
            return (false, 0);
        }

        uint256 desiredParity = oddY ? 1 : 0;

        // Select the root matching the compressed-point prefix.
        if ((y & 1) != desiredParity) {
            if (y == 0) {
                return (false, 0);
            }

            y = FIELD_MODULUS - y;
        }

        return (true, y);
    }

    // -----------------------------------------------------
    // Group Public Key Validation
    // -----------------------------------------------------

    function _isValidGroupPublicKey(uint256 x, uint256 y) internal pure returns (bool) {
        if (x == 0 || x >= GROUP_ORDER) {
            return false;
        }

        if (x >= FIELD_MODULUS || y >= FIELD_MODULUS) {
            return false;
        }

        uint256 lhs = mulmod(y, y, FIELD_MODULUS);

        uint256 xSquared = mulmod(x, x, FIELD_MODULUS);

        uint256 rhs = addmod(mulmod(xSquared, x, FIELD_MODULUS), 7, FIELD_MODULUS);

        return lhs == rhs;
    }
}
