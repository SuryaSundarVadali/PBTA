// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title PBTAExecutor
/// @notice Initial deployment configuration and execution-state storage
///         for the Policy-Bound Threshold Authorization protocol.
///
/// @dev Stage 1 only:
///      - Installs a fixed FROST group configuration.
///      - Installs an immutable action allowlist.
///      - Defines sequential workflow state.
///      - Defines authorization and workflow replay-protection storage.
///
///      Execution logic will be integrated in subsequent stages.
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

    // Keep camelCase to preserve the public getter ABI.
    // forge-lint: disable-next-line(screaming-snake-case-immutable)
    bytes32 public immutable activeGroupKeyId;

    // Keep camelCase to preserve the public getter ABI.
    // forge-lint: disable-next-line(screaming-snake-case-immutable)
    uint64 public immutable activeEpoch;

    // Keep camelCase to preserve the public getter ABI.
    // forge-lint: disable-next-line(screaming-snake-case-immutable)
    uint256 public immutable groupPublicKeyX;

    // Keep camelCase to preserve the public getter ABI.
    // forge-lint: disable-next-line(screaming-snake-case-immutable)
    uint256 public immutable groupPublicKeyY;

    // Keep camelCase to preserve the public getter ABI.
    // forge-lint: disable-next-line(screaming-snake-case-immutable)
    uint256 public immutable deploymentChainId;

    // -----------------------------------------------------
    // Workflow State
    // -----------------------------------------------------

    struct WorkflowState {
        uint32 stepCount;
        uint32 nextStepIndex;
        uint64 stateVersion;
        bool initialized;
    }

    /// @notice Current state of each committed workflow.
    ///
    /// Workflows are initialized lazily when their first
    /// valid authorization is executed.
    mapping(bytes32 => WorkflowState) public workflowStates;

    // -----------------------------------------------------
    // Replay Protection
    // -----------------------------------------------------

    /// @notice Tracks previously executed authorization digests.
    mapping(bytes32 => bool) public executedAuthorization;

    /// @notice Tracks previously executed workflow steps.
    ///
    /// Key: (workflowRoot, stepIndex).
    mapping(bytes32 => mapping(uint32 => bool)) public executedWorkflowStep;

    // -----------------------------------------------------
    // Action Allowlist
    // -----------------------------------------------------

    /// @notice Approved destination contract and function selector.
    ///
    /// An action is allowed only when both the target and
    /// its function selector are explicitly configured.
    mapping(address => mapping(bytes4 => bool)) public allowedActions;

    // -----------------------------------------------------
    // Errors
    // -----------------------------------------------------

    error InvalidGroupKeyId();

    error InvalidGroupPublicKey();

    error InvalidAllowlist();

    error InvalidAllowedTarget();

    // -----------------------------------------------------
    // Events
    // -----------------------------------------------------

    event GroupConfigurationInstalled(bytes32 indexed groupKeyId, uint64 epoch, uint256 publicKeyX, uint256 publicKeyY);

    event AllowedActionConfigured(address indexed target, bytes4 indexed selector);

    // -----------------------------------------------------
    // Constructor
    // -----------------------------------------------------

    /// @notice Deploy the PBTA executor with its initial configuration.
    ///
    /// @param groupKeyId_ Identifier of the approved FROST group.
    /// @param epoch_ Initial signing configuration epoch.
    /// @param publicKeyX_ Group public key X coordinate.
    /// @param publicKeyY_ Group public key Y coordinate.
    /// @param allowedTargets_ Approved destination contracts.
    /// @param allowedSelectors_ Corresponding approved function selectors.
    ///
    /// @dev Target and selector arrays must have equal, nonzero lengths.
    ///      Configuration is fixed after deployment in this initial version.
    constructor(
        bytes32 groupKeyId_,
        uint64 epoch_,
        uint256 publicKeyX_,
        uint256 publicKeyY_,
        address[] memory allowedTargets_,
        bytes4[] memory allowedSelectors_
    ) {
        // 1. Validate the group configuration identifier.
        if (groupKeyId_ == bytes32(0)) {
            revert InvalidGroupKeyId();
        }

        // 2. Validate the FROST group public key.
        if (!_isValidGroupPublicKey(publicKeyX_, publicKeyY_)) {
            revert InvalidGroupPublicKey();
        }

        // 3. Validate the action allowlist configuration.
        if (allowedTargets_.length == 0 || allowedTargets_.length != allowedSelectors_.length) {
            revert InvalidAllowlist();
        }

        // 4. Install the fixed signing configuration.
        activeGroupKeyId = groupKeyId_;
        activeEpoch = epoch_;

        groupPublicKeyX = publicKeyX_;
        groupPublicKeyY = publicKeyY_;

        deploymentChainId = block.chainid;

        // 5. Install approved target-selector pairs.
        for (uint256 i = 0; i < allowedTargets_.length; ++i) {
            address target = allowedTargets_[i];
            bytes4 selector = allowedSelectors_[i];

            if (target == address(0)) {
                revert InvalidAllowedTarget();
            }

            allowedActions[target][selector] = true;

            emit AllowedActionConfigured(target, selector);
        }

        emit GroupConfigurationInstalled(groupKeyId_, epoch_, publicKeyX_, publicKeyY_);
    }

    // -----------------------------------------------------
    // Group Public Key Validation
    // -----------------------------------------------------

    /// @dev Validate the secp256k1 public key.
    ///
    /// The X coordinate must satisfy the additional restriction
    /// imposed by the current ecrecover-based verifier.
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
