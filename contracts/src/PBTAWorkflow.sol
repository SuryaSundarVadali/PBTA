// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title PBTAWorkflow
/// @notice Workflow commitment and Merkle membership verification for PBTA.
///
/// @dev Implements WorkflowEncodingV1 from spec/encoding.md.
///      The Merkle tree is positional: sibling ordering is derived
///      from the bits of stepIndex. Sibling hashes are never sorted.
library PBTAWorkflow {
    // -----------------------------------------------------
    // Domain Separation Tags
    // -----------------------------------------------------

    string internal constant WORKFLOW_LEAF_TAG = "PBTA-workflow-leaf-v1";

    string internal constant WORKFLOW_NODE_TAG = "PBTA-workflow-node-v1";

    string internal constant WORKFLOW_PADDING_TAG = "PBTA-workflow-padding-v1";

    string internal constant WORKFLOW_ROOT_TAG = "PBTA-workflow-root-v1";

    // -----------------------------------------------------
    // Workflow Leaf
    // -----------------------------------------------------

    /// @notice Hash an actual workflow step.
    ///
    /// leaf = keccak256(
    ///     "PBTA-workflow-leaf-v1"
    ///     || abi.encode(stepIndex, actionHash)
    /// )
    function hashWorkflowLeaf(uint32 stepIndex, bytes32 actionHash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes(WORKFLOW_LEAF_TAG), abi.encode(stepIndex, actionHash)));
    }

    // -----------------------------------------------------
    // Padding Leaf
    // -----------------------------------------------------

    /// @notice Hash a deterministic padding leaf.
    ///
    /// Padding leaves are only used to complete the tree
    /// to its next power-of-two size.
    function hashPaddingLeaf(uint32 paddingIndex) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes(WORKFLOW_PADDING_TAG), abi.encode(paddingIndex)));
    }

    // -----------------------------------------------------
    // Internal Merkle Node
    // -----------------------------------------------------

    /// @notice Hash an ordered pair of child nodes.
    ///
    /// leftChild and rightChild must retain their positions.
    /// This function deliberately does not sort the hashes.
    function hashInternalNode(bytes32 leftChild, bytes32 rightChild) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes(WORKFLOW_NODE_TAG), leftChild, rightChild));
    }

    // -----------------------------------------------------
    // Workflow Root
    // -----------------------------------------------------

    /// @notice Bind the Merkle tree root to its workflow instance
    ///         identifier and step count.
    function wrapWorkflowRoot(bytes32 workflowInstanceId, uint32 stepCount, bytes32 merkleTreeRoot)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(
            abi.encodePacked(bytes(WORKFLOW_ROOT_TAG), abi.encode(workflowInstanceId, stepCount, merkleTreeRoot))
        );
    }

    // -----------------------------------------------------
    // Membership Proof Verification
    // -----------------------------------------------------

    /// @notice Verify that an action belongs to a particular
    ///         position in a committed workflow.
    ///
    /// @param workflowInstanceId Unique workflow instance identifier.
    /// @param stepCount Total number of actual workflow steps.
    /// @param stepIndex Zero-based position of the step.
    /// @param actionHash Hash of the submitted action.
    /// @param proof Sibling hashes, ordered from leaf to root.
    /// @param expectedWorkflowRoot Root committed in AuthorizationV1.
    ///
    /// @return valid Whether the membership proof is valid.
    function verifyMembership(
        bytes32 workflowInstanceId,
        uint32 stepCount,
        uint32 stepIndex,
        bytes32 actionHash,
        bytes32[] memory proof,
        bytes32 expectedWorkflowRoot
    ) internal pure returns (bool valid) {
        // A workflow must contain at least one actual step.
        if (stepCount == 0) {
            return false;
        }

        // The requested step must belong to the workflow.
        if (stepIndex >= stepCount) {
            return false;
        }

        // Calculate the exact Merkle proof depth.
        uint256 expectedProofLength = _proofDepth(stepCount);

        // Reject incomplete or oversized proofs.
        if (proof.length != expectedProofLength) {
            return false;
        }

        // Construct the requested workflow leaf.
        bytes32 currentHash = hashWorkflowLeaf(stepIndex, actionHash);

        uint256 position = uint256(stepIndex);

        // Reconstruct the Merkle tree root.
        for (uint256 i = 0; i < proof.length; ++i) {
            bytes32 sibling = proof[i];

            if ((position & 1) == 0) {
                // Current node is the left child.
                currentHash = hashInternalNode(currentHash, sibling);
            } else {
                // Current node is the right child.
                currentHash = hashInternalNode(sibling, currentHash);
            }

            // Move to the parent position.
            position >>= 1;
        }

        // Bind the reconstructed tree root to the workflow.
        bytes32 calculatedWorkflowRoot = wrapWorkflowRoot(workflowInstanceId, stepCount, currentHash);

        return calculatedWorkflowRoot == expectedWorkflowRoot;
    }

    // -----------------------------------------------------
    // Merkle Proof Depth
    // -----------------------------------------------------

    /// @dev Return log2(nextPowerOfTwo(stepCount)).
    ///
    /// uint256 is required because the next power of two
    /// for a uint32 step count can be 2^32.
    function _proofDepth(uint32 stepCount) private pure returns (uint256 depth) {
        uint256 paddedSize = 1;

        while (paddedSize < uint256(stepCount)) {
            paddedSize <<= 1;
            ++depth;
        }
    }
}
