// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {PBTAWorkflow} from "../src/PBTAWorkflow.sol";

/// @notice Test-only helper for constructing workflow trees
///         and generating membership proofs.
contract PBTAWorkflowHarness {
    uint256 internal constant MAX_TEST_WORKFLOW_STEPS = 256;

    // -----------------------------------------------------
    // Tree Construction
    // -----------------------------------------------------

    /// @notice Build a workflow root and proof for one step.
    ///
    /// @dev This is test tooling, not an executor operation.
    function buildRootAndProof(bytes32 workflowInstanceId, bytes32[] calldata actionHashes, uint32 requestedStepIndex)
        external
        pure
        returns (bytes32 workflowRoot, bytes32[] memory proof)
    {
        uint256 count = actionHashes.length;

        require(count > 0, "Empty workflow");
        require(count <= MAX_TEST_WORKFLOW_STEPS, "Test workflow too large");
        require(requestedStepIndex < count, "Invalid step index");

        // Safe: count is bounded by MAX_TEST_WORKFLOW_STEPS (256) above.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint32 stepCount = uint32(count);

        (bytes32[][] memory levels, uint256 depth) = _buildTreeLevels(actionHashes, stepCount);

        bytes32 merkleTreeRoot = levels[depth][0];

        workflowRoot = PBTAWorkflow.wrapWorkflowRoot(workflowInstanceId, stepCount, merkleTreeRoot);

        proof = _buildMembershipProof(levels, requestedStepIndex, depth);
    }

    // -----------------------------------------------------
    // Tree Levels
    // -----------------------------------------------------

    function _buildTreeLevels(bytes32[] memory actionHashes, uint32 stepCount)
        private
        pure
        returns (bytes32[][] memory levels, uint256 depth)
    {
        uint256 paddedSize = _nextPowerOfTwo(stepCount);

        depth = _proofDepth(paddedSize);

        levels = new bytes32[][](depth + 1);

        // Construct the leaf level.
        levels[0] = new bytes32[](paddedSize);

        for (uint256 i = 0; i < paddedSize; ++i) {
            if (i < uint256(stepCount)) {
                // Safe: i is bounded by the test harness workflow size.
                // forge-lint: disable-next-line(unsafe-typecast)
                levels[0][i] = PBTAWorkflow.hashWorkflowLeaf(uint32(i), actionHashes[i]);
            } else {
                // Safe: i is bounded by the test harness workflow size.
                // forge-lint: disable-next-line(unsafe-typecast)
                levels[0][i] = PBTAWorkflow.hashPaddingLeaf(uint32(i));
            }
        }

        // Construct every parent level.
        uint256 width = paddedSize;

        for (uint256 level = 1; level <= depth; ++level) {
            width >>= 1;

            levels[level] = new bytes32[](width);

            for (uint256 i = 0; i < width; ++i) {
                bytes32 leftChild = levels[level - 1][2 * i];
                bytes32 rightChild = levels[level - 1][2 * i + 1];

                levels[level][i] = PBTAWorkflow.hashInternalNode(leftChild, rightChild);
            }
        }
    }

    // -----------------------------------------------------
    // Proof Generation
    // -----------------------------------------------------

    function _buildMembershipProof(bytes32[][] memory levels, uint32 requestedStepIndex, uint256 depth)
        private
        pure
        returns (bytes32[] memory proof)
    {
        proof = new bytes32[](depth);

        uint256 position = uint256(requestedStepIndex);

        for (uint256 level = 0; level < depth; ++level) {
            uint256 siblingPosition = position ^ 1;

            proof[level] = levels[level][siblingPosition];

            position >>= 1;
        }
    }

    // -----------------------------------------------------
    // Tree Size Helpers
    // -----------------------------------------------------

    function _nextPowerOfTwo(uint32 stepCount) private pure returns (uint256 size) {
        size = 1;

        while (size < uint256(stepCount)) {
            size <<= 1;
        }
    }

    function _proofDepth(uint256 paddedSize) private pure returns (uint256 depth) {
        while (paddedSize > 1) {
            paddedSize >>= 1;
            ++depth;
        }
    }

    // -----------------------------------------------------
    // Verification Wrapper
    // -----------------------------------------------------

    function verifyMembership(
        bytes32 workflowInstanceId,
        uint32 stepCount,
        uint32 stepIndex,
        bytes32 actionHash,
        bytes32[] calldata proof,
        bytes32 expectedWorkflowRoot
    ) external pure returns (bool) {
        return PBTAWorkflow.verifyMembership(
            workflowInstanceId, stepCount, stepIndex, actionHash, proof, expectedWorkflowRoot
        );
    }

    // -----------------------------------------------------
    // Hashing Wrappers For Tests
    // -----------------------------------------------------

    function hashWorkflowLeaf(uint32 stepIndex, bytes32 actionHash) external pure returns (bytes32) {
        return PBTAWorkflow.hashWorkflowLeaf(stepIndex, actionHash);
    }
}

/// @title PBTAWorkflowTest
/// @notice Tests for PBTA workflow commitment and membership proofs.
contract PBTAWorkflowTest is Test {
    PBTAWorkflowHarness internal harness;

    bytes32 internal constant WORKFLOW_ID = keccak256("PBTA test workflow instance");

    // -----------------------------------------------------
    // Test Setup
    // -----------------------------------------------------

    function setUp() public {
        harness = new PBTAWorkflowHarness();
    }

    // -----------------------------------------------------
    // Test Action Fixtures
    // -----------------------------------------------------

    function _makeActions(uint256 count) internal pure returns (bytes32[] memory actions) {
        actions = new bytes32[](count);

        for (uint256 i = 0; i < count; ++i) {
            actions[i] = keccak256(abi.encode("PBTA-test-action", i));
        }
    }

    // -----------------------------------------------------
    // Test 1: Single-Step Workflow
    // -----------------------------------------------------

    function testSingleStepWorkflowHasEmptyProof() public view {
        bytes32[] memory actions = _makeActions(1);

        (bytes32 root, bytes32[] memory proof) = harness.buildRootAndProof(WORKFLOW_ID, actions, 0);

        assertEq(proof.length, 0);

        assertTrue(harness.verifyMembership(WORKFLOW_ID, 1, 0, actions[0], proof, root));
    }

    // -----------------------------------------------------
    // Test 2: Two-Step Workflow
    // -----------------------------------------------------

    function testTwoStepWorkflowProofsVerify() public view {
        bytes32[] memory actions = _makeActions(2);

        (bytes32 root0, bytes32[] memory proof0) = harness.buildRootAndProof(WORKFLOW_ID, actions, 0);

        (bytes32 root1, bytes32[] memory proof1) = harness.buildRootAndProof(WORKFLOW_ID, actions, 1);

        assertEq(root0, root1);

        assertEq(proof0.length, 1);
        assertEq(proof1.length, 1);

        assertTrue(harness.verifyMembership(WORKFLOW_ID, 2, 0, actions[0], proof0, root0));

        assertTrue(harness.verifyMembership(WORKFLOW_ID, 2, 1, actions[1], proof1, root1));
    }

    // -----------------------------------------------------
    // Test 3: Three-Step Workflow With Padding
    // -----------------------------------------------------

    function testThreeStepWorkflowWithPaddingVerifies() public view {
        bytes32[] memory actions = _makeActions(3);

        for (uint32 i = 0; i < 3; ++i) {
            (bytes32 root, bytes32[] memory proof) = harness.buildRootAndProof(WORKFLOW_ID, actions, i);

            assertEq(proof.length, 2);

            assertTrue(harness.verifyMembership(WORKFLOW_ID, 3, i, actions[i], proof, root));
        }
    }

    // -----------------------------------------------------
    // Test 4: Four-Step Power-of-Two Workflow
    // -----------------------------------------------------

    function testFourStepWorkflowVerifies() public view {
        bytes32[] memory actions = _makeActions(4);

        for (uint32 i = 0; i < 4; ++i) {
            (bytes32 root, bytes32[] memory proof) = harness.buildRootAndProof(WORKFLOW_ID, actions, i);

            assertEq(proof.length, 2);

            assertTrue(harness.verifyMembership(WORKFLOW_ID, 4, i, actions[i], proof, root));
        }
    }

    // -----------------------------------------------------
    // Test 5: Reject Modified Action Hash
    // -----------------------------------------------------

    function testRejectsModifiedActionHash() public view {
        bytes32[] memory actions = _makeActions(2);

        (bytes32 root, bytes32[] memory proof) = harness.buildRootAndProof(WORKFLOW_ID, actions, 0);

        bytes32 modifiedAction = keccak256("modified action");

        assertFalse(harness.verifyMembership(WORKFLOW_ID, 2, 0, modifiedAction, proof, root));
    }

    // -----------------------------------------------------
    // Test 6: Reject Modified Step Index
    // -----------------------------------------------------

    function testRejectsModifiedStepIndex() public view {
        bytes32[] memory actions = _makeActions(2);

        (bytes32 root, bytes32[] memory proof) = harness.buildRootAndProof(WORKFLOW_ID, actions, 0);

        assertFalse(harness.verifyMembership(WORKFLOW_ID, 2, 1, actions[0], proof, root));
    }

    // -----------------------------------------------------
    // Test 7: Reject Modified Sibling Hash
    // -----------------------------------------------------

    function testRejectsModifiedSiblingHash() public view {
        bytes32[] memory actions = _makeActions(2);

        (bytes32 root, bytes32[] memory proof) = harness.buildRootAndProof(WORKFLOW_ID, actions, 0);

        proof[0] = bytes32(uint256(proof[0]) ^ 1);

        assertFalse(harness.verifyMembership(WORKFLOW_ID, 2, 0, actions[0], proof, root));
    }

    // -----------------------------------------------------
    // Test 8: Reject Incorrect Proof Length
    // -----------------------------------------------------

    function testRejectsIncorrectProofLength() public view {
        bytes32[] memory actions = _makeActions(2);

        (bytes32 root,) = harness.buildRootAndProof(WORKFLOW_ID, actions, 0);

        bytes32[] memory emptyProof = new bytes32[](0);

        assertFalse(harness.verifyMembership(WORKFLOW_ID, 2, 0, actions[0], emptyProof, root));
    }

    // -----------------------------------------------------
    // Test 9: Reject Out-Of-Range Step Index
    // -----------------------------------------------------

    function testRejectsOutOfRangeStepIndex() public view {
        bytes32[] memory emptyProof = new bytes32[](0);

        assertFalse(harness.verifyMembership(WORKFLOW_ID, 3, 3, bytes32(uint256(1)), emptyProof, bytes32(0)));
    }

    // -----------------------------------------------------
    // Test 10: Reject Zero Step Count
    // -----------------------------------------------------

    function testRejectsZeroStepCount() public view {
        bytes32[] memory emptyProof = new bytes32[](0);

        assertFalse(harness.verifyMembership(WORKFLOW_ID, 0, 0, bytes32(uint256(1)), emptyProof, bytes32(0)));
    }

    // -----------------------------------------------------
    // Test 11: Workflow Instance ID Is Bound Into Root
    // -----------------------------------------------------

    function testWorkflowInstanceIdChangesRoot() public view {
        bytes32[] memory actions = _makeActions(2);

        (bytes32 root1, bytes32[] memory proof) = harness.buildRootAndProof(WORKFLOW_ID, actions, 0);

        bytes32 anotherWorkflowId = keccak256("another workflow instance");

        (bytes32 root2,) = harness.buildRootAndProof(anotherWorkflowId, actions, 0);

        assertNotEq(root1, root2);

        assertFalse(harness.verifyMembership(anotherWorkflowId, 2, 0, actions[0], proof, root1));
    }

    // -----------------------------------------------------
    // Test 12: Step Index Is Included In Leaf
    // -----------------------------------------------------

    function testStepIndexChangesWorkflowLeaf() public view {
        bytes32 actionHash = keccak256("same action");

        bytes32 leaf0 = harness.hashWorkflowLeaf(0, actionHash);

        bytes32 leaf1 = harness.hashWorkflowLeaf(1, actionHash);

        assertNotEq(leaf0, leaf1);
    }

    // -----------------------------------------------------
    // Test 13: Maximum uint32 Step Count Uses 32 Levels
    // -----------------------------------------------------

    function testMaximumUint32StepCountUses32ProofLevels() public view {
        bytes32[] memory proof = new bytes32[](32);

        bool valid = harness.verifyMembership(
            WORKFLOW_ID, type(uint32).max, type(uint32).max - 1, keccak256("test action"), proof, bytes32(0)
        );

        // The proof has the correct structural depth.
        // It must still fail because its hashes do not
        // correspond to the supplied expected workflow root.
        assertFalse(valid);
    }

    // SPDX-License-Identifier: MIT

    /// @notice Test-only helper for constructing workflow trees
    ///         and generating membership proofs.

    // -----------------------------------------------------
    // Tree Construction
    // -----------------------------------------------------

    /// @notice Build a workflow root and proof for one step.
    ///
    /// @dev This is test tooling, not an executor operation.

    // -----------------------------------------------------
    // Tree Levels
    // -----------------------------------------------------

    // Construct the leaf level.

    // Construct every parent level.

    // -----------------------------------------------------
    // Proof Generation
    // -----------------------------------------------------

    // -----------------------------------------------------
    // Tree Size Helpers
    // -----------------------------------------------------

    // -----------------------------------------------------
    // Verification Wrapper
    // -----------------------------------------------------

    // -----------------------------------------------------
    // Hashing Wrappers For Tests
    // -----------------------------------------------------

    /// @notice Tests for PBTA workflow commitment and membership proofs.

    // -----------------------------------------------------
    // Test Setup
    // -----------------------------------------------------

    // -----------------------------------------------------
    // Test Action Fixtures
    // -----------------------------------------------------

    // -----------------------------------------------------
    // Test 1: Single-Step Workflow
    // -----------------------------------------------------

    // -----------------------------------------------------
    // Test 2: Two-Step Workflow
    // -----------------------------------------------------

    // -----------------------------------------------------
    // Test 3: Three-Step Workflow With Padding
    // -----------------------------------------------------

    // -----------------------------------------------------
    // Test 4: Four-Step Power-of-Two Workflow
    // -----------------------------------------------------

    // -----------------------------------------------------
    // Test 5: Reject Modified Action Hash
    // -----------------------------------------------------

    // -----------------------------------------------------
    // Test 6: Reject Modified Step Index
    // -----------------------------------------------------

    // -----------------------------------------------------
    // Test 7: Reject Modified Sibling Hash
    // -----------------------------------------------------

    // -----------------------------------------------------
    // Test 8: Reject Incorrect Proof Length
    // -----------------------------------------------------

    // -----------------------------------------------------
    // Test 9: Reject Out-Of-Range Step Index
    // -----------------------------------------------------

    // -----------------------------------------------------
    // Test 10: Reject Zero Step Count
    // -----------------------------------------------------

    // -----------------------------------------------------
    // Test 11: Workflow Instance ID Is Bound Into Root
    // -----------------------------------------------------

    // -----------------------------------------------------
    // Test 12: Step Index Is Included In Leaf
    // -----------------------------------------------------

    // -----------------------------------------------------
    // Test 13: Maximum uint32 Step Count Uses 32 Levels
    // -----------------------------------------------------

    // -----------------------------------------------------
    // Test 14: Independent Three-Step Workflow Vector
    // -----------------------------------------------------

    function testThreeStepWorkflowMatchesReferenceVector() public view {
        bytes32[] memory actions = _makeActions(3);

        (bytes32 root, bytes32[] memory proof) = harness.buildRootAndProof(WORKFLOW_ID, actions, 0);

        // Independently calculated workflow root.
        assertEq(root, 0x05a093cb0ef26e3603cecaed7e3c596833b8913b14f4135b7eef5126caa30c71);

        // Sibling at Merkle level 0.
        assertEq(proof[0], 0x63aaaf00ea6b0b13baaf0e61342b51dc30c87ac5c20758447be83a79ece5dd54);

        // Sibling at Merkle level 1.
        assertEq(proof[1], 0x54668130f5d091a3ce4e559be6d7a8f453eed57c06409066173806cfb57449d8);

        assertTrue(harness.verifyMembership(WORKFLOW_ID, 3, 0, actions[0], proof, root));
    }

    // The proof has the correct structural depth.
    // It must still fail because its hashes do not
    // correspond to the supplied expected workflow root.
}
