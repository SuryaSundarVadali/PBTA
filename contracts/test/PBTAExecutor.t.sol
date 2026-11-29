// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {PBTAExecutor} from "../src/PBTAExecutor.sol";
import {PBTAWorkflow} from "../src/PBTAWorkflow.sol";

contract PBTAExecutorTest is Test {
    // -----------------------------------------------------
    // secp256k1 Generator
    // -----------------------------------------------------

    uint256 internal constant GENERATOR_X = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;

    uint256 internal constant GENERATOR_Y = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8;

    bytes32 internal constant GROUP_KEY_ID = keccak256("PBTA test group configuration");

    uint64 internal constant EPOCH = 1;

    address internal constant TARGET = address(0xBEEF);

    bytes4 internal constant SELECTOR = bytes4(keccak256("transfer(address,uint256)"));

    // -----------------------------------------------------
    // Deployment Helper
    // -----------------------------------------------------

    function _deployDefault() internal returns (PBTAExecutor) {
        address[] memory targets = new address[](1);
        bytes4[] memory selectors = new bytes4[](1);

        targets[0] = TARGET;
        selectors[0] = SELECTOR;

        return new PBTAExecutor(GROUP_KEY_ID, EPOCH, GENERATOR_X, GENERATOR_Y, targets, selectors);
    }

    // -----------------------------------------------------
    // Test 1: Stores Group Configuration
    // -----------------------------------------------------

    function testStoresGroupConfiguration() public {
        PBTAExecutor executor = _deployDefault();

        assertEq(executor.activeGroupKeyId(), GROUP_KEY_ID);
        assertEq(executor.activeEpoch(), EPOCH);

        assertEq(executor.groupPublicKeyX(), GENERATOR_X);
        assertEq(executor.groupPublicKeyY(), GENERATOR_Y);

        assertEq(executor.deploymentChainId(), block.chainid);
    }

    // -----------------------------------------------------
    // Test 2: Installs Approved Action
    // -----------------------------------------------------

    function testInstallsAllowedAction() public {
        PBTAExecutor executor = _deployDefault();

        assertTrue(executor.allowedActions(TARGET, SELECTOR));
    }

    // -----------------------------------------------------
    // Test 3: Rejects Unapproved Target
    // -----------------------------------------------------

    function testRejectsUnapprovedTarget() public {
        PBTAExecutor executor = _deployDefault();

        assertFalse(executor.allowedActions(address(0x1234), SELECTOR));
    }

    // -----------------------------------------------------
    // Test 4: Rejects Unapproved Selector
    // -----------------------------------------------------

    function testRejectsUnapprovedSelector() public {
        PBTAExecutor executor = _deployDefault();

        bytes4 unapprovedSelector = bytes4(keccak256("approve(address,uint256)"));

        assertFalse(executor.allowedActions(TARGET, unapprovedSelector));
    }

    // -----------------------------------------------------
    // Test 5: Rejects Zero Group Key ID
    // -----------------------------------------------------

    function testRejectsZeroGroupKeyId() public {
        address[] memory targets = new address[](1);
        bytes4[] memory selectors = new bytes4[](1);

        targets[0] = TARGET;
        selectors[0] = SELECTOR;

        vm.expectRevert(PBTAExecutor.InvalidGroupKeyId.selector);

        new PBTAExecutor(bytes32(0), EPOCH, GENERATOR_X, GENERATOR_Y, targets, selectors);
    }

    // -----------------------------------------------------
    // Test 6: Rejects Invalid Public Key
    // -----------------------------------------------------

    function testRejectsInvalidPublicKey() public {
        address[] memory targets = new address[](1);
        bytes4[] memory selectors = new bytes4[](1);

        targets[0] = TARGET;
        selectors[0] = SELECTOR;

        vm.expectRevert(PBTAExecutor.InvalidGroupPublicKey.selector);

        new PBTAExecutor(GROUP_KEY_ID, EPOCH, 1, 1, targets, selectors);
    }

    // -----------------------------------------------------
    // Test 7: Rejects Mismatched Allowlist
    // -----------------------------------------------------

    function testRejectsMismatchedAllowlist() public {
        address[] memory targets = new address[](1);
        bytes4[] memory selectors = new bytes4[](0);

        targets[0] = TARGET;

        vm.expectRevert(PBTAExecutor.InvalidAllowlist.selector);

        new PBTAExecutor(GROUP_KEY_ID, EPOCH, GENERATOR_X, GENERATOR_Y, targets, selectors);
    }

    // -----------------------------------------------------
    // Test 8: Rejects Zero Allowed Target
    // -----------------------------------------------------

    function testRejectsZeroAllowedTarget() public {
        address[] memory targets = new address[](1);
        bytes4[] memory selectors = new bytes4[](1);

        targets[0] = address(0);
        selectors[0] = SELECTOR;

        vm.expectRevert(PBTAExecutor.InvalidAllowedTarget.selector);

        new PBTAExecutor(GROUP_KEY_ID, EPOCH, GENERATOR_X, GENERATOR_Y, targets, selectors);
    }

    // -----------------------------------------------------
    // Test 9: Workflow State Starts Uninitialized
    // -----------------------------------------------------

    function testWorkflowStateStartsUninitialized() public {
        PBTAExecutor executor = _deployDefault();

        bytes32 workflowRoot = keccak256("PBTA test workflow");

        (uint32 stepCount, uint32 nextStepIndex, uint64 stateVersion, bool initialized) =
            executor.workflowStates(workflowRoot);

        assertEq(stepCount, 0);
        assertEq(nextStepIndex, 0);
        assertEq(stateVersion, 0);
        assertFalse(initialized);
    }

    // -----------------------------------------------------
    // Test 10: Replay Protection Starts Empty
    // -----------------------------------------------------

    function testReplayProtectionStartsEmpty() public {
        PBTAExecutor executor = _deployDefault();

        bytes32 digest = keccak256("PBTA authorization");
        bytes32 workflowRoot = keccak256("PBTA workflow");

        assertFalse(executor.executedAuthorization(digest));

        assertFalse(executor.executedWorkflowStep(workflowRoot, 0));
    }

    // -----------------------------------------------------
    // Authorization Test Fixture
    // -----------------------------------------------------

    function _makeValidRequest(PBTAExecutor executor)
        internal
        view
        returns (
            PBTAExecutor.AuthorizationV1 memory auth,
            PBTAExecutor.Action memory action,
            bytes32 workflowInstanceId,
            uint32 stepCount,
            bytes32[] memory proof
        )
    {
        workflowInstanceId = keccak256("PBTA validation workflow");
        stepCount = 1;

        action.target = TARGET;
        action.value = 0;
        action.data = abi.encodeWithSelector(SELECTOR);

        auth.protocolVersion = 1;
        auth.chainId = block.chainid;
        auth.executorContract = address(executor);
        auth.groupKeyId = GROUP_KEY_ID;
        auth.epoch = EPOCH;

        auth.policyId = keccak256("PBTA approved test policy");
        auth.inputCommitmentRoot = keccak256("PBTA test input root");
        auth.sessionId = keccak256("PBTA test session");

        auth.expectedStateVersion = 0;
        auth.expiry = type(uint64).max;

        auth.actionHash = keccak256(abi.encode(action.target, action.value, keccak256(action.data)));

        bytes32 leaf = PBTAWorkflow.hashWorkflowLeaf(0, auth.actionHash);

        auth.workflowRoot = PBTAWorkflow.wrapWorkflowRoot(workflowInstanceId, stepCount, leaf);

        proof = new bytes32[](0);
    }

    // -----------------------------------------------------
    // Expected Authorization Digest
    // -----------------------------------------------------

    function _expectedDigest(PBTAExecutor.AuthorizationV1 memory auth) internal pure returns (bytes32) {
        bytes memory body = abi.encode(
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

        return keccak256(bytes.concat(bytes("PBTA-v1"), body));
    }

    // -----------------------------------------------------
    // Test 11: Valid Authorization
    // -----------------------------------------------------

    function testValidAuthorizationReturnsCanonicalDigest() public {
        PBTAExecutor executor = _deployDefault();

        (
            PBTAExecutor.AuthorizationV1 memory auth,
            PBTAExecutor.Action memory action,
            bytes32 workflowInstanceId,
            uint32 stepCount,
            bytes32[] memory proof
        ) = _makeValidRequest(executor);

        bytes32 actualDigest = executor.validateAuthorization(auth, action, workflowInstanceId, stepCount, proof);

        assertEq(actualDigest, _expectedDigest(auth));
    }

    // -----------------------------------------------------
    // Test 12: Validation Does Not Modify State
    // -----------------------------------------------------

    function testValidationDoesNotConsumeAuthorization() public {
        PBTAExecutor executor = _deployDefault();

        (
            PBTAExecutor.AuthorizationV1 memory auth,
            PBTAExecutor.Action memory action,
            bytes32 workflowInstanceId,
            uint32 stepCount,
            bytes32[] memory proof
        ) = _makeValidRequest(executor);

        bytes32 digest = executor.validateAuthorization(auth, action, workflowInstanceId, stepCount, proof);

        (uint32 storedStepCount, uint32 nextStepIndex, uint64 stateVersion, bool initialized) =
            executor.workflowStates(auth.workflowRoot);

        assertEq(storedStepCount, 0);
        assertEq(nextStepIndex, 0);
        assertEq(stateVersion, 0);
        assertFalse(initialized);

        assertFalse(executor.executedAuthorization(digest));

        assertFalse(executor.executedWorkflowStep(auth.workflowRoot, 0));
    }

    // -----------------------------------------------------
    // Test 13: Reject Wrong Chain
    // -----------------------------------------------------

    function testRejectsWrongChainId() public {
        PBTAExecutor executor = _deployDefault();

        (
            PBTAExecutor.AuthorizationV1 memory auth,
            PBTAExecutor.Action memory action,
            bytes32 workflowInstanceId,
            uint32 stepCount,
            bytes32[] memory proof
        ) = _makeValidRequest(executor);

        auth.chainId += 1;

        vm.expectRevert(abi.encodeWithSelector(PBTAExecutor.WrongChainId.selector, auth.chainId));

        executor.validateAuthorization(auth, action, workflowInstanceId, stepCount, proof);
    }

    // -----------------------------------------------------
    // Test 14: Reject Wrong Executor
    // -----------------------------------------------------

    function testRejectsWrongExecutorAddress() public {
        PBTAExecutor executor = _deployDefault();

        (
            PBTAExecutor.AuthorizationV1 memory auth,
            PBTAExecutor.Action memory action,
            bytes32 workflowInstanceId,
            uint32 stepCount,
            bytes32[] memory proof
        ) = _makeValidRequest(executor);

        auth.executorContract = address(0xDEAD);

        vm.expectRevert(abi.encodeWithSelector(PBTAExecutor.WrongExecutorAddress.selector, auth.executorContract));

        executor.validateAuthorization(auth, action, workflowInstanceId, stepCount, proof);
    }

    // -----------------------------------------------------
    // Test 15: Reject Expired Authorization
    // -----------------------------------------------------

    function testRejectsExpiredAuthorization() public {
        PBTAExecutor executor = _deployDefault();

        (
            PBTAExecutor.AuthorizationV1 memory auth,
            PBTAExecutor.Action memory action,
            bytes32 workflowInstanceId,
            uint32 stepCount,
            bytes32[] memory proof
        ) = _makeValidRequest(executor);

        auth.expiry = 1;
        vm.warp(2);

        vm.expectRevert(abi.encodeWithSelector(PBTAExecutor.AuthorizationExpired.selector, auth.expiry));

        executor.validateAuthorization(auth, action, workflowInstanceId, stepCount, proof);
    }

    // -----------------------------------------------------
    // Test 16: Reject Inactive Group Key
    // -----------------------------------------------------

    function testRejectsInactiveGroupKey() public {
        PBTAExecutor executor = _deployDefault();

        (
            PBTAExecutor.AuthorizationV1 memory auth,
            PBTAExecutor.Action memory action,
            bytes32 workflowInstanceId,
            uint32 stepCount,
            bytes32[] memory proof
        ) = _makeValidRequest(executor);

        auth.groupKeyId = keccak256("different FROST group");

        vm.expectRevert(PBTAExecutor.InactiveGroupKey.selector);

        executor.validateAuthorization(auth, action, workflowInstanceId, stepCount, proof);
    }

    // -----------------------------------------------------
    // Test 17: Reject Inactive Epoch
    // -----------------------------------------------------

    function testRejectsInactiveEpoch() public {
        PBTAExecutor executor = _deployDefault();

        (
            PBTAExecutor.AuthorizationV1 memory auth,
            PBTAExecutor.Action memory action,
            bytes32 workflowInstanceId,
            uint32 stepCount,
            bytes32[] memory proof
        ) = _makeValidRequest(executor);

        auth.epoch = EPOCH + 1;

        vm.expectRevert(abi.encodeWithSelector(PBTAExecutor.InactiveEpoch.selector, auth.epoch));

        executor.validateAuthorization(auth, action, workflowInstanceId, stepCount, proof);
    }

    // -----------------------------------------------------
    // Test 18: Reject Modified Action
    // -----------------------------------------------------

    function testRejectsModifiedAction() public {
        PBTAExecutor executor = _deployDefault();

        (
            PBTAExecutor.AuthorizationV1 memory auth,
            PBTAExecutor.Action memory action,
            bytes32 workflowInstanceId,
            uint32 stepCount,
            bytes32[] memory proof
        ) = _makeValidRequest(executor);

        action.value = 100;

        bytes32 actualActionHash = keccak256(abi.encode(action.target, action.value, keccak256(action.data)));

        vm.expectRevert(
            abi.encodeWithSelector(PBTAExecutor.ActionHashMismatch.selector, auth.actionHash, actualActionHash)
        );

        executor.validateAuthorization(auth, action, workflowInstanceId, stepCount, proof);
    }

    // -----------------------------------------------------
    // Test 19: Reject Unapproved Selector
    // -----------------------------------------------------

    function testValidationRejectsUnapprovedSelector() public {
        PBTAExecutor executor = _deployDefault();

        (
            PBTAExecutor.AuthorizationV1 memory auth,
            PBTAExecutor.Action memory action,
            bytes32 workflowInstanceId,
            uint32 stepCount,
            bytes32[] memory proof
        ) = _makeValidRequest(executor);

        bytes4 unapprovedSelector = bytes4(keccak256("unapprovedFunction()"));

        action.data = abi.encodeWithSelector(unapprovedSelector);

        // Rebind the action and its workflow leaf so that
        // validation reaches the allowlist check.
        auth.actionHash = keccak256(abi.encode(action.target, action.value, keccak256(action.data)));

        bytes32 leaf = PBTAWorkflow.hashWorkflowLeaf(0, auth.actionHash);

        auth.workflowRoot = PBTAWorkflow.wrapWorkflowRoot(workflowInstanceId, stepCount, leaf);

        vm.expectRevert(
            abi.encodeWithSelector(PBTAExecutor.ActionNotAllowed.selector, action.target, unapprovedSelector)
        );

        executor.validateAuthorization(auth, action, workflowInstanceId, stepCount, proof);
    }

    // -----------------------------------------------------
    // Test 20: Reject Malformed Action Data
    // -----------------------------------------------------

    function testRejectsMalformedActionData() public {
        PBTAExecutor executor = _deployDefault();

        (
            PBTAExecutor.AuthorizationV1 memory auth,
            PBTAExecutor.Action memory action,
            bytes32 workflowInstanceId,
            uint32 stepCount,
            bytes32[] memory proof
        ) = _makeValidRequest(executor);

        action.data = hex"1234";

        auth.actionHash = keccak256(abi.encode(action.target, action.value, keccak256(action.data)));

        bytes32 leaf = PBTAWorkflow.hashWorkflowLeaf(0, auth.actionHash);

        auth.workflowRoot = PBTAWorkflow.wrapWorkflowRoot(workflowInstanceId, stepCount, leaf);

        vm.expectRevert(PBTAExecutor.MalformedActionData.selector);

        executor.validateAuthorization(auth, action, workflowInstanceId, stepCount, proof);
    }

    // -----------------------------------------------------
    // Test 21: Reject Wrong Workflow Instance
    // -----------------------------------------------------

    function testRejectsWrongWorkflowInstance() public {
        PBTAExecutor executor = _deployDefault();

        (
            PBTAExecutor.AuthorizationV1 memory auth,
            PBTAExecutor.Action memory action,
            bytes32 workflowInstanceId,
            uint32 stepCount,
            bytes32[] memory proof
        ) = _makeValidRequest(executor);

        bytes32 incorrectWorkflowId = keccak256(abi.encode(workflowInstanceId, "incorrect workflow instance"));

        vm.expectRevert(PBTAExecutor.InvalidWorkflowProof.selector);

        executor.validateAuthorization(auth, action, incorrectWorkflowId, stepCount, proof);
    }

    // -----------------------------------------------------
    // Test 22: Reject Incorrect Proof Length
    // -----------------------------------------------------

    function testRejectsIncorrectWorkflowProofLength() public {
        PBTAExecutor executor = _deployDefault();

        (
            PBTAExecutor.AuthorizationV1 memory auth,
            PBTAExecutor.Action memory action,
            bytes32 workflowInstanceId,
            uint32 stepCount,
            bytes32[] memory proof
        ) = _makeValidRequest(executor);

        proof = new bytes32[](1);

        vm.expectRevert(PBTAExecutor.InvalidWorkflowProof.selector);

        executor.validateAuthorization(auth, action, workflowInstanceId, stepCount, proof);
    }

    // -----------------------------------------------------
    // Test 23: Reject Step Outside Workflow
    // -----------------------------------------------------

    function testRejectsStepOutsideWorkflow() public {
        PBTAExecutor executor = _deployDefault();

        (
            PBTAExecutor.AuthorizationV1 memory auth,
            PBTAExecutor.Action memory action,
            bytes32 workflowInstanceId,
            uint32 stepCount,
            bytes32[] memory proof
        ) = _makeValidRequest(executor);

        auth.stepIndex = 1;

        vm.expectRevert(PBTAExecutor.InvalidWorkflowProof.selector);

        executor.validateAuthorization(auth, action, workflowInstanceId, stepCount, proof);
    }

    // -----------------------------------------------------
    // Test 24: Reject Incorrect Initial State Version
    // -----------------------------------------------------

    function testRejectsIncorrectInitialStateVersion() public {
        PBTAExecutor executor = _deployDefault();

        (
            PBTAExecutor.AuthorizationV1 memory auth,
            PBTAExecutor.Action memory action,
            bytes32 workflowInstanceId,
            uint32 stepCount,
            bytes32[] memory proof
        ) = _makeValidRequest(executor);

        auth.expectedStateVersion = 1;

        vm.expectRevert(PBTAExecutor.InvalidInitialWorkflowState.selector);

        executor.validateAuthorization(auth, action, workflowInstanceId, stepCount, proof);
    }
}
