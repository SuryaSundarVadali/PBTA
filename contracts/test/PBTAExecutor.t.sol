// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {PBTAExecutor} from "../src/PBTAExecutor.sol";
import {PBTAWorkflow} from "../src/PBTAWorkflow.sol";

/// @dev Test-only wrapper exposing the internal FROST verifier.
contract PBTAExecutorFrostHarness is PBTAExecutor {
    constructor(
        bytes32 groupKeyId_,
        uint64 epoch_,
        uint256 publicKeyX_,
        uint256 publicKeyY_,
        address[] memory targets_,
        bytes4[] memory selectors_
    ) PBTAExecutor(groupKeyId_, epoch_, publicKeyX_, publicKeyY_, targets_, selectors_) {}

    function verifySignatureForTest(bytes32 digest, bytes calldata signature) external view returns (bool) {
        return _verifyFrostSignature(digest, signature);
    }
}

contract PBTAExecutorTest is Test {
    // -----------------------------------------------------
    // secp256k1 Generator
    // -----------------------------------------------------

    uint256 internal constant GENERATOR_X = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;

    uint256 internal constant GENERATOR_Y = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8;

    uint256 internal constant FROST_VECTOR_PX = 0x94852e45c11483bfce239a00c31a2a9db8257b782d426f38948f0f94e10a90dc;

    uint256 internal constant FROST_VECTOR_PY = 0xba0ce3919d2be02ae02171959cae1560f42db9375fe5eb24d12da9fdae0dcc4f;

    uint256 internal constant END_TO_END_FROST_PX = 0x79ba1da992288ab11199f7085a8ee6df8856734a8a72b8f440f947092d6cc1a9;

    uint256 internal constant END_TO_END_FROST_PY = 0xe8e7d3e5b1af5d0a47e818db44acca4989ac024f59df92411ce5674fd13475be;

    bytes32 internal constant END_TO_END_FROST_DIGEST =
        0x96857b27fff3f86c96c2ed82f145589383cdb14982d26ad9aa2149bc6bfec43b;

    bytes32 internal constant FROST_VECTOR_MESSAGE = 0x6c7a19f6aae17deaccd4e8a59f494f25f605b90b6c11384096118485b692e15b;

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

    function _rustFrostSignature() internal pure returns (bytes memory) {
        return hex"02bb5f791bd1a87f1c1e1b6e99f4354115983975db66218104d5304b20dc1347fce3ec5e877f571fd60989ae5267291112c20c16c40ee4ed56841e6a59a2ff5dd5";
    }

    function _deployReferenceFrostExecutor() internal returns (PBTAExecutorFrostHarness) {
        address[] memory targets = new address[](1);
        bytes4[] memory selectors = new bytes4[](1);

        targets[0] = TARGET;
        selectors[0] = SELECTOR;

        return new PBTAExecutorFrostHarness(GROUP_KEY_ID, EPOCH, FROST_VECTOR_PX, FROST_VECTOR_PY, targets, selectors);
    }

    function _deployEndToEndFrostExecutor() internal returns (PBTAExecutor) {
        address[] memory targets = new address[](1);
        bytes4[] memory selectors = new bytes4[](1);

        targets[0] = TARGET;
        selectors[0] = SELECTOR;

        return new PBTAExecutor(GROUP_KEY_ID, EPOCH, END_TO_END_FROST_PX, END_TO_END_FROST_PY, targets, selectors);
    }

    function _endToEndFrostSignature() internal pure returns (bytes memory) {
        return hex"031dcc9a5bf39b645c68f1a7aaf7e097b30aa04776fc18a446fcba59429bf5a76e55592e4cc7ce13a9e6e653d9f7b91e03b146e382b9e1b7f5e930c0219859e9d3";
    }

    // -----------------------------------------------------
    // Test 25: Verify Rust FROST Signature Through Executor
    // -----------------------------------------------------

    function testVerifiesRustFrostSignatureThroughExecutor() public {
        PBTAExecutorFrostHarness executor = _deployReferenceFrostExecutor();

        bool valid = executor.verifySignatureForTest(FROST_VECTOR_MESSAGE, _rustFrostSignature());

        assertTrue(valid, "Rust FROST signature rejected");
    }

    // -----------------------------------------------------
    // Test 26: Reject Modified Message
    // -----------------------------------------------------

    function testRejectsModifiedFrostMessage() public {
        PBTAExecutorFrostHarness executor = _deployReferenceFrostExecutor();

        bytes32 modifiedMessage = bytes32(uint256(FROST_VECTOR_MESSAGE) ^ 1);

        bool valid = executor.verifySignatureForTest(modifiedMessage, _rustFrostSignature());

        assertFalse(valid);
    }

    // -----------------------------------------------------
    // Test 27: Reject Modified Signature Scalar
    // -----------------------------------------------------

    function testRejectsModifiedFrostScalar() public {
        PBTAExecutorFrostHarness executor = _deployReferenceFrostExecutor();

        bytes memory signature = _rustFrostSignature();

        signature[64] = bytes1(uint8(signature[64]) ^ uint8(1));

        bool valid = executor.verifySignatureForTest(FROST_VECTOR_MESSAGE, signature);

        assertFalse(valid);
    }

    // -----------------------------------------------------
    // Test 28: Reject Incorrect Signature Length
    // -----------------------------------------------------

    function testRejectsMalformedFrostSignatureLength() public {
        PBTAExecutorFrostHarness executor = _deployReferenceFrostExecutor();

        bytes memory malformedSignature = new bytes(64);

        vm.expectRevert(PBTAExecutor.MalformedFrostSignature.selector);

        executor.verifySignatureForTest(FROST_VECTOR_MESSAGE, malformedSignature);
    }

    // -----------------------------------------------------
    // Test 29: Reject Invalid SEC1 Prefix
    // -----------------------------------------------------

    function testRejectsInvalidCompressedPointPrefix() public {
        PBTAExecutorFrostHarness executor = _deployReferenceFrostExecutor();

        bytes memory signature = _rustFrostSignature();

        signature[0] = bytes1(0x04);

        vm.expectRevert(PBTAExecutor.MalformedFrostSignature.selector);

        executor.verifySignatureForTest(FROST_VECTOR_MESSAGE, signature);
    }

    // -----------------------------------------------------
    // Test 30: Reject Invalid Commitment X Coordinate
    // -----------------------------------------------------

    function testRejectsInvalidFrostCommitmentPoint() public {
        PBTAExecutorFrostHarness executor = _deployReferenceFrostExecutor();

        bytes memory signature = _rustFrostSignature();

        // Set the compressed R.x coordinate to an invalid value.
        for (uint256 i = 1; i <= 32; ++i) {
            signature[i] = bytes1(0xff);
        }

        vm.expectRevert(PBTAExecutor.InvalidFrostCommitmentPoint.selector);

        executor.verifySignatureForTest(FROST_VECTOR_MESSAGE, signature);
    }

    // -----------------------------------------------------
    // Test 31: Reject Signature For Different Authorization
    // -----------------------------------------------------

    function testRejectsSignatureForDifferentAuthorizationDigest() public {
        PBTAExecutorFrostHarness executor = _deployReferenceFrostExecutor();

        (
            PBTAExecutor.AuthorizationV1 memory auth,
            PBTAExecutor.Action memory action,
            bytes32 workflowInstanceId,
            uint32 stepCount,
            bytes32[] memory proof
        ) = _makeValidRequest(executor);

        // This authorization has a different digest from
        // FROST_VECTOR_MESSAGE, which the reference signature covers.

        vm.expectRevert(PBTAExecutor.InvalidFrostSignature.selector);

        executor.validateAuthorizationWithSignature(
            auth, action, workflowInstanceId, stepCount, proof, _rustFrostSignature()
        );
    }

    // -----------------------------------------------------
    // Stage 4: Print End-to-End FROST Signing Fixture
    // -----------------------------------------------------

    function testValidAuthorizationWithRustFrostSignatureEndToEnd() public {
        // Predict the address of the first contract deployed
        // by this test contract.
        uint256 nonce = vm.getNonce(address(this));

        address predictedAddress = vm.computeCreateAddress(address(this), nonce);

        // Deploy executor with the Rust-generated FROST public key.
        PBTAExecutor executor = _deployEndToEndFrostExecutor();

        // The executor address must match the one used when
        // generating the Rust authorization digest.
        assertEq(address(executor), predictedAddress, "Unexpected executor deployment address");

        // Build the exact authorization fixture.
        (
            PBTAExecutor.AuthorizationV1 memory auth,
            PBTAExecutor.Action memory action,
            bytes32 workflowInstanceId,
            uint32 stepCount,
            bytes32[] memory proof
        ) = _makeValidRequest(executor);

        // Verify that Solidity reconstructs the exact Rust digest.
        bytes32 digest = executor.validateAuthorization(auth, action, workflowInstanceId, stepCount, proof);

        assertEq(digest, END_TO_END_FROST_DIGEST, "Authorization digest mismatch");

        assertEq(digest, _expectedDigest(auth), "Canonical digest reconstruction mismatch");

        // Perform complete authorization and FROST signature validation.
        executor.validateAuthorizationWithSignature(
            auth, action, workflowInstanceId, stepCount, proof, _endToEndFrostSignature()
        );
    }
}
