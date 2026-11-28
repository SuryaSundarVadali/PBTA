// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {PBTAExecutor} from "../src/PBTAExecutor.sol";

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
}
