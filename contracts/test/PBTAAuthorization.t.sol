// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {console2} from "forge-std/console2.sol";
import {Test} from "forge-std/Test.sol";
import {PBTAAuthorization} from "../src/PBTAAuthorization.sol";

contract PBTAAuthorizationTest is Test {
    PBTAAuthorization internal authorization;

    function setUp() public {
        authorization = new PBTAAuthorization();
    }

    // -----------------------------------------------------
    // Shared Test Fixture
    // -----------------------------------------------------

    function _sampleAuthorization() internal pure returns (PBTAAuthorization.AuthorizationV1 memory auth) {
        auth.protocolVersion = 1;
        auth.chainId = 31337;

        auth.executorContract = 0x1111111111111111111111111111111111111111;

        auth.groupKeyId = 0x2222222222222222222222222222222222222222222222222222222222222222;

        auth.epoch = 2;

        auth.workflowRoot = 0x3333333333333333333333333333333333333333333333333333333333333333;

        auth.stepIndex = 3;

        auth.actionHash = 0x4444444444444444444444444444444444444444444444444444444444444444;

        auth.policyId = 0x5555555555555555555555555555555555555555555555555555555555555555;

        auth.inputCommitmentRoot = 0x6666666666666666666666666666666666666666666666666666666666666666;

        auth.sessionId = 0x7777777777777777777777777777777777777777777777777777777777777777;

        auth.expectedStateVersion = 4;
        auth.expiry = 1_800_000_000;
    }

    // -----------------------------------------------------
    // ABI Word Helper
    // -----------------------------------------------------

    /// @dev Reads a 32-byte ABI word at a specified index.
    function _wordAt(bytes memory data, uint256 wordIndex) internal pure returns (bytes32 word) {
        assembly {
            word := mload(add(add(data, 0x20), mul(wordIndex, 0x20)))
        }
    }

    // -----------------------------------------------------
    // Test 1: Authorization Body Length
    // -----------------------------------------------------

    function testAuthorizationBodyLength() public {
        PBTAAuthorization.AuthorizationV1 memory auth = _sampleAuthorization();

        bytes memory body = authorization.encodeAuthorizationBody(auth);

        assertEq(body.length, 416);
        assertEq(body.length, authorization.AUTHORIZATION_BODY_LENGTH());
    }

    // -----------------------------------------------------
    // Test 2: ABI Encoding Matches Expected Field Order
    // -----------------------------------------------------

    function testAuthorizationBodyMatchesStandardABIEncoding() public {
        PBTAAuthorization.AuthorizationV1 memory auth = _sampleAuthorization();

        bytes memory actualBody = authorization.encodeAuthorizationBody(auth);

        bytes memory expectedBody = abi.encode(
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

        assertEq(actualBody.length, expectedBody.length);
        assertEq(keccak256(actualBody), keccak256(expectedBody));
    }

    // -----------------------------------------------------
    // Test 3: All Thirteen ABI Words
    // -----------------------------------------------------

    function testAllThirteenFieldsHaveCorrectWordPositions() public {
        PBTAAuthorization.AuthorizationV1 memory auth = _sampleAuthorization();

        bytes memory body = authorization.encodeAuthorizationBody(auth);

        // Word 0: protocol_version (uint16)
        assertEq(_wordAt(body, 0), bytes32(uint256(auth.protocolVersion)));

        // Word 1: chain_id (uint256)
        assertEq(_wordAt(body, 1), bytes32(auth.chainId));

        // Word 2: executor_contract (address)
        assertEq(_wordAt(body, 2), bytes32(uint256(uint160(auth.executorContract))));

        // Word 3: group_key_id (bytes32)
        assertEq(_wordAt(body, 3), auth.groupKeyId);

        // Word 4: epoch (uint64)
        assertEq(_wordAt(body, 4), bytes32(uint256(auth.epoch)));

        // Word 5: workflow_root (bytes32)
        assertEq(_wordAt(body, 5), auth.workflowRoot);

        // Word 6: step_index (uint32)
        assertEq(_wordAt(body, 6), bytes32(uint256(auth.stepIndex)));

        // Word 7: action_hash (bytes32)
        assertEq(_wordAt(body, 7), auth.actionHash);

        // Word 8: policy_id (bytes32)
        assertEq(_wordAt(body, 8), auth.policyId);

        // Word 9: input_commitment_root (bytes32)
        assertEq(_wordAt(body, 9), auth.inputCommitmentRoot);

        // Word 10: session_id (bytes32)
        assertEq(_wordAt(body, 10), auth.sessionId);

        // Word 11: expected_state_version (uint64)
        assertEq(_wordAt(body, 11), bytes32(uint256(auth.expectedStateVersion)));

        // Word 12: expiry (uint64)
        assertEq(_wordAt(body, 12), bytes32(uint256(auth.expiry)));
    }

    // -----------------------------------------------------
    // Test 4: Address Padding
    // -----------------------------------------------------

    function testAddressIsLeftPaddedWithTwelveZeroBytes() public {
        PBTAAuthorization.AuthorizationV1 memory auth = _sampleAuthorization();

        bytes memory body = authorization.encodeAuthorizationBody(auth);

        bytes32 addressWord = _wordAt(body, 2);

        assertEq(uint96(uint256(addressWord) >> 160), uint96(0));

        assertEq(address(uint160(uint256(addressWord))), auth.executorContract);
    }

    // -----------------------------------------------------
    // Test 5: Integer Padding
    // -----------------------------------------------------

    function testIntegerFieldsAreLeftPadded() public {
        PBTAAuthorization.AuthorizationV1 memory auth = _sampleAuthorization();

        bytes memory body = authorization.encodeAuthorizationBody(auth);

        assertEq(uint240(uint256(_wordAt(body, 0)) >> 16), uint240(0));

        assertEq(uint192(uint256(_wordAt(body, 4)) >> 64), uint192(0));

        assertEq(uint224(uint256(_wordAt(body, 6)) >> 32), uint224(0));
    }

    // -----------------------------------------------------
    // Test 6: Full uint256 Range
    // -----------------------------------------------------

    function testSupportsMaximumUint256ChainId() public {
        PBTAAuthorization.AuthorizationV1 memory auth = _sampleAuthorization();

        auth.chainId = type(uint256).max;

        bytes memory body = authorization.encodeAuthorizationBody(auth);

        assertEq(_wordAt(body, 1), bytes32(type(uint256).max));
    }

    // -----------------------------------------------------
    // Test 7: Authorization Preimage Length
    // -----------------------------------------------------

    function testAuthorizationPreimageLength() public {
        PBTAAuthorization.AuthorizationV1 memory auth = _sampleAuthorization();

        bytes memory preimage = authorization.encodeAuthorizationPreimage(auth);

        assertEq(preimage.length, 423);
        assertEq(preimage.length, authorization.AUTHORIZATION_PREIMAGE_LENGTH());
    }

    // -----------------------------------------------------
    // Test 8: Exact Domain Prefix
    // -----------------------------------------------------

    function testAuthorizationPreimageStartsWithDomainTag() public {
        PBTAAuthorization.AuthorizationV1 memory auth = _sampleAuthorization();

        bytes memory preimage = authorization.encodeAuthorizationPreimage(auth);

        bytes memory expectedDomain = bytes("PBTA-v1");

        for (uint256 i = 0; i < expectedDomain.length; i++) {
            assertEq(uint256(uint8(preimage[i])), uint256(uint8(expectedDomain[i])));
        }
    }

    // -----------------------------------------------------
    // Test 9: Body Appears Immediately After Domain Tag
    // -----------------------------------------------------

    function testPreimageContainsExactAuthorizationBody() public {
        PBTAAuthorization.AuthorizationV1 memory auth = _sampleAuthorization();

        bytes memory body = authorization.encodeAuthorizationBody(auth);

        bytes memory preimage = authorization.encodeAuthorizationPreimage(auth);

        for (uint256 i = 0; i < body.length; i++) {
            assertEq(uint256(uint8(preimage[7 + i])), uint256(uint8(body[i])));
        }
    }

    // -----------------------------------------------------
    // Test 10: Digest Is Keccak256 of Preimage
    // -----------------------------------------------------

    function testAuthorizationDigestMatchesKeccak256() public {
        PBTAAuthorization.AuthorizationV1 memory auth = _sampleAuthorization();

        bytes memory preimage = authorization.encodeAuthorizationPreimage(auth);

        bytes32 expectedDigest = keccak256(preimage);

        bytes32 actualDigest = authorization.authorizationDigest(auth);

        assertEq(actualDigest, expectedDigest);
    }

    // -----------------------------------------------------
    // Test 11: Digest Is Deterministic
    // -----------------------------------------------------

    function testAuthorizationDigestIsDeterministic() public {
        PBTAAuthorization.AuthorizationV1 memory auth = _sampleAuthorization();

        bytes32 firstDigest = authorization.authorizationDigest(auth);

        bytes32 secondDigest = authorization.authorizationDigest(auth);

        assertEq(firstDigest, secondDigest);
    }

    // -----------------------------------------------------
    // Test 12: Policy Modification Changes Digest
    // -----------------------------------------------------

    function testModifiedPolicyChangesDigest() public {
        PBTAAuthorization.AuthorizationV1 memory auth = _sampleAuthorization();

        bytes32 originalDigest = authorization.authorizationDigest(auth);

        auth.policyId = bytes32(uint256(0x9999));

        bytes32 modifiedDigest = authorization.authorizationDigest(auth);

        assertNotEq(originalDigest, modifiedDigest);
    }

    // -----------------------------------------------------
    // Test 13: Action Modification Changes Digest
    // -----------------------------------------------------

    function testModifiedActionChangesDigest() public {
        PBTAAuthorization.AuthorizationV1 memory auth = _sampleAuthorization();

        bytes32 originalDigest = authorization.authorizationDigest(auth);

        auth.actionHash = bytes32(uint256(0x8888));

        bytes32 modifiedDigest = authorization.authorizationDigest(auth);

        assertNotEq(originalDigest, modifiedDigest);
    }

    // -----------------------------------------------------
    // Test 14: Session Modification Changes Digest
    // -----------------------------------------------------

    function testModifiedSessionChangesDigest() public {
        PBTAAuthorization.AuthorizationV1 memory auth = _sampleAuthorization();

        bytes32 originalDigest = authorization.authorizationDigest(auth);

        auth.sessionId = bytes32(uint256(0x77778888));

        bytes32 modifiedDigest = authorization.authorizationDigest(auth);

        assertNotEq(originalDigest, modifiedDigest);
    }

    // -----------------------------------------------------
    // Test 15: Epoch Modification Changes Digest
    // -----------------------------------------------------

    function testModifiedEpochChangesDigest() public {
        PBTAAuthorization.AuthorizationV1 memory auth = _sampleAuthorization();

        bytes32 originalDigest = authorization.authorizationDigest(auth);

        auth.epoch += 1;

        bytes32 modifiedDigest = authorization.authorizationDigest(auth);

        assertNotEq(originalDigest, modifiedDigest);
    }

    // -----------------------------------------------------
    // Test 16: State Version Modification Changes Digest
    // -----------------------------------------------------

    function testModifiedStateVersionChangesDigest() public {
        PBTAAuthorization.AuthorizationV1 memory auth = _sampleAuthorization();

        bytes32 originalDigest = authorization.authorizationDigest(auth);

        auth.expectedStateVersion += 1;

        bytes32 modifiedDigest = authorization.authorizationDigest(auth);

        assertNotEq(originalDigest, modifiedDigest);
    }

    // -----------------------------------------------------
    // Test 17: Expiry Modification Changes Digest
    // -----------------------------------------------------

    function testModifiedExpiryChangesDigest() public {
        PBTAAuthorization.AuthorizationV1 memory auth = _sampleAuthorization();

        bytes32 originalDigest = authorization.authorizationDigest(auth);

        auth.expiry += 60;

        bytes32 modifiedDigest = authorization.authorizationDigest(auth);

        assertNotEq(originalDigest, modifiedDigest);
    }

    function testPrintSolidityReferenceVector() public {
        PBTAAuthorization.AuthorizationV1 memory auth = _sampleAuthorization();

        bytes memory body = authorization.encodeAuthorizationBody(auth);

        bytes memory preimage = authorization.encodeAuthorizationPreimage(auth);

        bytes32 digest = authorization.authorizationDigest(auth);

        console2.log("SOLIDITY REFERENCE VECTOR");

        console2.log("Body length:", body.length);
        console2.logBytes(body);

        console2.log("Preimage length:", preimage.length);
        console2.logBytes(preimage);

        console2.log("Digest:");
        console2.logBytes32(digest);
    }
}
