// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {FROSTVerifier} from "../src/FROSTVerifier.sol";

contract FROSTVerifierTest is Test {
    bytes32 internal constant MESSAGE = 0x6c7a19f6aae17deaccd4e8a59f494f25f605b90b6c11384096118485b692e15b;

    // Group public key coordinates.
    uint256 internal constant PX = 0x94852e45c11483bfce239a00c31a2a9db8257b782d426f38948f0f94e10a90dc;

    uint256 internal constant PY = 0xba0ce3919d2be02ae02171959cae1560f42db9375fe5eb24d12da9fdae0dcc4f;

    // Signature commitment point coordinates.
    uint256 internal constant RX = 0xbb5f791bd1a87f1c1e1b6e99f4354115983975db66218104d5304b20dc1347fc;

    uint256 internal constant RY = 0x103f2add3366958b9fae4129c2ed94be1f0c880f8236a2e8d04258bce3e56236;

    // Signature scalar.
    uint256 internal constant Z = 0xe3ec5e877f571fd60989ae5267291112c20c16c40ee4ed56841e6a59a2ff5dd5;

    uint256 internal constant FIELD_MODULUS = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;

    uint256 internal constant GROUP_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    // -----------------------------------------------------
    // Test 1: Verify Actual Rust FROST Signature
    // -----------------------------------------------------

    function testVerifiesRustFrostReferenceVector() public pure {
        bool valid = FROSTVerifier.verify(MESSAGE, PX, PY, RX, RY, Z);

        assertTrue(valid, "Rust FROST signature rejected");
    }

    // -----------------------------------------------------
    // Test 2: Modified Message
    // -----------------------------------------------------

    function testRejectsModifiedMessage() public pure{
        bytes32 modifiedMessage = bytes32(uint256(MESSAGE) ^ 1);

        bool valid = FROSTVerifier.verify(modifiedMessage, PX, PY, RX, RY, Z);

        assertFalse(valid);
    }

    // -----------------------------------------------------
    // Test 3: Modified Signature Scalar
    // -----------------------------------------------------

    function testRejectsModifiedScalar() public pure {
        bool valid = FROSTVerifier.verify(MESSAGE, PX, PY, RX, RY, Z + 1);

        assertFalse(valid);
    }

    // -----------------------------------------------------
    // Test 4: Scalar Outside Group Order
    // -----------------------------------------------------

    function testRejectsOutOfRangeScalar() public pure {
        bool valid = FROSTVerifier.verify(MESSAGE, PX, PY, RX, RY, GROUP_ORDER);

        assertFalse(valid);
    }

    // -----------------------------------------------------
    // Test 5: Invalid R Coordinate
    // -----------------------------------------------------

    function testRejectsInvalidRPoint() public pure {
        bool valid = FROSTVerifier.verify(MESSAGE, PX, PY, RX, FIELD_MODULUS, Z);

        assertFalse(valid);
    }

    // -----------------------------------------------------
    // Test 6: Unsupported Public Key X Coordinate
    // -----------------------------------------------------

    function testRejectsPublicKeyXOutsideEcrecoverRange() public pure {
        bool valid = FROSTVerifier.verify(MESSAGE, GROUP_ORDER, PY, RX, RY, Z);

        assertFalse(valid);
    }

    // -----------------------------------------------------
    // Test 7: Invalid Public Key Point
    // -----------------------------------------------------

    function testRejectsInvalidPublicKeyPoint() public pure {
        bool valid = FROSTVerifier.verify(MESSAGE, PX, FIELD_MODULUS, RX, RY, Z);

        assertFalse(valid);
    }

    // -----------------------------------------------------
    // Test 8: Valid Signature Gas Measurement
    // -----------------------------------------------------

    function testGasVerification() public pure {
        bool valid = FROSTVerifier.verify(MESSAGE, PX, PY, RX, RY, Z);

        assertTrue(valid);
    }
}
