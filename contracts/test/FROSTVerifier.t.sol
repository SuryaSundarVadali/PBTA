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

    // RFC 9591 challenge from the independent reference vector.
    uint256 internal constant CHALLENGE = 0xd0d23b7d4542e0221679f4579dd36572a3ca3d5aecba005463502752113e2bd5;

    // Independently calculated point Q = challenge * PK - Z * G.
    // For the Rust reference signature, Q = -R.

    uint256 internal constant EXPECTED_QX = 0xbb5f791bd1a87f1c1e1b6e99f4354115983975db66218104d5304b20dc1347fc;

    uint256 internal constant EXPECTED_QY = 0xefc0d522cc996a746051bed63d126b41e0f377f07dc95d172fbda7421c1a99f9;

    // Independently calculated secp256k1 point 2G.

    uint256 internal constant TWO_G_X = 0xc6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5;

    uint256 internal constant TWO_G_Y = 0x1ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a;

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

    function testRejectsModifiedMessage() public pure {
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
    // Test 8: RFC 9380 Appendix K.1 - Empty Message
    // -----------------------------------------------------

    function testExpandMessageXmdMatchesRfc9380EmptyMessage() public pure {
        bytes memory actual =
            FROSTVerifier._expandMessageXmd(bytes(""), bytes("QUUX-V01-CS02-with-expander-SHA256-128"), 32);

        bytes memory expected = hex"68a985b87eb6b46952128911f2a4412bbc302a9d759667f87f7a21d803f07235";

        assertEq(actual.length, 32);
        assertEq(keccak256(actual), keccak256(expected));
    }

    // -----------------------------------------------------
    // Test 9: RFC 9380 Appendix K.1 - Message "abc"
    // -----------------------------------------------------

    function testExpandMessageXmdMatchesRfc9380Abc() public pure {
        bytes memory actual =
            FROSTVerifier._expandMessageXmd(bytes("abc"), bytes("QUUX-V01-CS02-with-expander-SHA256-128"), 32);

        bytes memory expected = hex"d8ccab23b5985ccea865c6c97b6e5b8350e794e603b4b97902f53a8a0d605615";

        assertEq(actual.length, 32);
        assertEq(keccak256(actual), keccak256(expected));
    }

    // -----------------------------------------------------
    // Test 10: FROST Challenge Reference Value
    // -----------------------------------------------------

    function testFrostChallengeMatchesIndependentReference() public pure {
        uint256 actual = FROSTVerifier._challenge(RX, RY, PX, PY, MESSAGE);

        assertEq(actual, 0xd0d23b7d4542e0221679f4579dd36572a3ca3d5aecba005463502752113e2bd5, "FROST challenge mismatch");
    }

    // -----------------------------------------------------
    // Test 11: Valid Signature Gas Measurement
    // -----------------------------------------------------

    function testGasVerification() public pure {
        bool valid = FROSTVerifier.verify(MESSAGE, PX, PY, RX, RY, Z);

        assertTrue(valid);
    }

    // -----------------------------------------------------
    // Test 12: Independent FROST Point Arithmetic
    // -----------------------------------------------------

    function testEcrecoverMatchesIndependentFrostPoint() public pure {
        // Expected:
        //
        // Q = CHALLENGE * PK - Z * G
        //
        // Independent secp256k1 calculation gives:
        //
        // Q = -R

        address actual = FROSTVerifier._ecmulmuladd(Z, PX, PY, CHALLENGE);

        address expected = _pointAddress(EXPECTED_QX, EXPECTED_QY);

        assertEq(actual, expected, "FROST point calculation mismatch");
    }

    // -----------------------------------------------------
    // Test 13: Independent 2G Point Vector
    // -----------------------------------------------------

    function testEcrecoverMatchesTwoGeneratorMultiple() public pure {
        // Expected:
        //
        // 7G - 5G = 2G

        address actual = FROSTVerifier._ecmulmuladd(5, FROSTVerifier.GENERATOR_X, FROSTVerifier.GENERATOR_Y, 7);

        address expected = _pointAddress(TWO_G_X, TWO_G_Y);

        assertEq(actual, expected, "2G calculation mismatch");
    }

    // -----------------------------------------------------
    // Test 14: Zero ECDSA Message Scalar
    // -----------------------------------------------------

    function testEcrecoverSupportsZeroMessageScalar() public pure {
        // Expected:
        //
        // 1G - 0G = G
        //
        // This checks whether ecrecover works when its
        // ECDSA message scalar is zero.

        address actual = FROSTVerifier._ecmulmuladd(0, FROSTVerifier.GENERATOR_X, FROSTVerifier.GENERATOR_Y, 1);

        address expected = _pointAddress(FROSTVerifier.GENERATOR_X, FROSTVerifier.GENERATOR_Y);

        assertEq(actual, expected, "Zero message scalar failed");
    }

    // -----------------------------------------------------
    // Test 15: Zero Challenge, Maximum Signature Scalar
    // -----------------------------------------------------

    function testZeroChallengeAtMaximumSignatureScalar() public pure {
        // z = n - 1
        //
        // Therefore:
        //
        // zG = -G
        //
        // Choose R = -G and challenge = 0.
        //
        // The adjusted scalar becomes:
        //
        // (z + 1) mod n = 0
        //
        // The calculated point must be G = -R.

        uint256 z = GROUP_ORDER - 1;

        uint256 negativeGeneratorY = FIELD_MODULUS - FROSTVerifier.GENERATOR_Y;

        bool valid = FROSTVerifier._verifyPointEquation(
            FROSTVerifier.GENERATOR_X, FROSTVerifier.GENERATOR_Y, FROSTVerifier.GENERATOR_X, negativeGeneratorY, z, 0
        );

        assertTrue(valid, "Zero challenge maximum scalar rejected");
    }

    // -----------------------------------------------------
    // Test 16: Reject Identity Point Result
    // -----------------------------------------------------

    function testZeroChallengeRejectsIdentityPointResult() public pure {
        // z = 0 and challenge = 0.
        //
        // The adjusted calculation becomes:
        //
        // -G + G = identity
        //
        // The identity point cannot represent a valid
        // finite Schnorr commitment point.

        bool valid = FROSTVerifier._verifyPointEquation(
            FROSTVerifier.GENERATOR_X,
            FROSTVerifier.GENERATOR_Y,
            FROSTVerifier.GENERATOR_X,
            FROSTVerifier.GENERATOR_Y,
            0,
            0
        );

        assertFalse(valid, "Identity point must be rejected");
    }

    // -----------------------------------------------------
    // Test Helper: Ethereum Point Address
    // -----------------------------------------------------

    function _pointAddress(uint256 x, uint256 y) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes32(x), bytes32(y))))));
    }
}
