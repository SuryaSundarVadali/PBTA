// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title FROSTVerifier
/// @notice Verifies FROST(secp256k1, SHA-256) signatures
///         using the standard RFC 9591 challenge function.
///
/// @dev This verifier uses the EVM ecrecover precompile
///      as an optimized secp256k1 multiplication mechanism.
///
///      It compares addresses derived from curve points,
///      rather than comparing full curve-point coordinates.
///
///      This implementation is a research prototype.
library FROSTVerifier {
    // -----------------------------------------------------
    // secp256k1 Parameters
    // -----------------------------------------------------

    uint256 internal constant FIELD_MODULUS = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;

    uint256 internal constant GROUP_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    // secp256k1 generator point.

    uint256 internal constant GENERATOR_X = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;

    uint256 internal constant GENERATOR_Y = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8;

    // -----------------------------------------------------
    // Errors
    // -----------------------------------------------------

    error InvalidXmdParameters();

    // -----------------------------------------------------
    // Main Verification Function
    // -----------------------------------------------------

    /// @notice Verify a FROST secp256k1 Schnorr signature.
    ///
    /// @param message The exact 32-byte PBTA authorization digest.
    /// @param px Group public key X coordinate.
    /// @param py Group public key Y coordinate.
    /// @param rx Signature commitment point R X coordinate.
    /// @param ry Signature commitment point R Y coordinate.
    /// @param z Signature scalar.
    ///
    /// @return valid Whether the signature is valid.
    function verify(bytes32 message, uint256 px, uint256 py, uint256 rx, uint256 ry, uint256 z)
        internal
        pure
        returns (bool valid)
    {
        // 1. Validate the group public key.
        // The X coordinate must also satisfy the ecrecover restriction.
        if (!_isValidPublicKey(px, py)) {
            return false;
        }

        // 2. Validate the signature commitment point R.
        if (!_isOnCurve(rx, ry)) {
            return false;
        }

        // 3. Validate the signature scalar.
        // Valid scalar range: 0 <= z < GROUP_ORDER.
        if (z >= GROUP_ORDER) {
            return false;
        }

        // 4. Calculate the RFC 9591 FROST challenge.
        uint256 challenge = _challenge(rx, ry, px, py, message);

        // 5. Verify the Schnorr signature point equation.
        //
        // Original equation:
        //     zG = R + challenge * PK
        //
        // Rearranged equation:
        //     challenge * PK - zG = -R
        //
        // The helper handles the ecrecover construction,
        // including the special case where challenge == 0.
        return _verifyPointEquation(px, py, rx, ry, z, challenge);
    }

    // -----------------------------------------------------
    // Schnorr Point Equation
    // -----------------------------------------------------

    /// @dev Verify the equation:
    ///
    ///     zG = R + challenge * PK
    ///
    /// Rearranged:
    ///
    ///     challenge * PK - zG = -R
    ///
    /// The ecrecover construction calculates the left-hand
    /// side as a point address.
    function _verifyPointEquation(uint256 px, uint256 py, uint256 rx, uint256 ry, uint256 z, uint256 challenge)
        internal
        pure
        returns (bool)
    {
        // Calculate address(-R).
        address negativeR = _pointAddress(rx, FIELD_MODULUS - ry);

        // Fail closed on the zero-address edge case.
        if (negativeR == address(0)) {
            return false;
        }

        address calculatedPoint;

        if (challenge == 0) {
            // ecrecover requires a nonzero s parameter.
            //
            // Therefore:
            //
            // -(z + 1)G + G = -zG
            //
            // This preserves the required point equation.

            uint256 adjustedZ = addmod(z, 1, GROUP_ORDER);

            calculatedPoint = _ecmulmuladd(adjustedZ, GENERATOR_X, GENERATOR_Y, 1);
        } else {
            calculatedPoint = _ecmulmuladd(z, px, py, challenge);
        }

        return (calculatedPoint != address(0) && calculatedPoint == negativeR);
    }

    // -----------------------------------------------------
    // Public Key Validation
    // -----------------------------------------------------

    /// @dev Validate the group public key and the restriction
    ///      required by the ecrecover construction.
    function _isValidPublicKey(uint256 x, uint256 y) private pure returns (bool) {
        if (x == 0 || x >= GROUP_ORDER) {
            return false;
        }

        return _isOnCurve(x, y);
    }

    // -----------------------------------------------------
    // Curve Point Validation
    // -----------------------------------------------------

    /// @dev Check y^2 = x^3 + 7 mod FIELD_MODULUS.
    function _isOnCurve(uint256 x, uint256 y) private pure returns (bool) {
        if (x >= FIELD_MODULUS || y >= FIELD_MODULUS) {
            return false;
        }

        uint256 lhs = mulmod(y, y, FIELD_MODULUS);

        uint256 xSquared = mulmod(x, x, FIELD_MODULUS);

        uint256 rhs = addmod(mulmod(xSquared, x, FIELD_MODULUS), 7, FIELD_MODULUS);

        return lhs == rhs;
    }

    // -----------------------------------------------------
    // FROST Challenge Calculation
    // -----------------------------------------------------

    /// @dev Construct the RFC 9591 challenge preimage.
    ///
    /// SEC1 compressed R || SEC1 compressed PK || message.
    function _challenge(uint256 rx, uint256 ry, uint256 px, uint256 py, bytes32 message)
        internal
        pure
        returns (uint256)
    {
        bytes memory compressedR = abi.encodePacked(uint8(2 + (ry & 1)), bytes32(rx));

        bytes memory compressedPk = abi.encodePacked(uint8(2 + (py & 1)), bytes32(px));

        bytes memory challengePreimage = abi.encodePacked(compressedR, compressedPk, message);

        return _hashToScalar(challengePreimage);
    }

    // -----------------------------------------------------
    // RFC 9380 expand_message_xmd (SHA-256)
    // -----------------------------------------------------

    /// @dev Generic RFC 9380 expand_message_xmd implementation.
    ///
    /// Supports:
    /// - Arbitrary message bytes
    /// - Arbitrary DST up to 255 bytes
    /// - Output length up to 8160 bytes
    ///
    /// For FROST, the caller supplies:
    /// DST = "FROST-secp256k1-SHA256-v1chal"
    /// len = 48
    function _expandMessageXmd(bytes memory message, bytes memory dst, uint16 lenInBytes)
        internal
        pure
        returns (bytes memory uniform)
    {
        uint256 outputLength = uint256(lenInBytes);

        // SHA-256 produces 32-byte blocks.
        uint256 ell = (outputLength + 31) / 32;

        // RFC 9380 limits:
        // ell <= 255
        // lenInBytes <= 65535 (enforced by uint16)
        // DST length <= 255
        if (ell > 255 || dst.length == 0 || dst.length > 255) {
            revert InvalidXmdParameters();
        }

        if (outputLength == 0) {
            return new bytes(0);
        }

        // DST_prime = DST || I2OSP(len(DST), 1)
        bytes memory dstPrime = abi.encodePacked(dst, uint8(dst.length));

        // b0 = SHA256(
        //     Z_pad || message || I2OSP(lenInBytes, 2)
        //     || 0x00 || DST_prime
        // )
        bytes memory b0Input = abi.encodePacked(new bytes(64), message, bytes2(lenInBytes), bytes1(0), dstPrime);

        bytes32 b0 = sha256(b0Input);

        // b1 = SHA256(b0 || 0x01 || DST_prime)
        bytes32 previous = sha256(abi.encodePacked(b0, bytes1(uint8(1)), dstPrime));

        uniform = new bytes(outputLength);

        // Store b1 as the first 32-byte block.
        assembly {
            mstore(add(uniform, 0x20), previous)
        }

        // b_i = SHA256(
        //     (b0 XOR b_(i-1)) || I2OSP(i, 1) || DST_prime
        // )
        for (uint256 i = 2; i <= ell; ++i) {
            bytes32 xorBlock = bytes32(uint256(b0) ^ uint256(previous));

            // Safe: ell <= 255 is enforced before entering this loop.
            // Therefore, i cannot exceed 255.
            // forge-lint: disable-next-line(unsafe-typecast)
            previous = sha256(abi.encodePacked(xorBlock, uint8(i), dstPrime));

            // Store each subsequent 32-byte block.
            assembly {
                mstore(add(add(uniform, 0x20), mul(sub(i, 1), 0x20)), previous)
            }
        }
    }

    // -----------------------------------------------------
    // Hash to Scalar
    // -----------------------------------------------------

    /// @dev Convert 48-byte big-endian output to a scalar:
    ///
    /// scalar = OS2IP(uniform) mod GROUP_ORDER.
    function _hashToScalar(bytes memory message) private pure returns (uint256 scalar) {
        bytes memory uniform = _expandMessageXmd(message, bytes("FROST-secp256k1-SHA256-v1chal"), 48);

        uint256 highWord;
        uint256 low128;

        assembly {
            highWord := mload(add(uniform, 0x20))

            low128 := shr(128, mload(add(uniform, 0x40)))
        }

        scalar = addmod(mulmod(highWord, 0x100000000000000000000000000000000, GROUP_ORDER), low128, GROUP_ORDER);
    }

    // -----------------------------------------------------
    // ecrecover Multiplication Construction
    // -----------------------------------------------------

    /// @dev Computes:
    ///
    /// address(-scalarG * G + scalarP * P)
    ///
    /// Using the ecrecover precompile.
    function _ecmulmuladd(uint256 scalarG, uint256 x, uint256 y, uint256 scalarP) internal pure returns (address) {
        uint256 recoveredHash = mulmod(scalarG, x, GROUP_ORDER);

        uint256 recoveredS = mulmod(scalarP, x, GROUP_ORDER);

        uint8 v = uint8(27 + (y & 1));

        return ecrecover(bytes32(recoveredHash), v, bytes32(x), bytes32(recoveredS));
    }

    // -----------------------------------------------------
    // Point Address Calculation
    // -----------------------------------------------------

    /// @dev Ethereum-style address of a point:
    ///
    /// last20bytes(keccak256(x || y))
    function _pointAddress(uint256 x, uint256 y) private pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes32(x), bytes32(y))))));
    }
}
