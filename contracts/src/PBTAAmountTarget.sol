// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title PBTAAmountTarget
/// @notice M8 integration target whose business amount is committed in calldata.
/// @dev Test target only; it is not intended as a production application contract.
contract PBTAAmountTarget {
    error ZeroAmount();

    uint256 public totalExecuted;
    uint64 public lastAmount;
    uint256 public executionCount;
    address public lastCaller;

    event AmountExecuted(address indexed caller, uint64 amount, uint256 totalExecuted);

    function execute(uint64 amount) external {
        if (amount == 0) revert ZeroAmount();

        totalExecuted += amount;
        lastAmount = amount;
        executionCount += 1;
        lastCaller = msg.sender;

        emit AmountExecuted(msg.sender, amount, totalExecuted);
    }
}
