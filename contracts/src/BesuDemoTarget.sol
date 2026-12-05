// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Local-Besu integration target. Not intended as an application contract.
contract BesuDemoTarget {
    uint256 public counter;
    address public lastCaller;
    event Incremented(address indexed caller, uint256 newCounter);

    function increment() external {
        counter += 1;
        lastCaller = msg.sender;
        emit Incremented(msg.sender, counter);
    }
}
