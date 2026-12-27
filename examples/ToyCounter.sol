// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
/// @notice Toy fixture with no tokenomics/admin flags.
contract ToyCounter {
    uint256 public count;
    function increment() external { count += 1; }
}
