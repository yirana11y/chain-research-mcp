// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
/// @notice Toy fixture. NOT a real project; intentionally includes risky governance features.
contract ToyAdminToken {
    address public owner;
    mapping(address => uint256) public balanceOf;
    mapping(address => bool) public blacklist;
    uint256 public taxRate;
    constructor() { owner = msg.sender; }
    modifier onlyOwner() { require(msg.sender == owner, "owner"); _; }
    function mint(address to, uint256 amount) external onlyOwner { balanceOf[to] += amount; }
    function setBlacklist(address account, bool status) external onlyOwner { blacklist[account] = status; }
    function setTax(uint256 newTax) external onlyOwner { require(newTax <= 100, "range"); taxRate = newTax; }
}
