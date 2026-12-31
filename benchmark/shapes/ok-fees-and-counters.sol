// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.35;

// Divides by the live balance and adds to totals, but one has nothing to do with the other.
contract Shop {
    uint256 private sold; uint256 private ratio;
    mapping(address => uint256) private points;
    function buy() external payable { uint256 p = (msg.value * 5) / 100; for (uint256 i = 1; i < 9; i = i * 2) { sold += i; } sold += p; points[msg.sender] += p; ratio = (sold * 1 ether) / address(this).balance; }
}
