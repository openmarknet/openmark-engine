// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.35;

// An index that grows with profit. Nobody receives shares.
contract Interest {
    uint256 private index;
    uint256 private debt;
    address private immutable boss = msg.sender;
    constructor(uint256 start) { index = start; }
    function grow() external payable { require(msg.sender == boss); index += (index * msg.value) / (address(this).balance - msg.value); }
    function charge(uint256 n) external { require(msg.sender == boss); debt += (n * 1 ether) / index; }
}
