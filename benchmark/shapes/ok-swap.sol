// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.35;

// A small exchange. The price moves with the live balance, but nobody receives a share of a pool.
contract Swap {
    mapping(address => uint256) private gold;
    constructor() payable { gold[address(this)] = msg.value; }
    function buy() external payable {
        uint256 out = (gold[address(this)] * msg.value) / address(this).balance;
        gold[address(this)] -= out;
        gold[msg.sender] += out;
    }
}
