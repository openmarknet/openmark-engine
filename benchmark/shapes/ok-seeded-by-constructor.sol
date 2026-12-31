// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.35;

// The maker locks a million shares when the contract is created.
contract Seeded {
    uint256 private sum;
    mapping(address => uint256) private own;
    constructor() payable { require(msg.value == 1_000_000); sum = 1_000_000; }
    function put() external payable {
        uint256 got = (msg.value * sum) / (address(this).balance - msg.value);
        sum += got; own[msg.sender] += got;
    }
}
