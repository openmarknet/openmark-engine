// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.35;

// 1000 shares go to nobody, but the total never learns about them, so they protect nobody.
contract Uncounted {
    uint256 private sum;
    mapping(address => uint256) private own;
    function put() external payable {
        uint256 got;
        if (sum == 0) { got = msg.value - 1000; own[address(0)] = 1000; }
        else got = (msg.value * sum) / (address(this).balance - msg.value); // BUG
        sum += got;
        own[msg.sender] += got;
    }
}
