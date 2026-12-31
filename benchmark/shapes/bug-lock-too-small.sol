// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.35;

// Ten locked shares are far too few to protect anybody.
contract Tiny {
    uint256 private sum;
    mapping(address => uint256) private own;
    function put() external payable {
        uint256 got;
        if (sum == 0) { got = msg.value - 10; sum = 10; }
        else got = (msg.value * sum) / (address(this).balance - msg.value); // BUG
        sum += got;
        own[msg.sender] += got;
    }
}
