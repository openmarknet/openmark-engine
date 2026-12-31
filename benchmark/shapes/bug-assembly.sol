// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.35;

// The division is written in assembly.
contract Low {
    uint256 private sum;
    mapping(address => uint256) private own;
    function put() external payable {
        uint256 had = address(this).balance - msg.value;
        uint256 s = sum;
        uint256 got = msg.value;
        if (s > 0) {
            assembly {
                got := div(mul(callvalue(), s), had) // BUG
            }
        }
        sum = s + got;
        own[msg.sender] += got;
    }
}
