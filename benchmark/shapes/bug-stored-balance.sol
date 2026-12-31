// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.35;

// The live balance is copied into storage first, and the division uses the copy.
contract Copied {
    uint256 private sum;
    uint256 private seen;
    mapping(address => uint256) private own;
    receive() external payable {}
    function refresh() external { seen = address(this).balance; }
    function put() external payable {
        uint256 got = sum == 0 ? msg.value : (msg.value * sum) / seen; // BUG
        sum += got;
        seen += msg.value;
        own[msg.sender] += got;
    }
}
