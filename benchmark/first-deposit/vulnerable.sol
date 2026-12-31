// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.35;

contract Vault {
    uint256 public totalShares;
    mapping(address => uint256) public shares;

    receive() external payable {}

    function deposit() external payable returns (uint256 minted) {
        uint256 before = address(this).balance - msg.value;
        minted = totalShares == 0 ? msg.value : (msg.value * totalShares) / before;
        totalShares += minted;
        shares[msg.sender] += minted;
    }
}
