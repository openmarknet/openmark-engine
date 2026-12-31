// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.35;

contract Vault {
    uint256 public totalShares;
    mapping(address => uint256) public shares;
    uint256 private constant VIRTUAL_SHARES = 1000;

    receive() external payable {}

    function deposit() external payable returns (uint256 minted) {
        uint256 before = address(this).balance - msg.value;
        minted = (msg.value * (totalShares + VIRTUAL_SHARES)) / (before + 1);
        require(minted > 0, "deposit too small");
        totalShares += minted;
        shares[msg.sender] += minted;
    }
}
