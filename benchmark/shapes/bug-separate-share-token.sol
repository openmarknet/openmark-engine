// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.35;

// The shares are a token in another contract.
interface IToken { function balanceOf(address who) external view returns (uint256); function transferFrom(address a, address b, uint256 n) external returns (bool); }
interface IShare { function totalSupply() external view returns (uint256); function mint(address to, uint256 n) external; }
contract Desk {
    IToken private coin; IShare private share;
    constructor(IToken c, IShare s) { coin = c; share = s; }
    function put(uint256 n) external {
        uint256 all = share.totalSupply();
        uint256 got = all == 0 ? n : (n * all) / coin.balanceOf(address(this)); // BUG
        coin.transferFrom(msg.sender, address(this), n);
        share.mint(msg.sender, got);
    }
}
