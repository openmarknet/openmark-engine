// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.35;

// Money received is measured with the live balance, but the pool size is counted by the contract itself.
interface IToken { function balanceOf(address who) external view returns (uint256); function transferFrom(address a, address b, uint256 n) external returns (bool); }
contract Measured {
    IToken private coin; uint256 private sum; uint256 private pool;
    mapping(address => uint256) private own;
    constructor(IToken c) { coin = c; }
    function put(uint256 n) external {
        uint256 had = coin.balanceOf(address(this));
        coin.transferFrom(msg.sender, address(this), n);
        uint256 came = coin.balanceOf(address(this)) - had;
        uint256 got = sum == 0 ? came : (came * sum) / pool;
        sum += got; pool += came; own[msg.sender] += got;
    }
}
