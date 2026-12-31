// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.35;

// The supply lives in a struct inside a mapping and is reached through a storage pointer.
interface IToken { function balanceOf(address who) external view returns (uint256); function transferFrom(address a, address b, uint256 n) external returns (bool); }
contract Pools {
    struct Pool { IToken token; uint256 minted; mapping(address => uint256) owned; }
    mapping(uint256 => Pool) private pools;

    function enter(uint256 id, uint256 n) external {
        Pool storage p = pools[id];
        uint256 inside = p.token.balanceOf(address(this));
        uint256 got = n;
        if (p.minted != 0) {
            got = (n * p.minted) / inside; // BUG
        }
        p.minted += got;
        p.owned[msg.sender] += got;
        p.token.transferFrom(msg.sender, address(this), n);
    }
}
