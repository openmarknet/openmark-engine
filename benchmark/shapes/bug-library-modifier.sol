// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.35;

// The maths sits in a library, the total in an overridden function, and a modifier wraps it all.
interface IToken { function balanceOf(address who) external view returns (uint256); function transferFrom(address a, address b, uint256 n) external returns (bool); }
library Maths {
    function scale(uint256 x, uint256 y, uint256 d) internal pure returns (uint256 z) { require(d != 0); z = x * y; z = z / d; }
}
abstract contract Core {
    using Maths for uint256;
    uint256 private lock_ = 1;
    uint256 internal count;
    mapping(address => uint256) internal own;
    modifier once() { require(lock_ == 1); lock_ = 2; _; lock_ = 1; }
    function worth() public view virtual returns (uint256);
    function quote(uint256 n) public view returns (uint256) {
        uint256 c = count;
        return c == 0 ? n : n.scale(c, worth()); // BUG
    }
    function give(address to, uint256 n) internal virtual { count = count + n; unchecked { own[to] += n; } }
}
contract Farm is Core {
    IToken private coin;
    constructor(IToken c) { coin = c; }
    function worth() public view override returns (uint256) { return coin.balanceOf(address(this)); }
    function plant(uint256 n) external once { uint256 s = quote(n); coin.transferFrom(msg.sender, address(this), n); give(msg.sender, s); }
}
