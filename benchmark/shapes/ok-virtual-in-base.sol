// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.35;

// Virtual shares through a power and an overridden offset.
interface IToken { function balanceOf(address who) external view returns (uint256); function transferFrom(address a, address b, uint256 n) external returns (bool); }
abstract contract Book {
    uint256 internal sum; mapping(address => uint256) internal own;
    function offset() internal pure virtual returns (uint8) { return 0; }
    function supply() public view returns (uint256) { return sum; }
    function add(address to, uint256 n) internal { sum += n; own[to] += n; }
}
contract Shelf is Book {
    IToken private coin; constructor(IToken c) { coin = c; }
    function offset() internal pure override returns (uint8) { return 6; }
    function put(uint256 n) external {
        uint256 got = (n * (supply() + 10 ** offset())) / (coin.balanceOf(address(this)) + 1);
        coin.transferFrom(msg.sender, address(this), n); add(msg.sender, got);
    }
}
