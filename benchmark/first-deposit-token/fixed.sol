// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.35;

interface IToken {
    function balanceOf(address who) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

abstract contract Units {
    uint256 internal supply;
    mapping(address => uint256) public unitsOf;

    function issue(address to, uint256 units) internal {
        supply += units;
        unitsOf[to] += units;
    }

    function burn(address from, uint256 units) internal {
        unitsOf[from] -= units;
        supply -= units;
    }
}

contract SavingsPool is Units {
    IToken public immutable token;
    uint256 private constant VIRTUAL_UNITS = 10 ** 3;

    constructor(IToken t) {
        token = t;
    }

    function pooled() public view returns (uint256) {
        return token.balanceOf(address(this));
    }

    function part(uint256 a, uint256 b, uint256 whole) private pure returns (uint256) {
        return (a * b) / whole;
    }

    function unitsFor(uint256 amount) public view returns (uint256) {
        return part(amount, supply + VIRTUAL_UNITS, pooled() + 1);
    }

    function join(uint256 amount) external returns (uint256 units) {
        units = unitsFor(amount);
        require(units > 0, "deposit too small");
        issue(msg.sender, units);
        require(token.transferFrom(msg.sender, address(this), amount), "payment failed");
    }

    function leave(uint256 units) external returns (uint256 amount) {
        amount = part(units, pooled() + 1, supply + VIRTUAL_UNITS);
        burn(msg.sender, units);
        require(token.transfer(msg.sender, amount), "payment failed");
    }
}
