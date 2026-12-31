// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.35;

contract Pot {
    uint256 public total;
    uint256 public pooled;
    mapping(address => uint256) public parts;

    receive() external payable {}

    function add() external payable returns (uint256 mine) {
        uint256 before = pooled;
        mine = total == 0 ? msg.value : (msg.value * total) / before;
        require(mine > 0, "deposit too small");
        total += mine;
        pooled += msg.value;
        parts[msg.sender] += mine;
    }

    function take(uint256 mine) external {
        uint256 amount = (mine * pooled) / total;
        parts[msg.sender] -= mine;
        total -= mine;
        pooled -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "payment failed");
    }
}
