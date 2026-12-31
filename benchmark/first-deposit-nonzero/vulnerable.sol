// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.35;

contract Pot {
    uint256 public total;
    mapping(address => uint256) public parts;

    receive() external payable {}

    function add() external payable returns (uint256 mine) {
        uint256 before = address(this).balance - msg.value;
        mine = total == 0 ? msg.value : (msg.value * total) / before;
        require(mine > 0, "deposit too small");
        total += mine;
        parts[msg.sender] += mine;
    }

    function take(uint256 mine) external {
        uint256 amount = (mine * address(this).balance) / total;
        parts[msg.sender] -= mine;
        total -= mine;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "payment failed");
    }
}
