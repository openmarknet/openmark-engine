// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.35;

contract Fund {
    uint256 public issued;
    mapping(address => uint256) public held;

    receive() external payable {}

    function price(uint256 pool) public view returns (uint256) {
        return issued == 0 ? 1 ether : (pool * 1 ether) / issued;
    }

    function buy() external payable returns (uint256 units) {
        units = (msg.value * 1 ether) / price(address(this).balance - msg.value);
        issued += units;
        held[msg.sender] += units;
    }

    function sell(uint256 units) external {
        uint256 amount = (units * price(address(this).balance)) / 1 ether;
        held[msg.sender] -= units;
        issued -= units;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "payment failed");
    }
}
