// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.35;

contract Treasury {
    address public immutable owner = msg.sender;

    receive() external payable {}

    function sweep(address payable to) external {
        (bool ok, ) = to.call{value: address(this).balance}("");
        require(ok, "payment failed");
    }
}
