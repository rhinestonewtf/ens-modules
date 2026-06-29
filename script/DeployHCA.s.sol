// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import "forge-std/Script.sol";
import { HCA } from "src/hca/HCA.sol";
import { HCAModule } from "src/hca-module/HCAModule.sol";
import { OwnableValidator } from "src/hca-module/base/OwnableValidator.sol";
import { IHCAFactory } from "src/hca/interfaces/IHCAFactory.sol";

/// @title DeployHCA
/// @notice Deploys this repo's HCA artifacts — the HCAModule and the HCA account implementation —
/// and binds them to an already-deployed HCA factory.
/// @dev The HCA factory itself lives in ens-contracts-v2, not in this repo, so this script does NOT
/// deploy it. Supply the deployed factory address via the `HCA_FACTORY` env var. Registering the
/// new implementation on that factory (its `setImplementation`) is performed from ens-contracts-v2
/// tooling, since the factory contract is not available here.
///
/// FOR LOCAL DEVELOPMENT ONLY. This script uses plain `new` (CREATE) deployments, so the resulting
/// addresses depend on the deployer account and nonce and are not reproducible across chains. For
/// production, deploy these contracts through a CREATE2 factory so the HCAModule and HCA
/// implementation land at deterministic, chain-independent addresses.
contract DeployHCA is Script {
    address constant ENTRY_POINT = 0x0000000071727De22E5E9d8BAf0edAc6f37da032;
    address constant INTENT_EXECUTOR = 0xbF9b5b917a83f8adaC17B0752846D41D8D7b7E17;

    function run() public {
        // The factory is deployed separately (ens-contracts-v2). The account binds to it immutably
        // and reverts on a zero address, so it must already exist; `envAddress` reverts if unset.
        address hcaFactory = vm.envAddress("HCA_FACTORY");

        vm.startBroadcast();

        // 1. Deploy HCAModule (validator + init data parser)
        HCAModule hcaModule = new HCAModule();

        // 2. Build template init data to block the implementation from direct use
        OwnableValidator.Owner[] memory templateOwners = new OwnableValidator.Owner[](1);
        templateOwners[0] = OwnableValidator.Owner({ addr: address(1), expiration: type(uint48).max });
        bytes memory validatorInitData = abi.encode(uint256(1), templateOwners);

        // 3. Deploy the HCA implementation bound to the external factory
        HCA hcaImpl =
            new HCA(IHCAFactory(hcaFactory), ENTRY_POINT, address(hcaModule), INTENT_EXECUTOR, validatorInitData);

        vm.stopBroadcast();

        console.log("\n=== HCA Deployment ===");
        console.log("HCAModule:          ", address(hcaModule));
        console.log("HCA (impl):         ", address(hcaImpl));
        console.log("HCAFactory (extern):", hcaFactory);
        console.log("EntryPoint:         ", ENTRY_POINT);
        console.log("IntentExec:         ", INTENT_EXECUTOR);
        console.log("NOTE: register this implementation on the factory via setImplementation.");
        console.log("======================\n");
    }
}
