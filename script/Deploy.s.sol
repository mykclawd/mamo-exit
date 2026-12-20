// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "forge-std/Script.sol";
import {MamoExit} from "../src/MamoExit.sol";

contract Deploy is Script {
    function run() external returns (MamoExit exit) {
        vm.startBroadcast(vm.envUint("OPERATOR_PK"));
        exit = new MamoExit(
            0x10f76316eB9f132a72E62481018F00cfEe326E15, // owner: Pawthereum 2-of-4 Safe
            0x9CC7fbd5463282bE98295a20bF5D100021700f68, // operator (automation hot key)
            8800, // floor: 88c per $1 of claim
            80_000e6, // operator cap: $80K of claim per UTC day
            0x8F10B468b06c6FD214B65F87778827F7D113f996, // KyberSwap executor
            0x1111110f0f73C0b2eF09eC012Eae758b3E03A902 // KyberSwap DSLO fee recipient
        );
        vm.stopBroadcast();
    }
}
