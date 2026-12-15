// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {TSSVerifier} from "@hiero-ledger/clpr/verifiers/hiero/TSSVerifier.sol";
import {HieroVerifier} from "@hiero-ledger/clpr/verifiers/hiero/HieroVerifier.sol";
import {ClprTypes} from "@hiero-ledger/clpr/libraries/ClprTypes.sol";

/// @dev Offline check of HieroVerifier.verifyConfig against data served by a LIVE native-CLPR
///      consensus node (CN v0.79.2, Solo 0.99): the node's own ledger configuration wrapped as a
///      control message, its endpoint-manifest StateProof, and the ledger id pinned from that node.
///      Fixtures: test/verifiers/hiero/fixtures/live/ (regenerate per deploy: ledger id changes).
contract LiveNativeTest is Test {
    string constant DIR = "test/verifiers/hiero/fixtures/live/";
    HieroVerifier internal hv;

    function setUp() public {
        address permuteA = deployCode("PoseidonPermuteA.sol:PoseidonPermuteA");
        address permuteB = deployCode("PoseidonPermuteB.sol:PoseidonPermuteB");
        address poseidon = deployCode("PoseidonBN254Contract.sol:PoseidonBN254Contract", abi.encode(permuteA, permuteB));
        address wraps = deployCode("WRAPSVerifierContract.sol:WRAPSVerifierContract", abi.encode(poseidon));
        address tss = deployCode("TSSVerifier.sol:TSSVerifier", abi.encode(wraps));
        bytes memory ledgerId = vm.readFileBinary(string.concat(DIR, "ledgerId.bin"));
        hv = HieroVerifier(deployCode("HieroVerifier.sol:HieroVerifier", abi.encode(ledgerId, tss)));
    }

    function test_live_verifyConfig_withManifestProof() public view {
        bytes memory cfg = vm.readFileBinary(string.concat(DIR, "configControl.bin"));
        bytes memory manifestProof = vm.readFileBinary(string.concat(DIR, "manifestStateProof.bin"));
        (, string memory chainId, bytes memory serviceAddress,,,,, ClprTypes.ClprEndpointManifest memory m) =
            hv.verifyConfig(cfg, bytes32(0), manifestProof);
        assertEq(chainId, "hiero:localnet");
        assertEq(m.version, 2);
        assertEq(m.endpoints.length, 1);
        assertEq(keccak256(m.serviceAddress), keccak256(serviceAddress), "manifest bound to config service address");
    }
}
