// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import {ClprTypes} from "@hiero-ledger/clpr/libraries/ClprTypes.sol";
import {ClprProtobuf} from "@hiero-ledger/clpr/libraries/codec/ClprProtobuf.sol";
import {ConnectorRegistrar} from "@test/helpers/ConnectorRegistrar.sol";
import {ClprTestBase} from "@test/helpers/ClprTestBase.sol";

/// @notice Emits golden running-hash vectors consumed by the Canton (Daml) and TypeScript
///         implementations. Payloads are produced by the real ClprProtobuf encoder and the
///         hashes are asserted against the real MessagingLogic chain on a deployed service.
/// @dev Running hash: h_i = sha256(h_{i-1} || sha256(payload_i)), h_0 = 32 zero bytes.
///      Output: canton/vectors/running-hash.json (relative to the parent repo).
contract EmitCantonVectors is ClprTestBase {
    string internal constant OUT = "../canton/vectors/running-hash.json";

    function test_emitRunningHashVectors() public {
        bytes[] memory one = new bytes[](1);
        one[0] = hex"01";

        bytes[] memory three = new bytes[](3);
        three[0] = hex"01";
        three[1] = hex"deadbeef";
        three[2] = bytes("hello canton");

        bytes[] memory big = new bytes[](1);
        big[0] = new bytes(1024);
        for (uint256 i = 0; i < 1024; i++) {
            big[0][i] = bytes1(uint8(i % 251));
        }

        string memory v0 = _vector("v0", "one-message", one, 0x11);
        string memory v1 = _vector("v1", "three-messages", three, 0x22);
        string memory v2 = _vector("v2", "max-size-1024-byte-message", big, 0x33);
        string[] memory all = new string[](3);
        all[0] = v0;
        all[1] = v1;
        all[2] = v2;
        vm.writeJson(string.concat('{"vectors":', _join(all), "}"), OUT);
    }

    /// @dev Sends each messageData through a fresh channel on the real service, asserts the service's
    ///      stored payload and running hash equal the independently computed ones, returns the vector JSON.
    function _vector(string memory key, string memory name, bytes[] memory datas, uint8 salt)
        internal
        returns (string memory)
    {
        // Peer throttles must allow 1024-byte payloads (defaultThrottles was zeroed by the base setup).
        verifier.setPeerThrottles(
            ClprTypes.Throttles({
                maxMessagesPerBundle: 100,
                maxMessagePayloadBytes: 1024,
                maxGasPerMessage: 1_000_000,
                maxQueueDepth: 1000,
                maxSyncBytes: 1_048_576,
                maxLocalEndpoints: 0,
                maxPeerEndpoints: 0
            })
        );
        bytes32 chan = _openExtraChannel(bytes32(uint256(salt)));
        bytes32 connId = ConnectorRegistrar.register(
            service, chan, keccak256(abi.encodePacked("canton.vectors", salt)), address(connector), owner, 0.5 ether
        );
        (bool ok,) = address(connector).call{value: 0.5 ether}("");
        require(ok, "fund connector failed");

        bytes memory target = hex"c0ffee0102030405060708090a0b0c0d0e0f1011";
        bytes memory sender = abi.encodePacked(address(this));

        bytes[] memory payloads = new bytes[](datas.length);
        bytes[] memory hashes = new bytes[](datas.length);
        bytes32 prev = bytes32(0);
        for (uint256 i = 0; i < datas.length; i++) {
            uint64 id = service.sendMessage(chan, connId, target, datas[i]);
            ClprTypes.MessageValue memory mv = service.getMessage(chan, id);

            bytes memory payload = ClprProtobuf.encodeDataMessage(connId, target, sender, datas[i]);
            prev = sha256(abi.encodePacked(prev, sha256(payload)));

            assertEq(mv.payload, payload, "service payload != encoder payload");
            assertEq(mv.runningHashAfterProcessing, prev, "service running hash != formula");
            payloads[i] = payload;
            hashes[i] = abi.encodePacked(prev);
        }
        assertEq(service.getChannel(chan).sentRunningHash, prev, "channel sentRunningHash != final hash");

        string memory obj = key;
        vm.serializeString(obj, "name", name);
        vm.serializeBytes(obj, "payloads", payloads);
        return vm.serializeBytes(obj, "runningHashes", hashes);
    }

    function _join(string[] memory objs) internal pure returns (string memory out) {
        out = "[";
        for (uint256 i = 0; i < objs.length; i++) {
            out = string.concat(out, i == 0 ? "" : ",", objs[i]);
        }
        out = string.concat(out, "]");
    }
}
