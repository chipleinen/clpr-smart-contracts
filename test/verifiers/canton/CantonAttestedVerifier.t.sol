// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";

import {CantonAttestedVerifier} from "@hiero-ledger/clpr/verifiers/canton/CantonAttestedVerifier.sol";
import {ClprTypes} from "@hiero-ledger/clpr/libraries/ClprTypes.sol";

/// @notice Tests for the milestone-1 config-only Canton verifier. The positive path is anchored to the
///         TypeScript-produced fixture (packages/canton-relay, Task 9) so the Solidity digest and the TS
///         signer cannot drift apart silently.
contract CantonAttestedVerifierTest is Test {
    using stdJson for string;

    string internal constant FIXTURE_PATH = "../packages/canton-relay/test/fixtures/config-attestation.json";

    /// @dev Hard-coded literal from the shared definition / fixture — deliberately NOT read from the contract.
    bytes32 internal constant EXPECTED_TYPEHASH = 0x3e4a386be4855bf38ef2fd1e2f6eaacd1ffd91ecb3a77aeb1a743eaeb73a3bf8;

    // Public Anvil dev keys #1-#3 (same keys the TS fixture uses).
    uint256 internal constant PK1 = 0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d;
    uint256 internal constant PK2 = 0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a;
    uint256 internal constant PK3 = 0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6;

    uint256 internal constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    bytes32 internal constant CHANNEL_ID = bytes32(uint256(0xC0FFEE));

    string internal fixture;
    address internal fixtureVerifyingContract;
    uint256 internal fixtureChainId;

    /// @dev Operators sorted ascending: [addr(PK2), addr(PK1), addr(PK3)].
    address[] internal sortedOps;
    /// @dev Private keys aligned with `sortedOps`.
    uint256[] internal sortedPks;

    CantonAttestedVerifier internal verifier;

    function setUp() public {
        fixture = vm.readFile(FIXTURE_PATH);
        fixtureVerifyingContract = fixture.readAddress(".domain.verifyingContract");
        fixtureChainId = vm.parseUint(fixture.readString(".domain.chainId"));

        sortedOps = fixture.readAddressArray(".operators");
        // Map the fixture's sorted operator list back to keys.
        uint256[3] memory pks = [PK1, PK2, PK3];
        for (uint256 i = 0; i < sortedOps.length; i++) {
            for (uint256 k = 0; k < 3; k++) {
                if (vm.addr(pks[k]) == sortedOps[i]) sortedPks.push(pks[k]);
            }
        }
        require(sortedPks.length == 3, "fixture operators must be Anvil keys #1-#3");

        vm.chainId(fixtureChainId);
        verifier = _deployAt(fixtureVerifyingContract, sortedOps, 2, 1);
    }

    // ── Helpers ────────────────────────────────────────────────────────

    function _deployAt(address where, address[] memory ops, uint8 t, uint64 ep)
        internal
        returns (CantonAttestedVerifier)
    {
        deployCodeTo("CantonAttestedVerifier.sol:CantonAttestedVerifier", abi.encode(ops, t, ep), where);
        return CantonAttestedVerifier(where);
    }

    function _fixtureConfig() internal view returns (CantonAttestedVerifier.CantonConfig memory c) {
        c.chainId = fixture.readString(".config.chainId");
        c.serviceIdentity = fixture.readBytes(".config.serviceIdentity");
        c.peerConfigNanos = uint96(_u(".config.peerConfigNanos"));
        c.maxMessagesPerBundle = uint32(_u(".config.maxMessagesPerBundle"));
        c.maxMessagePayloadBytes = uint64(_u(".config.maxMessagePayloadBytes"));
        c.maxGasPerMessage = uint64(_u(".config.maxGasPerMessage"));
        c.maxQueueDepth = uint32(_u(".config.maxQueueDepth"));
        c.maxSyncBytes = uint64(_u(".config.maxSyncBytes"));
        c.maxLocalEndpoints = uint32(_u(".config.maxLocalEndpoints"));
        c.maxPeerEndpoints = uint32(_u(".config.maxPeerEndpoints"));
        c.epoch = uint64(_u(".config.epoch"));
    }

    function _u(string memory key) internal view returns (uint256) {
        return vm.parseUint(fixture.readString(key));
    }

    function _sign(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _idx(uint8 a, uint8 b) internal pure returns (uint8[] memory out) {
        out = new uint8[](2);
        out[0] = a;
        out[1] = b;
    }

    function _sigs(bytes memory a, bytes memory b) internal pure returns (bytes[] memory out) {
        out = new bytes[](2);
        out[0] = a;
        out[1] = b;
    }

    /// @dev Proof signed by sorted operators at `a` and `b` over the verifier's digest for `c`.
    function _proof(CantonAttestedVerifier v, CantonAttestedVerifier.CantonConfig memory c, uint8 a, uint8 b)
        internal
        view
        returns (bytes memory)
    {
        bytes32 d = v.hashConfig(c);
        return abi.encode(c, _idx(a, b), _sigs(_sign(sortedPks[a], d), _sign(sortedPks[b], d)));
    }

    function _call(bytes memory proof) internal view {
        verifier.verifyConfig(proof, CHANNEL_ID, "");
    }

    // ── Positive path (TS fixture cross-check) ─────────────────────────

    function test_verifyConfig_ok_with_TS_fixture() public view {
        // Typehash is the shared literal.
        assertEq(verifier.CANTON_CONFIG_TYPEHASH(), EXPECTED_TYPEHASH, "typehash literal");
        assertEq(
            keccak256(bytes(fixture.readString(".typeString"))),
            EXPECTED_TYPEHASH,
            "fixture typeString hashes to literal"
        );
        assertEq(fixture.readBytes32(".typehash"), EXPECTED_TYPEHASH, "fixture typehash");

        // Domain matches the fixture.
        (, string memory name, string memory version, uint256 cid, address vc,,) = verifier.eip712Domain();
        assertEq(name, fixture.readString(".domain.name"));
        assertEq(version, fixture.readString(".domain.version"));
        assertEq(cid, 1337);
        assertEq(vc, fixtureVerifyingContract);

        // Digest matches the TS digest.
        CantonAttestedVerifier.CantonConfig memory c = _fixtureConfig();
        assertEq(verifier.hashConfig(c), fixture.readBytes32(".digest"), "digest");

        // Getters.
        assertEq(verifier.operatorCount(), 3);
        for (uint256 i = 0; i < 3; i++) {
            assertEq(verifier.operators(i), sortedOps[i]);
        }
        assertEq(verifier.threshold(), fixture.readUint(".threshold"));
        assertEq(verifier.epoch(), 1);

        // The fixture's configProofBytes is exactly abi.encode(config, signerIndexes, signatures).
        bytes memory proof = fixture.readBytes(".configProofBytes");
        uint256[] memory idx256 = fixture.readUintArray(".signerIndexes");
        uint8[] memory idx = new uint8[](idx256.length);
        for (uint256 i = 0; i < idx.length; i++) {
            idx[i] = uint8(idx256[i]);
        }
        assertEq(keccak256(proof), keccak256(abi.encode(c, idx, fixture.readBytesArray(".signatures"))), "encoding");

        (
            bytes memory channelContext,
            string memory chainId,
            bytes memory serviceAddress,
            uint96 peerConfigNanos,
            ClprTypes.Throttles memory th,
            bytes memory anchor,
            bytes memory anchorId,
            ClprTypes.ClprEndpointManifest memory manifest
        ) = verifier.verifyConfig(proof, CHANNEL_ID, hex"deadbeef");

        assertEq(channelContext, abi.encodePacked(CHANNEL_ID, c.serviceIdentity));
        ClprTypes.ChannelContext memory ctx = ClprTypes.decodeChannelContext(channelContext);
        assertEq(ctx.channelId, CHANNEL_ID);
        assertEq(ctx.remoteServiceAddress, hex"636c70723a3a3132323061626364");
        assertEq(chainId, "canton:localnet");
        assertEq(serviceAddress, hex"636c70723a3a3132323061626364");
        assertEq(uint256(peerConfigNanos), 1700000000000000000);
        assertEq(uint256(th.maxMessagesPerBundle), 100);
        assertEq(uint256(th.maxMessagePayloadBytes), 16384);
        assertEq(uint256(th.maxGasPerMessage), 5000000);
        assertEq(uint256(th.maxQueueDepth), 1024);
        assertEq(uint256(th.maxSyncBytes), 1000000);
        assertEq(uint256(th.maxLocalEndpoints), 0);
        assertEq(uint256(th.maxPeerEndpoints), 0);
        assertEq(anchor.length, 0);
        assertEq(anchorId.length, 0);
        assertEq(uint256(manifest.version), 1);
        assertEq(manifest.serviceAddress, serviceAddress);
        assertEq(manifest.endpoints.length, 0);
    }

    function test_verifyConfig_ok_with_all_three_signers() public view {
        CantonAttestedVerifier.CantonConfig memory c = _fixtureConfig();
        bytes32 d = verifier.hashConfig(c);
        uint8[] memory idx = new uint8[](3);
        bytes[] memory sigs = new bytes[](3);
        for (uint8 i = 0; i < 3; i++) {
            idx[i] = i;
            sigs[i] = _sign(sortedPks[i], d);
        }
        _call(abi.encode(c, idx, sigs));
        // Non-contiguous pair also fine.
        _call(_proof(verifier, c, 0, 2));
        _call(_proof(verifier, c, 1, 2));
    }

    // ── Threshold ──────────────────────────────────────────────────────

    function test_oneSignature_reverts_ThresholdNotMet() public {
        CantonAttestedVerifier.CantonConfig memory c = _fixtureConfig();
        bytes32 d = verifier.hashConfig(c);
        uint8[] memory idx = new uint8[](1);
        bytes[] memory sigs = new bytes[](1);
        sigs[0] = _sign(sortedPks[0], d);
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.ThresholdNotMet.selector));
        _call(abi.encode(c, idx, sigs));

        // Zero signatures.
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.ThresholdNotMet.selector));
        _call(abi.encode(c, new uint8[](0), new bytes[](0)));
    }

    function test_lengthMismatch_reverts_ThresholdNotMet() public {
        CantonAttestedVerifier.CantonConfig memory c = _fixtureConfig();
        bytes32 d = verifier.hashConfig(c);
        uint8[] memory idx = new uint8[](3);
        idx[1] = 1;
        idx[2] = 2;
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.ThresholdNotMet.selector));
        _call(abi.encode(c, idx, _sigs(_sign(sortedPks[0], d), _sign(sortedPks[1], d))));
    }

    // ── Signatures ─────────────────────────────────────────────────────

    function test_wrongSigner_reverts_BadSignature() public {
        CantonAttestedVerifier.CantonConfig memory c = _fixtureConfig();
        bytes32 d = verifier.hashConfig(c);

        // Signature by a non-operator in slot 0.
        uint256 outsider = uint256(keccak256("not-an-operator"));
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.BadSignature.selector, 0));
        _call(abi.encode(c, _idx(0, 1), _sigs(_sign(outsider, d), _sign(sortedPks[1], d))));

        // Valid operator signature placed at the wrong index: slot 1 claims operator 1 but operator 2 signed.
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.BadSignature.selector, 1));
        _call(abi.encode(c, _idx(0, 1), _sigs(_sign(sortedPks[0], d), _sign(sortedPks[2], d))));

        // Swapped signatures.
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.BadSignature.selector, 0));
        _call(abi.encode(c, _idx(0, 1), _sigs(_sign(sortedPks[1], d), _sign(sortedPks[0], d))));
    }

    function test_malformedSignatures_revert_BadSignature() public {
        CantonAttestedVerifier.CantonConfig memory c = _fixtureConfig();
        bytes32 d = verifier.hashConfig(c);
        bytes memory good1 = _sign(sortedPks[1], d);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(sortedPks[0], d);

        // High-s malleated twin of a valid signature.
        bytes memory malleated = abi.encodePacked(r, bytes32(SECP256K1_N - uint256(s)), v == 27 ? uint8(28) : uint8(27));
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.BadSignature.selector, 0));
        _call(abi.encode(c, _idx(0, 1), _sigs(malleated, good1)));

        // 64-byte (EIP-2098 compact) signature is rejected.
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.BadSignature.selector, 0));
        _call(abi.encode(c, _idx(0, 1), _sigs(abi.encodePacked(r, s), good1)));

        // 66-byte signature.
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.BadSignature.selector, 0));
        _call(abi.encode(c, _idx(0, 1), _sigs(abi.encodePacked(r, s, v, uint8(0)), good1)));

        // Empty signature.
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.BadSignature.selector, 0));
        _call(abi.encode(c, _idx(0, 1), _sigs("", good1)));

        // Garbage that recovers to address(0) (r = s = 0).
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.BadSignature.selector, 0));
        _call(abi.encode(c, _idx(0, 1), _sigs(abi.encodePacked(bytes32(0), bytes32(0), uint8(27)), good1)));

        // Invalid v.
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.BadSignature.selector, 0));
        _call(abi.encode(c, _idx(0, 1), _sigs(abi.encodePacked(r, s, uint8(29)), good1)));
    }

    function test_duplicateIndex_reverts_SignerIndexOutOfOrder() public {
        CantonAttestedVerifier.CantonConfig memory c = _fixtureConfig();
        bytes32 d = verifier.hashConfig(c);
        bytes memory s0 = _sign(sortedPks[0], d);
        bytes memory s1 = _sign(sortedPks[1], d);

        // Same operator twice (equal indexes) — would otherwise double-count one signer.
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.SignerIndexOutOfOrder.selector));
        _call(abi.encode(c, _idx(0, 0), _sigs(s0, s0)));

        // Decreasing indexes.
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.SignerIndexOutOfOrder.selector));
        _call(abi.encode(c, _idx(1, 0), _sigs(s1, s0)));

        // Index >= n.
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.SignerIndexOutOfOrder.selector));
        _call(abi.encode(c, _idx(0, 3), _sigs(s0, s1)));
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.SignerIndexOutOfOrder.selector));
        _call(abi.encode(c, _idx(0, 255), _sigs(s0, s1)));
    }

    // ── Domain binding ─────────────────────────────────────────────────

    function test_wrongChainId_domain_rejected() public {
        bytes memory proof = fixture.readBytes(".configProofBytes");
        _call(proof); // sanity: valid on 1337
        vm.chainId(1338);
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.BadSignature.selector, 0));
        _call(proof);
    }

    function test_wrongVerifyingContract_rejected() public {
        CantonAttestedVerifier other = _deployAt(address(0xBEEF), sortedOps, 2, 1);
        bytes memory proof = fixture.readBytes(".configProofBytes");
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.BadSignature.selector, 0));
        other.verifyConfig(proof, CHANNEL_ID, "");
    }

    // ── Config binding ─────────────────────────────────────────────────

    function test_epochMismatch_reverts() public {
        CantonAttestedVerifier.CantonConfig memory c = _fixtureConfig();
        c.epoch = 2;
        // Properly signed over epoch 2, but the verifier is fixed at epoch 1.
        bytes memory proof = _proof(verifier, c, 0, 1);
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.EpochMismatch.selector));
        _call(proof);
    }

    function test_tamperedConfig_reverts_BadSignature() public {
        bytes memory proof = fixture.readBytes(".configProofBytes");
        (CantonAttestedVerifier.CantonConfig memory c, uint8[] memory idx, bytes[] memory sigs) =
            abi.decode(proof, (CantonAttestedVerifier.CantonConfig, uint8[], bytes[]));
        c.maxGasPerMessage += 1;
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.BadSignature.selector, 0));
        _call(abi.encode(c, idx, sigs));

        (c,,) = abi.decode(proof, (CantonAttestedVerifier.CantonConfig, uint8[], bytes[]));
        c.serviceIdentity = bytes("clpr::evil");
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.BadSignature.selector, 0));
        _call(abi.encode(c, idx, sigs));
    }

    // ── Operator ordering ──────────────────────────────────────────────

    /// @dev Key order (#1, #2, #3) is NOT address order. Constructing with it is rejected, and signer
    ///      indexes always refer to the sorted set: treating index 0 as key #1 fails.
    function test_operatorOrder_reversed_and_keyOrder() public {
        address[] memory reversed = new address[](3);
        reversed[0] = sortedOps[2];
        reversed[1] = sortedOps[1];
        reversed[2] = sortedOps[0];
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.InvalidOperatorSet.selector));
        new CantonAttestedVerifier(reversed, 2, 1);

        address[] memory keyOrder = new address[](3);
        keyOrder[0] = vm.addr(PK1);
        keyOrder[1] = vm.addr(PK2);
        keyOrder[2] = vm.addr(PK3);
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.InvalidOperatorSet.selector));
        new CantonAttestedVerifier(keyOrder, 2, 1);

        // Signing with indexes interpreted in key order (index 0 = key #1) is rejected.
        assertTrue(vm.addr(PK1) != sortedOps[0]);
        CantonAttestedVerifier.CantonConfig memory c = _fixtureConfig();
        bytes32 d = verifier.hashConfig(c);
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.BadSignature.selector, 0));
        _call(abi.encode(c, _idx(0, 1), _sigs(_sign(PK1, d), _sign(PK2, d))));
    }

    // ── Constructor ────────────────────────────────────────────────────

    function _expectCtorRevert(address[] memory ops, uint8 t) internal {
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.InvalidOperatorSet.selector));
        new CantonAttestedVerifier(ops, t, 1);
    }

    function _seq(uint256 n) internal pure returns (address[] memory ops) {
        ops = new address[](n);
        for (uint256 i = 0; i < n; i++) {
            ops[i] = address(uint160(i + 1));
        }
    }

    function test_constructor_rejects() public {
        // Unsorted.
        address[] memory ops = _seq(3);
        (ops[0], ops[1]) = (ops[1], ops[0]);
        _expectCtorRevert(ops, 2);
        // Duplicate.
        ops = _seq(3);
        ops[2] = ops[1];
        _expectCtorRevert(ops, 2);
        // Zero address.
        ops = _seq(3);
        ops[0] = address(0);
        _expectCtorRevert(ops, 2);
        // n = 0.
        _expectCtorRevert(new address[](0), 1);
        _expectCtorRevert(new address[](0), 0);
        // n = 65.
        _expectCtorRevert(_seq(65), 64);
        // t <= n/2.
        _expectCtorRevert(_seq(3), 1);
        _expectCtorRevert(_seq(4), 2);
        _expectCtorRevert(_seq(3), 0);
        // t > n.
        _expectCtorRevert(_seq(3), 4);
    }

    function test_constructor_accepts_bounds() public {
        CantonAttestedVerifier v = new CantonAttestedVerifier(_seq(1), 1, 7);
        assertEq(v.operatorCount(), 1);
        assertEq(v.threshold(), 1);
        assertEq(v.epoch(), 7);
        v = new CantonAttestedVerifier(_seq(64), 33, 1);
        assertEq(v.operatorCount(), 64);
        v = new CantonAttestedVerifier(_seq(4), 3, 1);
        assertEq(v.threshold(), 3);
    }

    // ── verifyBundle ───────────────────────────────────────────────────

    function test_verifyBundle_reverts_unsupported() public {
        vm.expectRevert(abi.encodeWithSelector(CantonAttestedVerifier.BundleVerificationUnsupported.selector));
        verifier.verifyBundle(hex"01", "", abi.encodePacked(CHANNEL_ID));
    }
}
