// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

import {IClprVerifier} from "@hiero-ledger/clpr/interfaces/IClprVerifier.sol";
import {ClprTypes} from "@hiero-ledger/clpr/libraries/ClprTypes.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";

/// @title CantonAttestedVerifier
/// @notice Milestone-1, config-only verifier for a Besu-side CLPR channel whose peer is a Canton
///         ledger. Canton has no publicly verifiable consensus proof, so the peer configuration is
///         attested by a fixed operator committee: at least `threshold` of the `n` operators sign an
///         EIP-712 `CantonConfig` digest. A valid attestation lets `completeChannel` make the channel
///         ACTIVE; bundle verification is not supported until milestone 2.
/// @dev Trust model (milestone 1):
///      - This is a trust assumption on the operator committee, NOT a consensus/finality proof of the
///        Canton ledger: any `threshold` colluding or compromised operators can forge an arbitrary
///        config, including `serviceIdentity` (pointing the channel at a party of their choosing).
///      - `verifyBundle` is unsupported in milestone 1 and always reverts `BundleVerificationUnsupported()`.
///      - The signed `CantonConfig` does not include the `channelId`, so an attestation is valid for any
///        channel using this verifier instance (the EIP-712 domain binds chain id and verifier address;
///        the operator set and epoch are immutable per instance).
///      - The operator set, threshold and epoch are fixed at construction and immutable. The verifier
///        therefore keeps no per-channel trust anchor: `verifyConfig` returns empty
///        `initialTrustAnchor` / `initialTrustAnchorId` (stateless verifier, like Hiero).
///      - Canton exposes no on-chain endpoint manifest in milestone 1, so `endpointManifestProofBytes`
///        is ignored and the returned manifest is `{version: 1, serviceAddress: serviceIdentity,
///        endpoints: []}` (the interface permits an empty endpoint list).
///      - Operators are stored sorted strictly ascending by address; `signerIndexes[i]` indexes that
///        sorted list and must be strictly increasing, which makes every counted signer distinct.
///      Typed data (binding shared definition, see the canton-relay EIP-712 signer):
///      domain {name: "CantonAttestedVerifier", version: "1", chainId, verifyingContract: this}.
contract CantonAttestedVerifier is IClprVerifier, EIP712 {
    /// @notice The attested peer configuration. Field order is part of the EIP-712 type and of the
    ///         `configProofBytes` ABI encoding; throttle fields mirror {ClprTypes.Throttles}.
    /// @param chainId Peer (Canton) chain id string, e.g. "canton:localnet".
    /// @param serviceIdentity Remote service address: UTF-8 bytes of the Canton CLPR party id.
    /// @param epoch Operator-set epoch; must equal this verifier's `epoch`.
    struct CantonConfig {
        string chainId;
        bytes serviceIdentity;
        uint96 peerConfigNanos;
        uint32 maxMessagesPerBundle;
        uint64 maxMessagePayloadBytes;
        uint64 maxGasPerMessage;
        uint32 maxQueueDepth;
        uint64 maxSyncBytes;
        uint32 maxLocalEndpoints;
        uint32 maxPeerEndpoints;
        uint64 epoch;
    }

    /// @notice keccak256 of the `CantonConfig` EIP-712 type string.
    bytes32 public constant CANTON_CONFIG_TYPEHASH = keccak256(
        "CantonConfig(string chainId,bytes serviceIdentity,uint96 peerConfigNanos,uint32 maxMessagesPerBundle,"
        "uint64 maxMessagePayloadBytes,uint64 maxGasPerMessage,uint32 maxQueueDepth,uint64 maxSyncBytes,"
        "uint32 maxLocalEndpoints,uint32 maxPeerEndpoints,uint64 epoch)"
    );

    /// @dev Upper bound on the operator set size (signer indexes are uint8; keeps loops bounded).
    uint256 internal constant MAX_OPERATORS = 64;

    error InvalidOperatorSet();
    error ThresholdNotMet();
    error SignerIndexOutOfOrder();
    error BadSignature(uint256 index);
    error EpochMismatch();
    error BundleVerificationUnsupported();

    /// @notice Operator addresses, sorted strictly ascending.
    address[] public operators;
    /// @notice Minimum number of distinct operator signatures (strict majority of `operators`).
    uint8 public immutable threshold;
    /// @notice Operator-set epoch every attested config must carry.
    uint64 public immutable epoch;

    /// @param operators_ Operator addresses: non-zero, strictly ascending, 1..64 entries.
    /// @param threshold_ Required signatures, `n/2 < threshold_ <= n`.
    /// @param epoch_ Operator-set epoch.
    constructor(address[] memory operators_, uint8 threshold_, uint64 epoch_) EIP712("CantonAttestedVerifier", "1") {
        uint256 n = operators_.length;
        if (n == 0 || n > MAX_OPERATORS) revert InvalidOperatorSet();
        if (uint256(threshold_) * 2 <= n || threshold_ > n) revert InvalidOperatorSet();
        address prev = address(0);
        for (uint256 i = 0; i < n; ++i) {
            // Strictly ascending from address(0) also rejects zero and duplicate entries.
            if (operators_[i] <= prev) revert InvalidOperatorSet();
            prev = operators_[i];
        }
        operators = operators_;
        threshold = threshold_;
        epoch = epoch_;
    }

    /// @notice Number of operators.
    function operatorCount() external view returns (uint256) {
        return operators.length;
    }

    /// @notice EIP-712 digest of `config` under this verifier's domain (what operators sign).
    function hashConfig(CantonConfig memory config) public view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(
                abi.encode(
                    CANTON_CONFIG_TYPEHASH,
                    keccak256(bytes(config.chainId)),
                    keccak256(config.serviceIdentity),
                    config.peerConfigNanos,
                    config.maxMessagesPerBundle,
                    config.maxMessagePayloadBytes,
                    config.maxGasPerMessage,
                    config.maxQueueDepth,
                    config.maxSyncBytes,
                    config.maxLocalEndpoints,
                    config.maxPeerEndpoints,
                    config.epoch
                )
            )
        );
    }

    /// @inheritdoc IClprVerifier
    /// @dev Not supported in milestone 1; always reverts `BundleVerificationUnsupported()`.
    function verifyBundle(bytes calldata, bytes calldata, bytes calldata)
        external
        pure
        override
        returns (
            ClprTypes.QueueMetadata memory,
            bytes[] memory,
            bytes memory,
            bytes memory,
            ClprTypes.ClprEndpointManifest memory
        )
    {
        revert BundleVerificationUnsupported();
    }

    /// @inheritdoc IClprVerifier
    /// @dev `configProofBytes = abi.encode(CantonConfig, uint8[] signerIndexes, bytes[] signatures)`.
    ///      `endpointManifestProofBytes` is ignored in milestone 1 (see contract natspec).
    function verifyConfig(bytes calldata configProofBytes, bytes32 channelId, bytes calldata)
        external
        view
        override
        returns (
            bytes memory channelContext,
            string memory chainId,
            bytes memory serviceAddress,
            uint96 peerConfigNanos,
            ClprTypes.Throttles memory throttles,
            bytes memory initialTrustAnchor,
            bytes memory initialTrustAnchorId,
            ClprTypes.ClprEndpointManifest memory endpointManifest
        )
    {
        (CantonConfig memory config, uint8[] memory signerIndexes, bytes[] memory signatures) =
            abi.decode(configProofBytes, (CantonConfig, uint8[], bytes[]));

        if (config.epoch != epoch) revert EpochMismatch();
        _checkAttestation(hashConfig(config), signerIndexes, signatures);

        serviceAddress = config.serviceIdentity;
        channelContext = ClprTypes.encodeChannelContext(ClprTypes.ChannelContext(channelId, serviceAddress));
        chainId = config.chainId;
        peerConfigNanos = config.peerConfigNanos;
        throttles = ClprTypes.Throttles({
            maxMessagesPerBundle: config.maxMessagesPerBundle,
            maxMessagePayloadBytes: config.maxMessagePayloadBytes,
            maxGasPerMessage: config.maxGasPerMessage,
            maxQueueDepth: config.maxQueueDepth,
            maxSyncBytes: config.maxSyncBytes,
            maxLocalEndpoints: config.maxLocalEndpoints,
            maxPeerEndpoints: config.maxPeerEndpoints
        });
        // Stateless w.r.t. trust anchors: the operator set is immutable in milestone 1.
        initialTrustAnchor = "";
        initialTrustAnchorId = "";
        endpointManifest.version = 1;
        endpointManifest.serviceAddress = serviceAddress;
    }

    /// @dev Requires `>= threshold` signatures, one per strictly increasing in-range signer index,
    ///      each a canonical (low-s) 65-byte ECDSA signature over `digest` by `operators[index]`.
    ///      Any recovery failure (bad length, high s, bad v, zero recovery) yields `BadSignature(i)`.
    function _checkAttestation(bytes32 digest, uint8[] memory signerIndexes, bytes[] memory signatures) internal view {
        uint256 count = signerIndexes.length;
        if (signatures.length != count || count < threshold) revert ThresholdNotMet();
        uint256 n = operators.length;
        for (uint256 i = 0; i < count; ++i) {
            uint256 idx = signerIndexes[i];
            if (idx >= n || (i > 0 && idx <= signerIndexes[i - 1])) revert SignerIndexOutOfOrder();
            (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, signatures[i]);
            if (err != ECDSA.RecoverError.NoError || recovered != operators[idx]) revert BadSignature(i);
        }
    }
}
