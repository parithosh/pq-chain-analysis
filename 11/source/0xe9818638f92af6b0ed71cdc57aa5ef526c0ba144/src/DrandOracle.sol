// SPDX-License-Identifier: MIT
//
//   Gridstake (GRID)
//   Website: https://gridstake.vip
//   X:       https://x.com/gridstake
//
pragma solidity 0.8.26;

import {BLS} from "bls/libraries/BLS.sol";

/// @title DrandOracle
/// @notice Stateless verifier for the drand "evmnet" beacon (BLS on BN254,
///         signatures on G1, unchained). Maps a timestamp to exactly one
///         beacon round, so nobody - not the keeper, not the transaction
///         sender - can choose which entropy an epoch settles with.
///         A BLS signature is unique for a given key and message, so there is
///         exactly one valid randomness value per round.
contract DrandOracle {
    /// @dev drand evmnet chain parameters
    ///      (chain hash 04f1e9062b8a81f848fded9c12306733282b2727ecced50032187751166ec8c3).
    uint256 public constant GENESIS_TIME = 1727521075;
    uint256 public constant PERIOD = 3;
    bytes public constant DST = "BLS_SIG_BN254G1_XMD:KECCAK-256_SVDW_RO_NUL_";

    /// @notice Seconds added after the close time before a beacon is eligible.
    ///         Must exceed the time a block proposer could still include
    ///         deposits for the closing epoch.
    uint256 public immutable safetyDelay;

    error InvalidSignatureLength();
    error InvalidSignature();
    error TooEarly();

    constructor(uint256 safetyDelay_) {
        safetyDelay = safetyDelay_;
    }

    function publicKey() public pure returns (BLS.PointG2 memory) {
        return BLS.PointG2(
            [
                0x0557ec32c2ad488e4d4f6008f89a346f18492092ccc0d594610de2732c8b808f,
                0x07e1d1d335df83fa98462005690372c643340060d205306a9aa8106b6bd0b382
            ],
            [
                0x297d3a4f9749b33eb2d904c9d9ebf17224150ddd7abd7567a9bec6c74480ee0b,
                0x0095685ae3a85ba243747b1b2f426049010f6b73a0cf1d389351d5aaaa1047f6
            ]
        );
    }

    /// @notice Time at which `round` is published.
    function roundTime(uint64 round) public pure returns (uint256) {
        return GENESIS_TIME + (uint256(round) - 1) * PERIOD;
    }

    /// @notice The single beacon round used for an epoch closing at `closeTime`:
    ///         the first round published at or after closeTime + safetyDelay.
    function roundFor(uint256 closeTime) public view returns (uint64) {
        uint256 t = closeTime + safetyDelay;
        if (t <= GENESIS_TIME) return 1;
        return uint64((t - GENESIS_TIME + PERIOD - 1) / PERIOD + 1);
    }

    /// @notice Verifies a raw 64-byte G1 signature for `round`. Reverts if invalid.
    function verifyRound(uint64 round, bytes calldata signature) public view returns (bytes32 randomness) {
        if (signature.length != 64) revert InvalidSignatureLength();
        BLS.PointG1 memory sig = BLS.g1Unmarshal(signature);
        if (!BLS.isValidPointG1(sig)) revert InvalidSignature();
        BLS.PointG1 memory message =
            BLS.hashToPoint(DST, abi.encodePacked(keccak256(abi.encodePacked(round))));
        (bool pairingSuccess, bool callSuccess) = BLS.verifySingle(sig, publicKey(), message);
        if (!(pairingSuccess && callSuccess)) revert InvalidSignature();
        return keccak256(signature);
    }

    /// @notice Verifies the beacon for an epoch that closed at `closeTime`.
    function randomnessFor(uint256 closeTime, bytes calldata signature)
        external
        view
        returns (bytes32 randomness, uint64 round)
    {
        round = roundFor(closeTime);
        if (block.timestamp < roundTime(round)) revert TooEarly();
        randomness = verifyRound(round, signature);
    }
}
