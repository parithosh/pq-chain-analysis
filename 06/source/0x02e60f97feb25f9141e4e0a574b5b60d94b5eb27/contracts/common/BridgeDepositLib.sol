// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Bridge deposit record shared by SNPBridgeVault (SNP, Berlin) and SNPBridgeReleaseVault (Ethereum).
///         See spec/SPEC-v1.6.md §2.
library BridgeDepositLib {
    bytes32 internal constant DOMAIN_TAG = keccak256("SNPAD_BRIDGE_V1");

    /// @notice Depth of the binary deposit tree (leaf index = nonce < 2^32).
    uint256 internal constant TREE_DEPTH = 32;

    struct Deposit {
        uint64 nonce; // sequential from 0; leaf index in the deposit tree
        address depositor; // msg.sender on SNP (EOA); receives on Ethereum at the same address
        uint256 amount; // SNPAD, 18 decimals, > 0
        uint256 maxFee; // SNPAD an executor may take; 0 = self-claim only; < amount
        uint64 time; // block.timestamp of the SNP block that recorded the deposit
    }

    function domain(uint256 snpChainId, address snpVault, uint256 destChainId, address releaseVault)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(DOMAIN_TAG, snpChainId, snpVault, destChainId, releaseVault));
    }

    function id(bytes32 domain_, Deposit memory d) internal pure returns (bytes32) {
        return keccak256(abi.encode(domain_, d));
    }

    /// @dev Storage slot of `status[depositId]` in SNPBridgeVault (mapping at slot 0).
    function statusSlot(bytes32 depositId) internal pure returns (bytes32) {
        return keccak256(abi.encode(depositId, uint256(0)));
    }
}
