// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {BridgeDepositLib} from "../common/BridgeDepositLib.sol";
import {RLPReader} from "../vendor/optimism/RLPReader.sol";
import {SecureMerkleTrie} from "../vendor/optimism/SecureMerkleTrie.sol";

/// @title BridgeProofVerifier
/// @notice v1.6 copy of the audited v1.5.1 `SNPProofVerifier` (spec/SPEC-v1.6.md §4.1): verifies a QBFT-sealed SNP
///         header (fixed set of 4 validators, quorum 3), the SNP vault's account (pinned code hash) and storage slots
///         under that header's state root. The only changes from v1.5.1: the domain and the status slot come from
///         `BridgeDepositLib` (the v1.6 deposit record of `SNPBridgeVault`), the account + code-hash check of
///         `_proveDeposit` is factored out as `_vaultStorageRoot` (also used for slots 1, 2 and 4), and the unused
///         `_proveStorage` is dropped. Header, seal, account and slot verification are byte-for-byte v1.5.1.
/// @dev Stateless and admin-free. The validator set is fixed at deploy time; a validator change means a redeploy.
///      All trie/RLP parsing is done by the vendored, unmodified Optimism libraries.
abstract contract BridgeProofVerifier {
    using RLPReader for RLPReader.RLPItem;

    /// @notice Decoded fields of a verified SNP header.
    struct HeaderInfo {
        bytes32 stateRoot;
        uint256 number;
        uint256 timestamp;
        bytes32 parentHash;
        bytes32 txRoot;
        bytes32 receiptsRoot;
    }

    /// @notice SNP chain id (and network id).
    uint256 public constant SNP_CHAIN_ID = 4744;
    /// @notice Signatures required: 2F+1 for N = 4 (never GoQuorum's `> F` sync rule).
    uint256 public constant QUORUM = 3;
    /// @notice Maximum number of nodes accepted in each of the account and storage proofs.
    uint256 public constant MAX_PROOF_NODES = 16;

    /// @dev Header layout (GoQuorum v24.4.1 = geth 1.10.3, no baseFee): 15 fields.
    uint256 private constant HEADER_FIELDS = 15;
    uint256 private constant H_PARENT_HASH = 0;
    uint256 private constant H_STATE_ROOT = 3;
    uint256 private constant H_TX_ROOT = 4;
    uint256 private constant H_RECEIPTS_ROOT = 5;
    uint256 private constant H_NUMBER = 8;
    uint256 private constant H_TIMESTAMP = 11;
    uint256 private constant H_EXTRA_DATA = 12;
    /// @dev QBFT extraData = [vanity, validators, vote, round, committedSeals].
    uint256 private constant EXTRA_FIELDS = 5;
    uint256 private constant EXTRA_SEALS = 4;
    /// @dev Ethereum account RLP = [nonce, balance, storageRoot, codeHash].
    uint256 private constant ACCOUNT_FIELDS = 4;
    uint256 private constant ACCOUNT_STORAGE_ROOT = 2;
    uint256 private constant ACCOUNT_CODE_HASH = 3;
    /// @dev secp256k1n / 2 (EIP-2 low-s bound).
    uint256 private constant SECP256K1N_HALF = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    address public immutable V0;
    address public immutable V1;
    address public immutable V2;
    address public immutable V3;
    /// @notice `SNPBridgeVault` address on the SNP chain (the only account whose storage is proven).
    address public immutable snpVault;
    /// @notice Expected runtime code hash of `snpVault` (account field 3). Binds the proven storage to the reviewed
    ///         vault code, not just to an address (audit finding 4).
    bytes32 public immutable SNP_VAULT_CODEHASH;
    /// @notice Destination chain id (this chain).
    uint256 public immutable DEST_CHAIN_ID;
    /// @notice Spec §2 domain: binds deposits to this (snpVault, this contract) pair.
    bytes32 public immutable DOMAIN;
    /// @notice Lowest SNP block number accepted (SNP head at deploy time).
    uint256 public immutable MIN_SNP_BLOCK;
    /// @notice Lowest SNP block timestamp accepted (SNP head at deploy time).
    uint256 public immutable MIN_SNP_TIMESTAMP;

    error InvalidValidator();
    error InvalidSnpVault();
    error WrongVaultCode(bytes32 codeHash);
    error HeaderFieldCount(uint256 count);
    error InvalidHeaderField(uint256 index);
    error ExtraDataFieldCount(uint256 count);
    error SealsNotStripped();
    error InsufficientSeals(uint256 count);
    error InvalidSealLength(uint256 index);
    error InvalidSealV(uint256 index);
    error HighS(uint256 index);
    error ZeroSigner(uint256 index);
    error UnknownSigner(address signer);
    error DuplicateSigner(address signer);
    error BlockTooOld(uint256 number);
    error TimestampTooOld(uint256 timestamp);
    error ProofTooLong();
    error InvalidAccount();
    error InvalidStorageRoot();
    error DepositNotProven();

    /// @param validators The 4 SNP validators (non-zero, distinct).
    /// @param snpVault_ `SNPBridgeVault` on SNP (predicted address, see spec §2).
    /// @param snpVaultCodeHash Runtime code hash of `snpVault_` (computed by deploying the same bytecode locally).
    /// @param minSnpBlock SNP head number at deploy time.
    /// @param minSnpTimestamp SNP head timestamp at deploy time.
    constructor(
        address[4] memory validators,
        address snpVault_,
        bytes32 snpVaultCodeHash,
        uint256 minSnpBlock,
        uint256 minSnpTimestamp
    ) {
        for (uint256 i = 0; i < 4; ++i) {
            if (validators[i] == address(0)) revert InvalidValidator();
            for (uint256 j = 0; j < i; ++j) {
                if (validators[i] == validators[j]) revert InvalidValidator();
            }
        }
        if (snpVault_ == address(0) || snpVaultCodeHash == bytes32(0)) revert InvalidSnpVault();
        V0 = validators[0];
        V1 = validators[1];
        V2 = validators[2];
        V3 = validators[3];
        snpVault = snpVault_;
        SNP_VAULT_CODEHASH = snpVaultCodeHash;
        DEST_CHAIN_ID = block.chainid;
        DOMAIN = BridgeDepositLib.domain(SNP_CHAIN_ID, snpVault_, block.chainid, address(this));
        MIN_SNP_BLOCK = minSnpBlock;
        MIN_SNP_TIMESTAMP = minSnpTimestamp;
    }

    /// @notice Verifies a QBFT header signed by at least 3 distinct validators. Spec §4.2.
    /// @param signingHeader RLP of the 15-field header with extraData = [vanity, validators, vote, round, []]
    ///        (GoQuorum `QBFTFilteredHeaderWithRound`); the validators sign `keccak256(signingHeader)`.
    /// @param seals Committed seals, 65 bytes each (r, s, v). Every seal must be valid; any bad seal reverts.
    function _verifyHeader(bytes calldata signingHeader, bytes[] calldata seals)
        internal
        view
        returns (HeaderInfo memory info)
    {
        // Signatures first: they are the only thing that makes the bytes trustworthy.
        _checkSeals(keccak256(signingHeader), seals);

        RLPReader.RLPItem[] memory fields = RLPReader.readList(signingHeader);
        if (fields.length != HEADER_FIELDS) revert HeaderFieldCount(fields.length);

        RLPReader.RLPItem[] memory extra = RLPReader.readList(fields[H_EXTRA_DATA].readBytes());
        if (extra.length != EXTRA_FIELDS) revert ExtraDataFieldCount(extra.length);
        if (RLPReader.readList(extra[EXTRA_SEALS]).length != 0) revert SealsNotStripped();

        info.parentHash = _readHash(fields, H_PARENT_HASH);
        info.stateRoot = _readHash(fields, H_STATE_ROOT);
        info.txRoot = _readHash(fields, H_TX_ROOT);
        info.receiptsRoot = _readHash(fields, H_RECEIPTS_ROOT);
        info.number = _readUint(fields, H_NUMBER);
        info.timestamp = _readUint(fields, H_TIMESTAMP);

        if (info.number < MIN_SNP_BLOCK) revert BlockTooOld(info.number);
        if (info.timestamp < MIN_SNP_TIMESTAMP) revert TimestampTooOld(info.timestamp);
    }

    /// @notice Proves `SNPBridgeVault.status[depositId] == 1` (DEPOSITED) under `stateRoot` (claim path 3).
    /// @dev `depositId` must be computed by the caller from the deposit struct, never taken from proof bytes.
    function _proveDeposit(
        bytes32 depositId,
        bytes32 stateRoot,
        bytes[] calldata accountProof,
        bytes[] calldata storageProof
    ) internal view {
        bytes32 storageRoot = _vaultStorageRoot(stateRoot, accountProof);
        bytes memory value = _proveSlot(storageRoot, BridgeDepositLib.statusSlot(depositId), storageProof);
        if (value.length != 1 || value[0] != 0x01) revert DepositNotProven();
    }

    /// @dev Storage root of `snpVault` under `stateRoot`, after checking its code hash.
    function _vaultStorageRoot(bytes32 stateRoot, bytes[] calldata accountProof)
        internal
        view
        returns (bytes32 storageRoot)
    {
        bytes32 codeHash;
        (storageRoot, codeHash) = _proveAccount(snpVault, stateRoot, accountProof);
        if (codeHash != SNP_VAULT_CODEHASH) revert WrongVaultCode(codeHash);
    }

    /// @dev Account fields (storageRoot, codeHash) of `account` under `stateRoot`; inclusion only.
    function _proveAccount(address account, bytes32 stateRoot, bytes[] calldata accountProof)
        internal
        pure
        returns (bytes32 storageRoot, bytes32 codeHash)
    {
        if (accountProof.length > MAX_PROOF_NODES) revert ProofTooLong();
        bytes memory accountRlp = SecureMerkleTrie.get(abi.encodePacked(account), accountProof, stateRoot);
        RLPReader.RLPItem[] memory acc = RLPReader.readList(accountRlp);
        if (acc.length != ACCOUNT_FIELDS) revert InvalidAccount();
        bytes memory sr = acc[ACCOUNT_STORAGE_ROOT].readBytes();
        bytes memory ch = acc[ACCOUNT_CODE_HASH].readBytes();
        if (sr.length != 32 || ch.length != 32) revert InvalidStorageRoot();
        // forge-lint: disable-next-line(unsafe-typecast) -- lengths are exactly 32 (checked above)
        (storageRoot, codeHash) = (bytes32(sr), bytes32(ch));
    }

    /// @dev RLP-decoded value of `slot` under `storageRoot`; inclusion only.
    function _proveSlot(bytes32 storageRoot, bytes32 slot, bytes[] calldata storageProof)
        internal
        pure
        returns (bytes memory value)
    {
        if (storageProof.length > MAX_PROOF_NODES) revert ProofTooLong();
        bytes memory leaf = SecureMerkleTrie.get(abi.encodePacked(slot), storageProof, storageRoot);
        value = RLPReader.readBytes(leaf);
    }

    /// @dev Checks every seal (strict) and the quorum. Reverts on the first bad seal.
    function _checkSeals(bytes32 digest, bytes[] calldata seals) private view {
        if (seals.length < QUORUM) revert InsufficientSeals(seals.length);
        uint256 seen = 0; // bit i set = validator Vi already counted
        for (uint256 i = 0; i < seals.length; ++i) {
            bytes calldata seal = seals[i];
            if (seal.length != 65) revert InvalidSealLength(i);
            bytes32 r = bytes32(seal[0:32]);
            bytes32 s = bytes32(seal[32:64]);
            uint8 v = uint8(seal[64]);
            if (v < 27) v += 27; // GoQuorum seals use 0/1
            if (v != 27 && v != 28) revert InvalidSealV(i);
            if (uint256(s) > SECP256K1N_HALF) revert HighS(i);
            address signer = ecrecover(digest, v, r, s);
            if (signer == address(0)) revert ZeroSigner(i);
            uint256 bit = _validatorBit(signer);
            if (seen & bit != 0) revert DuplicateSigner(signer);
            seen |= bit;
        }
        // Every seal is a distinct validator, so the count of valid seals is seals.length (>= QUORUM checked above).
    }

    /// @dev Bit of `signer` in the fixed set; reverts if it is not a validator.
    function _validatorBit(address signer) private view returns (uint256) {
        if (signer == V0) return 1;
        if (signer == V1) return 2;
        if (signer == V2) return 4;
        if (signer == V3) return 8;
        revert UnknownSigner(signer);
    }

    function _readHash(RLPReader.RLPItem[] memory fields, uint256 index) private pure returns (bytes32) {
        bytes memory b = fields[index].readBytes();
        if (b.length != 32) revert InvalidHeaderField(index);
        // forge-lint: disable-next-line(unsafe-typecast) -- length is exactly 32 (checked above)
        return bytes32(b);
    }

    /// @dev Big-endian unsigned integer of at most 32 bytes.
    function _readUint(RLPReader.RLPItem[] memory fields, uint256 index) private pure returns (uint256) {
        bytes memory b = fields[index].readBytes();
        if (b.length > 32) revert InvalidHeaderField(index);
        // forge-lint: disable-next-line(unsafe-typecast) -- at most 32 bytes (checked above); right-aligned by the shift
        return uint256(bytes32(b)) >> (256 - 8 * b.length);
    }
}
