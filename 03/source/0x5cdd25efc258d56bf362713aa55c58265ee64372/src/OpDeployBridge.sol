// SPDX-License-Identifier: MIT
/*
 * ==========================================================
 *
 *              #########     ##########
 *             ###     ###    ###     ###
 *             ###     ###    ###     ###
 *             ###     ###    ##########
 *             ###     ###    ###
 *             ###     ###    ###
 *              #########     ###
 *
 *          Launch on Ethereum. Own it on Bitcoin
 *
 * ==========================================================
 *
 *   OpDeploy
 *   Website: https://opdeploy.tech/
 *   X:       https://x.com/opdeploytech
 */
pragma solidity 0.8.39;

import {Ownable, Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {OpDeployCoin} from "./OpDeployCoin.sol";

interface IOpDeployLaunchpad {
    function isGraduated(address token) external view returns (bool);
}

/// @title OpDeployBridge
/// @notice Links a graduated coin to its Rune on Bitcoin. Holders burn tokens to receive Runes, and
///         can return Runes to mint the tokens back.
/// @dev Trust model: a threshold of guardians attests to Bitcoin events, and the Bitcoin vault is
///      operated offchain. Redemption is a promise by the vault operator, not an onchain guarantee.
///      Guardians cannot inflate supply: mints are capped by what was previously redeemed.
contract OpDeployBridge is Ownable2Step, EIP712, ReentrancyGuard {
    struct Etching {
        uint64 blockHeight;
        uint32 txIndex;
        bytes32 etchTxid; // display byte order
        string name; // actual name on Bitcoin
    }

    bytes32 private constant CONFIRM_TYPEHASH = keccak256(
        "ConfirmEtching(address token,uint64 blockHeight,uint32 txIndex,bytes32 etchTxid,string name)"
    );
    bytes32 private constant MINT_TYPEHASH =
        keccak256("MintFromBitcoin(address token,address to,uint256 amount,bytes32 btcTxid,uint32 vout)");
    uint256 public constant MAX_REDEEM_FEE = 0.05 ether;

    IOpDeployLaunchpad public launchpad;
    address public feeRecipient;
    uint256 public redeemFee;
    bool public paused;
    uint256 public threshold;
    uint256 public guardianCount;
    uint256 public redemptionCount;

    mapping(address => bool) public isGuardian;
    mapping(address token => Etching) internal _etchings;
    mapping(bytes32 depositKey => bool) public depositUsed;

    event LaunchpadSet(address launchpad);
    event GuardianSet(address indexed guardian, bool active);
    event ThresholdSet(uint256 threshold);
    event RedeemFeeSet(uint256 fee, address recipient);
    event PausedSet(bool paused);
    event EtchingConfirmed(address indexed token, uint64 blockHeight, uint32 txIndex, bytes32 etchTxid, string name);
    event Redeemed(uint256 indexed id, address indexed token, address indexed from, uint256 amount, bytes btcScript);
    event Returned(address indexed token, address indexed to, uint256 amount, bytes32 btcTxid, uint32 vout);

    error LaunchpadAlreadySet();
    error NotGraduated();
    error EtchingNotConfirmed();
    error EtchingAlreadyConfirmed();
    error InvalidScript();
    error InvalidSignatures();
    error InvalidConfig();
    error DepositAlreadyUsed();
    error WrongFee();
    error ZeroAmount();
    error Paused();
    error EthTransferFailed();

    constructor(address owner_, address[] memory guardians, uint256 threshold_, address feeRecipient_)
        Ownable(owner_)
        EIP712("OpDeploy Bridge", "1")
    {
        for (uint256 i; i < guardians.length; ++i) {
            if (guardians[i] == address(0) || isGuardian[guardians[i]]) revert InvalidConfig();
            isGuardian[guardians[i]] = true;
            emit GuardianSet(guardians[i], true);
        }
        if (threshold_ == 0 || threshold_ > guardians.length || feeRecipient_ == address(0)) revert InvalidConfig();
        guardianCount = guardians.length;
        threshold = threshold_;
        feeRecipient = feeRecipient_;
        emit ThresholdSet(threshold_);
    }

    /// @notice Set once, because the bridge and launchpad reference each other.
    function setLaunchpad(address launchpad_) external onlyOwner {
        if (address(launchpad) != address(0)) revert LaunchpadAlreadySet();
        if (launchpad_ == address(0)) revert InvalidConfig();
        launchpad = IOpDeployLaunchpad(launchpad_);
        emit LaunchpadSet(launchpad_);
    }

    /// @notice Records the Rune etched for a graduated coin, after which redemptions open.
    function confirmEtching(
        address token,
        uint64 blockHeight,
        uint32 txIndex,
        bytes32 etchTxid,
        string calldata name,
        bytes[] calldata signatures
    ) external {
        if (!launchpad.isGraduated(token)) revert NotGraduated();
        if (_etchings[token].etchTxid != bytes32(0)) revert EtchingAlreadyConfirmed();
        if (etchTxid == bytes32(0)) revert InvalidConfig();
        _checkSignatures(
            keccak256(
                abi.encode(CONFIRM_TYPEHASH, token, blockHeight, txIndex, etchTxid, keccak256(bytes(name)))
            ),
            signatures
        );
        _etchings[token] = Etching(blockHeight, txIndex, etchTxid, name);
        emit EtchingConfirmed(token, blockHeight, txIndex, etchTxid, name);
    }

    /// @notice Burn tokens to receive the same amount of the Rune at a Bitcoin output script.
    function redeem(address token, uint256 amount, bytes calldata btcScript)
        external
        payable
        nonReentrant
        returns (uint256 id)
    {
        if (paused) revert Paused();
        if (_etchings[token].etchTxid == bytes32(0)) revert EtchingNotConfirmed();
        if (amount == 0) revert ZeroAmount();
        if (msg.value != redeemFee) revert WrongFee();
        if (!isStandardScript(btcScript)) revert InvalidScript();

        id = ++redemptionCount;
        OpDeployCoin(token).bridgeBurn(msg.sender, amount);
        emit Redeemed(id, token, msg.sender, amount, btcScript);
        if (msg.value > 0) {
            (bool ok,) = feeRecipient.call{value: msg.value}("");
            if (!ok) revert EthTransferFailed();
        }
    }

    /// @notice Mint tokens for Runes returned to the vault. Anyone can submit guardian signatures.
    function mintFromBitcoin(
        address token,
        address to,
        uint256 amount,
        bytes32 btcTxid,
        uint32 vout,
        bytes[] calldata signatures
    ) external nonReentrant {
        if (paused) revert Paused();
        if (_etchings[token].etchTxid == bytes32(0)) revert EtchingNotConfirmed();
        if (amount == 0) revert ZeroAmount();
        bytes32 key = keccak256(abi.encode(token, btcTxid, vout));
        if (depositUsed[key]) revert DepositAlreadyUsed();
        _checkSignatures(keccak256(abi.encode(MINT_TYPEHASH, token, to, amount, btcTxid, vout)), signatures);
        depositUsed[key] = true;
        OpDeployCoin(token).bridgeMint(to, amount);
        emit Returned(token, to, amount, btcTxid, vout);
    }

    function getEtching(address token) external view returns (Etching memory) {
        return _etchings[token];
    }

    /// @notice Accepts P2WPKH, P2WSH, P2TR, P2PKH and P2SH output scripts.
    function isStandardScript(bytes calldata s) public pure returns (bool) {
        uint256 n = s.length;
        if (n == 22) return s[0] == 0x00 && s[1] == 0x14;
        if (n == 34) return (s[0] == 0x00 || s[0] == 0x51) && s[1] == 0x20;
        if (n == 25) return s[0] == 0x76 && s[1] == 0xa9 && s[2] == 0x14 && s[23] == 0x88 && s[24] == 0xac;
        if (n == 23) return s[0] == 0xa9 && s[1] == 0x14 && s[22] == 0x87;
        return false;
    }

    /// @dev Signatures must be ordered by ascending signer address, which also rules out duplicates.
    function _checkSignatures(bytes32 structHash, bytes[] calldata signatures) internal view {
        if (signatures.length < threshold) revert InvalidSignatures();
        bytes32 digest = _hashTypedDataV4(structHash);
        address last;
        for (uint256 i; i < signatures.length; ++i) {
            address signer = ECDSA.recoverCalldata(digest, signatures[i]);
            if (signer <= last || !isGuardian[signer]) revert InvalidSignatures();
            last = signer;
        }
    }

    // ------------------------------------------------------------------- admin

    function setGuardian(address guardian, bool active) external onlyOwner {
        if (guardian == address(0) || isGuardian[guardian] == active) revert InvalidConfig();
        isGuardian[guardian] = active;
        guardianCount = active ? guardianCount + 1 : guardianCount - 1;
        if (guardianCount < threshold) revert InvalidConfig();
        emit GuardianSet(guardian, active);
    }

    function setThreshold(uint256 threshold_) external onlyOwner {
        if (threshold_ == 0 || threshold_ > guardianCount) revert InvalidConfig();
        threshold = threshold_;
        emit ThresholdSet(threshold_);
    }

    function setRedeemFee(uint256 fee, address recipient) external onlyOwner {
        if (fee > MAX_REDEEM_FEE || recipient == address(0)) revert InvalidConfig();
        redeemFee = fee;
        feeRecipient = recipient;
        emit RedeemFeeSet(fee, recipient);
    }

    function setPaused(bool paused_) external onlyOwner {
        paused = paused_;
        emit PausedSet(paused_);
    }
}
