// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/access/Ownable.sol";
import "./SignatureChecker.sol";
import "./ERC20TokenBase.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

interface IWrappedJetton {
    function isWrappedJetton() external pure returns (bool);
}

interface IDecimals {
    function decimals() external view returns (uint8);
}

contract Bridge is SignatureChecker, ReentrancyGuard, Ownable {
    using SafeERC20 for IERC20;
    address[] oracleSet;
    mapping(address => bool) public isOracle;
    mapping(address => bool) public disabledTokens;
    mapping(bytes32 => bool) public finishedVotings;
    mapping(bytes32 => address) public jettonWrapperContracts;
    mapping (address => bytes32) addressToJettonMinter;
    bool public allowLock;
    address public implementation;

    uint256 public tonFee;
    uint256 public tonGas;
    uint256 public multiplierFactor;
    uint256 public totalCollectedFees;


    event Lock(
        address indexed from,
        address indexed token,
        bytes32 indexed to_addr_hash,
        uint256 value,
        uint256 new_bridge_balance,
        uint8 decimals
    );
    event Unlock(
        address indexed token,
        bytes32 ton_address_hash,
        bytes32 indexed ton_tx_hash,
        uint64 lt,
        address indexed to,
        uint256 value,
        uint256 new_bridge_balance
    );
    event MintJetton(
        address indexed token,
        bytes32 ton_address_hash,
        bytes32 indexed ton_tx_hash,
        uint64 lt,
        address indexed to,
        uint256 value,
        string name
    );
    event BurnWrappedJetton(
        address indexed from,
        address indexed token,
        bytes32 indexed to_addr_hash,
        uint256 value,
        bytes32 jetton_minter_address
    );

    event NewOracleSet(uint256 oracleSetHash, address[] newOracles);
    event FeesCollected(address recipient, uint256 amount);


    constructor(address[] memory initialSet, address _implementation)
    Ownable(msg.sender) {
        _updateOracleSet(0, initialSet);
        disabledTokens[address(0)] = true;
        disabledTokens[address(0x582d872A1B094FC48F5DE31D3B73F2D9bE47def1)] = true; // wrapped toncoin
        disabledTokens[address(0x76A797A59Ba2C17726896976B7B3747BfD1d220f)] = true; // wrapped toncoin

        implementation = _implementation;

        tonFee = 1000;
        tonGas = 1000;
        multiplierFactor = 4;
        totalCollectedFees = 0;

    }

    function setFeeParams(uint256 _tonFee, uint256 _tonGas, uint256 _multiplierFactor) external onlyOwner {
        tonFee = _tonFee;
        tonGas = _tonGas;
        multiplierFactor = _multiplierFactor;
    }

    function getFeeParams() external view returns (uint256, uint256, uint256) {
        return (tonFee, tonGas, multiplierFactor);
    }

    function getTotalCollectedFees() external view returns (uint256) {
        return totalCollectedFees;
    }

    function collectFees(address payable recipient, uint256 amount) external onlyOwner nonReentrant {
        require(amount <= totalCollectedFees, "Insufficient collected fees");
        totalCollectedFees -= amount;
        (bool success, ) = recipient.call{value: amount}("");
        require(success, "Fee transfer failed");
        emit FeesCollected(recipient, amount);
    }

    function changeAdmin(address newOwner) external onlyOwner {
        require(newOwner != address(0), "Ownable: new owner is the zero address");
        transferOwnership(newOwner);
    }

    function _generalVote(bytes32 digest, Signature[] memory signatures)
        internal
        view
    {
        require(
             signatures.length >= (2 * oracleSet.length + 2) / 3,
            "Not enough signatures"
        );
        require(!finishedVotings[digest], "Vote is already finished");
        uint256 signum = signatures.length;
        uint256 last_signer = 0;
        for (uint256 i = 0; i < signum; i++) {
            address signer = signatures[i].signer;
            require(isOracle[signer], "Unauthorized signer");
            uint256 next_signer = uint256(uint160(signer));
            require(next_signer > last_signer, "Signatures are not sorted");
            last_signer = next_signer;
            checkSignature(digest, signatures[i]);
        }
    }

    function lock(
        address token,
        uint256 amount,
        bytes32 to_address_hash
    ) external payable nonReentrant {
        // require(allowLock, "Lock is currently disabled");
        require(msg.value >= tonFee*tonGas*multiplierFactor, "Insufficient fee");
        require(!disabledTokens[token], "lock: disabled token");
        require(!checkTokenIsWrappedJetton(token), "lock wrapped jetton");

        uint256 oldBalance = IERC20(token).balanceOf(address(this));

        IERC20(token).safeTransferFrom(msg.sender, address(this), amount);

        uint256 newBalance = IERC20(token).balanceOf(address(this));

        require(newBalance > oldBalance, "newBalance must be greater than oldBalance");

        require(newBalance <= 2 ** 120 - 1, "Max jetton totalSupply 2 ** 120 - 1");

        totalCollectedFees += msg.value;

        emit Lock(
            msg.sender,
            token,
            to_address_hash,
            newBalance - oldBalance,
            newBalance,
            getDecimals(token)
        );
    }

    function unlock(SwapData calldata data, Signature[] calldata signatures)
        external nonReentrant
    {
        bytes32 _id = getSwapDataId(data);
        _generalVote(_id, signatures);
        finishedVotings[_id] = true;
        IERC20(data.token).safeTransfer(data.receiver, data.amount);
        uint256 newBalance = IERC20(data.token).balanceOf(address(this));
        emit Unlock(data.token, data.tx.address_hash, data.tx.tx_hash, data.tx.lt, data.receiver, data.amount, newBalance);
    }

    function mintERC20Jetton(SwapDataForMint calldata data, Signature[] calldata signatures)
        external nonReentrant
    {
        bytes32 _id = getMintSwapDataId(data);
        _generalVote(_id, signatures);

        finishedVotings[_id] = true;
        // mint token 1 ==> deploy ERC20 and mint token to reciever address (store deployed ERC20 contract address with minter Address as key)
        // mint token 2 ==> If deployed already mint token (retrive ERC20 token address from minter Address)
        // check if  is already minted or not
        if (jettonWrapperContracts[data.tx.jetton_address] == address(0)) {
            // deploy initialise mint token
            // mint token with the data
            bytes memory initData = abi.encodeWithSelector(
                ERC20TokenBase.initialize.selector, data.tx.name, data.tx.symbol, data.tx.decimals, address(this), address(this), address(this)
            );
            ERC1967Proxy proxy = new ERC1967Proxy(implementation, initData);
            address newTokenAddress = address(proxy);

            jettonWrapperContracts[data.tx.jetton_address] = newTokenAddress;
            addressToJettonMinter[newTokenAddress] = data.tx.jetton_address;


            ERC20TokenBase(newTokenAddress).mint(data.receiver, data.amount);
        } else {
            // mint token with the data
            ERC20TokenBase(jettonWrapperContracts[data.tx.jetton_address]).mint(data.receiver, data.amount);
        }
        // get token balance for this token
        // emit event 
        emit MintJetton(
            jettonWrapperContracts[data.tx.jetton_address],
            data.tx.ton_address_hash,
            data.tx.ton_tx_hash,
            data.tx.lt,
            data.receiver,
            data.amount,
            data.tx.name
        );
    }

    function BurnERC20Jetton(
        address token,
        uint256 amount,
        bytes32 to_address_hash
    ) external payable nonReentrant {
        require(msg.value >= tonFee*tonGas*multiplierFactor, "Insufficient fee");
        require(checkTokenIsWrappedJetton(token), "lock wrapped non-jetton");
        require(IERC20(token).balanceOf(msg.sender) >= amount, "Not enough balance");
        ERC20TokenBase(token).burn(msg.sender, amount);
        bytes32 jetton_minter_address = addressToJettonMinter[token];

        totalCollectedFees += msg.value;

        emit BurnWrappedJetton(
            msg.sender,
            token,
            to_address_hash,
            amount,
            jetton_minter_address
        );

    }

    receive() external payable {
        totalCollectedFees += msg.value;
    }

    function voteForNewOracleSet(
        uint256 oracleSetHash,
        address[] calldata newOracles,
        Signature[] calldata signatures
    ) external {
        bytes32 _id = getNewSetId(oracleSetHash, newOracles);
        _generalVote(_id, signatures);
        finishedVotings[_id] = true;
        _updateOracleSet(oracleSetHash, newOracles);
    }

    function voteForSwitchLock(
        bool newLockStatus,
        uint256 nonce,
        Signature[] calldata signatures
    ) external {
        bytes32 _id = getNewLockStatusId(newLockStatus, nonce);
        _generalVote(_id, signatures);
        finishedVotings[_id] = true;
        allowLock = newLockStatus;
    }

    function voteForDisableToken(
        bool isDisable,
        address tokenAddress,
        uint256 nonce,
        Signature[] calldata signatures
    ) external {
        bytes32 _id = getNewDisableToken(isDisable, tokenAddress, nonce);
        _generalVote(_id, signatures);
        finishedVotings[_id] = true;
        if (isDisable) {
            disabledTokens[tokenAddress] = true;
        } else {
            delete disabledTokens[tokenAddress];
        }
    }

    function _updateOracleSet(uint256 oracleSetHash, address[] memory newOracles)
        internal
    {
        require(newOracles.length > 2, "New set is too short");
        uint256 oldSetLen = oracleSet.length;
        for (uint256 i = 0; i < oldSetLen; i++) {
            isOracle[oracleSet[i]] = false;
        }
        oracleSet = newOracles;
        uint256 newSetLen = oracleSet.length;
        for (uint256 i = 0; i < newSetLen; i++) {
            require(newOracles[i] != address(0), "zero signer");
            require(!isOracle[newOracles[i]], "Duplicate oracle in Set");
            isOracle[newOracles[i]] = true;
        }
        emit NewOracleSet(oracleSetHash, newOracles);
    }

    function getFullOracleSet() external view returns (address[] memory) {
        return oracleSet;
    }

    function checkTokenIsWrappedJetton(address token) public pure returns (bool) {
        try IWrappedJetton(token).isWrappedJetton() returns (
            bool isWrappedJetton
        ) {
            return isWrappedJetton;
        } catch {
            return false;
        }
    }

    function getDecimals(address token) public view returns (uint8) {
        try IDecimals(token).decimals() returns (
            uint8 decimals
        ) {
            return decimals;
        } catch {
            return 0;
        }
    }
}
