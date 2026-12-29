//SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import { OwnableUpgradeable } from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";
import { ReentrancyGuardUpgradeable } from "@openzeppelin/contracts-upgradeable/security/ReentrancyGuardUpgradeable.sol";
import { PausableUpgradeable } from "@openzeppelin/contracts-upgradeable/security/PausableUpgradeable.sol";
import { IERC20MetadataUpgradeable } from "@openzeppelin/contracts-upgradeable/token/ERC20/extensions/IERC20MetadataUpgradeable.sol";
import "./Wormhole/IWormhole.sol";
import "./library/SafeToken.sol";
import "./library/BytesLib.sol";

contract TokenBridge is OwnableUpgradeable, ReentrancyGuardUpgradeable, PausableUpgradeable{
    using SafeToken for address;
    using BytesLib for bytes;
    address public wormhole_core_bridge_address;
    IWormhole core_bridge;
    IERC20MetadataUpgradeable public token;
    uint32 nonce;
    mapping(uint16 => bytes32) public _applicationContracts;
    mapping(bytes32 => bool) public _completedMessages;

    event BridgeOut(
        uint256 amount,
        uint8 decimal,
        bytes32 srcUser,
        uint256 srcChain,
        bytes32 dstToken,
        bytes32 dstUser,
        uint256 dstChain
    );
    event BridgeIn(
        uint256 amount,
        uint256 decimal,
        bytes32 srcToken,
        bytes32 srcUser,
        uint256 srcChain,
        address dstToken,
        address dstUser,
        uint256 dstChain,
        bytes encodeToken
    );

    struct DecodeOut {
        uint256 amount; 
        uint256 decimal;
        bytes32 srcToken;
        bytes32 srcUser; 
        uint256 srcChain;
        address dstToken;
        address dstUser;
        uint256 dstChain;
    }

    function initialize(
        address _token,
        address _core_bridge_address
    ) external initializer {
        __Pausable_init();
        __Ownable_init();
        token = IERC20MetadataUpgradeable(_token);
        wormhole_core_bridge_address = _core_bridge_address;
        core_bridge = IWormhole(wormhole_core_bridge_address);
    }

    receive() external payable {}

    function sendToken( 
        uint256 amount, 
        uint8 targetDecimal,
        uint256 srcChain,
        bytes32 dstToken,
        bytes32 receiveAddr,
        uint256 dstChain
    ) external returns (uint64 sequence) {
        address account = msg.sender;
        require(token.balanceOf(account) >= amount, "exceed balance");
        uint8 del = token.decimals();
        uint256 amt;
        uint256 exactAmt;
        if (del > targetDecimal) {
            uint256 delta = del - targetDecimal;
            amt = amount / (10 ** delta);
            exactAmt = amt * (10 ** delta);
        } else {
            uint256 delta = targetDecimal - del;
            amt = amount * (10 ** delta);
            exactAmt = amount;
        }
        SafeToken.safeTransferFrom(address(token), account, address(this), exactAmt);
        bytes memory payload = encodePayload(
            amt, 
            del, 
            msg.sender, 
            srcChain,
            dstToken,
            receiveAddr,
            dstChain
        );
        sequence = core_bridge.publishMessage(nonce, payload, 1);
        nonce = nonce+1;
        emit BridgeOut(
            exactAmt, 
            del, 
            bytes32(uint256(uint160(msg.sender))), 
            srcChain, 
            dstToken, 
            receiveAddr, 
            dstChain
        );
    }

    function encodePayload(
        uint256 amount, 
        uint8 decimal,
        address user, 
        uint256 srcChain,
        bytes32 dstToken,
        bytes32 dstUser,
        uint256 dstChain
    ) public view returns (bytes memory payload) {
        bytes32 srcToken = bytes32(uint256(uint160(address(token))));
        bytes32 srcUser = bytes32(uint256(uint160(user)));
        return abi.encodePacked(
            amount,
            decimal,
            srcToken,
            srcUser,
            srcChain,
            dstToken,
            dstUser,
            dstChain
        );
    }

    function decodePayload(bytes memory payload) public pure returns (DecodeOut memory out) {
        uint256 index = 0;
        out.amount = payload.toUint256(index);
        index += 32;

        out.decimal = uint256(payload.toUint8(index));
        index += 1;

        out.srcToken = payload.toBytes32(index);
        index += 32;

        out.srcUser = payload.toBytes32(index);
        index += 32;

        out.srcChain = payload.toUint256(index);
        index += 32;

        out.dstToken = address(uint160(uint256(payload.toBytes32(index))));
        index += 32;

        out.dstUser = address(uint160(uint256(payload.toBytes32(index))));
        index += 32;

        out.dstChain = payload.toUint256(index);
        index += 32;

        require(payload.length == index, "wrong length");
    }

    function receiveEncodedToken(bytes memory encodedToken) external {
        (IWormhole.VM memory vm, bool valid, string memory reason) = core_bridge.parseAndVerifyVM(encodedToken);
        
        //1. Check Wormhole Guardian Signatures
        //  If the VM is NOT valid, will return the reason it's not valid
        //  If the VM IS valid, reason will be blank
        require(valid, reason);

        //2. Check if the Emitter Chain contract is registered
        require(_applicationContracts[vm.emitterChainId] == vm.emitterAddress, "Invalid Emitter Address!");
    
        //3. Check that the message hasn't already been processed
        require(!_completedMessages[vm.hash], "Message already processed");
        _completedMessages[vm.hash] = true;

        //Do the thing
        DecodeOut memory out = decodePayload(vm.payload);
        
        require(out.dstToken == address(token));
        uint256 del = token.decimals();
        uint256 amt = del > out.decimal ? 
            out.amount * (10 ** (del - out.decimal)) :
            out.amount / (10 ** (out.decimal - del));

        SafeToken.safeTransfer(out.dstToken, out.dstUser, amt);
        emit BridgeIn(out.amount, out.decimal, out.srcToken, out.srcUser, out.srcChain, out.dstToken, out.dstUser, out.dstChain, encodedToken);
    }

    /**
        Registers it's sibling applications on other chains as the only ones that can send this instance messages
     */
    function registerApplicationContracts(uint16 chainId, bytes32 applicationAddr) public onlyOwner {
        _applicationContracts[chainId] = applicationAddr;
    }

    function pause() external onlyOwner {
        _pause();
    }

    function unpause() external onlyOwner {
        _unpause();
    }

    function withdrawEmergency(address token_, address to, uint256 value) external onlyOwner {
        SafeToken.safeTransfer(token_, to, value);
    }

    uint256[47] private __gap;
}