// SPDX-License-Identifier: GPL-2.0-or-later
pragma solidity ^0.8.0;
pragma experimental ABIEncoderV2;

import "../interfaces/IERC1271.sol";
import '../interfaces/IZkLink.sol';
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "@openzeppelin/contracts/utils/math/SafeMath.sol";
import "./SafeCast.sol";

/**
 *
 * ZklinkFastPool
 * ============
 *
 * Basic multi-signer wallet designed for use in a co-signing environment where 2 signatures are require to move funds.
 * Typically used in a 2-of-3 signing configuration. Uses ecrecover to allow for 2 signatures in a single transaction.
 *
 * The signatures are created on the operation hash and passed to withdrawETH/withdrawERC20
 * The signer is determined by ECDSA.recover().
 *
 * The signature is created with ethereumjs-util.ecsign(operationHash).
 * Like the eth_sign RPC call, it packs the values as a 65-byte array of [r, s, v].
 * Unlike eth_sign, the message is not prefixed.
 *
 */
contract ZklinkFastPool is ReentrancyGuard,IERC1271 {
  using SafeERC20 for IERC20;
  using SafeMath for uint256;

  /// @dev When set fee = 100, it means 1%
  uint16 internal constant MAX_ACCEPT_FEE_RATE = 10000;
  uint8 internal constant TOKEN_DECIMALS_OF_LAYER2 = 18;

  bytes4 public constant ACCEPT_ETH =
    bytes4(
      keccak256(bytes('acceptETH(address,uint128,uint16,uint32,uint8,uint32)'))
    );

  bytes4 public constant ACCEPT_ERC20 =
    bytes4(
      keccak256(
        bytes('acceptERC20(address,address,uint128,uint16,uint32,uint8,uint32)')
      )
    );

  // Events
  event WithdrawETH(uint256 orderId, address to, uint256 amount);
  event WithdrawERC20(uint256 orderId, address token, address to, uint256 amount);
  event FastTransferErc20(uint256 orderId, address token, address to, uint256 amount);
  event FastTransferETH(uint256 orderId, address token, address to, uint256 amount);
  event Claim(address token, address to, uint256 amount);

  // Public fields
  address[] public signers;                               // The addresses that can co-sign transactions on the wallet
  mapping(uint256 => order) orders;                       // history orders
  address public ZKLINK_ADDRESS;                          // The address of zklink contract

  IERC20 private constant ETH_ADDRESS = IERC20(0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE);
  IERC20 private constant ZERO_ADDRESS = IERC20(address(0));

  struct order{
    address to;     // The address the transaction was sent to
    uint256 amount; // Amount of Wei sent to the address
    address token;  // The address of the ERC20 token contract, 0 means ETH
    bool executed;  // If the order was executed
  }

  struct fastParams{
    address receiver;           // User receive token from acceptor (the owner of withdraw operation)
    address token;              // Token address
    uint128 amount;             // The amount of withdraw operation
    uint16 withdrawFeeRate;     // Fast withdraw fee rate taken by acceptor
    uint32 accountIdOfNonce;    // Account that supply nonce
    uint8 subAccountIdOfNonce;  // SubAccount that supply nonce
    uint32 nonce;               // SubAccount nonce, used to produce unique accept info
  }

  /**
   * Set up a simple 2-3 multi-sig wallet by specifying the signers allowed to be used on this wallet.
   * 2 signers will be require to send a transaction from this wallet.
   * Note: The sender is NOT automatically added to the list of signers.
   * Signers CANNOT be changed once they are set
   *
   * @param allowedSigners      An array of signers on the wallet
   * @param zklink             The address of zklink contract
   */
  constructor(address[] memory allowedSigners,address zklink) {
    require(allowedSigners.length == 3, "invalid allSigners length");
    require(allowedSigners[0] != allowedSigners[1], "must be different signers");
    require(allowedSigners[0] != allowedSigners[2], "must be different signers");
    require(allowedSigners[1] != allowedSigners[2], "must be different signers");

    signers = allowedSigners;
    ZKLINK_ADDRESS = zklink;
  }

  /**
   * Gets called when a transaction is received without calling a method
   */
  receive() external payable { }

  fallback() external payable {}

  /**
   * Withdraw ETHER from this wallet using 2 signers.
   *
   * @param  to         the destination address to send an outgoing transaction
   * @param  amount     the amount in Wei to be sent
   * @param  expireTime the number of seconds since 1970 for which this transaction is valid
   * @param  orderId    the unique order id 
   * @param  allSigners all signers who sign the tx
   * @param  signatures the signatures of tx
   */
  function withdrawETH(
    address payable to,
    uint256 amount,
    uint256 expireTime,
    uint256 orderId,
    address[] memory allSigners,
    bytes[] memory signatures
  ) public nonReentrant {
    require(allSigners.length >= 2, "invalid allSigners length");
    require(allSigners.length == signatures.length, "invalid signatures length");
    require(allSigners[0] != allSigners[1],"can not be same signer"); // must be different signer
    require(expireTime >= block.timestamp,"expired transaction");

    bytes32 operationHash = keccak256(abi.encodePacked("ETHER", to, amount, expireTime, orderId, address(this),block.chainid));
    operationHash = ECDSA.toEthSignedMessageHash(operationHash);
    
    for (uint8 index = 0; index < allSigners.length; index++) {
      address signer = ECDSA.recover(operationHash, signatures[index]);
      require(signer == allSigners[index], "invalid signer");
      require(isAllowedSigner(signer), "not allowed signer");
    }

    // Try to insert the order ID. Will revert if the order id was invalid
    tryInsertOrderId(orderId, to, amount, address(0));

    // send ETHER
    require(address(this).balance >= amount, "Address: insufficient balance");
    (bool success, ) = to.call{value: amount}("");
    require(success, "Address: unable to send value, recipient may have reverted");

    emit WithdrawETH(orderId, to, amount);
  }
  
  /**
   * Withdraw ERC20 from this wallet using 2 signers.
   *
   * @param  to         the destination address to send an outgoing transaction
   * @param  amount     the amount in Wei to be sent
   * @param  token      the address of the erc20 token contract
   * @param  expireTime the number of seconds since 1970 for which this transaction is valid
   * @param  orderId    the unique order id 
   * @param  allSigners all signer who sign the tx
   * @param  signatures the signatures of tx
   */
  function withdrawErc20(
    address to,
    uint256 amount,
    address token,
    uint256 expireTime,
    uint256 orderId,
    address[] memory allSigners,
    bytes[] memory signatures
  ) public nonReentrant {
    require(allSigners.length >=2, "invalid allSigners length");
    require(allSigners.length == signatures.length, "invalid signatures length");
    require(allSigners[0] != allSigners[1],"can not be same signer"); // must be different signer
    require(expireTime >= block.timestamp,"expired transaction");

    bytes32 operationHash = keccak256(abi.encodePacked("ERC20", to, amount, token, expireTime, orderId, address(this),block.chainid));
    operationHash = ECDSA.toEthSignedMessageHash(operationHash);

    for (uint8 index = 0; index < allSigners.length; index++) {
      address signer = ECDSA.recover(operationHash, signatures[index]);
      require(signer == allSigners[index], "invalid signer");
      require(isAllowedSigner(signer),"not allowed signer");
    }

    // Try to insert the order ID. Will revert if the order id was invalid
    tryInsertOrderId(orderId, to, amount, token);

    // Success, send ERC20 token
    IERC20(token).safeTransfer(to, amount);
    emit WithdrawERC20(orderId, token, to, amount);
  }

  /**
   * fastTransferErc20 as broker acceptor in zklink
   * 
   * @param  to         the destination address to send an outgoing transaction
   * @param  orderId    the unique order id 
   * @param  expireTime the number of seconds since 1970 for which this transaction is valid
   * @param  params     the fast params
   * @param  transferData  the encode data of acceptERC20 method
   * @param  allSigners all signer who sign the tx
   * @param  signatures the signatures of tx
   * @param  autlClaim  Whether to enable automatic claim
   */
  function fastTransferErc20(
    address to,
    uint256 orderId,
    uint256 expireTime,
    fastParams memory params,
    bytes memory transferData,
    address[] memory allSigners,
    bytes[] memory signatures,
    bool autlClaim
  ) public nonReentrant {
    require(to == ZKLINK_ADDRESS,"invalid zklink address");
    require(allSigners.length >=2, "invalid allSigners length");
    require(allSigners.length == signatures.length, "invalid signatures length");
    require(allSigners[0] != allSigners[1],"can not be same signer"); // must be different signer
    require(expireTime >= block.timestamp,"expired transaction");
    require(params.withdrawFeeRate < MAX_ACCEPT_FEE_RATE, "invalid fee rate");

    bytes32 operationHash = keccak256(abi.encodePacked("FAST-ERC20",to,orderId,expireTime,transferData,address(this),block.chainid));
    operationHash = ECDSA.toEthSignedMessageHash(operationHash);

    for (uint8 index = 0; index < allSigners.length; index++) {
      address signer = ECDSA.recover(operationHash, signatures[index]);
      require(signer == allSigners[index], "invalid signer");
      require(isAllowedSigner(signer),"not allowed signer");
    }

    // Try to insert the order ID. Will revert if the order id was invalid
    tryInsertOrderId(orderId, to, params.amount, params.token);

    // safeApprove requires unsetting the allowance first.
    IERC20(params.token).safeApprove(ZKLINK_ADDRESS, 0);
    IERC20(params.token).safeApprove(ZKLINK_ADDRESS, params.amount);

    // send ERC20
    require(IERC20(params.token).balanceOf(address(this)) >= params.amount, "Address: insufficient balance");
    (bool success, ) = to.call{value: 0}(transferData);
    require(success, "Address: unable to send value, recipient may have reverted");
    
    // event
    emit FastTransferErc20(orderId, params.token, to, params.amount);

    // auto claim
    if (autlClaim){
      uint16 tokenId = IZkLink(to).tokenIds(params.token);
      uint128 pendingBalance = IZkLink(to).getPendingBalance(bytes32(uint256(uint160(address(this)))),tokenId);
      if (pendingBalance > 0 ){
        IZkLink.RegisteredToken memory rt = IZkLink(to).tokens(tokenId);
        uint128 actualPendingBalance = pendingBalance / SafeCast.toUint128((10 ** (TOKEN_DECIMALS_OF_LAYER2 - rt.decimals)));
        IZkLink(to).withdrawPendingBalance(payable(address(this)), tokenId, actualPendingBalance);
        emit Claim(params.token,address(this),actualPendingBalance);
      }
    }
  }

  /**
   * fastTransferETH as broker acceptor in zklink
   * 
   * @param  to         the destination address to send an outgoing transaction
   * @param  orderId    the unique order id 
   * @param  expireTime the number of seconds since 1970 for which this transaction is valid
   * @param  params     the fast params
   * @param  transferData  the encode data of acceptETH method
   * @param  allSigners all signer who sign the tx
   * @param  signatures the signatures of tx
   * @param  autlClaim  Whether to enable automatic claim
   */
  function fastTransferETH(
    address to,
    uint256 orderId,
    uint256 expireTime,
    fastParams memory params,
    bytes memory transferData,
    address[] memory allSigners,
    bytes[] memory signatures,
    bool autlClaim
  ) public nonReentrant {
    require(to == ZKLINK_ADDRESS,"invalid zklink address");
    require(params.token == address(ETH_ADDRESS),"invalid params token");
    require(allSigners.length >=2, "invalid allSigners length");
    require(allSigners.length == signatures.length, "invalid signatures length");
    require(allSigners[0] != allSigners[1],"can not be same signer"); // must be different signer
    require(expireTime >= block.timestamp,"expired transaction");
    require(params.withdrawFeeRate < MAX_ACCEPT_FEE_RATE, "invalid fee rate");

    bytes32 operationHash = keccak256(abi.encodePacked("FAST-ETH",to, orderId, expireTime,transferData, address(this), block.chainid));
    operationHash = ECDSA.toEthSignedMessageHash(operationHash);

    for (uint8 index = 0; index < allSigners.length; index++) {
      address signer = ECDSA.recover(operationHash, signatures[index]);
      require(signer == allSigners[index], "invalid signer");
      require(isAllowedSigner(signer),"not allowed signer");
    }

    // Try to insert the order ID. Will revert if the order id was invalid
    tryInsertOrderId(orderId, to, params.amount, params.token);

    // send ETHER
    require(address(this).balance >= params.amount, "Address: insufficient balance");
    (bool success, ) = to.call{value: params.amount}(transferData);
    require(success, "Address: unable to send value, recipient may have reverted");
    
    // event
    emit FastTransferETH(orderId, params.token, to, params.amount);

    // auto claim
    if (autlClaim){
      uint16 tokenId = IZkLink(to).tokenIds(params.token);
      uint128 pendingBalance = IZkLink(to).getPendingBalance(bytes32(uint256(uint160(address(this)))),tokenId);
      if (pendingBalance > 0){
        IZkLink(to).withdrawPendingBalance(payable(address(this)), tokenId, pendingBalance);
        emit Claim(params.token,address(this),pendingBalance);
      }
    }
  }

  /**
   * claimFromZklink claim tokens from zklink
   *
   * @param  tokenId      the address of the erc20 token contract
   * @param  amount     the amount in Wei to be sent
   */

  function claimFromZklink(
    address owner,
    uint16 tokenId,
    uint128 amount
  ) public nonReentrant {
    uint128 pendingBalance = IZkLink(ZKLINK_ADDRESS).getPendingBalance(bytes32(uint256(uint160(owner))),tokenId);

    IZkLink.RegisteredToken memory rt = IZkLink(ZKLINK_ADDRESS).tokens(tokenId);
    uint128 actualPendingBalance = pendingBalance / SafeCast.toUint128((10 ** (TOKEN_DECIMALS_OF_LAYER2 - rt.decimals)));
    require(amount > 0 && amount <= actualPendingBalance, "invalid amount");

    IZkLink(ZKLINK_ADDRESS).withdrawPendingBalance(payable(owner), tokenId, amount);
    emit Claim(IZkLink(ZKLINK_ADDRESS).tokens(tokenId).tokenAddress,owner,amount);
  }

  /**
   * Determine if an address is a signer on this wallet
   *
   * @param signer address to check
   */
  function isAllowedSigner(address signer) public view returns (bool) {
    // Iterate through all signers on the wallet and
    for (uint i = 0; i < signers.length; i++) {
      if (signers[i] == signer) {
        return true;
      }
    }
    return false;
  }

  /**
   * @notice Verifies that the signer is the owner of the signing contract.
   */
  function isValidSignature(
    bytes32 _hash,
    bytes calldata _signature
  ) external override view returns (bytes4) {
    address signer = ECDSA.recover(_hash, _signature);
    // Validate signatures
    if (signer == signers[0]) {
      return 0x1626ba7e;
    } else {
      return 0xffffffff;
    }
  }

  
  /**
   * Verify that the order id has not been used before and inserts it. Throws if the order ID was not accepted.
   *
   * @param orderId   the unique order id 
   * @param to        the destination address to send an outgoing transaction
   * @param amount     the amount in Wei to be sent
   * @param token     the address of the ERC20 contract
   */
  function tryInsertOrderId(
      uint256 orderId, 
      address to,
      uint256 amount, 
      address token
    ) internal {
    if (orders[orderId].executed) {
        // This order ID has been excuted before. Disallow!
        revert("repeated order");
    }

    orders[orderId].executed = true;
    orders[orderId].to = to;
    orders[orderId].amount = amount;
    orders[orderId].token = token;
  }

  /**
   * calcSigHash is a helper function that to help you generate the sighash needed for withdrawal.
   *
   * @param to          the destination address
   * @param amount       the amount in Wei to be sent
   * @param token       the address of the ERC20 contract
   * @param expireTime  the number of seconds since 1970 for which this transaction is valid
   * @param orderId     the unique order id 
   * @param isFast      If fast withdraw calc sighash
   * @param transferData  the encode data of acceptETH/acceptERC20 method
   */

  function calcSigHash(
    address to,
    uint256 amount,
    address token,
    uint256 expireTime,
    uint256 orderId,
    bool isFast,
    bytes memory transferData
) public view returns (bytes32) {
    bytes32 operationHash;

    if (isFast) {
      if (token == address(ETH_ADDRESS)){
        operationHash = keccak256(abi.encodePacked("FAST-ETH",to, orderId, expireTime,transferData, address(this), block.chainid));
      }else{
        operationHash = keccak256(abi.encodePacked("FAST-ERC20",to,orderId,expireTime,transferData,address(this),block.chainid));
      }
    } else if (token == address(0)) {
      operationHash = keccak256(abi.encodePacked("ETHER", to, amount, expireTime, orderId, address(this),block.chainid));
    } else {
      operationHash = keccak256(abi.encodePacked("ERC20", to, amount, token, expireTime, orderId, address(this),block.chainid));
    }
    return operationHash;
  }

  function calcFastData(
    address token,
    fastParams memory params
   ) public pure returns (bytes memory) {
    if (token == address(ETH_ADDRESS)){
      return abi.encodePacked(ACCEPT_ETH,params.receiver,params.amount,params.withdrawFeeRate,params.accountIdOfNonce,params.subAccountIdOfNonce,params.nonce);
    }

    return abi.encodePacked(ACCEPT_ERC20,params.receiver,params.token,params.amount,params.withdrawFeeRate,params.accountIdOfNonce,params.subAccountIdOfNonce,params.nonce);
  }

   /**
   * Query padding contract address and pendingBalance
   *
   * @param tokenId  the token id in zklink
   */
  function getPendingBalance(uint16 tokenId) public view returns (bytes32,uint128) {
    bytes32 paddingAddress = bytes32(uint256(uint160(address(this))));
    uint128 pendingBalance = IZkLink(ZKLINK_ADDRESS).getPendingBalance(paddingAddress,tokenId);
    return (paddingAddress,pendingBalance);
  }
}