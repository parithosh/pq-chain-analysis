// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;
import '@openzeppelin/contracts/token/ERC20/ERC20.sol';
import '@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol';
import '@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol';
import '@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol';
import './LPToken.sol';
import './wormhole/IWormhole.sol';
import './libraries/BytesLib.sol';

contract GalntPool is OwnableUpgradeable, LPToken {
  using SafeERC20 for IERC20;
  using BytesLib for bytes;

  uint256 public totalLiquidity; // the total amount of tokens added on this side of the chain (fees + deposits - withdrawals)

  IWormhole public wormhole;
  IERC20 public token; // The ERC20 token to be used for liquidity

  mapping(uint16 => bytes32) emitterImplementations; // Mapping of emitter contracts on other chains
  mapping(bytes32 => bool) consumedMessages; // for cross chain when message is consumed it will be true

  uint8 public finality;
  uint16 public feePercentage;
  uint16 public chainId; // wormhole chain id of source chain
  uint16 public feePercentageAdmin;

  uint256 public totalLock;
  uint256 public totalUnlock;
  uint256 public feeGenerated;
  uint256 public totalAdminFee;

  struct TransferPayload {
    // PayloadID uint8 = 1
    uint8 payloadID;
    // Amount being transferred (big-endian uint256)
    uint256 amount;
    // Pool contract address
    bytes32 poolContract;
    // Chain ID of the token
    uint16 tokenChain;
    // Address of the recipient. Left-zero-padded if shorter than 32 bytes
    bytes32 to;
    // Chain ID of the recipient
    uint16 toChain;
  }

  event LiquidityAdded(address indexed provider, uint256 indexed tokenAmount, uint256 lpTokenAmount);
  event LiquidityRemoved(address indexed provider, uint256 indexed lpTokenAmount, uint256 tokenAmount);
  event LockedAmount(
    uint64 sequence,
    address indexed user,
    uint256 indexed amount,
    uint16 srcChainId,
    uint16 destChainId
  );
  event UnlockedAmount(address indexed recepient, uint256 indexed amount, uint16 srcChainId, uint16 destChainId);

  event WithdrawLockedAmount(address indexed user, uint256 indexed amount);

  event LiquidityRemovedRemote(address indexed provider, uint256 indexed lpTokenAmount, uint256 tokenAmount);
  event RedeemLPTokenRemote(
    address indexed provider,
    uint256 indexed lpTokenAmount,
    uint16 srcChainId,
    uint16 destChainId
  );

  function initialize(
    address _token,
    address _wormhole,
    uint8 _finality,
    uint16 _feePercentage,
    uint16 _feePercentageAdmin
  ) external initializer {
    __Ownable_init(msg.sender);
    require(_feePercentage > 0 && _feePercentage <= 10000, 'Fee percentage should be equal or less than 100%');
    require(_feePercentageAdmin > 0 && _feePercentage <= 10000, 'Fee percentage should be equal or less than 100%');
    token = IERC20(_token);
    wormhole = IWormhole(_wormhole);
    finality = _finality;
    string memory lpName = string(abi.encodePacked('LP ', IERC20Metadata(_token).name()));
    string memory lpSymbol = string(abi.encodePacked('LP-', IERC20Metadata(_token).symbol()));
    name = lpName;
    symbol = lpSymbol;
    decimals = IERC20Metadata(_token).decimals();
    feePercentage = _feePercentage;
    feePercentageAdmin = _feePercentageAdmin;
  }

  function setFeePercentage(uint16 _feePercentage) external onlyOwner {
    require(_feePercentage > 0 && _feePercentage <= 10000, 'Fee percentage should be equal or less than 100%');
    feePercentage = _feePercentage;
  }

  function setFeePercentageAdmin(uint16 _feePercentageAdmin) external onlyOwner {
    require(
      _feePercentageAdmin > 0 && _feePercentageAdmin <= 10000,
      'Fee percentage should be equal or less than 100%'
    );
    feePercentageAdmin = _feePercentageAdmin;
  }

  /// @dev adding token amount to this liquidity pool
  /// @param _tokenAmount amount of token to be added

  function addLiquidity(uint256 _tokenAmount) external {
    uint256 amountLPTokens = _tokenAmount;

    if (totalSupply != 0) {
      amountLPTokens = (_tokenAmount * totalSupply) / totalLiquidity;
    }

    totalLiquidity += _tokenAmount;

    token.transferFrom(msg.sender, address(this), _tokenAmount);

    // Mint LP tokens
    _mint(msg.sender, amountLPTokens);

    // Emit an event to log the liquidity addition
    emit LiquidityAdded(msg.sender, _tokenAmount, amountLPTokens);
  }

  function removeLiquidity(uint256 _lpAmount) external {
    require(totalSupply > 0, 'Pool: cant burn when totalSupply == 0');
    require(_lpAmount > 0, 'Entered LP token Amount must be greater than 0');
    require(balanceOf[msg.sender] >= _lpAmount, 'Insufficient LP token');

    uint256 tokenAmount = (_lpAmount * totalLiquidity) / totalSupply;
    //subtract totalLiquidity accordingly
    require(tokenAmount <= totalLiquidity, 'Insufficient liquidity');
    totalLiquidity = totalLiquidity - tokenAmount;

    // Burn LP tokens
    _burn(msg.sender, _lpAmount);
    // Transfer ERC20 tokens to the sender
    token.transfer(msg.sender, tokenAmount);

    // Emit an event to log the liquidity removal
    emit LiquidityRemoved(msg.sender, _lpAmount, tokenAmount);
  }

  function lockToken(
    address _token,
    uint256 _amount,
    bytes32 _poolContract,
    uint16 _recipientChain,
    bytes32 _recipient,
    uint32 _nonce
  ) external payable returns (uint64 sequence) {
    require(_token == address(token), 'Invalid token address');
    uint256 liquidityFee = (_amount * feePercentage) / 10000;
    uint256 adminFee = (_amount * feePercentageAdmin) / 10000;

    token.safeTransferFrom(msg.sender, address(this), _amount);

    TransferPayload memory transferPayload = TransferPayload({
      payloadID: 1,
      amount: _amount,
      poolContract: _poolContract,
      tokenChain: chainId,
      to: _recipient,
      toChain: _recipientChain
    });

    bytes memory encodedMessage = encodeTransfer(transferPayload);

    totalLiquidity += liquidityFee;
    totalLock += _amount - (liquidityFee * 2) - adminFee;
    feeGenerated += liquidityFee;
    totalAdminFee += adminFee;

    sequence = wormhole.publishMessage{ value: msg.value }(_nonce, encodedMessage, finality);

    emit LockedAmount(sequence, msg.sender, _amount, chainId, _recipientChain);
    return sequence;
  }

  function setEmitterAddress(uint16 _chainId, bytes32 _emitter) external onlyOwner {
    require(_emitter != bytes32(0), 'Invalid emitter address');
    emitterImplementations[_chainId] = _emitter;
  }

  function removeEmitterAddress(uint16 _chainId) external onlyOwner {
    delete emitterImplementations[_chainId];
  }

  function setChainId(uint16 _chainId) external onlyOwner {
    chainId = _chainId;
  }

  function unlockToken(bytes memory encodedVM) external {
    (IWormhole.VM memory vm, bool valid, string memory reason) = wormhole.parseAndVerifyVM(encodedVM);

    require(valid, reason);
    require(!consumedMessages[vm.hash], 'transfer already completed');
    require(vm.emitterAddress == emitterImplementations[vm.emitterChainId], 'Invalid emitter address');
    consumedMessages[vm.hash] = true;

    TransferPayload memory t = decodePayload(vm.payload);

    require(t.toChain == chainId, 'invalid target chain');
    require(_truncateAddress(t.poolContract) == address(this), 'invalid pool contract address');

    // query decimals
    (, bytes memory queriedDecimals) = address(token).staticcall(abi.encodeWithSignature('decimals()'));
    uint8 _decimals = abi.decode(queriedDecimals, (uint8));

    // adjust decimals
    uint256 unlockAmount = deNormalizeAmount(t.amount, _decimals); // unlock amount
    address transferRecipient = _truncateAddress(t.to);

    require(unlockAmount <= totalLiquidity, 'Insufficient liquidity');

    // deducting fee two times from unlock amount and transfer to recipient, as we receive full amount from source chain
    uint256 liquidityFee = (unlockAmount * (feePercentage * 2)) / 10000;
    uint256 adminFee = (unlockAmount * (feePercentageAdmin)) / 10000;

    unlockAmount = unlockAmount - (liquidityFee + adminFee);

    totalUnlock += unlockAmount;
    totalLiquidity += (t.amount * feePercentage) / 10000;
    feeGenerated += (t.amount * feePercentage) / 10000;

    token.safeTransfer(transferRecipient, unlockAmount);

    emit UnlockedAmount(transferRecipient, unlockAmount, chainId, t.toChain);
  }

  // remove liquidity by liquidity provider, burn lp token and publish msg to wormhole
  function removeLiquidityRemote(
    address _token,
    uint256 _lpTokenAmount,
    bytes32 _poolContract,
    uint16 _recipientChain,
    bytes32 _recipient,
    uint32 _nonce
  ) external payable {
    require(_token == address(token), 'Invalid token address');
    require(totalSupply > 0, 'Pool: cant burn when totalSupply == 0');
    require(_lpTokenAmount > 0, 'Entered LP token Amount must be greater than 0');
    require(balanceOf[msg.sender] >= _lpTokenAmount, 'Insufficient LP token');

    uint256 tokenAmount = (_lpTokenAmount * totalLiquidity) / totalSupply;
    //subtract totalLiquidity accordingly
    totalLiquidity = totalLiquidity - tokenAmount;

    // Burn LP tokens
    _burn(msg.sender, _lpTokenAmount);

    // Emit an event to log the liquidity removal
    emit LiquidityRemovedRemote(msg.sender, _lpTokenAmount, tokenAmount);

    // query decimals
    (, bytes memory queriedDecimals) = address(token).staticcall(abi.encodeWithSignature('decimals()'));
    uint8 _decimals = abi.decode(queriedDecimals, (uint8));

    // adjust decimals
    uint256 unlockAmount = normalizeAmount(tokenAmount, _decimals); // unlock amount

    TransferPayload memory transferPayload = TransferPayload({
      payloadID: 1,
      amount: unlockAmount,
      poolContract: _poolContract,
      tokenChain: chainId,
      to: _recipient,
      toChain: _recipientChain
    });

    bytes memory encodedMessage = encodeTransfer(transferPayload);

    wormhole.publishMessage{ value: msg.value }(_nonce, encodedMessage, finality);
  }

  function redeemLiquidityRemote(bytes memory encodedVM) external {
    (IWormhole.VM memory vm, bool valid, string memory reason) = wormhole.parseAndVerifyVM(encodedVM);

    require(valid, reason);
    require(!consumedMessages[vm.hash], 'transfer already completed');
    require(vm.emitterAddress == emitterImplementations[vm.emitterChainId], 'Invalid emitter address');
    consumedMessages[vm.hash] = true;

    TransferPayload memory t = decodePayload(vm.payload);

    require(t.toChain == chainId, 'invalid target chain');
    require(_truncateAddress(t.poolContract) == address(this), 'invalid pool contract address');

    // query decimals
    (, bytes memory queriedDecimals) = address(token).staticcall(abi.encodeWithSignature('decimals()'));
    uint8 _decimals = abi.decode(queriedDecimals, (uint8));

    // adjust decimals
    uint256 rmLiqudityAmount = deNormalizeAmount(t.amount, _decimals); // unlock amount

    //calculating LP token with remote amount
    uint256 amountLPTokens = rmLiqudityAmount;

    if (totalSupply != 0) {
      amountLPTokens = (rmLiqudityAmount * totalSupply) / totalLiquidity;
    }

    address transferRecipient = _truncateAddress(t.to);
    _mint(transferRecipient, amountLPTokens);

    totalLiquidity += rmLiqudityAmount;

    emit RedeemLPTokenRemote(transferRecipient, amountLPTokens, chainId, t.toChain);
  }

  function decodePayload(bytes memory encoded) public pure returns (TransferPayload memory transferPayload) {
    uint index = 0;

    transferPayload.payloadID = encoded.toUint8(index);
    index += 1;

    require(transferPayload.payloadID == 1, 'invalid Transfer');

    transferPayload.amount = encoded.toUint256(index);
    index += 32;

    transferPayload.poolContract = encoded.toBytes32(index);
    index += 32;

    transferPayload.tokenChain = encoded.toUint16(index);
    index += 2;

    transferPayload.to = encoded.toBytes32(index);
    index += 32;

    transferPayload.toChain = encoded.toUint16(index);
    index += 2;

    require(encoded.length == index, 'invalid Transfer');
  }

  function decodePayloadVM(
    bytes memory encodedVM
  ) public view returns (IWormhole.VM memory wvm, TransferPayload memory transferPayload) {
    (IWormhole.VM memory vm, bool valid, string memory reason) = wormhole.parseAndVerifyVM(encodedVM);
    require(valid, reason);
    wvm = vm;
    transferPayload = decodePayload(vm.payload);
  }

  function encodeTransfer(TransferPayload memory _transfer) public pure returns (bytes memory encoded) {
    encoded = abi.encodePacked(
      uint8(_transfer.payloadID),
      _transfer.amount,
      _transfer.poolContract,
      _transfer.tokenChain,
      _transfer.to,
      _transfer.toChain
    );
  }

  function getPoolInfo()
    external
    view
    returns (
      uint256 _tokenBalance,
      uint256 _totalLiquidity,
      uint256 _totalLock,
      uint256 _totalUnlock,
      uint256 _feeGenerated
    )
  {
    uint256 tokenBalance = token.balanceOf(address(this));
    return (tokenBalance, totalLiquidity, totalLock, totalUnlock, feeGenerated);
  }

  function normalizeAmount(uint256 _amount, uint8 _decimals) internal pure returns (uint256) {
    if (_decimals > 6) {
      _amount /= 10 ** (_decimals - 6);
    }
    return _amount;
  }

  function deNormalizeAmount(uint256 _amount, uint8 _decimals) internal pure returns (uint256) {
    if (_decimals > 6) {
      _amount *= 10 ** (_decimals - 6);
    }
    return _amount;
  }

  function _truncateAddress(bytes32 b) internal pure returns (address) {
    require(bytes12(b) == 0, 'invalid EVM address');
    return address(uint160(uint256(b)));
  }

  function getAmountFromLp(uint256 _lpAmount) external view returns (uint256) {
    uint256 tokenAmount = (_lpAmount * totalLiquidity) / totalSupply;
    return tokenAmount;
  }

  function getLpFromAmount(uint256 _tokenAmount) external view returns (uint256) {
    uint256 amountLPTokens = _tokenAmount;

    if (totalSupply != 0) {
      amountLPTokens = (_tokenAmount * totalSupply) / totalLiquidity;
    }
    return amountLPTokens;
  }
}
