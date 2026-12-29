// SPDX-License-Identifier: MIT
pragma solidity 0.8.19;

import {SafeERC20, IERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {IERC721Upgradeable} from "@openzeppelin/contracts-upgradeable/token/ERC721/IERC721Upgradeable.sol";
import {ERC721Upgradeable} from "@openzeppelin/contracts-upgradeable/token/ERC721/ERC721Upgradeable.sol";
import {ERC2981Upgradeable} from "@openzeppelin/contracts-upgradeable/token/common/ERC2981Upgradeable.sol";
import {Ownable2StepUpgradeable} from "@openzeppelin/contracts-upgradeable/access/Ownable2StepUpgradeable.sol";
import {IWormhole} from "wormhole-solidity/IWormhole.sol";
import {BytesLib} from "wormhole-solidity/BytesLib.sol";
import {DummyERC721EnumerableUpgradeable} from "./DummyERC721EnumerableUpgradeable.sol";

/**
 * @title  DeBridge
 * @notice ERC721 that mints tokens based on VAAs.
 */
abstract contract BaseWormholeBridgedNft is
	UUPSUpgradeable,
	DummyERC721EnumerableUpgradeable,
	ERC2981Upgradeable,
	Ownable2StepUpgradeable
{
	using BytesLib for bytes;
	using SafeERC20 for IERC20;

	// Wormhole chain id that valid vaas must have -- must be Solana.
	uint16 constant SOURCE_CHAIN_ID = 1;

	// -- immutable members (baked into the code by the constructor of the logic contract)

	// Core layer Wormhole contract.
	IWormhole private immutable _wormhole;
	// ERC20 DUST token contract.
	IERC20 private immutable _dustToken;
	// Only VAAs from this emitter can mint NFTs with our contract (prevents spoofing).
	bytes32 private immutable _emitterAddress;
	// Common URI for all NFTs handled by this contract.
	bytes32 private immutable _baseUri;
	uint8 private immutable _baseUriLength;

	// Amount of DUST to transfer to the minter on upon relayed mint.
	uint256 private _dustAmountOnMint;
	// Amount of gas token (ETH, MATIC, etc.) to transfer to the minter on upon relayed mint.
	uint256 private _gasTokenAmountOnMint;
	// Dictionary of VAA hash => flag that keeps track of claimed VAAs
	mapping(bytes32 => bool) private _claimedVaas;

	uint16 constant MAX_BATCH_SIZE = 10;
	uint16 constant MIN_BATCH_SIZE = 2;
	uint8 private constant FINALITY = 201; //Finalized

	error WrongEmitterChainId();
	error WrongEmitterAddress();
	error FailedVaaParseAndVerification(string reason);
	error VaaAlreadyClaimed();
	error InvalidMessageLength();
	error BaseUriEmpty();
	error BaseUriTooLong();
	error InvalidMsgValue();
	error InvalidBatchCount();
	error NotAscendingOrDuplicated();
	error BurnNotApproved();

	event Minted(uint256 indexed tokenId, address indexed receiver);

	//constructor for the logic(!) contract
	constructor(
		IWormhole wormhole,
		IERC20 dustToken,
		bytes32 emitterAddress,
		bytes memory baseUri
	) {
		if (baseUri.length == 0) {
			revert BaseUriEmpty();
		}
		if (baseUri.length > 32) {
			revert BaseUriTooLong();
		}

		_wormhole = wormhole;
		_dustToken = dustToken;
		_emitterAddress = emitterAddress;
		_baseUri = bytes32(baseUri);
		_baseUriLength = uint8(baseUri.length);

		//brick logic contract
		initialize("", "", 0, 0, address(1), 0);
		renounceOwnership();
	}

	//intentionally empty (we only want the onlyOwner modifier "side-effect")
	function _authorizeUpgrade(address) internal override onlyOwner {}

	//"constructor" of the proxy contract
	function initialize(
		string memory name,
		string memory symbol,
		uint256 dustAmountOnMint,
		uint256 gasTokenAmountOnMint,
		address royaltyReceiver,
		uint96 royaltyFeeNumerator
	) public initializer {
		_dustAmountOnMint = dustAmountOnMint;
		_gasTokenAmountOnMint = gasTokenAmountOnMint;
		__UUPSUpgradeable_init();
		__ERC721_init(name, symbol);
		__ERC2981_init();
		__Ownable_init();

		_setDefaultRoyalty(royaltyReceiver, royaltyFeeNumerator);
	}

	function updateAmountsOnMint(
		uint256 dustAmountOnMint,
		uint256 gasTokenAmountOnMint
	) external onlyOwner {
		_dustAmountOnMint = dustAmountOnMint;
		_gasTokenAmountOnMint = gasTokenAmountOnMint;
	}

	function getAmountsOnMint()
		external
		view
		returns (uint256 dustAmountOnMint, uint256 gasTokenAmountOnMint)
	{
		dustAmountOnMint = _dustAmountOnMint;
		gasTokenAmountOnMint = _gasTokenAmountOnMint;
	}

	/**
	 * Mints an NFT based on an valid VAA and kickstarts the recipient's wallet with
	 *   gas tokens (ETH or MATIC) and DUST (taken from msg.sender unless msg.sender is recipient).
	 * TokenId and recipient address are taken from the VAA.
	 * The Wormhole message must have been published by the DeBridge instance of the
	 *   NFT collection with the specified emitter on Solana (chainId = 1).
	 */
	function receiveAndMint(bytes calldata vaa) external payable {
		(IWormhole.VM memory vm, bool valid, string memory reason) = _wormhole.parseAndVerifyVM(
			vaa
		);
		if (!valid) revert FailedVaaParseAndVerification(reason);

		if (vm.emitterChainId != SOURCE_CHAIN_ID) revert WrongEmitterChainId();

		if (vm.emitterAddress != _emitterAddress) revert WrongEmitterAddress();

		if (_claimedVaas[vm.hash]) revert VaaAlreadyClaimed();

		_claimedVaas[vm.hash] = true;

		(uint256 tokenId, address evmRecipient) = parsePayload(vm.payload);
		_safeMint(evmRecipient, tokenId);
		emit Minted(tokenId, evmRecipient);

		if (msg.sender != evmRecipient) {
			if (msg.value != _gasTokenAmountOnMint) revert InvalidMsgValue();

			payable(evmRecipient).transfer(msg.value);
			_dustToken.safeTransferFrom(msg.sender, evmRecipient, _dustAmountOnMint);
		}
		//if the recipient relays the message themselves then they must not include any gas token
		else if (msg.value != 0) revert InvalidMsgValue();
	}

	function parsePayload(
		bytes memory message
	) internal pure returns (uint256 tokenId, address evmRecipient) {
		if (message.length != BytesLib.uint16Size + BytesLib.addressSize)
			revert InvalidMessageLength();

		tokenId = message.toUint16(0);
		evmRecipient = message.toAddress(BytesLib.uint16Size);
	}

		// ---- BRIDGE - BURN LOGIC ----
	/**
	 * @notice Burns an existing y00t NFT and sends a VAA to Solana to mint
	 * a new y00t NFT with the same token ID.
	 * @param tokenId ID of the token to be burned by Ethereum and minted on Solana.
	 * @param recipient Address of the recipient of the new token on Solana.
	 */
	function burnAndSend(uint256 tokenId, bytes32 recipient) external payable {
		uint256[] memory tokenIds = new uint256[](1);
		tokenIds[0] = tokenId;

		_burnAndSend(tokenIds, 1, recipient);
	}

	/**
	 * @notice Burns a list of existing y00t NFTs and sends a VAA to Solana to mint
	 * new y00t NFTs with the same token IDs.
	 * @param tokenIds Array of token IDs to be burned on Ethereum and minted on Solana.
	 * @param recipient Address of the recipient of the new token on Solana.
	 */
	function burnAndSend(uint256[] calldata tokenIds, bytes32 recipient) external payable {
		uint256 tokenCount = tokenIds.length;
		if (tokenCount < MIN_BATCH_SIZE || tokenCount > MAX_BATCH_SIZE) {
			revert InvalidBatchCount();
		}

		_burnAndSend(tokenIds, tokenCount, recipient);
	}

	function _burnAndSend(
		uint256[] memory tokenIds,
		uint256 tokenCount,
		bytes32 recipient
	) internal {
		uint256 lastTokenId;
		bytes memory payload;
		for (uint256 i = 0; i < tokenCount; ) {
			uint256 tokenId = tokenIds[i];

			//tokenIds must be ascending and unique
			if (i != 0 && tokenId <= lastTokenId) {
				revert NotAscendingOrDuplicated();
			}

			if (!_isApprovedOrOwner(_msgSender(), tokenId)) {
				revert BurnNotApproved();
			}

			_burn(tokenId);

			//add tokenId to the message payload
			payload = abi.encodePacked(payload, uint16(tokenId));

			unchecked {
				lastTokenId = tokenId;
				i += 1;
			}
		}

		//append the recipient to the payload and send the message
		_wormhole.publishMessage{value: msg.value}(
			0, //nonce
			abi.encodePacked(payload, recipient),
			FINALITY
		);
	}

	// ---- ERC721 ----

	function tokenURI(uint256 tokenId) public view virtual override returns (string memory) {
		return string.concat(super.tokenURI(tokenId), ".json");
	}

	function _baseURI() internal view virtual override returns (string memory baseUri) {
		baseUri = new string(_baseUriLength);
		bytes32 tmp = _baseUri;
		assembly ("memory-safe") {
			mstore(add(baseUri, 32), tmp)
		}
	}

	// ---- ERC2981 ----

	function setDefaultRoyalty(address receiver, uint96 feeNumerator) external onlyOwner {
		_setDefaultRoyalty(receiver, feeNumerator);
	}

	function deleteDefaultRoyalty() external onlyOwner {
		_deleteDefaultRoyalty();
	}

	function setTokenRoyalty(
		uint256 tokenId,
		address receiver,
		uint96 feeNumerator
	) external onlyOwner {
		_setTokenRoyalty(tokenId, receiver, feeNumerator);
	}

	function resetTokenRoyalty(uint256 tokenId) external onlyOwner {
		_resetTokenRoyalty(tokenId);
	}

	// ---- ERC165 ----

	function supportsInterface(
		bytes4 interfaceId
	) public view virtual override(ERC721Upgradeable, ERC2981Upgradeable) returns (bool) {
		return super.supportsInterface(interfaceId);
	}
}
