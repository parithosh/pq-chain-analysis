// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

interface IERC20Authorization {
    function receiveWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external;
}

/// @notice Non-upgradeable USDC escrow for BTX trades.
/// @dev Oracle signatures attest facts observed on btxchain/btx. Admins may pause
///      new risk but can never redirect deal funds.
contract BtxEscrow {
    string public constant PROTOCOL_MARKER = "BTX_MARKETS_ESCROW_V4";
    uint256 private constant FEE_RATE_BPS = 190;
    uint256 private constant BPS_DENOMINATOR = 10_000;
    uint256 private constant USDC_CENT_ATOMIC = 10_000;
    address private constant BASE_USDC = 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913;
    address private constant BASE_SEPOLIA_USDC = 0x036CbD53842c5426634e7929541eC2318f3dCF7e;
    address private constant ETHEREUM_USDC = 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48;
    address private constant ETHEREUM_SEPOLIA_USDC = 0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238;
    enum Status { None, Funded, BtxPending, Released, Refunded, Disputed }
    enum FeePayer { Buyer, Seller, Split }
    enum AttestationKind { Pending, Verified, Conflicted }

    struct Deal {
        bytes32 offerId;
        address buyer;
        address seller;
        address treasury;
        bytes32 btxDestinationHash;
        uint128 amountBtxAtomic;
        uint128 price;
        uint128 deposit;
        uint128 fee;
        uint64 submissionCutoffAt;
        uint64 refundAvailableAt;
        uint64 minBtxConfirmations;
        FeePayer feePayer;
        Status status;
        bytes32 btxTxid;
    }

    struct BuyOrder {
        bytes32 offerId;
        address buyer;
        address seller;
        address treasury;
        bytes32 btxDestinationHash;
        uint128 amountBtxAtomic;
        uint128 price;
        uint128 deposit;
        uint128 fee;
        uint64 submissionCutoffAt;
        uint64 refundAvailableAt;
        uint64 minBtxConfirmations;
        FeePayer feePayer;
        Status status;
        bytes32 btxTxid;
    }

    bytes32 public constant ATTESTATION_TYPEHASH = keccak256(
        "BtxAttestation(uint256 chainId,address escrow,bytes32 dealId,uint8 kind,bytes32 btxTxid,bytes32 destinationHash,uint128 amountBtxAtomic,uint64 confirmations,uint64 validUntil)"
    );
    IERC20 public immutable usdc;
    address public immutable admin;
    address public immutable fundingAuthorizer;
    mapping(address => bool) public isOracle;
    mapping(address => bool) public registeredSeller;
    uint8 public immutable oracleThreshold;
    bool public paused;
    mapping(bytes32 => Deal) public deals;
    mapping(bytes32 => bytes32) public fundedDealByOffer;
    mapping(bytes32 => BuyOrder) public buyOrders;
    mapping(bytes32 => bytes32) public fundedBuyOrderByOffer;
    mapping(bytes32 => bool) public usedFundingReservation;

    event DealFunded(bytes32 indexed dealId, bytes32 indexed offerId, address indexed buyer, uint256 deposit, bytes32 reservationId);
    event BuyOrderFunded(bytes32 indexed orderId, bytes32 indexed offerId, address indexed buyer, uint256 deposit, bytes32 reservationId);
    event BuyOrderClaimed(bytes32 indexed orderId, address indexed seller);
    event BtxPending(bytes32 indexed dealId, bytes32 indexed btxTxid);
    event Released(bytes32 indexed dealId, uint256 sellerAmount, uint256 feeAmount);
    event Refunded(bytes32 indexed dealId, uint256 amount);
    event DisputeChanged(bytes32 indexed dealId, bool disputed);
    event Paused(bool paused);
    event SellerRegistered(address indexed seller);

    error Unauthorized();
    error InvalidTerms();
    error InvalidState();
    error InvalidAttestation();
    error OfferAlreadyFunded();
    error TooEarly();
    error TransferFailed();

    constructor(address usdc_, address admin_, address fundingAuthorizer_, address[3] memory oracles_) {
        if (usdc_ == address(0) || admin_ == address(0) || fundingAuthorizer_ == address(0)) revert InvalidTerms();
        if (block.chainid == 8453 && usdc_ != BASE_USDC) revert InvalidTerms();
        if (block.chainid == 84532 && usdc_ != BASE_SEPOLIA_USDC) revert InvalidTerms();
        if (block.chainid == 1 && usdc_ != ETHEREUM_USDC) revert InvalidTerms();
        if (block.chainid == 11155111 && usdc_ != ETHEREUM_SEPOLIA_USDC) revert InvalidTerms();
        if (
            block.chainid != 8453 &&
            block.chainid != 84532 &&
            block.chainid != 1 &&
            block.chainid != 11155111 &&
            block.chainid != 31337
        ) revert InvalidTerms();
        usdc = IERC20(usdc_);
        admin = admin_;
        fundingAuthorizer = fundingAuthorizer_;
        oracleThreshold = 2;
        for (uint256 i; i < oracles_.length; ++i) {
            if (oracles_[i] == address(0) || isOracle[oracles_[i]]) revert InvalidTerms();
            isOracle[oracles_[i]] = true;
        }
    }

    function setPaused(bool value) external {
        if (msg.sender != admin) revert Unauthorized();
        paused = value;
        emit Paused(value);
    }

    function registerSeller() external {
        registeredSeller[msg.sender] = true;
        emit SellerRegistered(msg.sender);
    }

    function attestationDigest(
        bytes32 dealId,
        AttestationKind kind,
        bytes32 btxTxid,
        bytes32 destinationHash,
        uint128 amountBtxAtomic,
        uint64 confirmations,
        uint64 validUntil
    ) external view returns (bytes32) {
        return _attestationDigest(dealId, kind, btxTxid, destinationHash, amountBtxAtomic, confirmations, validUntil);
    }

    function fund(
        bytes32 dealId,
        Deal calldata terms,
        bytes32 reservationId,
        uint64 authorizationValidUntil,
        bytes calldata authorization
    ) external {
        if (paused || msg.sender != terms.buyer || deals[dealId].status != Status.None) revert InvalidState();
        if (fundedDealByOffer[terms.offerId] != bytes32(0) || fundedBuyOrderByOffer[terms.offerId] != bytes32(0)) revert OfferAlreadyFunded();
        if (reservationId == bytes32(0) || usedFundingReservation[reservationId] || block.timestamp > authorizationValidUntil) revert InvalidAttestation();
        if (_recoverUnprefixed(_fundingDigest(dealId, terms, reservationId, authorizationValidUntil), authorization) != fundingAuthorizer) revert Unauthorized();
        if (terms.status != Status.None || terms.btxTxid != bytes32(0)) revert InvalidTerms();
        if (!_validAmounts(terms) || terms.submissionCutoffAt <= block.timestamp || terms.submissionCutoffAt >= terms.refundAvailableAt) revert InvalidTerms();

        Deal memory stored = terms;
        stored.status = Status.Funded;
        stored.btxTxid = bytes32(0);
        deals[dealId] = stored;
        fundedDealByOffer[terms.offerId] = dealId;
        usedFundingReservation[reservationId] = true;
        if (!usdc.transferFrom(msg.sender, address(this), terms.deposit)) revert TransferFailed();
        emit DealFunded(dealId, terms.offerId, msg.sender, terms.deposit, reservationId);
    }

    function fundWithAuthorization(
        bytes32 dealId,
        Deal calldata terms,
        bytes32 reservationId,
        uint64 authorizationValidUntil,
        bytes calldata authorization,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        if (paused || msg.sender != terms.buyer || deals[dealId].status != Status.None) revert InvalidState();
        if (fundedDealByOffer[terms.offerId] != bytes32(0) || fundedBuyOrderByOffer[terms.offerId] != bytes32(0)) revert OfferAlreadyFunded();
        if (reservationId == bytes32(0) || usedFundingReservation[reservationId] || block.timestamp > authorizationValidUntil) revert InvalidAttestation();
        if (_recoverUnprefixed(_fundingDigest(dealId, terms, reservationId, authorizationValidUntil), authorization) != fundingAuthorizer) revert Unauthorized();
        if (terms.status != Status.None || terms.btxTxid != bytes32(0)) revert InvalidTerms();
        if (!_validAmounts(terms) || terms.submissionCutoffAt <= block.timestamp || terms.submissionCutoffAt >= terms.refundAvailableAt) revert InvalidTerms();

        Deal memory stored = terms;
        stored.status = Status.Funded;
        stored.btxTxid = bytes32(0);
        deals[dealId] = stored;
        fundedDealByOffer[terms.offerId] = dealId;
        usedFundingReservation[reservationId] = true;
        IERC20Authorization(address(usdc)).receiveWithAuthorization(
            msg.sender,
            address(this),
            terms.deposit,
            validAfter,
            validBefore,
            nonce,
            v,
            r,
            s
        );
        emit DealFunded(dealId, terms.offerId, msg.sender, terms.deposit, reservationId);
    }

    function fundBuyOrder(
        bytes32 orderId,
        BuyOrder calldata terms,
        bytes32 reservationId,
        uint64 authorizationValidUntil,
        bytes calldata authorization
    ) external {
        if (paused || msg.sender != terms.buyer || buyOrders[orderId].status != Status.None) revert InvalidState();
        if (fundedDealByOffer[terms.offerId] != bytes32(0) || fundedBuyOrderByOffer[terms.offerId] != bytes32(0)) revert OfferAlreadyFunded();
        if (reservationId == bytes32(0) || usedFundingReservation[reservationId] || block.timestamp > authorizationValidUntil) revert InvalidAttestation();
        if (_recoverUnprefixed(_buyOrderFundingDigest(orderId, terms, reservationId, authorizationValidUntil), authorization) != fundingAuthorizer) revert Unauthorized();
        if (terms.status != Status.None || terms.btxTxid != bytes32(0) || terms.seller != address(0)) revert InvalidTerms();
        if (!_validBuyOrderAmounts(terms) || terms.submissionCutoffAt <= block.timestamp || terms.submissionCutoffAt >= terms.refundAvailableAt) revert InvalidTerms();

        BuyOrder memory stored = terms;
        stored.status = Status.Funded;
        stored.btxTxid = bytes32(0);
        buyOrders[orderId] = stored;
        fundedBuyOrderByOffer[terms.offerId] = orderId;
        usedFundingReservation[reservationId] = true;
        if (!usdc.transferFrom(msg.sender, address(this), terms.deposit)) revert TransferFailed();
        emit BuyOrderFunded(orderId, terms.offerId, msg.sender, terms.deposit, reservationId);
    }

    function fundBuyOrderWithAuthorization(
        bytes32 orderId,
        BuyOrder calldata terms,
        bytes32 reservationId,
        uint64 authorizationValidUntil,
        bytes calldata authorization,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        if (paused || msg.sender != terms.buyer || buyOrders[orderId].status != Status.None) revert InvalidState();
        if (fundedDealByOffer[terms.offerId] != bytes32(0) || fundedBuyOrderByOffer[terms.offerId] != bytes32(0)) revert OfferAlreadyFunded();
        if (reservationId == bytes32(0) || usedFundingReservation[reservationId] || block.timestamp > authorizationValidUntil) revert InvalidAttestation();
        if (_recoverUnprefixed(_buyOrderFundingDigest(orderId, terms, reservationId, authorizationValidUntil), authorization) != fundingAuthorizer) revert Unauthorized();
        if (terms.status != Status.None || terms.btxTxid != bytes32(0) || terms.seller != address(0)) revert InvalidTerms();
        if (!_validBuyOrderAmounts(terms) || terms.submissionCutoffAt <= block.timestamp || terms.submissionCutoffAt >= terms.refundAvailableAt) revert InvalidTerms();

        BuyOrder memory stored = terms;
        stored.status = Status.Funded;
        stored.btxTxid = bytes32(0);
        buyOrders[orderId] = stored;
        fundedBuyOrderByOffer[terms.offerId] = orderId;
        usedFundingReservation[reservationId] = true;
        IERC20Authorization(address(usdc)).receiveWithAuthorization(
            msg.sender,
            address(this),
            terms.deposit,
            validAfter,
            validBefore,
            nonce,
            v,
            r,
            s
        );
        emit BuyOrderFunded(orderId, terms.offerId, msg.sender, terms.deposit, reservationId);
    }

    function claimBuyOrder(bytes32 orderId) external {
        BuyOrder storage order = buyOrders[orderId];
        if (paused || order.status != Status.Funded || order.seller != address(0)) revert InvalidState();
        if (!registeredSeller[msg.sender]) revert Unauthorized();
        order.seller = msg.sender;
        emit BuyOrderClaimed(orderId, msg.sender);
    }

    function claimBuyOrderFor(bytes32 orderId, address seller, uint64 validUntil, bytes calldata authorization) external {
        BuyOrder storage order = buyOrders[orderId];
        if (paused || order.status != Status.Funded || order.seller != address(0) || seller == address(0)) revert InvalidState();
        if (block.timestamp > validUntil) revert InvalidAttestation();
        if (_recoverUnprefixed(_buyOrderClaimDigest(orderId, order, seller, validUntil), authorization) != fundingAuthorizer) revert Unauthorized();
        order.seller = seller;
        emit BuyOrderClaimed(orderId, seller);
    }

    function fundingDigest(bytes32 dealId, Deal calldata terms, bytes32 reservationId, uint64 validUntil) external view returns (bytes32) {
        return _fundingDigest(dealId, terms, reservationId, validUntil);
    }

    function buyOrderFundingDigest(bytes32 orderId, BuyOrder calldata terms, bytes32 reservationId, uint64 validUntil) external view returns (bytes32) {
        return _buyOrderFundingDigest(orderId, terms, reservationId, validUntil);
    }

    function buyOrderClaimDigest(bytes32 orderId, address seller, uint64 validUntil) external view returns (bytes32) {
        return _buyOrderClaimDigest(orderId, buyOrders[orderId], seller, validUntil);
    }

    function registerPending(
        bytes32 dealId,
        bytes32 btxTxid,
        uint128 amountBtxAtomic,
        uint64 validUntil,
        bytes[] calldata signatures
    ) external {
        Deal storage deal = deals[dealId];
        if (deal.status != Status.Funded || block.timestamp >= deal.submissionCutoffAt) revert InvalidState();
        if (amountBtxAtomic < deal.amountBtxAtomic) revert InvalidAttestation();
        bytes32 digest = _attestationDigest(dealId, AttestationKind.Pending, btxTxid, deal.btxDestinationHash, amountBtxAtomic, 0, validUntil);
        _requireOracleQuorum(digest, validUntil, signatures);
        deal.status = Status.BtxPending;
        deal.btxTxid = btxTxid;
        emit BtxPending(dealId, btxTxid);
    }

    function release(
        bytes32 dealId,
        bytes32 btxTxid,
        uint128 amountBtxAtomic,
        uint64 confirmations,
        uint64 validUntil,
        bytes[] calldata signatures
    ) external {
        Deal storage deal = deals[dealId];
        if (deal.status != Status.Funded && deal.status != Status.BtxPending && deal.status != Status.Disputed) revert InvalidState();
        if (btxTxid == bytes32(0) || amountBtxAtomic < deal.amountBtxAtomic || confirmations < deal.minBtxConfirmations) revert InvalidAttestation();
        if (deal.btxTxid != bytes32(0) && deal.btxTxid != btxTxid) revert InvalidAttestation();
        bytes32 digest = _attestationDigest(dealId, AttestationKind.Verified, btxTxid, deal.btxDestinationHash, amountBtxAtomic, confirmations, validUntil);
        _requireOracleQuorum(digest, validUntil, signatures);

        deal.btxTxid = btxTxid;
        deal.status = Status.Released;
        uint256 sellerAmount = uint256(deal.deposit) - uint256(deal.fee);
        if (!usdc.transfer(deal.seller, sellerAmount)) revert TransferFailed();
        if (!usdc.transfer(deal.treasury, deal.fee)) revert TransferFailed();
        emit Released(dealId, sellerAmount, deal.fee);
    }

    function selfRefund(bytes32 dealId) external {
        Deal storage deal = deals[dealId];
        if (msg.sender != deal.buyer) revert Unauthorized();
        if (deal.status != Status.Funded || block.timestamp < deal.refundAvailableAt) revert TooEarly();
        _refund(dealId, deal);
    }

    function refundConflicted(
        bytes32 dealId,
        uint64 validUntil,
        bytes[] calldata signatures
    ) external {
        Deal storage deal = deals[dealId];
        if (deal.status != Status.BtxPending && deal.status != Status.Disputed) revert InvalidState();
        bytes32 digest = _attestationDigest(dealId, AttestationKind.Conflicted, deal.btxTxid, deal.btxDestinationHash, 0, 0, validUntil);
        _requireOracleQuorum(digest, validUntil, signatures);
        _refund(dealId, deal);
    }

    function cooperativeRefund(bytes32 dealId, bytes calldata sellerAuthorization) external {
        Deal storage deal = deals[dealId];
        if (msg.sender != deal.buyer || (deal.status != Status.Funded && deal.status != Status.BtxPending && deal.status != Status.Disputed)) revert InvalidState();
        bytes32 digest = keccak256(abi.encodePacked("BTX_MARKETS_COOPERATIVE_REFUND", block.chainid, address(this), dealId));
        if (_recover(digest, sellerAuthorization) != deal.seller) revert Unauthorized();
        _refund(dealId, deal);
    }

    function setDisputed(bytes32 dealId, bool disputed) external {
        Deal storage deal = deals[dealId];
        if (msg.sender != deal.buyer && msg.sender != deal.seller) revert Unauthorized();
        if (disputed) {
            if (deal.status != Status.Funded && deal.status != Status.BtxPending) revert InvalidState();
            deal.status = Status.Disputed;
        } else {
            if (deal.status != Status.Disputed) revert InvalidState();
            deal.status = deal.btxTxid == bytes32(0) ? Status.Funded : Status.BtxPending;
        }
        emit DisputeChanged(dealId, disputed);
    }

    function registerBuyOrderPending(
        bytes32 orderId,
        bytes32 btxTxid,
        uint128 amountBtxAtomic,
        uint64 validUntil,
        bytes[] calldata signatures
    ) external {
        BuyOrder storage order = buyOrders[orderId];
        if (order.status != Status.Funded || order.seller == address(0) || block.timestamp >= order.submissionCutoffAt) revert InvalidState();
        if (msg.sender != order.seller) revert Unauthorized();
        if (amountBtxAtomic < order.amountBtxAtomic) revert InvalidAttestation();
        bytes32 digest = _attestationDigest(orderId, AttestationKind.Pending, btxTxid, order.btxDestinationHash, amountBtxAtomic, 0, validUntil);
        _requireOracleQuorum(digest, validUntil, signatures);
        order.status = Status.BtxPending;
        order.btxTxid = btxTxid;
        emit BtxPending(orderId, btxTxid);
    }

    function releaseBuyOrder(
        bytes32 orderId,
        bytes32 btxTxid,
        uint128 amountBtxAtomic,
        uint64 confirmations,
        uint64 validUntil,
        bytes[] calldata signatures
    ) external {
        BuyOrder storage order = buyOrders[orderId];
        if ((order.status != Status.Funded && order.status != Status.BtxPending && order.status != Status.Disputed) || order.seller == address(0)) revert InvalidState();
        if (btxTxid == bytes32(0) || amountBtxAtomic < order.amountBtxAtomic || confirmations < order.minBtxConfirmations) revert InvalidAttestation();
        if (order.btxTxid != bytes32(0) && order.btxTxid != btxTxid) revert InvalidAttestation();
        bytes32 digest = _attestationDigest(orderId, AttestationKind.Verified, btxTxid, order.btxDestinationHash, amountBtxAtomic, confirmations, validUntil);
        _requireOracleQuorum(digest, validUntil, signatures);

        order.btxTxid = btxTxid;
        order.status = Status.Released;
        uint256 sellerAmount = uint256(order.deposit) - uint256(order.fee);
        if (!usdc.transfer(order.seller, sellerAmount)) revert TransferFailed();
        if (!usdc.transfer(order.treasury, order.fee)) revert TransferFailed();
        emit Released(orderId, sellerAmount, order.fee);
    }

    function selfRefundBuyOrder(bytes32 orderId) external {
        BuyOrder storage order = buyOrders[orderId];
        if (msg.sender != order.buyer) revert Unauthorized();
        if (order.status != Status.Funded) revert InvalidState();
        if (order.seller != address(0) && block.timestamp < order.refundAvailableAt) revert TooEarly();
        _refundBuyOrder(orderId, order);
    }

    function refundConflictedBuyOrder(
        bytes32 orderId,
        uint64 validUntil,
        bytes[] calldata signatures
    ) external {
        BuyOrder storage order = buyOrders[orderId];
        if (order.status != Status.BtxPending && order.status != Status.Disputed) revert InvalidState();
        bytes32 digest = _attestationDigest(orderId, AttestationKind.Conflicted, order.btxTxid, order.btxDestinationHash, 0, 0, validUntil);
        _requireOracleQuorum(digest, validUntil, signatures);
        _refundBuyOrder(orderId, order);
    }

    function cooperativeRefundBuyOrder(bytes32 orderId, bytes calldata sellerAuthorization) external {
        BuyOrder storage order = buyOrders[orderId];
        if (msg.sender != order.buyer || order.seller == address(0) || (order.status != Status.Funded && order.status != Status.BtxPending && order.status != Status.Disputed)) revert InvalidState();
        bytes32 digest = keccak256(abi.encodePacked("BTX_MARKETS_BUY_ORDER_COOPERATIVE_REFUND", block.chainid, address(this), orderId));
        if (_recover(digest, sellerAuthorization) != order.seller) revert Unauthorized();
        _refundBuyOrder(orderId, order);
    }

    function setBuyOrderDisputed(bytes32 orderId, bool disputed) external {
        BuyOrder storage order = buyOrders[orderId];
        if (msg.sender != order.buyer && msg.sender != order.seller) revert Unauthorized();
        if (disputed) {
            if (order.status != Status.Funded && order.status != Status.BtxPending) revert InvalidState();
            order.status = Status.Disputed;
        } else {
            if (order.status != Status.Disputed) revert InvalidState();
            order.status = order.btxTxid == bytes32(0) ? Status.Funded : Status.BtxPending;
        }
        emit DisputeChanged(orderId, disputed);
    }

    function _refund(bytes32 dealId, Deal storage deal) private {
        uint256 amount = deal.deposit;
        deal.status = Status.Refunded;
        if (!usdc.transfer(deal.buyer, amount)) revert TransferFailed();
        emit Refunded(dealId, amount);
    }

    function _refundBuyOrder(bytes32 orderId, BuyOrder storage order) private {
        uint256 amount = order.deposit;
        order.status = Status.Refunded;
        if (!usdc.transfer(order.buyer, amount)) revert TransferFailed();
        emit Refunded(orderId, amount);
    }

    function _validAmounts(Deal calldata deal) private pure returns (bool) {
        if (deal.price == 0 || deal.price % USDC_CENT_ATOMIC != 0 || deal.amountBtxAtomic == 0 || deal.deposit < deal.price || deal.treasury == address(0) || deal.seller == address(0)) return false;
        uint256 priceCents = uint256(deal.price) / USDC_CENT_ATOMIC;
        uint256 feeCents = (priceCents * FEE_RATE_BPS + BPS_DENOMINATOR - 1) / BPS_DENOMINATOR;
        if (uint256(deal.fee) != feeCents * USDC_CENT_ATOMIC) return false;
        if (deal.feePayer == FeePayer.Seller) return deal.deposit == deal.price && deal.fee < deal.price;
        if (deal.feePayer == FeePayer.Buyer) return deal.deposit == deal.price + deal.fee;
        uint256 buyerShare = ((feeCents + 1) / 2) * USDC_CENT_ATOMIC;
        return deal.deposit == uint256(deal.price) + buyerShare;
    }

    function _validBuyOrderAmounts(BuyOrder calldata order) private pure returns (bool) {
        if (order.price == 0 || order.price % USDC_CENT_ATOMIC != 0 || order.amountBtxAtomic == 0 || order.deposit < order.price || order.treasury == address(0) || order.buyer == address(0)) return false;
        uint256 priceCents = uint256(order.price) / USDC_CENT_ATOMIC;
        uint256 feeCents = (priceCents * FEE_RATE_BPS + BPS_DENOMINATOR - 1) / BPS_DENOMINATOR;
        if (uint256(order.fee) != feeCents * USDC_CENT_ATOMIC) return false;
        if (order.feePayer == FeePayer.Seller) return order.deposit == order.price && order.fee < order.price;
        if (order.feePayer == FeePayer.Buyer) return order.deposit == order.price + order.fee;
        uint256 buyerShare = ((feeCents + 1) / 2) * USDC_CENT_ATOMIC;
        return order.deposit == uint256(order.price) + buyerShare;
    }

    function _attestationDigest(bytes32 dealId, AttestationKind kind, bytes32 btxTxid, bytes32 destinationHash, uint128 amount, uint64 confirmations, uint64 validUntil) private view returns (bytes32) {
        return keccak256(abi.encode(ATTESTATION_TYPEHASH, block.chainid, address(this), dealId, kind, btxTxid, destinationHash, amount, confirmations, validUntil));
    }

    function _fundingDigest(bytes32 dealId, Deal calldata terms, bytes32 reservationId, uint64 validUntil) private view returns (bytes32) {
        return sha256(abi.encodePacked(
            "BTX_MARKETS_FUNDING_V4", block.chainid, address(this), dealId,
            terms.offerId, terms.buyer, terms.seller, terms.treasury,
            terms.btxDestinationHash, terms.amountBtxAtomic, terms.price,
            terms.deposit, terms.fee, terms.submissionCutoffAt,
            terms.refundAvailableAt, terms.minBtxConfirmations,
            terms.feePayer, reservationId, validUntil
        ));
    }

    function _buyOrderFundingDigest(bytes32 orderId, BuyOrder calldata terms, bytes32 reservationId, uint64 validUntil) private view returns (bytes32) {
        return sha256(abi.encodePacked(
            "BTX_MARKETS_BUY_ORDER_V4", block.chainid, address(this), orderId,
            terms.offerId, terms.buyer, terms.treasury,
            terms.btxDestinationHash, terms.amountBtxAtomic, terms.price,
            terms.deposit, terms.fee, terms.submissionCutoffAt,
            terms.refundAvailableAt, terms.minBtxConfirmations,
            terms.feePayer, reservationId, validUntil
        ));
    }

    function _buyOrderClaimDigest(bytes32 orderId, BuyOrder storage order, address seller, uint64 validUntil) private view returns (bytes32) {
        return sha256(abi.encodePacked(
            "BTX_MARKETS_BUY_ORDER_CLAIM_V4", block.chainid, address(this), orderId,
            order.offerId, order.buyer, seller, order.treasury,
            order.btxDestinationHash, order.amountBtxAtomic, order.price,
            order.deposit, order.fee, order.submissionCutoffAt,
            order.refundAvailableAt, order.minBtxConfirmations,
            order.feePayer, validUntil
        ));
    }

    function _requireOracleQuorum(bytes32 digest, uint64 validUntil, bytes[] calldata signatures) private view {
        if (block.timestamp > validUntil || signatures.length < oracleThreshold) revert InvalidAttestation();
        address previous;
        uint256 valid;
        for (uint256 i; i < signatures.length; ++i) {
            address signer = _recover(digest, signatures[i]);
            if (!isOracle[signer] || signer <= previous) revert InvalidAttestation();
            previous = signer;
            ++valid;
        }
        if (valid < oracleThreshold) revert InvalidAttestation();
    }

    function _recover(bytes32 digest, bytes calldata signature) private pure returns (address signer) {
        bytes32 signedDigest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));
        return _recoverUnprefixed(signedDigest, signature);
    }

    function _recoverUnprefixed(bytes32 digest, bytes calldata signature) private pure returns (address signer) {
        if (signature.length != 65) return address(0);
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 32))
            v := byte(0, calldataload(add(signature.offset, 64)))
        }
        if (v < 27) v += 27;
        if (v != 27 && v != 28) return address(0);
        if (uint256(s) > 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0) return address(0);
        signer = ecrecover(digest, v, r, s);
    }
}
