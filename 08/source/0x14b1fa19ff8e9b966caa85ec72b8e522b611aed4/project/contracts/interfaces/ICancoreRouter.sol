// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import "./IPermit2.sol";

/**
 * @title ICancoreRouter
 * @author Cancore Team
 * @notice Types, events and errors of the Cancore intent router (release B).
 * @dev An intent locks `inputAmount` of `inputToken` on the source chain and is
 *      paid out to the `repayTo` the filler named in its ticket once a k-of-n
 *      attestation proves delivery on the destination, or refunded to the user
 *      after `refundAfter`. The router keeps no filler registry and no filler
 *      status: a filler is three values carried by the ticket — `fillerId`,
 *      `deliveryKey`, `repayTo`. The Order
 *      deliberately carries no nonce: replay protection comes from Permit2
 *      (`PermitTransferFrom.nonce`), exactly as UniswapX does it. The
 *      signature lifetime is bounded twice: by `permit.deadline` (at most
 *      `fillDeadline`) and, independently of the signer's front, by the
 *      signed `createdAt` (at most `MAX_SIG_TTL` before the open).
 */
interface ICancoreRouter {
    /**
     * @notice What the user signs (as the Permit2 witness) and what every
     *         router function re-hashes into `orderHash`.
     * @param user Owner of the intent; receives the refund
     * @param originChainId Source chain (ERC-7683 `originChainId`); the
     *        destination router derives the source order hash from it
     * @param inputToken ERC20 locked on the source chain
     * @param inputAmount Amount of `inputToken` locked, in base units
     * @param destination Destination id: EVM `bytes32(uint256(chainId))`;
     *        Canton `keccak256(utf8("canton:<network>"))` (protocol.md §3.13)
     * @param outputAsset Asset to deliver on the destination: EVM address
     *        padded to bytes32; Canton
     *        `keccak256(abi.encode("cancore:instrument:v1", admin, id))` over the
     *        instrument admin party and instrument id (protocol.md §3.13)
     * @param minReceived Lower bound of the delivered amount; never 0
     * @param recipient Receiver on the destination (address padded to bytes32
     *        on EVM; `keccak256(partyId)` on Canton)
     * @param createdAt Signing time the user commits to (unix seconds). The
     *        open must happen within `[createdAt, createdAt + MAX_SIG_TTL]`, and
     *        only an attestor set proposed strictly before it may settle the
     *        intent. A signer that wants clock margin backdates it, never
     *        forward-dates it
     * @param fillDeadline Last moment a fill counts (destination time); at most
     *        `MAX_FILL_TTL` ahead of the open
     * @param feeBps INCLUSIVE fee rate in basis points, at most `MAX_FEE_BPS`:
     *        `inputAmount` is the total the user hands over and the filler is
     *        paid `inputAmount * 10_000 / (10_000 + feeBps)`. A snapshot of the
     *        quoted tier, signed by both user and quote signer
     * @param fillerId `keccak256(utf8(fillerId))` of the filler the user picked.
     *        {fill} accepts only a ticket naming it and {settle} only a proof
     *        naming it ({WrongFiller}), so no other filler can deliver the order
     *        or be paid for any delivery of it; never zero ({ZeroFillerId} at
     *        the open). There is no re-pick and no
     *        exclusivity window: if the picked filler never delivers, the user's
     *        exit is {refund} after `refundAfter`
     */
    struct Order {
        address user;
        uint64 originChainId;
        address inputToken;
        uint256 inputAmount;
        bytes32 destination;
        bytes32 outputAsset;
        uint256 minReceived;
        bytes32 recipient;
        uint64 createdAt;
        uint64 fillDeadline;
        uint16 feeBps;
        bytes32 fillerId;
    }

    /**
     * @notice Attested statement that an order was filled on the destination.
     * @dev Proof kinds: 1 = attestor signatures (the only kind v1 accepts),
     *      3 = optimistic claim with bond, 4 = ZK light-client proof. Kind 2 is
     *      not a separate shape — a k-of-n set differs from n=1 only by threshold.
     * @param kind Proof kind, see above
     * @param orderHash Must equal the router's `hashOrder(order)`
     * @param destination Must equal `order.destination`
     * @param fillRef EVM: fill tx hash; Canton: hash of the update id
     * @param recipient Must equal `order.recipient`
     * @param outputAsset Must equal `order.outputAsset`
     * @param amountDelivered Must be >= `order.minReceived`
     * @param filledAt Destination time of delivery; within `[openedAt, fillDeadline]`
     * @param fillerId `keccak256(utf8(fillerId))` of the filler that delivered,
     *        as in {Filled} (EVM destination) or the Canton `DeliveryReceipt`.
     *        Must equal `order.fillerId` ({WrongFiller})
     * @param repayTo The payout address the filler named in its ticket, as in
     *        {Filled} or the Canton `DeliveryReceipt`. An EVM source pays it, so
     *        it must be an EVM address left-padded with zeros, and not zero;
     *        a Canton source reads it as `keccak256(utf8(partyId))`
     * @param attempt Assignment attempt the delivery was made under — the
     *        `attempt` of the ticket that authorized the fill (as emitted in
     *        {Filled}); lets the source tell attempts apart
     * @param setId Attestor set the signatures belong to
     */
    struct FillProof {
        uint8 kind;
        bytes32 orderHash;
        bytes32 destination;
        bytes32 fillRef;
        bytes32 recipient;
        bytes32 outputAsset;
        uint256 amountDelivered;
        uint64 filledAt;
        bytes32 fillerId;
        bytes32 repayTo;
        uint32 attempt;
        uint32 setId;
    }

    /**
     * @notice The dispatcher's signed assignment of one order to one filler for
     *         one time window — without it {fill} refuses, so the auction
     *         result is enforced on-chain.
     * @dev Signed in the PROTOCOL EIP-712 domain `{name: "CancoreFillTicket",
     *      version: "1"}` — deliberately without `chainId` and
     *      `verifyingContract`. `orderHash` is already the source-router digest
     *      and the order carries its destination, so the same ticket verifies
     *      identically on the source, on the destination and off-chain, and no
     *      "destination router" registry is needed.
     * @dev `fillerId`, `deliveryKey` and `repayTo` are what the filler named in
     *      its own signed consent to the ticket; Cancore copies them in. None of
     *      them is registered anywhere on chain; `fillerId` must be the order's.
     * @param orderHash Source order hash ({sourceOrderHash})
     * @param fillerId `keccak256(utf8(fillerId))`, the id Cancore gave the
     *        filler at onboarding; must equal `order.fillerId` ({WrongFiller}),
     *        carried into {Filled}
     * @param deliveryKey The only address that may deliver under this ticket:
     *        must be `msg.sender` of {fill}
     * @param repayTo Payout address on the SOURCE chain, carried into {Filled}
     *        and from there into the proof: an EVM address left-padded with
     *        zeros for an EVM source, `keccak256(utf8(partyId))` for a Canton
     *        source. {fill} does not check its shape; the paying side does
     * @param attempt Assignment attempt, echoed in {Filled} and {FillProof}
     * @param validFrom First moment the ticket may be used (inclusive)
     * @param validUntil Last moment the ticket may be used (inclusive); strictly
     *        before `order.fillDeadline`
     */
    struct FillTicket {
        bytes32 orderHash;
        bytes32 fillerId;
        address deliveryKey;
        bytes32 repayTo;
        uint32 attempt;
        uint64 validFrom;
        uint64 validUntil;
    }

    /// @notice Lifecycle of an intent on the source chain
    enum IntentStatus {
        None,
        Opened,
        Settled,
        Refunded
    }

    /**
     * @notice Per-intent record; everything else is re-derived from the Order.
     * @param status Current lifecycle state
     * @param refundAfter `fillDeadline + proofWindow[destination]`, frozen at open
     * @param openedAt Block timestamp of the open; a proof may not claim an
     *        earlier delivery
     */
    struct Intent {
        IntentStatus status;
        uint64 refundAfter;
        uint64 openedAt;
    }

    /**
     * @notice Emitted when an intent is opened and the input is pulled in
     * @param orderHash EIP-712 digest of the order in this router's domain
     * @param order The full order, so indexers need no calldata decoding
     * @param refundAfter Moment from which {refund} is accepted
     * @param blockNumber Block the intent was opened in — the dispatcher applies
     *        its source-reorg confirmation policy against it (the contract does not)
     */
    event IntentOpened(bytes32 indexed orderHash, Order order, uint64 refundAfter, uint256 blockNumber);

    /**
     * @notice Emitted on the destination router when a filler delivers
     * @dev Attestors copy `fillerId`, `repayTo` and `attempt` into the proof.
     * @param orderHash Source-chain order hash, derived on-chain from `order`
     * @param fillerId `fillerId` of the ticket that authorized the fill
     * @param deliveryKey The address that paid — `msg.sender`, equal to the
     *        ticket's `deliveryKey`
     * @param repayTo `repayTo` of the ticket, as signed, unchecked here
     * @param received Amount the recipient actually received (its balance
     *        delta), which is what the attestor reports as `amountDelivered`
     * @param recipient Receiver, as in the order
     * @param filledAt Block timestamp of the fill
     * @param attempt `attempt` of the ticket that authorized the fill
     */
    event Filled(
        bytes32 indexed orderHash,
        bytes32 indexed fillerId,
        address deliveryKey,
        bytes32 repayTo,
        uint256 received,
        bytes32 recipient,
        uint64 filledAt,
        uint32 attempt
    );

    /**
     * @notice Emitted when a proof is accepted and the filler is paid
     * @param orderHash The settled intent
     * @param fillerId `proof.fillerId` — who delivered, for accounting
     * @param repayTo `proof.repayTo` — the padded address the payout went to
     * @param payout `inputAmount * 10_000 / (10_000 + feeBps)`, floored,
     *        transferred to `repayTo`
     * @param fee `inputAmount - payout` — the rounding dust is on this side.
     *        Accrued to `pendingFee[inputToken]`, swept later by {sweepFees}
     */
    event Settled(bytes32 indexed orderHash, bytes32 indexed fillerId, bytes32 repayTo, uint256 payout, uint256 fee);

    /**
     * @notice Emitted when an expired intent is returned to its user
     * @param orderHash The refunded intent
     * @param recipient Where the input went: `order.user`, or the
     *        `newRecipient` that `order.user` itself named
     * @param amount `inputAmount` returned
     */
    event Refunded(bytes32 indexed orderHash, address indexed recipient, uint256 amount);

    /**
     * @notice Emitted when accrued fees are pushed to the fee recipient
     * @param token ERC20 swept
     * @param to Fee recipient at the time of the sweep
     * @param amount Amount transferred
     */
    event FeesSwept(address indexed token, address indexed to, uint256 amount);

    error ZeroAddress();
    error OpenPaused();
    error WrongOriginChain();
    error TokenNotAllowed();
    error BelowMinInput();
    error ZeroMinReceived();
    error ZeroFillerId();
    error InvalidFeeBps();
    error DestinationNotRegistered();
    error ProofWindowTooLong();
    error FillDeadlinePassed();
    error FillDeadlineTooSoon();
    error FillDeadlineTooFar();
    error OrderCreatedInFuture();
    error OrderSignatureExpired();
    error QuoteExpired();
    error InvalidQuoteSigner();
    error PermitMismatch();
    error PermitDeadlineTooLate();
    error IntentExists();
    error IntentNotOpen();
    error RefundNotReady();
    error WrongDestination();
    error SourceRouterUnknown();
    error SourceRouterAlreadySet();
    error BelowMinReceived();
    error AlreadyFilled();
    error InvalidBytes32Address();
    error UnsupportedProofKind();
    error ProofOrderMismatch();
    error FilledAfterDeadline();
    error FilledBeforeOpen();
    error ZeroFillRef();
    error AttestorSetProposedAfterSigning();
    error TicketOrderMismatch();
    error WrongFiller();
    error WrongDeliveryKey();
    error TicketNotYetValid();
    error TicketExpired();
    error TicketBeyondDeadline();
    error InvalidTicketSigner();
    error TransferFailed();
    error InvalidFeeRecipient();
    error NothingToSweep();
    error RenounceDisabled();
    error NotOrderUser();
    error InvalidRefundRecipient();
    error UnknownOrder();

    function openFor(
        Order calldata order,
        IPermit2.PermitTransferFrom calldata permit,
        bytes calldata permitSig,
        uint64 quoteDeadline,
        bytes calldata quoteSig
    ) external;

    function fill(Order calldata order, uint256 amount, FillTicket calldata ticket, bytes calldata ticketSig) external;

    function settle(Order calldata order, FillProof calldata proof, bytes[] calldata sigs) external;

    function refund(Order calldata order) external;

    function refund(Order calldata order, address newRecipient) external;

    function sweepFees(address token) external;

    function hashOrder(Order calldata order) external view returns (bytes32);

    function sourceOrderHash(Order calldata order) external view returns (bytes32);

    function hashFillProof(FillProof calldata proof) external view returns (bytes32);

    function hashTicket(FillTicket calldata ticket) external view returns (bytes32);

    function attestationSetFor(bytes32 orderHash) external view returns (uint32);
}
