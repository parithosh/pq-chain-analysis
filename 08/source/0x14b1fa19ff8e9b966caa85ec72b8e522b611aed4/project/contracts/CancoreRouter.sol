// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import "@openzeppelin/contracts-v5/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts-v5/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts-v5/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts-v5/utils/cryptography/EIP712.sol";
import "@openzeppelin/contracts-v5/utils/cryptography/ECDSA.sol";
import "@openzeppelin/contracts-v5/utils/math/Math.sol";

import "./interfaces/ICancoreRouter.sol";
import "./interfaces/IERC7683.sol";
import "./interfaces/IPermit2.sol";
import "./lib/AttestorSet.sol";

/**
 * @title CancoreRouter
 * @author Cancore Team
 * @notice Intent router, release B: one Permit2 signature opens a cross-chain
 *         swap with the filler the user picked; that filler delivers on the
 *         destination under a dispatcher ticket; a k-of-n attestation settles
 *         the locked input to the payout address that filler chose; an
 *         unfilled intent refunds to the user after `refundAfter`.
 * @dev Fillers. There is no filler registry and no filler status here, on any
 *      chain. The user's order names the filler it picked (`order.fillerId`);
 *      to the router a filler is three values of the ticket the dispatcher
 *      signed ({FillTicket}): `fillerId`, which must be the order's;
 *      `deliveryKey`, the only address that may {fill} under it; and
 *      `repayTo`, the payout address on the source chain, which {fill} carries
 *      into {Filled}, the attestors carry into the proof, and {settle} pays.
 *      Admission, suspension and bans live in Cancore's database; the
 *      on-chain emergency stop for deliveries is {revokeTicketSigner}.
 * @dev Trust model. Locked input has exactly two exits: `settle` pays the
 *      `repayTo` of a k-of-n attested proof, `refund` pays `order.user` — or
 *      the `newRecipient` that `order.user` itself names in its own call;
 *      `openFor` pulls exactly what the user signed (Permit2 witness = the
 *      Order). No single key can send the input anywhere else.
 *      What the OWNER can do, and cannot, stated plainly:
 *        - it cannot pause {settle} or {refund} — only new intents ({pauseOpen});
 *        - it cannot take an open intent with a new attestor set: a set
 *          settles only intents signed (`order.createdAt`) after it was
 *          proposed (`SET_DELAY`, enforced in {settle}), and `MIN_THRESHOLD`
 *          is fixed at deployment. Neither depends on anybody calling
 *          {refund}: an intent left Opened forever is protected by the same
 *          checks as one settled the next minute;
 *        - it cannot redirect a payout: the payee is `proof.repayTo`, under
 *          the signatures of k attestors, who copy it from the delivery;
 *        - it CAN admit any address to deliver by granting a ticket signer —
 *          a payout still needs a real delivery under k signatures;
 *        - it CAN move value from a filler to a user by stopping a settlement
 *          until `refundAfter`: {revokeAttestor} is immediate by design (it is
 *          the lever against a leaked key), so revoking enough keys of the
 *          live sets voids proofs in flight. Operate it per the runbook —
 *          settle what is in flight first.
 *      The k attestors of a live set, colluding with a filler, can settle an
 *      intent without delivery, to any `repayTo`; that is the residual trust
 *      of v1.
 *
 *      Two deadlines: `fillDeadline` bounds delivery (at most {MAX_FILL_TTL}
 *      after the open), `refundAfter = fillDeadline + proofWindow[destination]`
 *      bounds the refund, and `proofWindow` is capped by {MAX_PROOF_WINDOW}, so
 *      config can never lock funds for longer than a known constant. Settle has
 *      no upper time bound: it is accepted until the intent is refunded.
 *
 *      The same contract serves as destination router: {fill} derives the
 *      source-chain order hash from `order.originChainId` and the registered
 *      `sourceRouter`, so a fill is bound to exactly one order on exactly one
 *      source router.
 *
 *      Fees accrue in `pendingFee[token]` and leave through {sweepFees}: a
 *      fee sink that reverts (blocklist, paused token) can never block a
 *      settlement and turn it into a refund.
 *
 *      There is NO rescue function, and that is a design decision, not only a
 *      blocklist trade-off: every exit this contract has is accounted for
 *      (`intents` for the input, `pendingFee` for the fee). Any value that
 *      reaches this address outside that accounting is unrecoverable by
 *      anyone, the owner included — a {fill} whose `recipient` is the router,
 *      a plain `transfer` to it, a proof whose `repayTo` is the router. A
 *      rescue path would be a second way out of the contract, which is the one
 *      thing the trust model above is built to not have.
 *
 *      Source-chain reorgs are not the contract's concern: the dispatcher
 *      applies confirmation policy against `IntentOpened.blockNumber`.
 *
 *      Standard ERC20 only. An input token that already takes a fee on
 *      transfer is rejected by the balance check in {openFor} — but that check
 *      runs at the open and nowhere else. A token that turns its fee on LATER
 *      (the USDT shape) is not rejected: the intent is already open, and the
 *      shortfall then lands on whoever is paid out of it, the filler in
 *      {settle} or the user in {refund}. The router's own solvency is not at
 *      risk; the allowlist ({setMinInput}) is the control, as it is for
 *      blocklisting tokens.
 */
contract CancoreRouter is ICancoreRouter, IResolver, AttestorSet, EIP712, ReentrancyGuard {
    using SafeERC20 for IERC20;

    /// @dev EIP-712 type hash of {ICancoreRouter.Order}; also the Permit2 witness struct.
    bytes32 public constant ORDER_TYPEHASH =
        keccak256(
            "Order(address user,uint64 originChainId,address inputToken,uint256 inputAmount,bytes32 destination,bytes32 outputAsset,uint256 minReceived,bytes32 recipient,uint64 createdAt,uint64 fillDeadline,uint16 feeBps,bytes32 fillerId)"
        );

    /**
     * @dev Tail of the Permit2 `PermitWitnessTransferFrom` type string. Permit2
     *      concatenates it after `"...uint256 nonce,uint256 deadline,"`, so the
     *      full type is `PermitWitnessTransferFrom(TokenPermissions permitted,
     *      address spender,uint256 nonce,uint256 deadline,Order witness)Order(...)
     *      TokenPermissions(address token,uint256 amount)` — referenced structs
     *      alphabetically, per EIP-712. Off-chain signers must match it byte for byte.
     */
    string public constant WITNESS_TYPE_STRING =
        "Order witness)Order(address user,uint64 originChainId,address inputToken,uint256 inputAmount,bytes32 destination,bytes32 outputAsset,uint256 minReceived,bytes32 recipient,uint64 createdAt,uint64 fillDeadline,uint16 feeBps,bytes32 fillerId)TokenPermissions(address token,uint256 amount)";

    /// @dev EIP-712 type hash of {ICancoreRouter.FillProof}
    bytes32 public constant FILLPROOF_TYPEHASH =
        keccak256(
            "FillProof(uint8 kind,bytes32 orderHash,bytes32 destination,bytes32 fillRef,bytes32 recipient,bytes32 outputAsset,uint256 amountDelivered,uint64 filledAt,bytes32 fillerId,bytes32 repayTo,uint32 attempt,uint32 setId)"
        );

    /// @dev EIP-712 type hash of the backend quote that approves an open
    bytes32 public constant QUOTE_TYPEHASH = keccak256("Quote(bytes32 orderHash,uint64 quoteDeadline)");

    /// @dev EIP-712 type hash of {ICancoreRouter.FillTicket}
    bytes32 public constant TICKET_TYPEHASH =
        keccak256(
            "FillTicket(bytes32 orderHash,bytes32 fillerId,address deliveryKey,bytes32 repayTo,uint32 attempt,uint64 validFrom,uint64 validUntil)"
        );

    /**
     * @notice Domain separator of the PROTOCOL domain tickets are signed in
     * @dev `{name: "CancoreFillTicket", version: "1"}` — no `chainId`, no
     *      `verifyingContract`: the ticket names a source order hash that is
     *      already chain- and router-bound, so one signature verifies on any
     *      router and off-chain alike.
     */
    bytes32 public constant TICKET_DOMAIN_SEPARATOR =
        keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version)"),
                keccak256("CancoreFillTicket"),
                keccak256("1")
            )
        );

    /// @dev EIP-712 domain type hash, identical to OpenZeppelin's, used to derive a source router's domain
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant HASHED_NAME = keccak256("CancoreRouter");
    bytes32 private constant HASHED_VERSION = keccak256("1");

    /// @notice The only proof kind v1 settles on: attestor signatures
    uint8 public constant PROOF_KIND_ATTESTATION = 1;

    /// @notice Basis-point denominator for `feeBps`
    uint16 public constant BPS = 10_000;

    /**
     * @notice Highest fee an order may carry: 10% ON TOP of the net amount
     * @dev The fee is inclusive ({settle}), so `feeBps` is a rate on the NET
     *      amount, not a share of `inputAmount`: at the cap the filler is paid
     *      `inputAmount * 10_000 / 11_000` and the fee is the remaining 1/11 of
     *      the total, i.e. 9.09% of what the user handed over. Same cap and
     *      meaning as the Canton side's `feeRate <= 0.1`. NOT the same as HTLC:
     *      its `MAX_FEE_RATE` is 10000 (100%) and the rate is read at claim, not
     *      fixed at lock (accepted risk, CAN-1882 / CAN-1419).
     */
    uint16 public constant MAX_FEE_BPS = 1_000;

    /**
     * @notice Shortest `fillDeadline - now` an open accepts
     * @dev Rejects orders nobody could deliver in time (`fillDeadline = now + 1`),
     *      which would only lock the input until `refundAfter`. The upper bound
     *      is {MAX_FILL_TTL} (inherited): with {MAX_PROOF_WINDOW} it bounds every
     *      intent's lifetime ({GRACE}), and {SET_DELAY} must exceed
     *      `MAX_SIG_TTL + GRACE` — the signer's exposure, pinned by test.
     */
    uint64 public constant MIN_FILL_TTL = 60;

    /// @dev ERC-7683 Witness kind of the FillProof variable of {resolve}
    string private constant WITNESS_FILL_PROOF = "cancore.fill-proof";
    /// @dev ERC-7683 Witness kind of the attestor-signatures variable of {resolve}
    string private constant WITNESS_ATTESTATIONS = "cancore.attestations";
    /// @dev ERC-7683 named assumption: delivery needs a Cancore FillTicket
    string private constant ASSUMPTION_FILL_TICKET = "cancore.fill-ticket";
    /// @dev ERC-7683 named assumption: the payout needs k-of-n attestor signatures
    string private constant ASSUMPTION_ATTESTATION = "cancore.attestation";

    /// @notice Uniswap Permit2 (signature transfer) used to pull the input
    IPermit2 public immutable permit2;

    /// @notice Receives swept fees (FeeVault in production)
    address public feeRecipient;

    /// @notice When true, {openFor} reverts; {settle} and {refund} are unaffected
    bool public openPaused;

    /// @notice Intent records by order hash
    mapping(bytes32 => Intent) public intents;

    /// @notice Source order hashes already filled on this (destination) router
    mapping(bytes32 => bool) public filled;

    /// @notice Dispatcher keys whose signature makes a {FillTicket} valid
    mapping(address => bool) public ticketSigners;

    /// @notice Backend keys whose quote signature approves an open
    mapping(address => bool) public quoteSigners;

    /// @notice Minimum `inputAmount` per token; 0 means the token is not allowed
    mapping(address => uint256) public minInput;

    /// @notice Proof window per destination; 0 means the destination is not registered
    mapping(bytes32 => uint64) public proofWindow;

    /// @notice Destinations that are EVM chains: `recipient`/`outputAsset` must be padded addresses
    mapping(bytes32 => bool) public isEvmDestination;

    /// @notice Source router per origin chain id, used by {fill} to derive the source order hash
    mapping(uint64 => address) public sourceRouter;

    /// @notice Fees accrued per token, awaiting {sweepFees}
    mapping(address => uint256) public pendingFee;

    event OpenPausedSet(bool paused);
    event ProofWindowSet(bytes32 indexed destination, uint64 window, bool isEvm);
    event MinInputSet(address indexed token, uint256 amount);
    event TicketSignerSet(address indexed signer, bool allowed);
    event QuoteSignerSet(address indexed signer, bool allowed);
    event FeeRecipientSet(address indexed feeRecipient);
    event SourceRouterSet(uint64 indexed originChainId, address router);

    /**
     * @notice Deploys the router with the deployer as owner and a genesis attestor set
     * @param permit2_ Permit2 address on this chain
     * @param feeRecipient_ Fee sink (FeeVault)
     * @param attestors Genesis attestor set, strictly ascending, at least `threshold + 1` of them
     * @param threshold Genesis k, at least `minThreshold`
     * @param minThreshold {MIN_THRESHOLD}: lowest k any set may ever carry.
     *        Mainnet: 2. Test networks: 1
     * @dev The genesis set is active immediately. Hand ownership to a multisig
     *      ({transferOwnership} + `acceptOwnership`) before routing real funds.
     */
    constructor(
        address permit2_,
        address feeRecipient_,
        address[] memory attestors,
        uint8 threshold,
        uint8 minThreshold
    ) Ownable(msg.sender) AttestorSet(attestors, threshold, minThreshold) EIP712("CancoreRouter", "1") {
        if (permit2_ == address(0)) revert ZeroAddress();
        permit2 = IPermit2(permit2_);
        _setFeeRecipient(feeRecipient_);
    }

    // ---------------------------------------------------------------- hashing

    /**
     * @notice EIP-712 digest of an order in this router's domain
     * @param order The order
     * @return The order hash — the intent key, and what quotes and proofs reference
     * @dev The domain (chainId + this address) plays the role of ERC-7683's
     *      `originChainId`/`originSettler`: the same Order on another chain or
     *      router hashes differently.
     */
    function hashOrder(Order calldata order) public view returns (bytes32) {
        return _hashTypedDataV4(_orderStructHash(order));
    }

    /**
     * @notice The order hash as the SOURCE router computed it, derived here
     * @param order The order; `originChainId` selects the registered source router
     * @return The source-domain EIP-712 digest — what {fill} keys `filled` on
     * @dev Equals {hashOrder} when the origin is this chain and this router.
     *      Reverts {SourceRouterUnknown} for an unregistered origin.
     */
    function sourceOrderHash(Order calldata order) public view returns (bytes32) {
        address source = sourceRouter[order.originChainId];
        if (source == address(0)) revert SourceRouterUnknown();
        bytes32 domain = keccak256(
            abi.encode(DOMAIN_TYPEHASH, HASHED_NAME, HASHED_VERSION, uint256(order.originChainId), source)
        );
        return keccak256(abi.encodePacked("\x19\x01", domain, _orderStructHash(order)));
    }

    /**
     * @notice EIP-712 digest attestors sign over a fill proof
     * @param proof The proof
     * @return The digest, bound to this chain and this router
     */
    function hashFillProof(FillProof calldata proof) public view returns (bytes32) {
        return
            _hashTypedDataV4(
                keccak256(
                    abi.encode(
                        FILLPROOF_TYPEHASH,
                        proof.kind,
                        proof.orderHash,
                        proof.destination,
                        proof.fillRef,
                        proof.recipient,
                        proof.outputAsset,
                        proof.amountDelivered,
                        proof.filledAt,
                        proof.fillerId,
                        proof.repayTo,
                        proof.attempt,
                        proof.setId
                    )
                )
            );
    }

    /**
     * @notice EIP-712 digest a ticket signer signs, in the protocol domain
     * @param ticket The ticket
     * @return The digest — identical on every chain and router
     */
    function hashTicket(FillTicket calldata ticket) public pure returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                TICKET_TYPEHASH,
                ticket.orderHash,
                ticket.fillerId,
                ticket.deliveryKey,
                ticket.repayTo,
                ticket.attempt,
                ticket.validFrom,
                ticket.validUntil
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", TICKET_DOMAIN_SEPARATOR, structHash));
    }

    /**
     * @notice The attestor set a proof for this intent must name
     * @param orderHash The intent
     * @return setId The set that was live when the intent opened — the largest
     *         id activated at or before `openedAt`; 0 for an unknown intent
     * @dev A pure function of the INTENT, not of the clock: the answer does not
     *      move when a newer set activates and does not move when this one
     *      retires. That is the whole point. Two attestors asking on either
     *      side of an activation second would otherwise sign different digests,
     *      k signatures would never gather on one digest, and with "one
     *      signature per orderHash, never re-signed" that ends in a refund and
     *      a lost filler advance.
     * @dev What this set is always good for. It satisfies {settle}'s own rule
     *      by construction (`activeFrom <= openedAt <= createdAt + MAX_SIG_TTL
     *      < createdAt + SET_DELAY`), and it is still active for the whole normal life of the intent: it
     *      can only retire {GRACE} after its successor activates, and that
     *      successor was still pending at `openedAt` (otherwise it would be the
     *      answer), so the retirement lands after `openedAt + GRACE` — after
     *      every possible `refundAfter`. {settle} has no upper time bound
     *      though, so an intent nobody refunded can outlive it.
     * @dev A RETIRED set is returned all the same, on purpose: a second id is a
     *      second digest, and determinism is worth more here than a live
     *      answer. The attestor checks {isSetActive}, {isMember} and
     *      `revokedAttestors` itself and REFUSES when they fail, instead of
     *      picking another id. Never use {currentSetId} for this either:
     *      during a rotation it names the pending, inactive set.
     * @dev An unknown intent needs no early return: its `openedAt` is 0, no set
     *      ever activates at 0, and {_setLiveAt} answers 0 by walking the ids —
     *      one guard fewer, at the cost of a full scan on a view nobody pays
     *      gas for.
     */
    function attestationSetFor(bytes32 orderHash) external view returns (uint32 setId) {
        return _setLiveAt(intents[orderHash].openedAt);
    }

    /**
     * @notice EIP-712 digest the backend signs to approve an open
     * @param orderHash The order hash the quote is for
     * @param quoteDeadline Last moment the quote may be used
     * @return The digest
     */
    function hashQuote(bytes32 orderHash, uint64 quoteDeadline) public view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(QUOTE_TYPEHASH, orderHash, quoteDeadline)));
    }

    function _orderStructHash(Order calldata order) private pure returns (bytes32) {
        return
            keccak256(
                abi.encode(
                    ORDER_TYPEHASH,
                    order.user,
                    order.originChainId,
                    order.inputToken,
                    order.inputAmount,
                    order.destination,
                    order.outputAsset,
                    order.minReceived,
                    order.recipient,
                    order.createdAt,
                    order.fillDeadline,
                    order.feeBps,
                    order.fillerId
                )
            );
    }

    // ----------------------------------------------------------------- flows

    /**
     * @notice Opens an intent on behalf of `order.user`, pulling the input via Permit2
     * @param order The order the user signed as the Permit2 witness
     * @param permit Permit2 transfer permission; must name `order.inputToken`
     *        and exactly `order.inputAmount`. Its nonce/deadline are the order's
     *        replay protection and signature lifetime
     * @param permitSig User's Permit2 `PermitWitnessTransferFrom` signature
     * @param quoteDeadline Expiry of the backend quote
     * @param quoteSig Quote signer's EIP-712 `Quote(orderHash, quoteDeadline)` signature
     * @dev The user sends it from their own wallet; the caller is not checked.
     *      The quote signature is Cancore's consent to the order's terms and
     *      price until `quoteDeadline`: without a live quote from a registered
     *      key the contract refuses the open.
     * @dev Checks-Effects-Interactions: the intent record is written before the
     *      Permit2 pull, and the balance delta is verified after it.
     */
    function openFor(
        Order calldata order,
        IPermit2.PermitTransferFrom calldata permit,
        bytes calldata permitSig,
        uint64 quoteDeadline,
        bytes calldata quoteSig
    ) external nonReentrant {
        if (openPaused) revert OpenPaused();
        if (permit.permitted.token != order.inputToken || permit.permitted.amount != order.inputAmount) {
            revert PermitMismatch();
        }
        // The signature may not outlive the intent it authorises. Without this
        // the effective lifetime is min(permit.deadline, fillDeadline - 60) and
        // both come from the caller's own integration: a front that signs
        // `deadline = MaxUint256` hands out a permit openable a year later.
        if (permit.deadline > order.fillDeadline) revert PermitDeadlineTooLate();

        (bytes32 orderHash, uint64 refundAfter) = _validateOpen(order, quoteDeadline, quoteSig);

        intents[orderHash] = Intent({
            status: IntentStatus.Opened,
            refundAfter: refundAfter,
            openedAt: uint64(block.timestamp)
        });
        emit IntentOpened(orderHash, order, refundAfter, block.number);

        _pullInput(order, permit, permitSig);
    }

    /// @dev All read-only guards of {openFor}; split out to keep the stack shallow.
    function _validateOpen(Order calldata order, uint64 quoteDeadline, bytes calldata quoteSig)
        private
        view
        returns (bytes32 orderHash, uint64 refundAfter)
    {
        if (order.user == address(0)) revert ZeroAddress();
        if (order.originChainId != block.chainid) revert WrongOriginChain();

        uint256 min = minInput[order.inputToken];
        if (min == 0) revert TokenNotAllowed();
        if (order.inputAmount < min) revert BelowMinInput();
        if (order.minReceived == 0) revert ZeroMinReceived();
        // An order names the filler the user picked; zero names nobody, so nobody could fill or be paid for it.
        if (order.fillerId == bytes32(0)) revert ZeroFillerId();
        if (order.feeBps > MAX_FEE_BPS) revert InvalidFeeBps();

        uint64 window = proofWindow[order.destination];
        if (window == 0) revert DestinationNotRegistered();
        // The signature's age is bounded on chain, not by whatever deadline the
        // signer's front chose: this is what lets {settle} measure SET_DELAY
        // from `createdAt`. No forward skew is tolerated — a future anchor
        // would admit sets proposed between the real signature and it.
        if (order.createdAt > block.timestamp) revert OrderCreatedInFuture();
        if (block.timestamp > order.createdAt + MAX_SIG_TTL) revert OrderSignatureExpired();
        if (order.fillDeadline < block.timestamp + MIN_FILL_TTL) revert FillDeadlineTooSoon();
        if (order.fillDeadline > block.timestamp + MAX_FILL_TTL) revert FillDeadlineTooFar();
        if (quoteDeadline < block.timestamp) revert QuoteExpired();

        // An order to ANY EVM destination must be fillable there: reject
        // recipients and assets that the destination's {fill} would refuse to
        // unpad. This chain counts as EVM even if the owner forgot the flag.
        if (isEvmDestination[order.destination] || order.destination == bytes32(block.chainid)) {
            _toAddress(order.recipient);
            _toAddress(order.outputAsset);
        }

        orderHash = hashOrder(order);
        if (intents[orderHash].status != IntentStatus.None) revert IntentExists();

        // Reverts on a malformed signature; also rejects malleable high-s values.
        address quoteSigner = ECDSA.recover(hashQuote(orderHash, quoteDeadline), quoteSig);
        if (!quoteSigners[quoteSigner]) revert InvalidQuoteSigner();

        refundAfter = order.fillDeadline + window;
    }

    /// @dev Permit2 witness pull of exactly `order.inputAmount`, verified by balance delta.
    function _pullInput(Order calldata order, IPermit2.PermitTransferFrom calldata permit, bytes calldata permitSig)
        private
    {
        IERC20 token = IERC20(order.inputToken);
        uint256 balanceBefore = token.balanceOf(address(this));
        permit2.permitWitnessTransferFrom(
            permit,
            IPermit2.SignatureTransferDetails({to: address(this), requestedAmount: order.inputAmount}),
            order.user,
            _orderStructHash(order),
            WITNESS_TYPE_STRING,
            permitSig
        );
        if (token.balanceOf(address(this)) != balanceBefore + order.inputAmount) revert TransferFailed();
    }

    /**
     * @notice Delivers an order on this (destination) chain from the filler's inventory
     * @param order The order being served; `destination` must be this chain and
     *        `originChainId` must map to a registered source router
     * @param amount Output amount sent; must be >= `order.minReceived`
     * @param ticket The dispatcher's assignment of this order to one filler;
     *        its `deliveryKey` must be `msg.sender`
     * @param ticketSig A ticket signer's signature over {hashTicket}
     * @dev The order names its filler: the ticket's `fillerId` must be
     *      `order.fillerId` ({WrongFiller}), so even a valid ticket of another
     *      filler is refused. Within that, the ticket decides who delivers: no
     *      filler status is checked. Only the `deliveryKey` the ticket names may
     *      deliver, and only inside the ticket window (`validFrom <= now <=
     *      validUntil < fillDeadline`): a rival cannot take the order from the
     *      mempool, and the ticket cannot be lifted either. `repayTo` is not
     *      checked here, only carried into {Filled}: its shape is checked by the
     *      paying side ({settle} on an EVM source, the Daml contract on a
     *      Canton source), and before the ticket is issued by Cancore.
     * @dev One fill per source order hash, which is derived on-chain from the
     *      order itself ({sourceOrderHash}): changing any field yields another
     *      hash, so a filler cannot burn a rival's hash with a fabricated order.
     *      The output asset moves straight from the filler to `order.recipient`
     *      — no swap inside the transaction. What {Filled} reports is the
     *      recipient's measured balance delta, and a delta below `minReceived`
     *      (fee-on-transfer asset, fee switch turned on) reverts the fill.
     */
    function fill(Order calldata order, uint256 amount, FillTicket calldata ticket, bytes calldata ticketSig)
        external
        nonReentrant
    {
        if (order.destination != bytes32(block.chainid)) revert WrongDestination();
        if (block.timestamp > order.fillDeadline) revert FillDeadlinePassed();
        if (amount < order.minReceived) revert BelowMinReceived();

        bytes32 orderHash = sourceOrderHash(order);
        if (filled[orderHash]) revert AlreadyFilled();
        _checkTicket(orderHash, order, ticket, ticketSig);

        IERC20 asset = IERC20(_toAddress(order.outputAsset));
        address recipient = _toAddress(order.recipient);

        filled[orderHash] = true;

        uint256 balanceBefore = asset.balanceOf(recipient);
        asset.safeTransferFrom(msg.sender, recipient, amount);
        uint256 received = asset.balanceOf(recipient) - balanceBefore;
        if (received < order.minReceived) revert BelowMinReceived();

        emit Filled(
            orderHash,
            ticket.fillerId,
            msg.sender,
            ticket.repayTo,
            received,
            order.recipient,
            uint64(block.timestamp),
            ticket.attempt
        );
    }

    /// @dev Ticket guards of {fill}; split out to keep the stack shallow.
    function _checkTicket(bytes32 orderHash, Order calldata order, FillTicket calldata ticket, bytes calldata ticketSig)
        private
        view
    {
        if (ticket.orderHash != orderHash) revert TicketOrderMismatch();
        if (ticket.fillerId != order.fillerId) revert WrongFiller();
        if (ticket.deliveryKey != msg.sender) revert WrongDeliveryKey();
        if (block.timestamp < ticket.validFrom) revert TicketNotYetValid();
        if (block.timestamp > ticket.validUntil) revert TicketExpired();
        // Strictly inside the order's own deadline; `openFillWindow` (phase D)
        // will widen the margin per destination.
        if (ticket.validUntil >= order.fillDeadline) revert TicketBeyondDeadline();
        // Reverts on a malformed signature; also rejects malleable high-s values.
        if (!ticketSigners[ECDSA.recover(hashTicket(ticket), ticketSig)]) revert InvalidTicketSigner();
    }

    /**
     * @notice Pays the filler's `repayTo` once a k-of-n attestation proves delivery
     * @param order The opened order
     * @param proof Attested fill proof; must reference `hashOrder(order)` and
     *        repeat the order's destination, recipient and output asset
     * @param sigs Attestor signatures over {hashFillProof}, strictly ascending
     *        by signer address, at least `threshold` of set `proof.setId`
     * @dev Accepted at any time while the intent is Opened — there is no upper
     *      time bound and no pause.
     * @dev The fee is INCLUSIVE, and the same on both rails. `inputAmount` is
     *      the TOTAL the user handed over (net + fee), `feeBps` a rate on the
     *      net amount: `payout = inputAmount * BPS / (BPS + feeBps)`, floored,
     *      goes to `proof.repayTo`, and the remainder `inputAmount - payout`
     *      accrues to `pendingFee[inputToken]` for {sweepFees}. The division's
     *      dust lands on the FEE, never on the payout, so the fee is the ideal
     *      share or one unit above it and never below — the Canton side runs
     *      the same rule (`inclusiveFee amount rate = amount - amount / (1 +
     *      rate)`, proved in SFV-80). One consequence worth naming: for dust
     *      (`inputAmount * BPS < BPS + feeBps`, i.e. a total of a few base
     *      units at a non-zero rate) the floor is 0 and the whole input becomes
     *      fee. `setMinInput` is the control, as it is for every other
     *      token-shaped hazard here.
     * @dev The payee is `proof.repayTo` and nothing else: the address the
     *      filler named in its ticket, carried by {Filled} (or the Canton
     *      `DeliveryReceipt`) and signed by k attestors. No filler status and
     *      no registration of the address is checked; its shape is — an EVM
     *      address left-padded with zeros ({InvalidBytes32Address}), not zero
     *      ({ZeroAddress}). The chain, token and amount are the order's: the
     *      filler chooses only the address.
     * @dev `proof.fillerId` must be `order.fillerId` ({WrongFiller}): only the
     *      filler the user picked is paid, for a delivery on any destination —
     *      on Canton, which no router sees, this is the one on-chain binding of
     *      the delivery to the picked filler.
     * @dev The proof's set must be active AND proposed strictly before
     *      `order.createdAt`: an attestor set can never settle an intent whose
     *      signature predates its proposal, refunded or not. That guarantee
     *      does not need anyone to call {refund}.
     * @dev Accepted risk — blocklisting tokens: if `repayTo` is blocklisted by
     *      the input token, including after the delivery, the filler does not
     *      get its payout. A token that checks the recipient (the USDC shape)
     *      makes {settle} revert for good, and the intent can only be
     *      refunded; a token that checks only the sender (the USDT shape on
     *      Ethereum) lets {settle} pay the listed address, where the payout
     *      stays frozen. Cancore checks `repayTo` against the input token's
     *      blocklist before issuing the ticket; the input-token allowlist
     *      ({setMinInput}) is the on-chain control.
     */
    function settle(Order calldata order, FillProof calldata proof, bytes[] calldata sigs) external nonReentrant {
        bytes32 orderHash = hashOrder(order);
        Intent storage intent = intents[orderHash];
        if (intent.status != IntentStatus.Opened) revert IntentNotOpen();

        if (proof.kind != PROOF_KIND_ATTESTATION) revert UnsupportedProofKind();
        if (
            proof.orderHash != orderHash ||
            proof.destination != order.destination ||
            proof.recipient != order.recipient ||
            proof.outputAsset != order.outputAsset
        ) revert ProofOrderMismatch();
        if (proof.fillerId != order.fillerId) revert WrongFiller();
        if (proof.amountDelivered < order.minReceived) revert BelowMinReceived();
        if (proof.filledAt > order.fillDeadline) revert FilledAfterDeadline();
        if (proof.filledAt < intent.openedAt) revert FilledBeforeOpen();
        if (proof.fillRef == bytes32(0)) revert ZeroFillRef();
        address repayTo = _toAddress(proof.repayTo);
        if (repayTo == address(0)) revert ZeroAddress();

        // A set may settle only intents SIGNED after it was proposed, i.e. sets
        // the user could see. `createdAt <= openedAt` (checked at the open), so
        // this also covers "proposed before the open".
        if (_sets[proof.setId].activeFrom >= order.createdAt + SET_DELAY) revert AttestorSetProposedAfterSigning();
        _verifyAttestations(hashFillProof(proof), proof.setId, sigs);

        uint256 payout = _payout(order.inputAmount, order.feeBps);
        uint256 fee = order.inputAmount - payout;

        intent.status = IntentStatus.Settled;
        pendingFee[order.inputToken] += fee;
        emit Settled(orderHash, proof.fillerId, proof.repayTo, payout, fee);

        IERC20(order.inputToken).safeTransfer(repayTo, payout);
    }

    /**
     * @notice Returns an unfilled intent's input to its user
     * @param order The opened order
     * @dev Callable by anyone from `refundAfter` on; the funds go to `order.user`.
     *      Never pausable. Mutually exclusive with {settle} through the status.
     * @dev First come, first served — the filler has no priority in v1. A filler
     *      who delivered but whose attestation arrived later than `proofWindow`
     *      loses its advance: whoever calls {refund} first after `refundAfter`
     *      wins, and {settle} then fails with {IntentNotOpen}. The protections
     *      are operational, not on-chain: `proofWindow` calibrated per
     *      destination (capped by {MAX_PROOF_WINDOW}), an alert on a fill older
     *      than half the window, and `n >= k + 1` attestors so one lost key
     *      never stalls attestation. No on-chain priority for the named filler
     *      is planned: the phase-D collateral (`FillerBond`) prices a missed
     *      delivery, it does not reorder this race.
     * @dev No re-pick: the order names one filler (`order.fillerId`), and no
     *      lever hands an open intent to another one or times the picked one
     *      out early. If it never delivers, this refund after `refundAfter` is
     *      the user's only exit (operator decision 13.10.2026).
     * @dev Accepted risk — the race is real and can be lost by an honest
     *      filler: at `refundAfter` both {refund} and {settle} are valid in the
     *      same block and transaction order decides, so a user who already
     *      received the output can outbid the filler's settle. A proof-commit
     *      that delays the refund was rejected: it would hand every filler a
     *      free delay of anyone's refund. Compensation lives off-chain — a
     *      `proofWindow` covering finality + attestation + inclusion, the
     *      filler node declining tickets whose window does not and alerting
     *      before `refundAfter`.
     * @dev Blocklisting tokens, when `order.user` is blocklisted by the input
     *      token. A token that checks the recipient (the USDC shape) makes this
     *      refund revert for good; the user can still send transactions, and
     *      {refund}`(order, newRecipient)` returns the input to another address
     *      of its own. A token that checks only the sender (the USDT shape on
     *      Ethereum) lets this refund succeed: the input lands on the listed
     *      address and stays frozen there, and the intent is closed — anyone
     *      may call this form, so the redirect works for such a user only if
     *      the user calls it first. There is no rescue function.
     */
    function refund(Order calldata order) external nonReentrant {
        (bytes32 orderHash, Intent storage intent) = _refundable(order);
        _refund(order, orderHash, intent, order.user);
    }

    /**
     * @notice Returns an unfilled intent's input to an address its user names
     * @param order The opened order
     * @param newRecipient Where the input goes instead of `order.user`
     * @dev Only `order.user` itself may call it ({NotOrderUser}): there is no
     *      off-chain signature for this, so nothing can be phished out of the
     *      user or replayed by a third party — a signed "refund elsewhere"
     *      with no expiry would be a bearer cheque for the whole input. A
     *      smart account that is `order.user` calls it itself; an address the
     *      token issuer blocklisted can still send transactions. Same window
     *      and same one-shot status as {refund}: only from `refundAfter`, so a
     *      working filler is never raced earlier than by the plain refund, and
     *      only while the intent is Opened.
     * @dev `newRecipient` is neither zero ({ZeroAddress}) nor this router
     *      ({InvalidRefundRecipient}): input sent here would sit outside the
     *      accounting, unrecoverable by anyone.
     * @dev It opens at the same `refundAfter` as {refund}, which anyone may
     *      call: whoever lands first closes the intent. A third party cannot
     *      choose where the input goes — {refund} pays only `order.user` — but
     *      it can pre-empt the redirect with the plain refund, so the input
     *      then goes to `order.user`. Same race with {settle} as {refund} (see
     *      there).
     */
    function refund(Order calldata order, address newRecipient) external nonReentrant {
        (bytes32 orderHash, Intent storage intent) = _refundable(order);
        if (msg.sender != order.user) revert NotOrderUser();
        if (newRecipient == address(0)) revert ZeroAddress();
        if (newRecipient == address(this)) revert InvalidRefundRecipient();
        _refund(order, orderHash, intent, newRecipient);
    }

    /// @dev The guards both refunds share: the intent is Opened and `refundAfter` has come.
    function _refundable(Order calldata order) private view returns (bytes32 orderHash, Intent storage intent) {
        orderHash = hashOrder(order);
        intent = intents[orderHash];
        if (intent.status != IntentStatus.Opened) revert IntentNotOpen();
        if (block.timestamp < intent.refundAfter) revert RefundNotReady();
    }

    /// @dev Effects, then the one transfer out: the status closes the intent before the token is called.
    function _refund(Order calldata order, bytes32 orderHash, Intent storage intent, address to) private {
        intent.status = IntentStatus.Refunded;
        emit Refunded(orderHash, to, order.inputAmount);

        IERC20(order.inputToken).safeTransfer(to, order.inputAmount);
    }

    /**
     * @notice Pushes the accrued fees of one token to the fee recipient
     * @param token ERC20 whose pending fee is swept
     * @dev Callable by anyone: the destination is fixed to `feeRecipient`.
     *      Kept apart from {settle} so a reverting fee sink cannot block a
     *      settlement (protocol-level: a blocked settle is a lost filler advance).
     */
    function sweepFees(address token) external nonReentrant {
        uint256 amount = pendingFee[token];
        if (amount == 0) revert NothingToSweep();
        pendingFee[token] = 0;
        address to = feeRecipient;
        emit FeesSwept(token, to, amount);
        IERC20(token).safeTransfer(to, amount);
    }

    // ---------------------------------------------------------------- ERC-7683

    /**
     * @notice ERC-7683 resolver: describes an intent opened on this router to
     *         a solver, in the current draft's solver-facing form
     * @param payload `abi.encode(order)` of an intent opened on this router
     * @return resolved One step, three variables, one payment, two assumptions:
     *         - step 0: `Call` {settle}`(order, proof, sigs)` on this router,
     *           with `TimingBounds` `block.timestamp <= refundAfter - 1` (before
     *           that no {refund} can take the input) and `RevertPolicy`
     *           `ignore` on {IntentNotOpen} (someone else already submitted
     *           the same proof — which paid the same `repayTo`);
     *         - variable 0: `PaymentRecipient` — the filler's `repayTo`;
     *         - variable 1: `Witness` `"cancore.fill-proof"`, data
     *           `abi.encode(orderHash)`, depends on variable 0: the
     *           {FillProof} of a delivery made under the order's terms (they
     *           are all in the payload) with a Cancore {FillTicket} naming that
     *           `repayTo`;
     *         - variable 2: `Witness` `"cancore.attestations"`, data
     *           `abi.encode(orderHash, setId)`, depends on variable 1: at
     *           least `threshold` signatures of set `setId` over it;
     *         - payment 0: `ERC20` — `inputToken` on this chain, sent by this
     *           router, `inputAmount` net of the inclusive fee, to variable 0,
     *           in step 0 itself (delay 0);
     *         - assumptions `"cancore.fill-ticket"` (`abi.encode(orderHash)`:
     *           only a filler onboarded with Cancore gets a ticket, and only
     *           the ticket's `deliveryKey` can deliver) and
     *           `"cancore.attestation"` (`abi.encode(setId)`: the k-of-n
     *           attestor set signs the proof).
     * @dev Targets the ERC-7683 draft redesigned around resolvers (ethereum/ERCs
     *      96d110fbbe, 2026-05-13) with ERC-7930 interoperable addresses
     *      (eip155, this chain id). The deprecated first draft (IOriginSettler,
     *      IDestinationSettler, GaslessCrossChainOrder, ResolvedCrossChainOrder,
     *      Open) is not implemented.
     * @dev Described from this router's side only: the money is here and it
     *      leaves here, in `inputToken`, to the address the filler names. The
     *      delivery itself — on any destination, EVM or not — is part of the
     *      fill-proof witness, so no address outside this chain appears. An
     *      intent opened elsewhere (a Canton source) is not this router's to
     *      describe: {UnknownOrder}, like any intent never opened here.
     * @dev Read-only: no state is written and no flow goes through it.
     *      Reverts {UnknownOrder} for an intent never opened here,
     *      {IntentNotOpen} for one already settled or refunded, and
     *      {FillDeadlinePassed} once nobody can deliver it any more.
     */
    function resolve(bytes calldata payload) external view returns (ResolvedOrder memory resolved) {
        Order memory order = abi.decode(payload, (Order));
        // One definition of the intent key: the same {hashOrder} every flow uses (a self-STATICCALL, free under eth_call).
        bytes32 orderHash = this.hashOrder(order);
        Intent memory intent = intents[orderHash];
        if (intent.status == IntentStatus.None) revert UnknownOrder();
        if (intent.status != IntentStatus.Opened) revert IntentNotOpen();
        if (block.timestamp > order.fillDeadline) revert FillDeadlinePassed();

        uint32 setId = _setLiveAt(intent.openedAt);
        bytes memory self = _interop(address(this));

        resolved.steps = new bytes[](1);
        resolved.steps[0] = _settleStep(self, order, intent.refundAfter);

        uint256[] memory onRecipient = new uint256[](1);
        uint256[] memory onProof = new uint256[](1);
        onProof[0] = 1;
        resolved.variables = new bytes[](3);
        resolved.variables[0] = abi.encodeCall(IVariableRole.PaymentRecipient, ());
        resolved.variables[1] = abi.encodeCall(
            IVariableRole.Witness,
            (WITNESS_FILL_PROOF, abi.encode(orderHash), onRecipient)
        );
        resolved.variables[2] = abi.encodeCall(
            IVariableRole.Witness,
            (WITNESS_ATTESTATIONS, abi.encode(orderHash, setId), onProof)
        );

        resolved.payments = new bytes[](1);
        resolved.payments[0] = abi.encodeCall(
            IPayment.ERC20,
            (
                _interop(order.inputToken),
                self,
                abi.encodeCall(IFormula.Constant, (_payout(order.inputAmount, order.feeBps))),
                0,
                0,
                0
            )
        );

        resolved.assumptions = new Assumption[](2);
        resolved.assumptions[0] = Assumption(ASSUMPTION_FILL_TICKET, abi.encode(orderHash));
        resolved.assumptions[1] = Assumption(ASSUMPTION_ATTESTATION, abi.encode(setId));
    }

    /// @dev Step 0 of {resolve}: `settle(order, proof, sigs)` with the order framed and the other two as variables 1 and 2.
    function _settleStep(bytes memory self, Order memory order, uint64 refundAfter) private pure returns (bytes memory) {
        bytes[] memory arguments = new bytes[](3);
        arguments[0] = abi.encode("", order); // framed ABI encoding of a value
        arguments[1] = abi.encode(uint256(1)); // variable index
        arguments[2] = abi.encode(uint256(2)); // variable index
        bytes[] memory attributes = new bytes[](2);
        attributes[0] = abi.encodeCall(
            IAttribute.TimingBounds,
            ("block.timestamp", "", abi.encodeCall(IFormula.Constant, (uint256(refundAfter) - 1)))
        );
        attributes[1] = abi.encodeCall(
            IAttribute.RevertPolicy,
            ("ignore", abi.encodeWithSelector(IntentNotOpen.selector))
        );
        return abi.encodeCall(IStep.Call, (self, this.settle.selector, arguments, attributes));
    }

    /**
     * @dev ERC-7930 interoperable address of `account` on this chain: version 1,
     *      ChainType 0x0000 (eip155), the chain id big-endian in the fewest
     *      bytes (CAIP-350 eip155 profile), then the 20-byte address.
     */
    function _interop(address account) private view returns (bytes memory) {
        uint256 id = block.chainid;
        uint256 length;
        for (uint256 v = id; v != 0; v >>= 8) length++;
        bytes memory chainRef = new bytes(length);
        for (uint256 i = length; i > 0; i--) {
            chainRef[i - 1] = bytes1(uint8(id));
            id >>= 8;
        }
        return abi.encodePacked(uint16(1), uint16(0), uint8(length), chainRef, uint8(20), account);
    }

    /// @dev The inclusive split of {settle}: what the filler is paid out of `inputAmount`.
    function _payout(uint256 inputAmount, uint16 feeBps) private pure returns (uint256) {
        return Math.mulDiv(inputAmount, BPS, uint256(BPS) + feeBps);
    }

    // ----------------------------------------------------------------- admin

    /**
     * @notice Stops new intents (admin only); settle and refund keep working
     * @dev Only owner can call this function
     */
    function pauseOpen() external onlyOwner {
        openPaused = true;
        emit OpenPausedSet(true);
    }

    /**
     * @notice Resumes new intents (admin only)
     * @dev Only owner can call this function
     */
    function unpauseOpen() external onlyOwner {
        openPaused = false;
        emit OpenPausedSet(false);
    }

    /**
     * @notice Registers a destination with its proof window (admin only)
     * @param destination Destination id
     * @param window Seconds added to `fillDeadline` to get `refundAfter`; 0 unregisters
     * @param isEvm True when the destination is an EVM chain: {openFor} then
     *        requires `recipient` and `outputAsset` to be padded addresses, so an
     *        order nobody could fill there is refused instead of locking the input
     * @dev Only owner can call this function. Capped by {MAX_PROOF_WINDOW}.
     *      Changing it does not move `refundAfter` of already-open intents.
     */
    function setProofWindow(bytes32 destination, uint64 window, bool isEvm) external onlyOwner {
        if (window > MAX_PROOF_WINDOW) revert ProofWindowTooLong();
        proofWindow[destination] = window;
        isEvmDestination[destination] = isEvm;
        emit ProofWindowSet(destination, window, isEvm);
    }

    /**
     * @notice Allows a token with a minimum order size, or disallows it with 0 (admin only)
     * @param token ERC20 address
     * @param amount Minimum `inputAmount` in base units; 0 = not allowed
     * @dev Only owner can call this function
     */
    function setMinInput(address token, uint256 amount) external onlyOwner {
        if (token == address(0)) revert ZeroAddress();
        minInput[token] = amount;
        emit MinInputSet(token, amount);
    }

    /**
     * @notice Grants a ticket signer (admin only)
     * @param signer Dispatcher key address
     * @dev Only owner can call this function
     */
    function addTicketSigner(address signer) external onlyOwner {
        if (signer == address(0)) revert ZeroAddress();
        ticketSigners[signer] = true;
        emit TicketSignerSet(signer, true);
    }

    /**
     * @notice Revokes a ticket signer, effective immediately (admin only)
     * @param signer Dispatcher key address
     * @dev Only owner can call this function. Every ticket that key signed stops
     *      working at once. This is the router's emergency stop for deliveries:
     *      with no live ticket key no new {fill} is possible on this chain,
     *      while {settle} and {refund} of what was already delivered or opened
     *      are untouched. A leaked ticket key can favour or stall fillers (a
     *      ticket for any `deliveryKey` and `repayTo`); it can never move
     *      locked input — that still takes a real delivery under k signatures.
     *      Do not re-grant a revoked key: that revives its unexpired tickets.
     */
    function revokeTicketSigner(address signer) external onlyOwner {
        ticketSigners[signer] = false;
        emit TicketSignerSet(signer, false);
    }

    /**
     * @notice Grants a quote signer (admin only)
     * @param signer Backend key address
     * @dev Only owner can call this function
     */
    function addQuoteSigner(address signer) external onlyOwner {
        if (signer == address(0)) revert ZeroAddress();
        quoteSigners[signer] = true;
        emit QuoteSignerSet(signer, true);
    }

    /**
     * @notice Revokes a quote signer (admin only)
     * @param signer Backend key address
     * @dev Only owner can call this function. Reversible: a quote only approves
     *      terms and price, it never moves funds, so a re-grant resurrects
     *      nothing dangerous.
     */
    function revokeQuoteSigner(address signer) external onlyOwner {
        quoteSigners[signer] = false;
        emit QuoteSignerSet(signer, false);
    }

    /**
     * @notice Sets the fee sink (admin only)
     * @param feeRecipient_ New fee recipient (FeeVault)
     * @dev Only owner can call this function. Neither zero nor this router: a
     *      sink the router cannot pay would strand every swept fee.
     */
    function setFeeRecipient(address feeRecipient_) external onlyOwner {
        _setFeeRecipient(feeRecipient_);
    }

    /**
     * @notice Registers the router that opens intents on an origin chain (admin only)
     * @param originChainId Source chain id
     * @param router Source router address there
     * @dev Only owner can call this function. Write-once per origin chain: a
     *      non-zero entry can never be changed, not to another address and not
     *      back to zero. {fill} keys `filled` on {sourceOrderHash}, which is
     *      derived from this address, so re-pointing it would move every order
     *      of that chain to a hash whose `filled` slot is empty and let the
     *      same order be delivered a second time out of a filler's inventory.
     *      Setting the same address again is a no-op that still emits.
     * @dev A typo is therefore not recoverable by a second call: it costs a
     *      redeployment of this router. Verify the address against the source
     *      chain's deployment record before the first call — a wrong entry
     *      makes every fill from that chain unmatchable.
     */
    function setSourceRouter(uint64 originChainId, address router) external onlyOwner {
        address current = sourceRouter[originChainId];
        if (current != address(0) && current != router) revert SourceRouterAlreadySet();
        sourceRouter[originChainId] = router;
        emit SourceRouterSet(originChainId, router);
    }

    /**
     * @notice Disabled — ownership can never be renounced
     * @dev Every registry and the attestor rotation are owner-only; an ownerless
     *      router could never rotate a leaked attestor key. Use {transferOwnership}.
     */
    function renounceOwnership() public view override onlyOwner {
        revert RenounceDisabled();
    }

    function _setFeeRecipient(address feeRecipient_) private {
        if (feeRecipient_ == address(0)) revert ZeroAddress();
        if (feeRecipient_ == address(this)) revert InvalidFeeRecipient();
        feeRecipient = feeRecipient_;
        emit FeeRecipientSet(feeRecipient_);
    }

    /// @dev Unpads an EVM address from bytes32, rejecting anything in the high 96 bits.
    function _toAddress(bytes32 value) private pure returns (address) {
        if (uint256(value) >> 160 != 0) revert InvalidBytes32Address();
        return address(uint160(uint256(value)));
    }
}
