// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity 0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";

/**
 * BridgeEscrow — the Ethereum leg of the USDC <-> eUSD bridge.
 *
 * This contract is the only thing standing between the pool and everyone,
 * including the operators. It holds no admin key, has no owner, and cannot be
 * upgraded. Value leaves only when k of n notaries have signed for exactly
 * that movement, and for sells only when the payee themselves signed to name
 * the address.
 *
 *   deposit   user locks USDC and names their MobileCoin recipient by hash.
 *             msg.sender is PINNED as the depositor, so a refund can only ever
 *             go back where the money came from — not to an address an
 *             operator picks later.
 *   release   pays a sell. Needs k-of-n AND the payee's own UserBinding
 *             signature. The desk can stall this; it cannot redirect it.
 *   refund    returns a buy deposit to the pinned depositor. k-of-n.
 *   void      burns a paymentId's payout slot. Sell refunds happen off-chain
 *             on MobileCoin, so the ETH-side slot must be closed FIRST or
 *             already-collected release signatures stay spendable forever.
 *   withdraw  moves pool liquidity for rebalancing. k-of-n, nonce-ordered.
 *   rotate    replaces the notary set and bumps the epoch, which invalidates
 *             every signature the old set ever produced.
 *   pause     ANY single notary can halt the contract. Assembling a quorum is
 *             the one thing you cannot do quickly while a key is being abused,
 *             so the halt is 1-of-n and the resume is k-of-n. The halt expires
 *             on its own so a hostile pauser degrades to a nuisance, and
 *             rotate() deliberately still works while paused, so the set can
 *             always evict them.
 *
 * DELIBERATE NON-FEATURES
 *   No owner, no upgrade path, no sweep-everything escape hatch. If this
 *   contract is wrong, the answer is to rotate to a new deployment and
 *   withdraw through the quorum, in public, one signature at a time.
 *
 *      deposit ─────────────────► [ pool ] ─────► release  (k-of-n + payee sig)
 *                                    │  ▲
 *                  refund (k-of-n) ◄─┘  └─ withdraw (k-of-n, nonce)
 *
 *      paymentId slots:  depositUsed[id] ── set by deposit
 *                        payoutUsed[id]  ── set by release | refund | void
 *      Two disjoint maps: a stranger cannot brick a sell by front-running a
 *      dust deposit under that sell's id.
 */
contract BridgeEscrow {
    using SafeERC20 for IERC20;

    // -----------------------------------------------------------------------
    // Types. Wire-identical to packages/bridge-attest/src/eip712.mjs.
    // -----------------------------------------------------------------------

    enum Action {
        RELEASE,
        REFUND,
        VOID
    }

    bytes32 public constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    bytes32 public constant NOTARY_APPROVAL_TYPEHASH = keccak256(
        "NotaryApproval(bytes32 snapshotHash,uint64 paymentId,uint8 action,bytes32 depositRef,uint256 amount,address recipient,uint64 epoch,uint64 deadline)"
    );

    bytes32 public constant USER_BINDING_TYPEHASH = keccak256("UserBinding(uint64 paymentId,address ethRecipient)");

    /**
     * The depositor's own statement that they did not get what they paid for.
     *
     * Nothing on either chain proves a buy's eUSD was sent: MobileCoin payments
     * go to a private address, so a notary reading its own view can see money
     * arrive but never see it leave. Every notary-side refund rule fails in that
     * blind spot, and the two obvious remedies fail in opposite directions —
     * refusing on an attestation strands a user whose payout merely FAILED,
     * while voiding on completion lets a hostile desk burn the payout slot
     * before any eUSD moves.
     *
     * The depositor is the only party who can observe the outcome, so the
     * decision is theirs. This mirrors UserBinding on release(): both verbs now
     * require k-of-n AND the signature of the person the money is moving to.
     */
    bytes32 public constant REFUND_CLAIM_TYPEHASH =
        keccak256("RefundClaim(uint64 paymentId,address depositor)");

    bytes32 public constant WITHDRAW_APPROVAL_TYPEHASH = keccak256(
        "WithdrawApproval(address destination,uint256 amount,uint64 nonce,uint64 epoch,uint64 deadline)"
    );

    bytes32 public constant ROTATE_APPROVAL_TYPEHASH =
        keccak256("RotateApproval(bytes32 newSetHash,uint8 newThreshold,uint64 newEpoch,uint64 deadline)");

    /// Governance actions get their OWN typehashes. Reusing WithdrawApproval
    /// for setCap made the two byte-identical whenever destination ==
    /// address(this) and amount == newCap, so an observed setCap quorum could
    /// be front-run as withdraw(address(this), newCap, ...) — burning the
    /// nonce, inflating totalWithdrawn, and permanently corrupting the pool
    /// accounting with no admin key to repair it.
    bytes32 public constant SET_CAP_APPROVAL_TYPEHASH =
        keccak256("SetCapApproval(uint256 newCap,uint64 nonce,uint64 epoch,uint64 deadline)");

    bytes32 public constant UNPAUSE_APPROVAL_TYPEHASH =
        keccak256("UnpauseApproval(uint64 nonce,uint64 epoch,uint64 deadline)");

    /// A single notary's halt lasts this long unless renewed. Long enough to
    /// run a rotation ceremony, short enough that a lost key is not a coffin.
    uint64 public constant PAUSE_DURATION = 72 hours;

    struct Deposit {
        address depositor;
        uint256 amount;
    }

    // -----------------------------------------------------------------------
    // State
    // -----------------------------------------------------------------------

    IERC20 public immutable token;
    bytes32 public immutable domainSeparator;

    address[] private _notaries; // strictly ascending, no duplicates
    uint8 public threshold;
    uint64 public epoch;

    /// Ceiling on pooled value. Mainnet testing with real money is only
    /// tolerable if the blast radius is bounded by the contract itself
    /// rather than by everyone remembering to keep amounts small.
    uint256 public escrowCap;

    mapping(uint64 => Deposit) private _deposits;
    mapping(uint64 => bool) public depositUsed;
    mapping(uint64 => bool) public payoutUsed;

    uint64 public withdrawNonce;
    uint64 public pausedUntil;

    // Running totals. Only ever move in one direction, so the solvency
    // invariant is checkable by anyone with an archive node.
    uint256 public totalDeposited;
    uint256 public totalReleased;
    uint256 public totalRefunded;
    uint256 public totalWithdrawn;
    /// Operator liquidity seeded via fund(). Sells pay USDC that no buy
    /// deposited, so without this the outflow totals overtake totalDeposited
    /// and expectedBalance() underflows — which reverts deposit() through the
    /// cap check and bricks the buy lane permanently, with no owner to fix it.
    uint256 public totalSeeded;

    // -----------------------------------------------------------------------
    // Events
    // -----------------------------------------------------------------------

    event Deposited(uint64 indexed paymentId, address indexed depositor, uint256 amount, bytes32 mcRecipientHash);
    event Released(uint64 indexed paymentId, address indexed recipient, uint256 amount);
    event Refunded(uint64 indexed paymentId, address indexed depositor, uint256 amount);
    event Voided(uint64 indexed paymentId);
    event Withdrawn(address indexed destination, uint256 amount, uint64 nonce);
    event Rotated(uint64 indexed newEpoch, address[] notaries, uint8 threshold);
    event Paused(address indexed notary, uint64 until);
    event Unpaused(uint64 epochAtUnpause);
    event CapChanged(uint256 newCap);
    event Funded(address indexed from, uint256 amount);

    // -----------------------------------------------------------------------
    // Errors
    // -----------------------------------------------------------------------

    error NotNotary();
    error IsPaused();
    error NotPaused();
    error ZeroAmount();
    error CapExceeded();
    error DepositIdUsed();
    error PayoutIdUsed();
    error UnknownDeposit();
    error QuorumNotMet();
    error SignersUnordered();
    error SignerNotNotary();
    error ApprovalExpired();
    error WrongEpoch();
    error WrongAction();
    error MismatchedApproval();
    error RecipientNotBound();
    /// The pinned depositor has not signed a RefundClaim for this paymentId.
    error DepositorNotClaimed();
    error BadNotarySet();
    error BadThreshold();
    error BadNonce();
    error EpochNotAdvancing();

    // -----------------------------------------------------------------------
    // Construction
    // -----------------------------------------------------------------------

    constructor(IERC20 token_, address[] memory notaries_, uint8 threshold_, uint256 escrowCap_) {
        _requireValidSet(notaries_, threshold_);
        token = token_;
        _notaries = notaries_;
        threshold = threshold_;
        escrowCap = escrowCap_;
        epoch = 1;
        domainSeparator = keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH,
                keccak256(bytes("KyotoBridge")),
                keccak256(bytes("1")),
                block.chainid,
                address(this)
            )
        );
    }

    // -----------------------------------------------------------------------
    // Views
    // -----------------------------------------------------------------------

    function notaries() external view returns (address[] memory) {
        return _notaries;
    }

    function notaryCount() external view returns (uint256) {
        return _notaries.length;
    }

    function depositOf(uint64 paymentId) external view returns (address depositor, uint256 amount) {
        Deposit memory d = _deposits[paymentId];
        return (d.depositor, d.amount);
    }

    function paused() public view returns (bool) {
        return block.timestamp < pausedUntil;
    }

    function isNotary(address who) public view returns (bool) {
        address[] memory set = _notaries;
        for (uint256 i = 0; i < set.length; ++i) {
            if (set[i] == who) return true;
        }
        return false;
    }

    /**
     * What the pool must hold at minimum. Anyone can check this against
     * balanceOf() without trusting an operator's dashboard; a shortfall is
     * proof of a bug, and a surplus is only ever an unsolicited donation.
     */
    function expectedBalance() public view returns (uint256) {
        uint256 owed = totalDeposited + totalSeeded;
        uint256 paid = totalReleased + totalRefunded + totalWithdrawn;
        // Clamped rather than allowed to underflow. A revert here would
        // propagate into deposit()'s cap check and take the whole buy lane
        // down; reporting zero lets the reconciler see and alert on the
        // shortfall instead.
        return owed > paid ? owed - paid : 0;
    }

    // -----------------------------------------------------------------------
    // Deposit (buys)
    // -----------------------------------------------------------------------

    /**
     * Lock USDC for a buy. The caller becomes the pinned refund destination:
     * a later refund pays msg.sender and nothing else, so an operator who
     * wanted to redirect a refund would have to redirect it to the person who
     * already had the money.
     *
     * A paymentId can be deposited against exactly once. Sells never touch
     * this map, so a stranger cannot consume a live sell's id with dust.
     */
    function deposit(uint64 paymentId, uint256 amount, bytes32 mcRecipientHash) external {
        if (paused()) revert IsPaused();
        if (amount == 0) revert ZeroAmount();
        if (depositUsed[paymentId]) revert DepositIdUsed();

        // Cap on pooled value, measured against what the pool is meant to
        // hold rather than its raw balance, so a donation cannot shrink the
        // room available to real deposits.
        if (expectedBalance() + amount > escrowCap) revert CapExceeded();

        depositUsed[paymentId] = true;
        _deposits[paymentId] = Deposit({depositor: msg.sender, amount: amount});
        totalDeposited += amount;

        // Balance-delta accounting: a fee-on-transfer or rebasing token would
        // otherwise let the recorded amount exceed what actually arrived.
        uint256 before = token.balanceOf(address(this));
        token.safeTransferFrom(msg.sender, address(this), amount);
        uint256 received = token.balanceOf(address(this)) - before;
        if (received != amount) revert ZeroAmount();

        emit Deposited(paymentId, msg.sender, amount, mcRecipientHash);
    }

    /**
     * Seed the pool so sells can be paid.
     *
     * Permissionless on purpose: paying money IN needs no authorisation, and
     * anyone willing to fund the bridge may. It is credited to the accounting
     * rather than left as an anonymous donation so expectedBalance() reflects
     * what the pool actually owes against what it actually holds.
     */
    function fund(uint256 amount) external {
        if (amount == 0) revert ZeroAmount();
        totalSeeded += amount;
        uint256 before = token.balanceOf(address(this));
        token.safeTransferFrom(msg.sender, address(this), amount);
        if (token.balanceOf(address(this)) - before != amount) revert ZeroAmount();
        emit Funded(msg.sender, amount);
    }

    // -----------------------------------------------------------------------
    // Payouts
    // -----------------------------------------------------------------------

    /**
     * Pay a sell. Requires k-of-n notary approvals AND a UserBinding signed by
     * the recipient themselves. Anyone may submit; the submitter is just
     * paying gas, which is why a user who holds their snapshot and the
     * approval set can complete their own order without the desk's help.
     */
    function release(
        uint64 paymentId,
        bytes32 snapshotHash,
        bytes32 depositRef,
        uint256 amount,
        address recipient,
        uint64 deadline,
        bytes calldata userBinding,
        bytes[] calldata signatures
    ) external {
        if (paused()) revert IsPaused();
        if (amount == 0) revert ZeroAmount();
        if (payoutUsed[paymentId]) revert PayoutIdUsed();

        // The payee named themselves. Without this the quorum alone decides
        // where sell proceeds land, and "the desk cannot redirect a payout"
        // would be a policy promise instead of a property of the contract.
        // SignatureChecker, not ECDSA.recover: a Safe or a 4337 account has no
        // private key to recover from, so a raw ecrecover would make every
        // smart-contract wallet unable to receive a sell payout. EOAs take the
        // identical path; contracts fall through to EIP-1271.
        bytes32 bindingDigest =
            _digest(keccak256(abi.encode(USER_BINDING_TYPEHASH, paymentId, recipient)));
        if (!SignatureChecker.isValidSignatureNow(recipient, bindingDigest, userBinding)) {
            revert RecipientNotBound();
        }

        _requireQuorum(
            _approvalStructHash(snapshotHash, paymentId, Action.RELEASE, depositRef, amount, recipient, deadline),
            deadline,
            signatures
        );

        payoutUsed[paymentId] = true;
        totalReleased += amount;
        token.safeTransfer(recipient, amount);

        emit Released(paymentId, recipient, amount);
    }

    /**
     * The depositor's own signature over (paymentId, depositor).
     *
     * Extracted so refund() stays under the stack limit, and because naming it
     * makes the symmetry with release()'s binding check legible: both verbs
     * require the signature of the party the money is moving to.
     *
     * SignatureChecker rather than ECDSA.recover so a Safe or 4337 account can
     * claim its own refund; an EOA takes the identical path.
     */
    function _requireDepositorClaim(uint64 paymentId, address depositor, bytes calldata claim) internal view {
        bytes32 digest = _digest(keccak256(abi.encode(REFUND_CLAIM_TYPEHASH, paymentId, depositor)));
        if (!SignatureChecker.isValidSignatureNow(depositor, digest, claim)) {
            revert DepositorNotClaimed();
        }
    }

    /**
     * Return a buy deposit to the address that made it.
     *
     * Two things decide this and they are deliberately different parties. The
     * quorum attests that the order is dead; the DEPOSITOR attests that they
     * never received their eUSD. Neither alone is enough, which is what makes
     * this symmetric with release() rather than a quorum-only power.
     *
     * The recipient is read from storage, never from calldata, so there is no
     * argument for a quorum to get wrong and no address for an operator to
     * substitute — and the claim must be signed by exactly that pinned address,
     * so a refund cannot be triggered on someone else's behalf.
     */
    function refund(
        uint64 paymentId,
        bytes32 snapshotHash,
        bytes32 depositRef,
        uint64 deadline,
        bytes calldata depositorClaim,
        bytes[] calldata signatures
    )
        external
    {
        if (paused()) revert IsPaused();
        if (payoutUsed[paymentId]) revert PayoutIdUsed();

        Deposit memory d = _deposits[paymentId];
        if (d.depositor == address(0)) revert UnknownDeposit();

        _requireDepositorClaim(paymentId, d.depositor, depositorClaim);

        _requireQuorum(
            _approvalStructHash(snapshotHash, paymentId, Action.REFUND, depositRef, d.amount, d.depositor, deadline),
            deadline,
            signatures
        );

        payoutUsed[paymentId] = true;
        totalRefunded += d.amount;
        token.safeTransfer(d.depositor, d.amount);

        emit Refunded(paymentId, d.depositor, d.amount);
    }

    /**
     * Close a paymentId's payout slot without paying anything.
     *
     * Sells are refunded in eUSD on MobileCoin, which this contract cannot
     * see. If the slot stayed open, any release signatures already gathered
     * would remain valid and the pool could be drained for an order that was
     * already made whole. void() is therefore a precondition for the
     * off-chain refund, not a cleanup step after it.
     *
     * Callable while paused: closing an exposure is never the dangerous
     * direction.
     */
    function void(uint64 paymentId, bytes32 snapshotHash, uint64 deadline, bytes[] calldata signatures) external {
        if (payoutUsed[paymentId]) revert PayoutIdUsed();

        _requireQuorum(
            _approvalStructHash(snapshotHash, paymentId, Action.VOID, bytes32(0), 0, address(0), deadline),
            deadline,
            signatures
        );

        payoutUsed[paymentId] = true;
        emit Voided(paymentId);
    }

    // -----------------------------------------------------------------------
    // Treasury
    // -----------------------------------------------------------------------

    /**
     * Move pool liquidity. The destination allowlist lives in each notary's
     * own config, not here: an on-chain list would have to be governed by the
     * same quorum that signs the withdrawal, which buys nothing. The nonce
     * makes withdrawals strictly ordered so a replayed or reordered approval
     * cannot double-spend.
     */
    function withdraw(address destination, uint256 amount, uint64 nonce, uint64 deadline, bytes[] calldata signatures)
        external
    {
        if (paused()) revert IsPaused();
        if (amount == 0) revert ZeroAmount();
        if (nonce != withdrawNonce) revert BadNonce();

        bytes32 structHash =
            keccak256(abi.encode(WITHDRAW_APPROVAL_TYPEHASH, destination, amount, nonce, epoch, deadline));
        _requireQuorum(structHash, deadline, signatures);

        withdrawNonce = nonce + 1;
        totalWithdrawn += amount;
        token.safeTransfer(destination, amount);

        emit Withdrawn(destination, amount, nonce);
    }

    // -----------------------------------------------------------------------
    // Governance
    // -----------------------------------------------------------------------

    /**
     * Replace the notary set and bump the epoch. Every approval the old set
     * signed stops verifying the moment this lands, because epoch is a field
     * inside NotaryApproval.
     *
     * Works while paused ON PURPOSE. Rotation is the remedy for a notary who
     * is pausing in bad faith; if a pause could block it, one key could
     * freeze the pool for as long as it kept renewing.
     */
    function rotate(address[] calldata newSet, uint8 newThreshold, uint64 newEpoch, uint64 deadline, bytes[] calldata signatures)
        external
    {
        _requireValidSet(newSet, newThreshold);
        if (newEpoch <= epoch) revert EpochNotAdvancing();

        bytes32 structHash = keccak256(
            abi.encode(
                ROTATE_APPROVAL_TYPEHASH, keccak256(abi.encode(newSet)), newThreshold, newEpoch, deadline
            )
        );
        _requireQuorum(structHash, deadline, signatures);

        _notaries = newSet;
        threshold = newThreshold;
        epoch = newEpoch;

        emit Rotated(newEpoch, newSet, newThreshold);
    }

    /// Any single notary halts everything that moves value outward.
    function pause() external {
        if (!isNotary(msg.sender)) revert NotNotary();
        uint64 until = uint64(block.timestamp) + PAUSE_DURATION;
        pausedUntil = until;
        emit Paused(msg.sender, until);
    }

    /// Resuming takes a quorum. Reuses the withdraw nonce so a resume approval
    /// cannot be replayed after a later pause.
    function unpause(uint64 deadline, bytes[] calldata signatures) external {
        if (!paused()) revert NotPaused();

        bytes32 structHash = keccak256(abi.encode(UNPAUSE_APPROVAL_TYPEHASH, withdrawNonce, epoch, deadline));
        _requireQuorum(structHash, deadline, signatures);

        withdrawNonce += 1;
        pausedUntil = 0;
        emit Unpaused(epoch);
    }

    /// Adjust the pooled-value ceiling. Same nonce discipline as unpause.
    function setCap(uint256 newCap, uint64 deadline, bytes[] calldata signatures) external {
        bytes32 structHash =
            keccak256(abi.encode(SET_CAP_APPROVAL_TYPEHASH, newCap, withdrawNonce, epoch, deadline));
        _requireQuorum(structHash, deadline, signatures);

        withdrawNonce += 1;
        escrowCap = newCap;
        emit CapChanged(newCap);
    }

    // -----------------------------------------------------------------------
    // Internals
    // -----------------------------------------------------------------------

    function _approvalStructHash(
        bytes32 snapshotHash,
        uint64 paymentId,
        Action action,
        bytes32 depositRef,
        uint256 amount,
        address recipient,
        uint64 deadline
    ) internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                NOTARY_APPROVAL_TYPEHASH,
                snapshotHash,
                paymentId,
                uint8(action),
                depositRef,
                amount,
                recipient,
                epoch,
                deadline
            )
        );
    }

    function _digest(bytes32 structHash) internal view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator, structHash));
    }

    /**
     * k-of-n over one struct hash.
     *
     * Signatures must arrive ordered by STRICTLY ASCENDING recovered signer.
     * That single rule is what makes the threshold real: a repeated signature
     * recovers the same address, which is not greater than its predecessor,
     * so one compromised key can never satisfy a threshold alone. Sorting is
     * the caller's job; a verifier that reorders its own input is a verifier
     * that can be argued with.
     *
     * ECDSA.recover rejects malleable (high-s) signatures and reverts on
     * recovery failure, so a flipped-s copy of a valid signature is not a
     * second signer either.
     */
    function _requireQuorum(bytes32 structHash, uint64 deadline, bytes[] calldata signatures) internal view {
        if (block.timestamp > deadline) revert ApprovalExpired();
        if (signatures.length < threshold) revert QuorumNotMet();

        bytes32 dig = _digest(structHash);
        address last = address(0);

        for (uint256 i = 0; i < signatures.length; ++i) {
            address signer = ECDSA.recover(dig, signatures[i]);
            if (signer <= last) revert SignersUnordered();
            if (!isNotary(signer)) revert SignerNotNotary();
            last = signer;
        }
    }

    /// A set must be non-empty, strictly ascending (hence duplicate-free), and
    /// carry a threshold that neither trivially passes nor can never be met.
    function _requireValidSet(address[] memory set, uint8 threshold_) internal pure {
        if (set.length == 0) revert BadNotarySet();
        if (threshold_ == 0 || threshold_ > set.length) revert BadThreshold();
        address last = address(0);
        for (uint256 i = 0; i < set.length; ++i) {
            if (set[i] <= last) revert BadNotarySet();
            last = set[i];
        }
    }
}
