// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

import "@openzeppelin/contracts-v5/access/Ownable2Step.sol";
import "@openzeppelin/contracts-v5/utils/cryptography/ECDSA.sol";

/**
 * @title AttestorSet
 * @author Cancore Team
 * @notice k-of-n attestor sets with delayed rotation and immediate, permanent
 *         member revocation. Inherited by CancoreRouter to verify fill proofs.
 * @dev Rotation is a config change, not a redeploy: {proposeAttestorSet} creates
 *      a new set that activates after {SET_DELAY}; the previous set keeps
 *      verifying for {GRACE} past that activation. {GRACE} equals the longest
 *      possible intent lifetime ({MAX_FILL_TTL} + {MAX_PROOF_WINDOW}), so a
 *      proof signed by the old set for any intent opened before the new set
 *      went live stays usable until that intent can be refunded — the attestor
 *      never has to re-sign under another setId.
 *      Only one proposal may be pending at a time and a pending one can
 *      be withdrawn with {cancelProposal}, so there is never a moment without
 *      an active set. Because a leaked key would otherwise stay valid for
 *      delay + grace, {revokeAttestor} kills one address at once, in every set,
 *      forever — the same `revokedSigners` pattern FeeVault uses. Every set
 *      carries at least `threshold + 1` members, so a single revocation never
 *      drops a live set below its threshold. Mainnet starts at n=3 / k=2 and
 *      never runs k=1: {MIN_THRESHOLD} is 2 there, and n >= k + 1 then makes 3
 *      the smallest set it can carry. k=1 exists on test networks only.
 *
 *      {SET_DELAY} is the user's protection against a compromised owner, and
 *      it is enforced, not merely made possible: the router lets a set settle
 *      only intents SIGNED after that set was proposed (`settle` rejects
 *      `activeFrom >= order.createdAt + SET_DELAY`), so a hostile set can never
 *      reach an intent whose signature predates its proposal, even one nobody
 *      refunded. Which
 *      set an intent is signed under is a separate, narrower question, and the
 *      router's `attestationSetFor` answers it ({_setLiveAt}) — never
 *      {currentSetId}, which may still be pending.
 *      There is deliberately no delay-free emergency set.
 *      {MIN_THRESHOLD} is fixed at deployment (2 on mainnet) so no later
 *      proposal can drop the quorum to a single key.
 *
 *      Signature arrays must be sorted by recovered signer address, strictly
 *      ascending: one comparison per signature proves uniqueness.
 */
abstract contract AttestorSet is Ownable2Step {
    /**
     * @notice One attestor set
     * @param members Signers of the set, strictly ascending by address
     * @param threshold Minimum number of valid signatures (k)
     * @param activeFrom First moment the set verifies proofs
     * @param retiredAt Moment the set stops verifying; 0 while it is the newest
     * @param supersedes Id of the set this one replaced (0 for genesis)
     */
    struct SetInfo {
        address[] members;
        uint8 threshold;
        uint64 activeFrom;
        uint64 retiredAt;
        uint32 supersedes;
    }

    /**
     * @notice Delay between proposing a set and it becoming active
     * @dev What is enforced, measured from the signed `order.createdAt`
     *      (CAN-1683): the router opens an order only within
     *      `[createdAt, createdAt + MAX_SIG_TTL]`, and {settle} accepts a set
     *      only if it was proposed strictly before `createdAt`
     *      (`activeFrom < createdAt + SET_DELAY`). So no attestor set the user
     *      could not see when signing ever gets to settle the intent — refunded
     *      or not, however late settle is called.
     * @dev Must stay strictly above `MAX_SIG_TTL + GRACE` (52 h), the SIGNER's
     *      exposure; pinned by test. The intent opens at most {MAX_SIG_TTL}
     *      after `createdAt` and can be refunded at most {GRACE} after the
     *      open, so a set proposed at or after the signature is not even active
     *      before the user's refund is available. The weaker `> MAX_SIG_TTL`
     *      is what keeps `attestationSetFor` (the set live at the open) inside
     *      {settle}'s rule; `>= GRACE` also follows.
     */
    uint64 public constant SET_DELAY = 72 hours;

    /**
     * @notice Longest `fillDeadline - now` the router accepts when an intent opens
     * @dev Lives here because {GRACE} is derived from it.
     */
    uint64 public constant MAX_FILL_TTL = 24 hours;

    /**
     * @notice Longest `now - order.createdAt` the router accepts when an intent opens
     * @dev Lives here because {SET_DELAY} is bounded by it. The same 24 h the
     *      signer exposure was sized for before `createdAt` existed, so
     *      {SET_DELAY} keeps its value.
     */
    uint64 public constant MAX_SIG_TTL = 24 hours;

    /**
     * @notice Upper bound of any per-destination proof window
     * @dev Constant, not config: the router owner cannot lock user funds past
     *      `fillDeadline + MAX_PROOF_WINDOW` (protocol audit finding #6).
     */
    uint64 public constant MAX_PROOF_WINDOW = 4 hours;

    /**
     * @notice How long a superseded set keeps verifying after its successor activates
     * @dev The longest intent lifetime (28 h): an intent opened one second
     *      before the successor activates is still covered by the old set until
     *      its `refundAfter`. A leaked key of the old set is handled by
     *      {revokeAttestor}, which is immediate, not by a short grace.
     */
    uint64 public constant GRACE = MAX_FILL_TTL + MAX_PROOF_WINDOW;

    /// @notice Lowest threshold any set may carry, fixed at deployment (mainnet: 2)
    uint8 public immutable MIN_THRESHOLD;

    /// @notice Id of the newest live set (which may still be pending activation)
    uint32 public currentSetId;

    /// @dev Monotonic id counter; cancelled ids are never reused
    uint32 private _lastSetId;

    /// @notice Set records by id; use {getAttestorSet} to read the members array
    mapping(uint32 => SetInfo) internal _sets;

    /// @notice Membership index: setId => attestor => member
    mapping(uint32 => mapping(address => bool)) public isMember;

    /// @notice Attestors revoked forever — never a valid signer, never re-grantable
    mapping(address => bool) public revokedAttestors;

    error EmptySet();
    error InvalidThreshold();
    error ThresholdBelowMinimum();
    error InsufficientRedundancy();
    error UnsortedMembers();
    error AttestorRevoked();
    error AttestorSetNotActive();
    error InsufficientSignatures();
    error UnsortedSigners();
    error NotAttestor();
    error ProposalPending();
    error NoPendingProposal();

    /**
     * @notice Emitted when a set is created (genesis or proposal)
     * @param setId Id of the new set
     * @param members Its signers
     * @param threshold Its k
     * @param activeFrom When it starts verifying
     */
    event AttestorSetProposed(uint32 indexed setId, address[] members, uint8 threshold, uint64 activeFrom);

    /**
     * @notice Emitted when the previous set is given its retirement time
     * @param setId The retiring set
     * @param retiredAt When it stops verifying
     */
    event AttestorSetRetired(uint32 indexed setId, uint64 retiredAt);

    /**
     * @notice Emitted when a pending proposal is withdrawn
     * @param setId The cancelled set; its predecessor is current again
     */
    event AttestorSetCancelled(uint32 indexed setId);

    /// @notice Emitted when an attestor is revoked permanently
    event AttestorRevocation(address indexed attestor);

    /**
     * @dev The genesis set activates immediately: a freshly deployed router
     *      must be able to settle without waiting {SET_DELAY}. Every later set
     *      goes through {proposeAttestorSet} and its delay.
     */
    constructor(address[] memory members, uint8 threshold, uint8 minThreshold) {
        if (minThreshold == 0) revert InvalidThreshold();
        MIN_THRESHOLD = minThreshold;
        _createSet(members, threshold, uint64(block.timestamp), 0);
    }

    /**
     * @notice Reads a set including its members array
     * @param setId The set id
     * @return members Signers, strictly ascending
     * @return threshold k
     * @return activeFrom Activation time
     * @return retiredAt Retirement time, 0 while newest
     */
    function getAttestorSet(uint32 setId)
        external
        view
        returns (address[] memory members, uint8 threshold, uint64 activeFrom, uint64 retiredAt)
    {
        SetInfo storage s = _sets[setId];
        return (s.members, s.threshold, s.activeFrom, s.retiredAt);
    }

    /**
     * @notice Whether a set verifies proofs right now
     * @param setId The set id
     * @return True when `activeFrom <= now` and the set is not yet retired
     */
    function isSetActive(uint32 setId) public view returns (bool) {
        SetInfo storage s = _sets[setId];
        if (s.threshold == 0) return false;
        if (block.timestamp < s.activeFrom) return false;
        return s.retiredAt == 0 || block.timestamp < s.retiredAt;
    }

    /**
     * @notice Proposes the next attestor set (admin only)
     * @param members Signers, strictly ascending by address, none revoked
     * @param threshold k, between {MIN_THRESHOLD} and `members.length - 1`
     * @dev Only owner can call this function. Activates at `now + SET_DELAY`.
     *      Reverts while a previous proposal is still pending — withdraw it with
     *      {cancelProposal} first. The current set retires at the new
     *      activation plus {GRACE} — which is after that activation, so at
     *      every moment at least one set is active.
     */
    function proposeAttestorSet(address[] calldata members, uint8 threshold) external onlyOwner {
        uint32 previous = currentSetId;
        SetInfo storage old = _sets[previous];
        if (old.activeFrom > block.timestamp) revert ProposalPending();

        uint64 activeFrom = uint64(block.timestamp) + SET_DELAY;
        _createSet(members, threshold, activeFrom, previous);

        // Plain assignment, not a max: `previous` is the current set, and the
        // current set never carries a retirement. This line is the only writer
        // of a non-zero `retiredAt`, and it writes it on the PREDECESSOR only;
        // {cancelProposal} clears it again when it hands the role back.
        uint64 retiredAt = activeFrom + GRACE;
        old.retiredAt = retiredAt;
        emit AttestorSetRetired(previous, retiredAt);
    }

    /**
     * @notice Withdraws the pending proposal (admin only)
     * @dev Only owner can call this function. The predecessor becomes current
     *      again with its retirement cleared; the cancelled id is never reused.
     */
    function cancelProposal() external onlyOwner {
        uint32 pending = currentSetId;
        SetInfo storage s = _sets[pending];
        if (s.activeFrom <= block.timestamp) revert NoPendingProposal();

        // Never activates: activeFrom is unreachable and retiredAt equals it.
        s.activeFrom = type(uint64).max;
        s.retiredAt = type(uint64).max;
        uint32 previous = s.supersedes;
        _sets[previous].retiredAt = 0;
        currentSetId = previous;
        emit AttestorSetCancelled(pending);
    }

    /**
     * @notice Revokes an attestor immediately and permanently (admin only)
     * @param attestor The key to kill
     * @dev Only owner can call this function. Takes effect in the same block for
     *      every set the address belongs to, and {proposeAttestorSet} refuses the
     *      address forever after. Thanks to the `threshold + 1` redundancy rule
     *      one revocation never disables a set; propose a replacement set before
     *      revoking a second key of the same set.
     */
    function revokeAttestor(address attestor) external onlyOwner {
        revokedAttestors[attestor] = true;
        emit AttestorRevocation(attestor);
    }

    /**
     * @dev The set that was live at `openedAt`: the largest id whose
     *      `activeFrom` is set and not in the future at that moment. Cancelled
     *      proposals carry `activeFrom = type(uint64).max` and ids that were
     *      never created carry 0, so both fall out without a special case.
     *      Reads no `block.timestamp` and no retirement — deliberately: the
     *      answer must be a function of the intent alone (see the router's
     *      `attestationSetFor`). `openedAt = 0` therefore walks every id and
     *      answers 0, which is what an unknown intent should get.
     */
    function _setLiveAt(uint64 openedAt) internal view returns (uint32 setId) {
        for (setId = currentSetId; setId > 0; setId--) {
            uint64 activeFrom = _sets[setId].activeFrom;
            if (activeFrom != 0 && activeFrom <= openedAt) return setId;
        }
    }

    /**
     * @dev Verifies `sigs` over `digest` against set `setId`. Signers must be
     *      strictly ascending, each a non-revoked member, at least `threshold`
     *      of them; the set must be active at call time. Reverts otherwise.
     */
    function _verifyAttestations(bytes32 digest, uint32 setId, bytes[] calldata sigs) internal view {
        if (!isSetActive(setId)) revert AttestorSetNotActive();
        SetInfo storage s = _sets[setId];
        if (sigs.length < s.threshold) revert InsufficientSignatures();

        address previous = address(0);
        for (uint256 i = 0; i < sigs.length; i++) {
            // Reverts on a malformed signature; also rejects malleable high-s values.
            address signer = ECDSA.recover(digest, sigs[i]);
            if (signer <= previous) revert UnsortedSigners();
            if (!isMember[setId][signer]) revert NotAttestor();
            if (revokedAttestors[signer]) revert AttestorRevoked();
            previous = signer;
        }
    }

    function _createSet(address[] memory members, uint8 threshold, uint64 activeFrom, uint32 supersedes) private {
        if (members.length == 0) revert EmptySet();
        if (threshold == 0 || threshold > members.length) revert InvalidThreshold();
        if (threshold < MIN_THRESHOLD) revert ThresholdBelowMinimum();
        // One revocation must never drop the set below its threshold.
        if (members.length < uint256(threshold) + 1) revert InsufficientRedundancy();

        uint32 setId = ++_lastSetId;
        SetInfo storage s = _sets[setId];
        address previous = address(0);
        for (uint256 i = 0; i < members.length; i++) {
            address m = members[i];
            // Strictly ascending doubles as the zero-address and duplicate check.
            if (m <= previous) revert UnsortedMembers();
            if (revokedAttestors[m]) revert AttestorRevoked();
            isMember[setId][m] = true;
            previous = m;
        }
        s.members = members;
        s.threshold = threshold;
        s.activeFrom = activeFrom;
        s.supersedes = supersedes;
        currentSetId = setId;

        emit AttestorSetProposed(setId, members, threshold, activeFrom);
    }
}
