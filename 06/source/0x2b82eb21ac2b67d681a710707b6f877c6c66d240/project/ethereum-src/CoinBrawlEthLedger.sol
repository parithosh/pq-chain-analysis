// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

interface ICoinBrawlRoundFeed {
    function decimals() external view returns (uint8);
    function getRoundData(uint80 roundId) external view returns (uint80, int256, uint256, uint256, uint80);
}

/// @title CoinBrawl ETH ledger for instant stakes.
/// @notice Players deposit ETH once. Duels are played off-chain: each side authorises its stake with a
/// wallet signature (one-off) or with a browser session key that the wallet authorised through a
/// capped, expiring SessionGrant. The grant is either signed (EIP-712) or registered on-chain by the
/// player's own transaction (depositWithSession: one wallet confirmation deposits and authorises). The immutable server key signs only outcomes and withdrawal
/// co-signatures. Anyone may settle signed duels in batches. Without the server, a player exits after
/// the immutable exit delay; during that delay opponents can still settle duels they can prove.
/// @dev No administrator, upgrade, pause, rescue or fee change. Fees accrue to an immutable recipient (pull).
contract CoinBrawlEthLedger is EIP712, ReentrancyGuard {
    struct SessionGrant { address player; address sessionKey; uint256 maxTotalUsd; uint256 maxPerDuelUsd; uint64 issuedAt; uint64 expiresAt; uint256 nonce; }
    struct StakeIntent { bytes32 matchId; address player; address opponent; uint256 usdStake; uint256 stakeWei; uint80 priceRound; uint64 deadline; uint256 grantNonce; }
    struct Result { bytes32 matchId; bytes32 intentA; bytes32 intentB; address winner; bytes32 replayHash; }
    struct Withdrawal { address player; address receiver; uint256 amount; uint256 nonce; uint64 deadline; }
    /// @dev Three authorisations share this shape:
    ///  - wallet one-off: grant.sessionKey == 0 and grantSignature empty; `signature` is the player's (EOA or ERC-1271).
    ///  - signed grant: grantSignature is the player's EIP-712 signature of `grant`; `signature` is the session key's.
    ///  - registered grant: grant.sessionKey != 0 and grantSignature empty; `grant` must equal a grant the player
    ///    registered with depositWithSession (looked up by its EIP-712 struct hash); `signature` is the session key's.
    struct SignedIntent { StakeIntent intent; bytes signature; SessionGrant grant; bytes grantSignature; }
    struct Settlement { SignedIntent a; SignedIntent b; Result result; bytes resultSignature; }
    struct Revocation { uint256 floor; uint256 nextFloor; uint256 nextAt; }

    bytes32 public constant GRANT_TYPEHASH = keccak256("SessionGrant(address player,address sessionKey,uint256 maxTotalUsd,uint256 maxPerDuelUsd,uint64 issuedAt,uint64 expiresAt,uint256 nonce)");
    bytes32 public constant INTENT_TYPEHASH = keccak256("StakeIntent(bytes32 matchId,address player,address opponent,uint256 usdStake,uint256 stakeWei,uint80 priceRound,uint64 deadline,uint256 grantNonce)");
    bytes32 public constant RESULT_TYPEHASH = keccak256("Result(bytes32 matchId,bytes32 intentA,bytes32 intentB,address winner,bytes32 replayHash)");
    bytes32 public constant WITHDRAWAL_TYPEHASH = keccak256("Withdrawal(address player,address receiver,uint256 amount,uint256 nonce,uint64 deadline)");

    uint256 public constant ETHEREUM_CHAIN_ID = 1;
    address public constant ETH_USD_FEED = 0x5f4eC3Df9cbd43714FE2740f5E3616155c5b8419;
    uint256 public constant MIN_USD_STAKE = 5_000_000;
    uint256 public constant ABSOLUTE_MAX_USD_STAKE = 100_000_000_000;
    uint256 public constant USD_STAKE_STEP = 10_000;
    uint256 public constant FEE_THRESHOLD_POT = 50_000_000;
    uint16 public constant LOW_FEE_BPS = 500;
    uint16 public constant HIGH_FEE_BPS = 1000;
    uint256 public constant MAX_SESSION_DURATION = 30 days;
    uint256 public constant MAX_ORACLE_AGE = 7200;
    uint256 public constant MAX_INTENT_LIFETIME = 3 days;
    uint256 public constant REVOCATION_DELAY = 1 hours;
    uint256 public constant MIN_EXIT_DELAY = 24 hours;
    uint256 public constant MAX_EXIT_DELAY = 72 hours;

    address public immutable resultSigner;
    address public immutable feeRecipient;
    uint256 public immutable maxUsdStake;
    uint256 public immutable exitDelay;

    mapping(address => uint256) public balanceOf;
    uint256 public totalBalances;
    uint256 public accruedFees;
    mapping(bytes32 => bool) public settled;
    mapping(address => uint256) public withdrawalNonce;
    mapping(address => uint256) public exitAvailableAt;
    mapping(bytes32 => uint256) private _grantSpent;
    mapping(address => Revocation) private _revocations;
    /// @notice Grants registered on-chain by their player (EIP-712 struct hash => registered).
    mapping(bytes32 => bool) public registeredGrant;
    /// @notice Nonce the next registered grant of a player receives (never below a pending revocation floor).
    mapping(address => uint256) public nextSessionNonce;

    error UnsupportedChain(); error InvalidConfiguration(); error IncorrectAmount(); error InsufficientBalance();
    error InvalidStake(); error InvalidPrice(); error InvalidSettlement(); error InvalidResult(); error InvalidSignature();
    error InvalidGrant(); error GrantOutsideWindow(); error SessionLimit(); error IntentExpired();
    error NotPlayer(); error InvalidReceiver(); error PermitExpired(); error InvalidPermit(); error NothingToWithdraw();
    error ExitPending(); error NoExit(); error ExitNotReady(); error InvalidRevocation(); error TransferFailed();

    event Deposited(address indexed player, uint256 amount, uint256 balance);
    event Withdrawn(address indexed player, address indexed receiver, uint256 amount, uint256 nonce);
    event DuelSettled(bytes32 indexed matchId, address indexed winner, address indexed loser, uint256 stakeWei, uint256 fee, uint256 usdStake, bytes32 replayHash);
    event DuelDrawn(bytes32 indexed matchId, bytes32 replayHash);
    event SettlementSkipped(bytes32 indexed matchId);
    event ExitRequested(address indexed player, uint256 availableAt);
    event ExitCancelled(address indexed player);
    event ExitFinalized(address indexed player, address indexed receiver, uint256 amount);
    event SessionsRevoked(address indexed player, uint256 nonceFloor, uint256 effectiveAt);
    event SessionRegistered(address indexed player, address indexed sessionKey, uint256 nonce, uint64 issuedAt, uint64 expiresAt, uint256 maxTotalUsd, uint256 maxPerDuelUsd);
    event FeesClaimed(address indexed recipient, uint256 amount);

    constructor(address signer, address treasury, uint256 maxStakeUsd, uint256 exitDelaySeconds) EIP712("CoinBrawl ETH Ledger", "1") {
        _checkChain();
        if (signer == address(0) || signer.code.length != 0 || treasury == address(0) || treasury == signer ||
            signer == ETH_USD_FEED || treasury == ETH_USD_FEED || treasury == address(this) ||
            maxStakeUsd < MIN_USD_STAKE || maxStakeUsd > ABSOLUTE_MAX_USD_STAKE || maxStakeUsd % USD_STAKE_STEP != 0 ||
            exitDelaySeconds < MIN_EXIT_DELAY || exitDelaySeconds > MAX_EXIT_DELAY ||
            ETH_USD_FEED.code.length == 0 || ICoinBrawlRoundFeed(ETH_USD_FEED).decimals() != 8) revert InvalidConfiguration();
        resultSigner = signer;
        feeRecipient = treasury;
        maxUsdStake = maxStakeUsd;
        exitDelay = exitDelaySeconds;
    }

    modifier ethereumOnly() { _checkChain(); _; }
    function _checkChain() private view { if (block.chainid != ETHEREUM_CHAIN_ID) revert UnsupportedChain(); }

    // ----- Hashing (public so clients can cross-check their EIP-712 encoding) -----
    function hashGrant(SessionGrant calldata g) public pure returns (bytes32) {
        return keccak256(abi.encode(GRANT_TYPEHASH, g.player, g.sessionKey, g.maxTotalUsd, g.maxPerDuelUsd, g.issuedAt, g.expiresAt, g.nonce));
    }
    function hashIntent(StakeIntent calldata i) public pure returns (bytes32) {
        return keccak256(abi.encode(INTENT_TYPEHASH, i.matchId, i.player, i.opponent, i.usdStake, i.stakeWei, i.priceRound, i.deadline, i.grantNonce));
    }
    function hashResult(Result calldata r) public pure returns (bytes32) {
        return keccak256(abi.encode(RESULT_TYPEHASH, r.matchId, r.intentA, r.intentB, r.winner, r.replayHash));
    }
    function hashWithdrawal(Withdrawal calldata w) public pure returns (bytes32) {
        return keccak256(abi.encode(WITHDRAWAL_TYPEHASH, w.player, w.receiver, w.amount, w.nonce, w.deadline));
    }
    function digest(bytes32 structHash) external view returns (bytes32) { return _hashTypedDataV4(structHash); }

    // ----- Views -----
    /// @param usdPot Total pot in micro-USD (both stakes).
    function feeForPot(uint256 usdPot) public pure returns (uint16) { return usdPot <= FEE_THRESHOLD_POT ? LOW_FEE_BPS : HIGH_FEE_BPS; }
    function stakeWeiFor(uint256 usdStake, uint256 price) public pure returns (uint256) { return Math.mulDiv(usdStake, 1e20, price, Math.Rounding.Ceil); }
    function grantSpent(address player, uint256 nonce) external view returns (uint256) { return _grantSpent[keccak256(abi.encode(player, nonce))]; }
    function sessionFloor(address player) public view returns (uint256) {
        Revocation storage r = _revocations[player];
        return r.nextAt != 0 && block.timestamp >= r.nextAt ? r.nextFloor : r.floor;
    }
    function pendingRevocation(address player) external view returns (uint256 nonceFloor, uint256 effectiveAt) {
        Revocation storage r = _revocations[player];
        return block.timestamp >= r.nextAt ? (0, 0) : (r.nextFloor, r.nextAt);
    }

    // ----- Deposits and withdrawals -----
    function deposit() external payable ethereumOnly nonReentrant {
        if (msg.value == 0) revert IncorrectAmount();
        balanceOf[msg.sender] += msg.value; totalBalances += msg.value;
        emit Deposited(msg.sender, msg.value, balanceOf[msg.sender]);
    }
    /// @notice Cooperative withdrawal: the player's own transaction plus a server co-signature that the
    /// amount is free of running or unsettled duels.
    function withdraw(Withdrawal calldata w, bytes calldata serverSignature) external ethereumOnly nonReentrant {
        _withdraw(w, serverSignature);
    }
    /// @notice Settles the player's finished duels first, then withdraws, in one transaction.
    function settleAndWithdraw(Settlement[] calldata batch, Withdrawal calldata w, bytes calldata serverSignature) external ethereumOnly nonReentrant {
        for (uint256 i; i < batch.length; ++i) _settle(batch[i]);
        _withdraw(w, serverSignature);
    }
    function _withdraw(Withdrawal calldata w, bytes calldata serverSignature) private {
        if (msg.sender != w.player) revert NotPlayer();
        if (w.receiver == address(0) || w.receiver == address(this)) revert InvalidReceiver();
        if (block.timestamp > w.deadline) revert PermitExpired();
        if (w.amount == 0) revert NothingToWithdraw();
        if (w.nonce != withdrawalNonce[w.player]) revert InvalidPermit();
        if (ECDSA.recover(_hashTypedDataV4(hashWithdrawal(w)), serverSignature) != resultSigner) revert InvalidSignature();
        withdrawalNonce[w.player] = w.nonce + 1;
        _debit(w.player, w.amount);
        _send(w.receiver, w.amount);
        emit Withdrawn(w.player, w.receiver, w.amount, w.nonce);
    }

    // ----- Escape hatch (no server needed) -----
    /// @notice Starts the exit delay. Opponents can still settle duels they can prove until it ends.
    function requestExit() external ethereumOnly nonReentrant {
        if (exitAvailableAt[msg.sender] != 0) revert ExitPending();
        uint256 at = block.timestamp + exitDelay;
        exitAvailableAt[msg.sender] = at;
        emit ExitRequested(msg.sender, at);
    }
    function cancelExit() external ethereumOnly nonReentrant {
        if (exitAvailableAt[msg.sender] == 0) revert NoExit();
        exitAvailableAt[msg.sender] = 0;
        emit ExitCancelled(msg.sender);
    }
    function finalizeExit(address receiver) external ethereumOnly nonReentrant {
        uint256 at = exitAvailableAt[msg.sender];
        if (at == 0) revert NoExit();
        if (block.timestamp < at) revert ExitNotReady();
        if (receiver == address(0) || receiver == address(this)) revert InvalidReceiver();
        uint256 amount = balanceOf[msg.sender];
        if (amount == 0) revert NothingToWithdraw();
        exitAvailableAt[msg.sender] = 0;
        _debit(msg.sender, amount);
        _send(receiver, amount);
        emit ExitFinalized(msg.sender, receiver, amount);
    }

    // ----- Sessions -----
    /// @notice One wallet confirmation that deposits msg.value (may be 0 to only renew) and registers a fresh
    /// session grant for msg.sender: issuedAt = now, a new nonce, the given key, limits and expiry (<= 30 days).
    /// Earlier registered grants stay valid until they expire or are revoked, so finished duels still settle.
    function depositWithSession(address sessionKey, uint64 expiresAt, uint256 maxTotalUsd, uint256 maxPerDuelUsd) external payable ethereumOnly nonReentrant returns (uint256 nonce) {
        if (sessionKey == address(0) || sessionKey == msg.sender || expiresAt <= block.timestamp || expiresAt - block.timestamp > MAX_SESSION_DURATION ||
            maxPerDuelUsd < MIN_USD_STAKE || maxPerDuelUsd > maxTotalUsd) revert InvalidGrant();
        if (msg.value != 0) {
            balanceOf[msg.sender] += msg.value; totalBalances += msg.value;
            emit Deposited(msg.sender, msg.value, balanceOf[msg.sender]);
        }
        nonce = nextSessionNonce[msg.sender];
        uint256 pendingFloor = _revocations[msg.sender].nextFloor;
        if (pendingFloor > nonce) nonce = pendingFloor;
        nextSessionNonce[msg.sender] = nonce + 1;
        uint64 issuedAt = uint64(block.timestamp);
        registeredGrant[keccak256(abi.encode(GRANT_TYPEHASH, msg.sender, sessionKey, maxTotalUsd, maxPerDuelUsd, issuedAt, expiresAt, nonce))] = true;
        emit SessionRegistered(msg.sender, sessionKey, nonce, issuedAt, expiresAt, maxTotalUsd, maxPerDuelUsd);
    }
    /// @notice Invalidates every grant with a nonce below `newFloor` after REVOCATION_DELAY, which leaves
    /// time to settle duels already played (a loser cannot revoke to escape a finished duel).
    function revokeSessions(uint256 newFloor) external ethereumOnly nonReentrant {
        Revocation storage r = _revocations[msg.sender];
        uint256 current = sessionFloor(msg.sender);
        if (newFloor <= current || (block.timestamp < r.nextAt && newFloor <= r.nextFloor)) revert InvalidRevocation();
        uint256 at = block.timestamp + REVOCATION_DELAY;
        r.floor = current; r.nextFloor = newFloor; r.nextAt = at;
        emit SessionsRevoked(msg.sender, newFloor, at);
    }

    // ----- Settlement -----
    /// @notice Anyone may settle signed duels. Order the batch chronologically: a balance never goes
    /// negative, so a duel funded by an earlier win must follow it. Already settled duels are skipped.
    function settle(Settlement[] calldata batch) external ethereumOnly nonReentrant {
        for (uint256 i; i < batch.length; ++i) _settle(batch[i]);
    }
    function _settle(Settlement calldata s) private {
        Result calldata r = s.result;
        bytes32 id = r.matchId;
        if (settled[id]) { emit SettlementSkipped(id); return; }
        StakeIntent calldata a = s.a.intent;
        StakeIntent calldata b = s.b.intent;
        if (id == bytes32(0) || a.matchId != id || b.matchId != id || a.player == address(0) || b.player == address(0) ||
            a.player == b.player || a.opponent != b.player || b.opponent != a.player ||
            a.usdStake != b.usdStake || a.stakeWei != b.stakeWei || a.priceRound != b.priceRound) revert InvalidSettlement();
        if (block.timestamp > a.deadline || block.timestamp > b.deadline) revert IntentExpired();
        uint256 updatedAt = _checkStake(a.usdStake, a.stakeWei, a.priceRound);
        if (updatedAt > a.deadline || updatedAt > b.deadline || a.deadline - updatedAt > MAX_INTENT_LIFETIME || b.deadline - updatedAt > MAX_INTENT_LIFETIME) revert InvalidPrice();
        bytes32 ha = hashIntent(a);
        bytes32 hb = hashIntent(b);
        if (r.intentA != ha || r.intentB != hb || r.replayHash == bytes32(0) ||
            (r.winner != address(0) && r.winner != a.player && r.winner != b.player)) revert InvalidResult();
        if (ECDSA.recover(_hashTypedDataV4(hashResult(r)), s.resultSignature) != resultSigner) revert InvalidSignature();
        bool draw = r.winner == address(0);
        _authorize(s.a, ha, updatedAt, draw);
        _authorize(s.b, hb, updatedAt, draw);
        settled[id] = true;
        if (draw) { emit DuelDrawn(id, r.replayHash); return; }
        address loser = r.winner == a.player ? b.player : a.player;
        uint256 stake = a.stakeWei;
        // Only the loser's balance is checked: credits never fail, so settling out of order can delay a
        // duel (retry after the wins it depends on) but never block it for good.
        if (balanceOf[loser] < stake) revert InsufficientBalance();
        uint256 fee = Math.mulDiv(stake * 2, feeForPot(a.usdStake * 2), 10000);
        balanceOf[loser] -= stake;
        balanceOf[r.winner] += stake - fee;
        totalBalances -= fee;
        accruedFees += fee;
        emit DuelSettled(id, r.winner, loser, stake, fee, a.usdStake, r.replayHash);
    }
    /// @dev Stakes are priced when the duel is created (Chainlink round named in both intents) and that
    /// historical round is verified here, so late settlement never reprices a finished duel.
    function _checkStake(uint256 usdStake, uint256 stakeWei, uint80 round) private view returns (uint256 updatedAt) {
        if (usdStake < MIN_USD_STAKE || usdStake > maxUsdStake || usdStake % USD_STAKE_STEP != 0) revert InvalidStake();
        try ICoinBrawlRoundFeed(ETH_USD_FEED).decimals() returns (uint8 d) { if (d != 8) revert InvalidPrice(); } catch { revert InvalidPrice(); }
        uint80 roundId; int256 answer; uint256 updated; uint80 answeredInRound;
        try ICoinBrawlRoundFeed(ETH_USD_FEED).getRoundData(round) returns (uint80 id, int256 value, uint256, uint256 at, uint80 answered) {
            (roundId, answer, updated, answeredInRound) = (id, value, at, answered);
        } catch { revert InvalidPrice(); }
        if (roundId != round || answer <= 0 || updated == 0 || updated > block.timestamp || answeredInRound < roundId) revert InvalidPrice();
        if (stakeWei != stakeWeiFor(usdStake, uint256(answer))) revert InvalidStake();
        return updated;
    }
    function _authorize(SignedIntent calldata si, bytes32 intentHash, uint256 priceUpdatedAt, bool draw) private {
        StakeIntent calldata i = si.intent;
        bytes32 intentDigest = _hashTypedDataV4(intentHash);
        if (si.grantSignature.length == 0 && si.grant.sessionKey == address(0)) {
            if (!SignatureChecker.isValidSignatureNowCalldata(i.player, intentDigest, si.signature)) revert InvalidSignature();
            return;
        }
        SessionGrant calldata g = si.grant;
        if (g.player != i.player || g.nonce != i.grantNonce || g.sessionKey == address(0) || g.sessionKey == g.player ||
            g.nonce < sessionFloor(g.player) || g.expiresAt <= g.issuedAt || g.expiresAt - g.issuedAt > MAX_SESSION_DURATION ||
            g.maxPerDuelUsd > g.maxTotalUsd || i.usdStake > g.maxPerDuelUsd) revert InvalidGrant();
        if (priceUpdatedAt + MAX_ORACLE_AGE < g.issuedAt || priceUpdatedAt > g.expiresAt) revert GrantOutsideWindow();
        if (si.grantSignature.length == 0) { if (!registeredGrant[hashGrant(g)]) revert InvalidSignature(); }
        else if (!SignatureChecker.isValidSignatureNowCalldata(g.player, _hashTypedDataV4(hashGrant(g)), si.grantSignature)) revert InvalidSignature();
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecoverCalldata(intentDigest, si.signature);
        if (err != ECDSA.RecoverError.NoError || recovered != g.sessionKey) revert InvalidSignature();
        if (draw) return;
        bytes32 key = keccak256(abi.encode(g.player, g.nonce));
        uint256 spent = _grantSpent[key] + i.usdStake;
        if (spent > g.maxTotalUsd) revert SessionLimit();
        _grantSpent[key] = spent;
    }

    // ----- Fees -----
    function claimFees() external ethereumOnly nonReentrant {
        uint256 amount = accruedFees;
        if (amount == 0) revert NothingToWithdraw();
        accruedFees = 0;
        _send(feeRecipient, amount);
        emit FeesClaimed(feeRecipient, amount);
    }

    function _debit(address player, uint256 amount) private {
        if (balanceOf[player] < amount) revert InsufficientBalance();
        balanceOf[player] -= amount; totalBalances -= amount;
    }
    function _send(address receiver, uint256 amount) private {
        (bool success,) = payable(receiver).call{value: amount}("");
        if (!success) revert TransferFailed();
    }
}
