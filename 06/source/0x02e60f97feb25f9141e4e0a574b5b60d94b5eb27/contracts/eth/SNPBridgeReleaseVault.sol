// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {BridgeDepositLib} from "../common/BridgeDepositLib.sol";
import {BridgeProofVerifier} from "./BridgeProofVerifier.sol";
import {IERC20Minimal} from "./interfaces/IERC20Minimal.sol";
import {IUniswapV3PoolMinimal} from "./interfaces/IUniswapV3PoolMinimal.sol";
import {TickMath} from "../vendor/uniswap/TickMath.sol";
import {FullMath} from "../vendor/uniswap/FullMath.sol";

/// @title SNPBridgeReleaseVault (v1.6)
/// @notice Ethereum side of the SNPAD bridge SNP → Ethereum (spec/SPEC-v1.6.md §4): pays every deposit made in
///         `SNPBridgeVault` on SNP exactly once, 1:1, to the depositor's own address, from a reserve the company
///         prefunds. Deposits are proven with a QBFT light client (3 of the 4 fixed SNP validators) and the SNP vault's
///         binary deposit tree (slot 4), or per deposit with its `status` slot. Anyone may claim; nobody can block,
///         delay or revoke a valid claim, except the evidence-based 7-day conflict stop (`reportConflict`).
/// @dev Four claim paths share ONE paid-bitmap by nonce (`isPaid`):
///      1. `claim`       single, fresh root (header + account + slot-4 proof, cached as a side effect) + 32-sibling
///         branch; 100% to depositor;
///      2. `claimCached` single, root cached in the current epoch; 100% to depositor;
///      3. `claimClassic` single, MPT proof of `status[id] == 1` (v1.5.1 path, needs no logs); 100% to depositor;
///      4. `claimBatch`  1..maxBatch deposits that all opted in (`maxFee > 0`, or a depositor-signed fee consent), one
///         root (fresh with exactly 3 seals, cached as a side effect; or cached) and one canonical multiproof; the
///         executor (`msg.sender` == tx.origin, one batch per transaction) is paid a fixed per-deposit formula
///         (spec §4.4), at most each deposit's consent cap.
///      Every path checks "not in a conflict stop", "unpaid" and "reserve covers the amounts" BEFORE any proof, so a
///      copied claim reverts cheaply. No pause, no guardian, no emergency drain, no root revocation, no upgrade. The
///      company can only: withdraw the reserve above what is owed (proven on SNP), set the operator, change its own
///      address (48 h), change the fee constants and `maxBatch` within the constructor bounds (24 h), and rescue
///      foreign tokens.
contract SNPBridgeReleaseVault is BridgeProofVerifier {
    // ------------------------------------------------------------------ types

    /// @notice SNP header, seals, the SNP vault's account proof and the proof of slot 4 (`depositRoot`).
    struct RootProof {
        bytes signingHeader;
        bytes[] seals;
        bytes[] accountProof;
        bytes[] rootSlotProof;
    }

    /// @notice Root of a batch: a fresh `proof` (with exactly 3 seals, `cachedRoot` = 0) or, when
    ///         `proof.signingHeader` is empty (and every other proof field too), the cached root `cachedRoot`.
    struct RootRef {
        bytes32 cachedRoot;
        RootProof proof;
    }

    /// @notice SNP header, seals, account proof and the proof of `status[depositId] == 1` (claim path 3).
    struct Proof {
        bytes signingHeader;
        bytes[] seals;
        bytes[] accountProof;
        bytes[] storageProof;
    }

    /// @notice SNP header, seals, account proof, the proof of slot 1 (`nextNonce | closed | initialized`, always
    ///         present in v1.6) and, when nextNonce > 0, the proof of slot 2 (`totalDeposited`).
    struct ReserveProof {
        bytes signingHeader;
        bytes[] seals;
        bytes[] accountProof;
        bytes[] slot1Proof;
        bytes[] slot2Proof;
    }

    /// @notice A cached deposit-tree root: the SNP block it was first proven at and the epoch it is valid in.
    struct RootInfo {
        uint64 snpBlock;
        uint64 epoch;
    }

    /// @notice Depositor-signed fee consent (EIP-712 `FeeConsent(bytes32 depositId,uint256 maxFee,uint256 deadline)`
    ///         under `DOMAIN_SEPARATOR()`): raises the cap of the batch item `index` to max(d.maxFee, maxFee), and so
    ///         also opts in a `maxFee = 0` deposit. Gas-free for the depositor; the executor submits it.
    struct FeeConsent {
        uint256 index; // position of the deposit in the batch
        uint256 maxFee; // SNPAD, < amount
        uint256 deadline; // unix time, inclusive
        uint8 v; // 27 or 28
        bytes32 r;
        bytes32 s; // <= secp256k1n / 2
    }

    /// @notice Executor-compensation constants (gas units) and the batch size limit (spec §4.4).
    struct FeeParams {
        uint256 x; // fixed gas per batch (intrinsic, entry, one bitmap word, totals, transfers' fixed part)
        uint256 y; // gas per paid deposit
        uint256 z; // gas per multiproof sibling
        uint256 w; // extra gas per paid deposit whose depositor held 0 SNPAD before the payout
        uint256 r0; // fixed gas of a fresh root (header, seals, root caching)
        uint256 r1; // gas per proof node of a fresh root (account proof + slot-4 proof)
        uint256 v; // gas per bitmap word touched beyond the first
        uint256 v0; // extra gas per bitmap word written from zero
        uint256 m; // executor margin per paid deposit (flat)
        uint256 s; // gas per fee consent (signature check, calldata)
        uint256 maxBatch; // N_REF..MAX_BATCH_LIMIT
    }

    /// @notice A requested parameter change: new value and the earliest execution time (0 = none pending).
    struct Pending {
        uint64 executableAt;
        uint32 value;
    }

    /// @notice The changeable parameters (spec §4.4), in `FeeParams` order.
    enum Param {
        X,
        Y,
        Z,
        W,
        R0,
        R1,
        V,
        V0,
        M,
        S,
        MaxBatch
    }

    /// @notice What a batch was charged (spec §4.4, §4.6). Prices in wei per gas, fees in SNPAD.
    struct BatchFee {
        uint256 n;
        uint256 structuralGas; // rootGas·n/max(n, N_REF) + Z·siblings + V·(words − 1) + V0·zeroWords
        uint256 userGas; // Σ (Y + M + W·isNew + S·signed): the per-deposit part, before the caps
        uint256 words; // bitmap words touched
        uint256 zeroWords; // ... of which were zero before
        uint256 nNew; // deposits charged W
        uint256 nSigned; // deposits with a fee consent
        uint256 priceBase; // p_b, prices the structural part
        uint256 priceUser; // p_u, prices the per-deposit part
        uint256 totalFees; // what the executor received (after the per-deposit caps)
    }

    /// @notice Constructor parameters (one struct: stack limit).
    struct Config {
        address[4] validators;
        address snpVault;
        bytes32 snpVaultCodeHash;
        uint256 minSnpBlock;
        uint256 minSnpTimestamp;
        address snpad;
        address weth;
        address pool; // Uniswap v3 SNPAD/WETH
        uint256 tipCap; // wei per gas, <= MAX_TIP_CAP
        uint24[10] fee; // initial X, Y, Z, W, R0, R1, V, V0, M, S
        uint24[10] feeMin; // their lower bounds
        uint24[10] feeMax; // their upper bounds
        uint8 maxBatch; // initial maxBatch, MIN_BATCH_LIMIT..MAX_BATCH_LIMIT
        address company;
        address operator; // address(0) = none
    }

    /// @dev Working state of one batch (memory: stack limit).
    struct Batch {
        uint256[] idx;
        bytes32[] ids;
        uint256[] caps; // max(d.maxFee, consent) per item, > 0
        uint256 signedMask; // bit i: item i has a fee consent
        uint256 newMask; // bit i: item i is charged W
        uint256 sum; // Σ amounts
        uint256 rootGas; // X + (fresh proof that writes the cache) · (R0 + R1·nodes)
        BatchFee fee;
    }

    // ------------------------------------------------------------------ constants
    // All private (EIP-170: the runtime code is close to 24,576 B); their values are in spec §4 and visible through
    // `paramBounds(MaxBatch)` (MIN_BATCH_LIMIT, MAX_BATCH_LIMIT) and `quoteFee`.

    /// @notice The root part of a batch is divided by max(n, N_REF): a part below N_REF loses (spec §4.4).
    uint256 private constant N_REF = 10;
    /// @notice TWAP window of the WETH → SNPAD conversion (seconds).
    uint32 private constant TWAP_WINDOW = 1800;
    /// @notice Pool observation cardinality required at deploy: one observation per 12 s block over TWAP_WINDOW + 2.
    uint16 private constant MIN_OBSERVATION_CARDINALITY = uint16(TWAP_WINDOW / 12 + 2);
    /// @notice Upper bound of TIP_CAP (constructor).
    uint256 private constant MAX_TIP_CAP = 0.1 gwei;
    /// @notice Bounds of `maxBatch`: never below N_REF (a smaller limit would make every batch a loss).
    uint256 private constant MIN_BATCH_LIMIT = N_REF;
    uint256 private constant MAX_BATCH_LIMIT = 100;
    /// @notice Multiproof siblings `quoteFee` assumes (a contiguous batch needs 33–36).
    uint256 private constant QUOTE_SIBLINGS = 36;
    /// @notice Leaf indices (nonces) are below 2^32 (depth-32 deposit tree).
    uint256 private constant NONCE_LIMIT = uint256(1) << BridgeDepositLib.TREE_DEPTH;
    /// @notice Delay between a fee-constant / maxBatch change request and its execution.
    uint256 private constant PARAM_CHANGE_DELAY = 24 hours;
    /// @notice Delay between a company-address change request and its execution.
    uint256 private constant COMPANY_CHANGE_DELAY = 48 hours;
    /// @notice A matured parameter / company change can be executed only within this window after it becomes
    ///         executable; then it expires and needs a new request (attack round 1 A6: no change held "armed").
    uint256 private constant CHANGE_WINDOW = 7 days;
    /// @notice Length of the conflict stop (claims and root caching; NOT the surplus withdrawal).
    uint256 private constant CONFLICT_STOP = 7 days;
    /// @notice Oldest SNP header `withdrawReserve` accepts while the SNP vault is open (vs this chain's clock).
    uint256 private constant RESERVE_PROOF_MAX_AGE = 5 minutes;
    /// @notice EIP-712 type of a fee consent.
    bytes32 private constant FEE_CONSENT_TYPEHASH =
        keccak256("FeeConsent(bytes32 depositId,uint256 maxFee,uint256 deadline)");

    /// @dev SNPBridgeVault protocol slots (spec §3.1).
    bytes32 private constant SNP_SLOT_NONCE = bytes32(uint256(1)); // nextNonce (bytes 0-7) | closed (8) | initialized (9)
    bytes32 private constant SNP_SLOT_TOTAL_DEPOSITED = bytes32(uint256(2));
    bytes32 private constant SNP_SLOT_DEPOSIT_ROOT = bytes32(uint256(4));
    /// @dev Transient-storage key tag of "already counted as a new recipient in this batch".
    bytes32 private constant NEW_RECIPIENT_TAG = keccak256("SNPBridgeReleaseVault.newRecipient");
    /// @dev Transient-storage key of "a batch was already executed in this transaction".
    bytes32 private constant BATCH_TAG = keccak256("SNPBridgeReleaseVault.batchInThisTx");
    /// @dev Fee constants packed in `feeWord`: constant i at bits [24 i, 24 i + 24), maxBatch at bits [240, 248).
    uint256 private constant FEE_CONSTANTS = 10;
    uint256 private constant MAX_BATCH_SHIFT = 240;
    bytes32 private constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant EIP712_NAME_HASH = keccak256("SNPBridgeReleaseVault");
    bytes32 private constant EIP712_VERSION_HASH = keccak256("1");
    /// @dev secp256k1n / 2 (EIP-2 low-s bound).
    uint256 private constant SECP256K1N_HALF = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    // ------------------------------------------------------------------ immutables

    IERC20Minimal public immutable SNPAD;
    address public immutable WETH;
    /// @notice Uniswap v3 SNPAD/WETH pool whose TWAP prices the executor's gas.
    IUniswapV3PoolMinimal public immutable POOL;
    /// @notice Max priority fee (wei per gas) the formula pays above `block.basefee`, on the per-deposit part only.
    uint256 public immutable TIP_CAP;
    bool private immutable SNPAD_IS_TOKEN0;
    /// @dev Constructor bounds of the fee constants, packed like `feeWord`.
    uint256 private immutable FEE_MIN;
    uint256 private immutable FEE_MAX;

    // ------------------------------------------------------------------ storage

    /// @notice 1 + the highest nonce paid here (0 = none): `withdrawReserve` needs a header whose nextNonce covers it.
    uint64 public claimedNonceBound;
    /// @notice Cached roots are valid only while their epoch equals this; +1 only in `reportConflict`. Starts at 1.
    uint64 public currentEpoch;
    /// @notice End of the conflict stop (0 = none ever): no claim or root caching before it.
    uint64 public conflictUntil;
    /// @notice True once a conflict was reported; the stop happens once and is never extended.
    bool public conflictReported;
    /// @notice Sum of all released deposit amounts (gross: executor fees are part of them).
    uint256 public totalReleased;
    /// @dev Paid bitmap: bit (nonce & 255) of word (nonce >> 8).
    mapping(uint256 word => uint256 bits) private paidWords;
    /// @notice Cached deposit-tree roots (see `cacheRoot`).
    mapping(bytes32 root => RootInfo) public knownRoot;
    /// @dev Current fee constants and maxBatch (packing above; read with `feeParams()`).
    uint256 private feeWord;
    /// @notice Pending change per parameter (index = uint8(Param)).
    Pending[11] public pendingParam;
    /// @notice The company: reserve withdrawals go here; sets the operator, the parameters, its own address (48 h).
    address public company;
    /// @notice Company automation (hot key): may withdraw the reserve (to `company` only). address(0) = none.
    address public operator;
    /// @notice Pending new company address (0 = none) and the earliest time it can be executed.
    address public pendingCompany;
    uint64 public pendingCompanyAt;

    // ------------------------------------------------------------------ events

    /// @notice A deposit was paid: `depositor` received its amount minus `fee`; `executor` = msg.sender of the claim
    ///         (fee 0 on paths 1–3). Emitted for paid deposits only.
    event Claimed(
        bytes32 indexed depositId, uint256 indexed nonce, address indexed depositor, address executor, uint256 fee
    );
    /// @notice A batch was paid; `fee` holds the formula's inputs and the executor's receipt (sum of the `Claimed`
    ///         fees).
    event BatchClaimed(address indexed executor, BatchFee fee);
    event RootCached(bytes32 indexed root, uint256 snpBlock, uint256 epoch);
    event Conflict(uint256 indexed number, address indexed reporter, uint256 epoch);
    event ReserveWithdrawn(
        address indexed by, uint256 amount, uint256 totalDeposited, uint256 totalReleased, uint256 snpBlock
    );
    event ParamChangeRequested(Param indexed param, uint256 value, uint256 executableAt);
    event ParamChangeExecuted(Param indexed param, uint256 value);
    event CompanyChangeRequested(address indexed newCompany, uint256 executableAt);
    event CompanyChangeExecuted(address indexed company);
    event OperatorSet(address indexed operator);
    event Rescued(address indexed token, uint256 amount);

    // ------------------------------------------------------------------ errors

    error ZeroAddress();
    error NotContract(address account);
    error PoolTokensMismatch();
    error ObservationCardinalityTooLow(uint16 cardinality);
    error TipCapTooHigh();
    error BadBounds(Param param);
    error ConflictStop(uint256 until);
    error NonceOutOfRange(uint256 nonce);
    error AlreadyPaid(uint256 nonce);
    error NoncesNotIncreasing();
    error SelfClaimOnly(uint256 nonce);
    error BadBatchSize(uint256 n);
    error ExecutorNotEOA();
    error OneBatchPerTx();
    error NonCanonicalRootRef();
    error BatchSealCount(uint256 count);
    error UnknownRoot(bytes32 root);
    error BadMultiproof();
    error ExplicitZeroHash();
    error ReserveShort(uint256 needed, uint256 balance);
    error BadConsentIndex();
    error ConsentExpired(uint256 index);
    error ConsentCapNotBelowAmount(uint256 index);
    error BadConsentSignature(uint256 index);
    error TwapOutOfRange(int256 tick);
    error TransferFailed();
    error ConflictAlreadyReported();
    error NoConflict();
    error NotCompany();
    error NotCompanyOrOperator();
    error OperatorIsCompany();
    error NoPendingChange();
    error ChangeNotReady(uint256 executableAt);
    error ChangeExpired(uint256 expiredAt);
    error ParamOutOfBounds(Param param, uint256 value);
    error ZeroAmount();
    error SnpNotInitialized();
    error ProofTooOld(uint256 snpTimestamp);
    error HeaderBeforeClaimedDeposit(uint256 nextNonce, uint256 claimedNonceBound);
    error ReserveExceeded(uint256 amount, uint256 reserve);
    error CannotRescueSnpad();
    error RescueFailed();

    // ------------------------------------------------------------------ construction

    constructor(Config memory c)
        BridgeProofVerifier(c.validators, c.snpVault, c.snpVaultCodeHash, c.minSnpBlock, c.minSnpTimestamp)
    {
        if (c.snpad.code.length == 0) revert NotContract(c.snpad);
        if (c.weth.code.length == 0) revert NotContract(c.weth);
        if (c.pool.code.length == 0) revert NotContract(c.pool);
        IUniswapV3PoolMinimal pool = IUniswapV3PoolMinimal(c.pool);
        address t0 = pool.token0();
        address t1 = pool.token1();
        if (t0 == c.snpad && t1 == c.weth) SNPAD_IS_TOKEN0 = true;
        else if (t0 != c.weth || t1 != c.snpad) revert PoolTokensMismatch();
        (,,, uint16 cardinality,,,) = pool.slot0();
        if (cardinality < MIN_OBSERVATION_CARDINALITY) revert ObservationCardinalityTooLow(cardinality);
        if (c.tipCap > MAX_TIP_CAP) revert TipCapTooHigh();
        uint256 word;
        uint256 lo;
        uint256 hi;
        for (uint256 i = 0; i < FEE_CONSTANTS; ++i) {
            if (c.feeMin[i] > c.fee[i] || c.fee[i] > c.feeMax[i]) revert BadBounds(Param(i));
            word |= uint256(c.fee[i]) << (24 * i);
            lo |= uint256(c.feeMin[i]) << (24 * i);
            hi |= uint256(c.feeMax[i]) << (24 * i);
        }
        if (c.maxBatch < MIN_BATCH_LIMIT || c.maxBatch > MAX_BATCH_LIMIT) revert BadBounds(Param.MaxBatch);
        if (c.company == address(0)) revert ZeroAddress();
        if (c.operator == c.company) revert OperatorIsCompany();

        SNPAD = IERC20Minimal(c.snpad);
        WETH = c.weth;
        POOL = pool;
        TIP_CAP = c.tipCap;
        FEE_MIN = lo;
        FEE_MAX = hi;
        feeWord = word | (uint256(c.maxBatch) << MAX_BATCH_SHIFT);
        currentEpoch = 1;
        company = c.company;
        operator = c.operator;
    }

    // ------------------------------------------------------------------ views

    /// @notice True once the deposit with this nonce has been paid (on any path).
    function isPaid(uint256 nonce) public view returns (bool) {
        return paidWords[nonce >> 8] & (uint256(1) << (nonce & 0xff)) != 0;
    }

    /// @notice The paid bitmap word `word`: bit b set = nonce 256·word + b paid (one call per 256 nonces).
    function paidWord(uint256 word) external view returns (uint256) {
        return paidWords[word];
    }

    /// @notice Current fee constants and maxBatch.
    function feeParams() public view returns (FeeParams memory) {
        return _unpack(feeWord);
    }

    /// @notice Constructor bounds of a parameter (maxBatch: MIN_BATCH_LIMIT..MAX_BATCH_LIMIT).
    function paramBounds(Param p) public view returns (uint256 lo, uint256 hi) {
        if (p == Param.MaxBatch) return (MIN_BATCH_LIMIT, MAX_BATCH_LIMIT);
        uint256 shift = 24 * uint256(uint8(p));
        return ((FEE_MIN >> shift) & 0xffffff, (FEE_MAX >> shift) & 0xffffff);
    }

    /// @notice EIP-712 domain separator of fee consents: name "SNPBridgeReleaseVault", version "1", this chain, this
    ///         contract.
    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(
            abi.encode(EIP712_DOMAIN_TYPEHASH, EIP712_NAME_HASH, EIP712_VERSION_HASH, block.chainid, address(this))
        );
    }

    /// @notice The fee one deposit would pay now in a batch of `n` (spec §4.4), before its cap: fresh root with
    ///         `proofNodes` nodes (account + slot-4 proof) that writes the cache, or cached; a new (holding 0 SNPAD) or
    ///         existing recipient; with or without a fee consent (S); QUOTE_SIBLINGS siblings and ONE bitmap word
    ///         written from zero (V0): the worst normal case, so a cap set from it is never below the charge of such
    ///         a batch (attack round 1 A5). Uses max(current, pending) of every constant. Equals the charge in the
    ///         same block for such a batch when the executor's tx.gasprice >= basefee + TIP_CAP (priceUser below).
    function quoteFee(uint256 n, bool fresh, bool isNew, bool signedConsent, uint256 proofNodes)
        external
        view
        returns (
            uint256 feeSnpad,
            uint256 structuralGasPerDeposit,
            uint256 userGas,
            uint256 weiPerGasBase,
            uint256 weiPerGasUser
        )
    {
        if (n == 0 || n > MAX_BATCH_LIMIT) revert BadBatchSize(n);
        FeeParams memory fp = _unpack(feeWord);
        for (uint256 i = 0; i < FEE_CONSTANTS; ++i) {
            Pending memory q = pendingParam[i];
            if (q.executableAt != 0) _raise(fp, i, q.value);
        }
        uint256 rootGas = fp.x + (fresh ? fp.r0 + fp.r1 * proofNodes : 0);
        uint256 structural = _structural(fp, rootGas, n, QUOTE_SIBLINGS, 1, 1);
        structuralGasPerDeposit = structural / n;
        userGas = fp.y + fp.m + (isNew ? fp.w : 0) + (signedConsent ? fp.s : 0);
        weiPerGasBase = block.basefee;
        weiPerGasUser = block.basefee + TIP_CAP;
        feeSnpad = _snpadForWei(structural * weiPerGasBase / n + userGas * weiPerGasUser);
    }

    // ------------------------------------------------------------------ roots

    /// @notice Proves the SNP vault's deposit-tree root at a quorum header and caches it for the current epoch
    ///         (anyone). A cached root stays valid until `reportConflict`; nothing else revokes it. Re-caching a root
    ///         already valid in this epoch changes nothing.
    function cacheRoot(RootProof calldata p) external returns (bytes32 root) {
        _requireNoStop();
        uint256 snpBlock;
        (root, snpBlock) = _provenRoot(p);
        _cache(root, snpBlock);
    }

    // ------------------------------------------------------------------ claims (paths 1–3: no fee)

    /// @notice Path 1: pays `d` (100% to `d.depositor`) under a fresh root, which it also caches; `siblings` = its
    ///         32-level branch (0x00 for an empty subtree). Any caller.
    function claim(BridgeDepositLib.Deposit calldata d, RootProof calldata p, bytes32[] calldata siblings) external {
        bytes32 id = _beforeSingle(d);
        (bytes32 root, uint256 snpBlock) = _provenRoot(p);
        _checkSingleLeaf(d.nonce, id, root, siblings);
        _cache(root, snpBlock);
        _paySingle(d, id);
    }

    /// @notice Path 2: pays `d` (100% to `d.depositor`) under `root`, cached in the current epoch. Any caller.
    function claimCached(BridgeDepositLib.Deposit calldata d, bytes32 root, bytes32[] calldata siblings) external {
        bytes32 id = _beforeSingle(d);
        _requireValidRoot(root);
        _checkSingleLeaf(d.nonce, id, root, siblings);
        _paySingle(d, id);
    }

    /// @notice Path 3 (fallback, needs no deposit logs): pays `d` (100% to `d.depositor`) with the MPT proof of
    ///         `status[depositId] == 1` in the SNP vault (v1.5.1 path). Any caller.
    function claimClassic(BridgeDepositLib.Deposit calldata d, Proof calldata p) external {
        bytes32 id = _beforeSingle(d);
        HeaderInfo memory h = _verifyHeader(p.signingHeader, p.seals);
        _proveDeposit(id, h.stateRoot, p.accountProof, p.storageProof);
        _paySingle(d, id);
    }

    // ------------------------------------------------------------------ claims (path 4: batch with executor fee)

    /// @notice Path 4: pays 1..maxBatch unpaid deposits, each opted in (`maxFee > 0`) or carrying a fee consent in
    ///         `consents` (strictly increasing `index`), else the whole batch reverts before any proof. `ds` sorted by
    ///         strictly increasing nonce; `siblings` = the canonical multiproof of their leaves (see `_multiRoot`).
    ///         Each deposit pays the executor (`msg.sender` == tx.origin, one batch per transaction) min(its cap, its
    ///         fee) of spec §4.4; each depositor receives the rest. No executor signature: a copy pays its sender.
    function claimBatch(
        BridgeDepositLib.Deposit[] calldata ds,
        RootRef calldata r,
        bytes32[] calldata siblings,
        FeeConsent[] calldata consents
    ) external {
        // The executor is the transaction's signer (an EOA, possibly EIP-7702-delegated), and executes one batch per
        // transaction (EIP-1153 flag): several batches in one transaction would share warm slots and the intrinsic
        // gas that the formula charges each of them (review-plan-v4 L-1; attack round 1 A7).
        if (msg.sender != tx.origin) revert ExecutorNotEOA();
        bytes32 tag = BATCH_TAG;
        uint256 done;
        assembly ("memory-safe") {
            done := tload(tag)
            tstore(tag, 1)
        }
        if (done != 0) revert OneBatchPerTx();
        _requireNoStop();
        FeeParams memory fp = _unpack(feeWord);
        Batch memory b = _batchLeaves(ds, consents, fp.maxBatch);
        _requireReserve(b.sum);
        {
            bytes32 root = _batchRoot(r, b, fp);
            if (_multiRoot(b.idx, _copy(b.ids), siblings) != root) revert DepositNotProven();
        }
        _markBatch(ds, b);
        b.fee.structuralGas = _structural(fp, b.rootGas, b.fee.n, siblings.length, b.fee.words, b.fee.zeroWords);
        _payBatch(ds, b, fp);
    }

    // ------------------------------------------------------------------ conflict

    /// @notice Two quorum headers for the same SNP height with different contents: stops claims and root caching for
    ///         CONFLICT_STOP and invalidates every cached root (`currentEpoch++`). Anyone; effective once: the stop is
    ///         never extended and nobody can lift it. `withdrawReserve` (surplus above the proven owed only) stays open,
    ///         so the company can save the surplus before claims reopen at the end of the stop.
    function reportConflict(
        bytes calldata header1,
        bytes[] calldata seals1,
        bytes calldata header2,
        bytes[] calldata seals2
    ) external {
        if (conflictReported) revert ConflictAlreadyReported();
        HeaderInfo memory a = _verifyHeader(header1, seals1);
        HeaderInfo memory b = _verifyHeader(header2, seals2);
        if (
            a.number != b.number
                || (a.parentHash == b.parentHash
                    && a.stateRoot == b.stateRoot
                    && a.txRoot == b.txRoot
                    && a.receiptsRoot == b.receiptsRoot)
        ) revert NoConflict();
        conflictReported = true;
        conflictUntil = uint64(block.timestamp + CONFLICT_STOP);
        uint64 epoch = currentEpoch + 1;
        currentEpoch = epoch;
        emit Conflict(a.number, msg.sender, epoch);
    }

    // ------------------------------------------------------------------ reserve and company

    /// @notice Sends `amount` of the reserve to `company` (company or operator), at most `balance - owed`, where
    ///         `owed = totalDeposited - totalReleased` and `totalDeposited` is proven at a quorum SNP header. Also
    ///         during the conflict stop (review-plan-v6 M-3): otherwise, at its end, claims and withdrawals reopen in
    ///         the same block and whoever forged the conflict races the company for the whole balance. The owed part
    ///         is never touched, so no claim is blocked or reduced.
    /// @dev While the SNP vault is open the header must be at most RESERVE_PROOF_MAX_AGE old and its nextNonce must
    ///      cover every deposit already paid here (`claimedNonceBound`), so `totalReleased` only counts deposits
    ///      included in the proven `totalDeposited`. Once slot 1 proves `closed`, `totalDeposited` is final and any
    ///      header showing it will do. Slot 1 is never empty in v1.6 (`initialized`), so "no deposit yet" is proven
    ///      as nextNonce == 0 (then slot 2 is empty and not proven).
    function withdrawReserve(uint256 amount, ReserveProof calldata p) external {
        if (msg.sender != company && (msg.sender != operator || operator == address(0))) {
            revert NotCompanyOrOperator();
        }
        if (amount == 0) revert ZeroAmount();
        (uint256 totalDeposited, uint256 snpBlock) = _provenTotalDeposited(p);
        uint256 released = totalReleased;
        uint256 owed = totalDeposited > released ? totalDeposited - released : 0;
        uint256 balance = SNPAD.balanceOf(address(this));
        uint256 reserve = balance > owed ? balance - owed : 0;
        if (amount > reserve) revert ReserveExceeded(amount, reserve);
        emit ReserveWithdrawn(msg.sender, amount, totalDeposited, released, snpBlock);
        _transfer(company, amount);
    }

    /// @notice Replaces the operator at once; address(0) disables the role. Company only.
    function setOperator(address operator_) external {
        _onlyCompany();
        if (operator_ == company) revert OperatorIsCompany();
        operator = operator_;
        emit OperatorSet(operator_);
    }

    /// @notice Requests a new company address, executable after COMPANY_CHANGE_DELAY; replaces any pending request.
    function requestCompany(address newCompany) external {
        _onlyCompany();
        if (newCompany == address(0)) revert ZeroAddress();
        uint256 at = block.timestamp + COMPANY_CHANGE_DELAY;
        pendingCompany = newCompany;
        pendingCompanyAt = uint64(at);
        emit CompanyChangeRequested(newCompany, at);
    }

    /// @notice Executes the pending company change once its delay has passed and before it expires (CHANGE_WINDOW
    ///         later). Company only.
    function executeCompany() external {
        _onlyCompany();
        address next = pendingCompany;
        if (next == address(0)) revert NoPendingChange();
        _requireWindow(pendingCompanyAt);
        if (next == operator) revert OperatorIsCompany();
        company = next;
        pendingCompany = address(0);
        pendingCompanyAt = 0;
        emit CompanyChangeExecuted(next);
    }

    /// @notice Requests a new value for a fee constant or `maxBatch`, within its constructor bounds, executable after
    ///         PARAM_CHANGE_DELAY; replaces any pending request for the same parameter. Company only.
    function requestParam(Param p, uint256 value) external {
        _onlyCompany();
        (uint256 lo, uint256 hi) = paramBounds(p);
        if (value < lo || value > hi) revert ParamOutOfBounds(p, value);
        uint256 at = block.timestamp + PARAM_CHANGE_DELAY;
        // forge-lint: disable-next-line(unsafe-typecast) -- value <= hi < 2^24
        pendingParam[uint8(p)] = Pending(uint64(at), uint32(value));
        emit ParamChangeRequested(p, value, at);
    }

    /// @notice Executes the pending change of `p` once its delay has passed and before it expires (CHANGE_WINDOW
    ///         later). Company only.
    function executeParam(Param p) external {
        _onlyCompany();
        Pending memory q = pendingParam[uint8(p)];
        if (q.executableAt == 0) revert NoPendingChange();
        _requireWindow(q.executableAt);
        delete pendingParam[uint8(p)];
        (uint256 shift, uint256 mask) =
            p == Param.MaxBatch ? (MAX_BATCH_SHIFT, uint256(0xff)) : (24 * uint256(uint8(p)), uint256(0xffffff));
        feeWord = (feeWord & ~(mask << shift)) | (uint256(q.value) << shift);
        emit ParamChangeExecuted(p, q.value);
    }

    /// @notice Sends tokens other than SNPAD, sent here by mistake, to `company`. Company only.
    function rescue(address token, uint256 amount) external {
        _onlyCompany();
        if (token == address(SNPAD)) revert CannotRescueSnpad();
        emit Rescued(token, amount);
        address to = company;
        bool ok;
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, shl(224, 0xa9059cbb)) // transfer(address,uint256)
            mstore(add(p, 4), to)
            mstore(add(p, 36), amount)
            ok := call(gas(), token, 0, p, 68, 0, 32)
            // SafeERC20 rule: success and either no return data from a contract, or a 32-byte true.
            ok := and(
                ok,
                or(
                    and(iszero(returndatasize()), gt(extcodesize(token), 0)),
                    and(gt(returndatasize(), 31), eq(mload(0), 1))
                )
            )
        }
        if (!ok) revert RescueFailed();
    }

    // ------------------------------------------------------------------ internals: claims

    /// @dev Checks shared by the single paths, before any proof: no stop, nonce in range and unpaid, the reserve
    ///      covers the amount. Returns the id.
    function _beforeSingle(BridgeDepositLib.Deposit calldata d) private view returns (bytes32) {
        _requireNoStop();
        _requireUnpaid(d.nonce);
        _requireReserve(d.amount);
        return BridgeDepositLib.id(DOMAIN, d);
    }

    /// @dev Effects and transfer of a single claim (no fee).
    function _paySingle(BridgeDepositLib.Deposit calldata d, bytes32 id) private {
        uint256 nonce = d.nonce;
        paidWords[nonce >> 8] |= uint256(1) << (nonce & 0xff);
        totalReleased += d.amount;
        // forge-lint: disable-next-line(unsafe-typecast) -- nonce < 2^32
        if (nonce >= claimedNonceBound) claimedNonceBound = uint64(nonce + 1);
        emit Claimed(id, nonce, d.depositor, msg.sender, 0);
        _transfer(d.depositor, d.amount);
    }

    /// @dev Leaf `id` at index `nonce` under `root`, with its 32-sibling branch.
    function _checkSingleLeaf(uint256 nonce, bytes32 id, bytes32 root, bytes32[] calldata siblings) private pure {
        uint256[] memory idx = new uint256[](1);
        bytes32[] memory leaves = new bytes32[](1);
        idx[0] = nonce;
        leaves[0] = id;
        if (_multiRoot(idx, leaves, siblings) != root) revert DepositNotProven();
    }

    /// @dev Caches `root` for the current epoch unless it is already valid in it (the first SNP block is kept).
    ///      Returns true when it wrote.
    function _cache(bytes32 root, uint256 snpBlock) private returns (bool) {
        uint64 epoch = currentEpoch;
        if (knownRoot[root].epoch == epoch) return false;
        // forge-lint: disable-next-line(unsafe-typecast) -- snpBlock < 2^64 (checked in _provenRoot)
        knownRoot[root] = RootInfo(uint64(snpBlock), epoch);
        emit RootCached(root, snpBlock, epoch);
        return true;
    }

    /// @dev Batch checks before any proof: size; strictly increasing nonces < 2^32, all unpaid; each item opted in by
    ///      its maxFee or a valid fee consent (consents matched by strictly increasing index, all consumed). Then the
    ///      leaf indices, ids, caps and the sum of the amounts.
    function _batchLeaves(BridgeDepositLib.Deposit[] calldata ds, FeeConsent[] calldata consents, uint256 maxBatch)
        private
        view
        returns (Batch memory b)
    {
        uint256 n = ds.length;
        if (n == 0 || n > maxBatch) revert BadBatchSize(n);
        b.idx = new uint256[](n);
        b.ids = new bytes32[](n);
        b.caps = new uint256[](n);
        b.fee.n = n;
        bytes32 domain_ = DOMAIN;
        bytes32 separator;
        uint256 k;
        uint256 prev;
        for (uint256 i = 0; i < n; ++i) {
            BridgeDepositLib.Deposit calldata d = ds[i];
            uint256 nonce = d.nonce;
            if (i != 0 && nonce <= prev) revert NoncesNotIncreasing();
            _requireUnpaid(nonce);
            bytes32 id = BridgeDepositLib.id(domain_, d);
            uint256 cap = d.maxFee;
            if (k < consents.length && consents[k].index == i) {
                if (separator == bytes32(0)) separator = DOMAIN_SEPARATOR();
                uint256 consented = _consentCap(consents[k], d, id, separator);
                if (consented > cap) cap = consented;
                b.signedMask |= uint256(1) << i;
                ++k;
            }
            if (cap == 0) revert SelfClaimOnly(nonce);
            b.idx[i] = nonce;
            b.ids[i] = id;
            b.caps[i] = cap;
            b.sum += d.amount;
            prev = nonce;
        }
        if (k != consents.length) revert BadConsentIndex();
        b.fee.nSigned = k;
    }

    /// @dev Checks fee consent `c` for deposit `d` (id `id`): not expired, cap below the amount, a canonical (v 27/28,
    ///      low-s) signature by `d.depositor` over the EIP-712 digest. Returns the consented cap.
    function _consentCap(FeeConsent calldata c, BridgeDepositLib.Deposit calldata d, bytes32 id, bytes32 separator)
        private
        view
        returns (uint256)
    {
        uint256 index = c.index;
        if (block.timestamp > c.deadline) revert ConsentExpired(index);
        if (c.maxFee >= d.amount) revert ConsentCapNotBelowAmount(index);
        if ((c.v != 27 && c.v != 28) || uint256(c.s) > SECP256K1N_HALF) revert BadConsentSignature(index);
        bytes32 digest = keccak256(
            abi.encodePacked(
                hex"1901", separator, keccak256(abi.encode(FEE_CONSENT_TYPEHASH, id, c.maxFee, c.deadline))
            )
        );
        address signer = ecrecover(digest, c.v, c.r, c.s);
        if (signer == address(0) || signer != d.depositor) revert BadConsentSignature(index);
        return c.maxFee;
    }

    /// @dev The batch's root: fresh (exactly 3 seals, cachedRoot 0; cached as a side effect) or cached (all proof
    ///      fields empty). Sets `b.rootGas` = X, plus R0 + R1·nodes only when the fresh proof writes the cache: a
    ///      fresh proof of a root already valid in this epoch is redundant (the executor could have used the cached
    ///      root), so the users pay as for the cached path and the executor bears its own proof (attack round 1 A2).
    ///      The node count is exact: the vendored MPT library requires the value node to be the last proof element,
    ///      so a proof cannot be padded.
    function _batchRoot(RootRef calldata r, Batch memory b, FeeParams memory fp) private returns (bytes32 root) {
        RootProof calldata p = r.proof;
        b.rootGas = fp.x;
        if (p.signingHeader.length == 0) {
            if (p.seals.length != 0 || p.accountProof.length != 0 || p.rootSlotProof.length != 0) {
                revert NonCanonicalRootRef();
            }
            root = r.cachedRoot;
            _requireValidRoot(root);
        } else {
            if (r.cachedRoot != bytes32(0)) revert NonCanonicalRootRef();
            if (p.seals.length != QUORUM) revert BatchSealCount(p.seals.length);
            uint256 snpBlock;
            uint256 freePtr;
            assembly ("memory-safe") {
                freePtr := mload(0x40)
            }
            (root, snpBlock) = _provenRoot(p);
            // Nothing the proof check allocated is used after it (root and snpBlock are values): release that memory,
            // so the rest of the batch reuses it instead of expanding memory above it. Otherwise every later
            // allocation costs more with the proof's size, an n-dependent cost the formula has no term for.
            assembly ("memory-safe") {
                mstore(0x40, freePtr)
            }
            if (_cache(root, snpBlock)) b.rootGas += fp.r0 + fp.r1 * (p.accountProof.length + p.rootSlotProof.length);
        }
    }

    /// @dev Marks the batch paid (one write per bitmap word, counting the words and those that were zero), updates
    ///      the totals, then flags the deposits whose depositor holds 0 SNPAD now (before any payout), each depositor
    ///      at most once per batch (its first deposit).
    function _markBatch(BridgeDepositLib.Deposit[] calldata ds, Batch memory b) private {
        uint256 n = ds.length;
        uint256 word = ds[0].nonce >> 8;
        uint256 bits;
        for (uint256 i = 0; i < n; ++i) {
            uint256 nonce = ds[i].nonce;
            if (nonce >> 8 != word) {
                _writeWord(word, bits, b.fee);
                word = nonce >> 8;
                bits = 0;
            }
            bits |= uint256(1) << (nonce & 0xff);
        }
        _writeWord(word, bits, b.fee);
        totalReleased += b.sum;
        uint256 last = ds[n - 1].nonce; // strictly increasing: the batch maximum
        // forge-lint: disable-next-line(unsafe-typecast) -- last < 2^32
        if (last >= claimedNonceBound) claimedNonceBound = uint64(last + 1);

        for (uint256 i = 0; i < n; ++i) {
            address a = ds[i].depositor;
            if (SNPAD.balanceOf(a) != 0) continue;
            bytes32 key = _newRecipientKey(a);
            uint256 seen;
            assembly ("memory-safe") {
                seen := tload(key)
            }
            if (seen != 0) continue; // a duplicate: its first payout makes the balance non-zero
            assembly ("memory-safe") {
                tstore(key, 1)
            }
            b.newMask |= uint256(1) << i;
            ++b.fee.nNew;
        }
    }

    function _writeWord(uint256 word, uint256 bits, BatchFee memory f) private {
        uint256 old = paidWords[word];
        if (old == 0) ++f.zeroWords;
        ++f.words;
        paidWords[word] = old | bits;
    }

    /// @dev Prices of spec §4.4, the per-deposit fees, the payouts (each deposit pays min(cap, fee)) and the
    ///      executor's sum. Clears the transient marks.
    function _payBatch(BridgeDepositLib.Deposit[] calldata ds, Batch memory b, FeeParams memory fp) private {
        BatchFee memory f = b.fee;
        uint256 pu = block.basefee + TIP_CAP;
        if (tx.gasprice < pu) pu = tx.gasprice;
        uint256 pb = block.basefee < pu ? block.basefee : pu;
        (f.priceBase, f.priceUser) = (pb, pu);
        f.userGas = (fp.y + fp.m) * f.n + fp.w * f.nNew + fp.s * f.nSigned;
        // Fee by kind (bit 0: new recipient, bit 1: consent), each floored in wei and in SNPAD.
        uint256[4] memory kind;
        if (pu != 0) {
            // pb <= pu: with pu == 0 every amount is 0 and the oracle is not called.
            uint256 sqrtP = TickMath.getSqrtRatioAtTick(_twapTick());
            uint256 baseWei = f.structuralGas * pb / f.n + (fp.y + fp.m) * pu;
            for (uint256 k = 0; k < 4; ++k) {
                kind[k] = _snpadAt(sqrtP, baseWei + ((k & 1) * fp.w + (k >> 1) * fp.s) * pu);
            }
        }
        uint256 fees;
        for (uint256 i = 0; i < ds.length; ++i) {
            BridgeDepositLib.Deposit calldata d = ds[i];
            uint256 isNew = (b.newMask >> i) & 1;
            uint256 fee = kind[isNew | (((b.signedMask >> i) & 1) << 1)];
            if (fee > b.caps[i]) fee = b.caps[i];
            fees += fee;
            if (isNew != 0) {
                bytes32 key = _newRecipientKey(d.depositor);
                assembly ("memory-safe") {
                    tstore(key, 0)
                }
            }
            emit Claimed(b.ids[i], d.nonce, d.depositor, msg.sender, fee);
            _transfer(d.depositor, d.amount - fee);
        }
        f.totalFees = fees;
        emit BatchClaimed(msg.sender, f);
        if (fees != 0) _transfer(msg.sender, fees);
    }

    /// @dev Structural gas of spec §4.4: rootGas·n/max(n, N_REF) + Z·siblings + V·(words − 1) + V0·zeroWords.
    function _structural(
        FeeParams memory fp,
        uint256 rootGas,
        uint256 n,
        uint256 nSiblings,
        uint256 words,
        uint256 zeroWords
    ) private pure returns (uint256) {
        return rootGas * n / (n > N_REF ? n : N_REF) + fp.z * nSiblings + fp.v * (words - 1) + fp.v0 * zeroWords;
    }

    function _newRecipientKey(address a) private pure returns (bytes32) {
        return keccak256(abi.encode(NEW_RECIPIENT_TAG, a));
    }

    function _copy(bytes32[] memory a) private pure returns (bytes32[] memory b) {
        b = new bytes32[](a.length);
        for (uint256 i = 0; i < a.length; ++i) {
            b[i] = a[i];
        }
    }

    /// @notice Root of the depth-32 deposit tree from leaves `nodes` at the strictly increasing indices `idx`
    ///         (< 2^32, checked by the callers) and the sibling stream, consumed level by level, left to right: a node
    ///         whose sibling is also in the current set is paired with it; otherwise its sibling is the next stream
    ///         element, where 0x00..00 stands for the empty-subtree hash of that level. Canonical: an explicit
    ///         empty-subtree hash (levels >= 1) reverts, and every element must be consumed. Overwrites both arrays.
    /// @dev Always hashes exactly 32 levels, so an inner node can never pass as a leaf. Indices < 2^32 and strictly
    ///      increasing reduce to exactly one node at index 0. Uses only the scratch space (0x00-0x3f) besides the
    ///      two arrays it rewrites in place (each write goes to a position already read).
    function _multiRoot(uint256[] memory idx, bytes32[] memory nodes, bytes32[] calldata siblings)
        internal
        pure
        returns (bytes32 root)
    {
        assembly ("memory-safe") {
            // Reverts with BadMultiproof() (0x071e4828) or ExplicitZeroHash() (0xd394f101).
            function fail(selector) {
                mstore(0x00, shl(224, selector))
                revert(0x00, 0x04)
            }
            let n := mload(idx)
            let sp := siblings.offset
            let send := add(sp, shl(5, siblings.length))
            let z := 0 // empty-subtree hash of the current level
            for { let level := 0 } lt(level, 32) { level := add(level, 1) } {
                let m := 0
                for { let i := 0 } lt(i, n) {} {
                    let ix := mload(add(idx, shl(5, add(i, 1))))
                    // Paired: ix even and the next index in the set is ix + 1 (the read past n is masked by lt).
                    switch and(
                        and(iszero(and(ix, 1)), lt(add(i, 1), n)),
                        eq(mload(add(idx, shl(5, add(i, 2)))), add(ix, 1))
                    )
                    case 1 {
                        mstore(0x00, mload(add(nodes, shl(5, add(i, 1)))))
                        mstore(0x20, mload(add(nodes, shl(5, add(i, 2)))))
                        i := add(i, 2)
                    }
                    default {
                        if iszero(lt(sp, send)) { fail(0x071e4828) }
                        let s := calldataload(sp)
                        sp := add(sp, 0x20)
                        switch s
                        case 0 { s := z }
                        default { if eq(s, z) { fail(0xd394f101) } }
                        switch and(ix, 1)
                        case 0 {
                            mstore(0x00, mload(add(nodes, shl(5, add(i, 1)))))
                            mstore(0x20, s)
                        }
                        default {
                            mstore(0x00, s)
                            mstore(0x20, mload(add(nodes, shl(5, add(i, 1)))))
                        }
                        i := add(i, 1)
                    }
                    m := add(m, 1)
                    mstore(add(idx, shl(5, m)), shr(1, ix))
                    mstore(add(nodes, shl(5, m)), keccak256(0x00, 0x40))
                }
                n := m
                mstore(0x00, z)
                mstore(0x20, z)
                z := keccak256(0x00, 0x40)
            }
            if iszero(eq(sp, send)) { fail(0x071e4828) }
            root := mload(add(nodes, 0x20))
        }
    }

    // ------------------------------------------------------------------ internals: proofs

    /// @dev `depositRoot` (slot 4) of the SNP vault at a quorum header, and that header's number.
    function _provenRoot(RootProof calldata p) private view returns (bytes32 root, uint256 snpBlock) {
        HeaderInfo memory h = _verifyHeader(p.signingHeader, p.seals);
        if (h.number > type(uint64).max) revert InvalidHeaderField(8);
        bytes32 storageRoot = _vaultStorageRoot(h.stateRoot, p.accountProof);
        root = bytes32(_toUint(_proveSlot(storageRoot, SNP_SLOT_DEPOSIT_ROOT, p.rootSlotProof)));
        snpBlock = h.number;
    }

    /// @dev `totalDeposited` of the SNP vault (slot 2) at a quorum header, and that header's number.
    function _provenTotalDeposited(ReserveProof calldata p)
        private
        view
        returns (uint256 totalDeposited, uint256 snpBlock)
    {
        HeaderInfo memory h = _verifyHeader(p.signingHeader, p.seals);
        bytes32 storageRoot = _vaultStorageRoot(h.stateRoot, p.accountProof);
        snpBlock = h.number;
        uint256 slot1 = _toUint(_proveSlot(storageRoot, SNP_SLOT_NONCE, p.slot1Proof));
        if ((slot1 >> 72) & 0xff != 1) revert SnpNotInitialized();
        uint256 nextNonce = uint64(slot1);
        // Once `closed` is proven, nextNonce and totalDeposited are final: every real deposit (paid or not) is below
        // nextNonce, so neither the age nor the paid-nonce check can matter (v1.5.1 logic).
        if ((slot1 >> 64) & 0xff != 1) {
            if (h.timestamp + RESERVE_PROOF_MAX_AGE < block.timestamp) revert ProofTooOld(h.timestamp);
            if (nextNonce < claimedNonceBound) revert HeaderBeforeClaimedDeposit(nextNonce, claimedNonceBound);
        }
        // nextNonce == 0: nothing was ever deposited and slot 2 is empty. Otherwise every deposit has amount > 0, so
        // slot 2 is non-empty and provable.
        if (nextNonce != 0) {
            totalDeposited = _toUint(_proveSlot(storageRoot, SNP_SLOT_TOTAL_DEPOSITED, p.slot2Proof));
        }
    }

    // ------------------------------------------------------------------ internals: fee constants

    /// @dev FeeParams fields are consecutive 32-byte words in memory, in Param order (10 constants, then maxBatch).
    function _unpack(uint256 word) private pure returns (FeeParams memory fp) {
        assembly ("memory-safe") {
            for { let i := 0 } lt(i, 10) { i := add(i, 1) } {
                mstore(add(fp, shl(5, i)), and(shr(mul(24, i), word), 0xffffff))
            }
            mstore(add(fp, 320), shr(240, word))
        }
    }

    /// @dev Raises fee constant `i` of `fp` to `value` if that is higher (quote: max(current, pending)).
    function _raise(FeeParams memory fp, uint256 i, uint256 value) private pure {
        assembly ("memory-safe") {
            let slot := add(fp, shl(5, i)) // FeeParams fields are consecutive 32-byte words, in Param order
            if gt(value, mload(slot)) { mstore(slot, value) }
        }
    }

    // ------------------------------------------------------------------ internals: price

    /// @dev SNPAD worth `amountWei` of WETH at the pool's TWAP_WINDOW average tick (see `_snpadAt`); no oracle call
    ///      for 0.
    function _snpadForWei(uint256 amountWei) internal view returns (uint256) {
        if (amountWei == 0) return 0;
        return _snpadAt(TickMath.getSqrtRatioAtTick(_twapTick()), amountWei);
    }

    /// @dev SNPAD worth `amountWei` of WETH at the sqrt price `sqrtP` (Q64.96), every rounding toward fewer SNPAD (the
    ///      users' favour). Math of v3-periphery OracleLibrary.getQuoteAtTick.
    function _snpadAt(uint256 sqrtP, uint256 amountWei) private view returns (uint256) {
        // price = token1 per token0 = sqrtP^2 / 2^192.
        if (SNPAD_IS_TOKEN0) {
            // SNPAD = amountWei / price: the divisor rounded up, the quotient down.
            if (sqrtP <= type(uint128).max) return FullMath.mulDiv(1 << 192, amountWei, sqrtP * sqrtP);
            return FullMath.mulDiv(1 << 128, amountWei, FullMath.mulDivRoundingUp(sqrtP, sqrtP, 1 << 64));
        }
        // SNPAD = amountWei * price, rounded down.
        if (sqrtP <= type(uint128).max) return FullMath.mulDiv(sqrtP * sqrtP, amountWei, 1 << 192);
        return FullMath.mulDiv(FullMath.mulDiv(sqrtP, sqrtP, 1 << 64), amountWei, 1 << 128);
    }

    /// @dev Arithmetic-mean tick over the last TWAP_WINDOW seconds, rounded toward negative infinity.
    function _twapTick() internal view returns (int24) {
        uint32[] memory ago = new uint32[](2);
        ago[0] = TWAP_WINDOW;
        (int56[] memory cum,) = POOL.observe(ago);
        int56 delta = cum[1] - cum[0];
        int56 window = int56(uint56(TWAP_WINDOW));
        int56 tick = delta / window;
        if (delta < 0 && delta % window != 0) tick--;
        if (tick < TickMath.MIN_TICK || tick > TickMath.MAX_TICK) revert TwapOutOfRange(tick);
        // forge-lint: disable-next-line(unsafe-typecast) -- within [MIN_TICK, MAX_TICK] (checked above)
        return int24(tick);
    }

    // ------------------------------------------------------------------ internals: misc

    function _requireNoStop() private view {
        if (block.timestamp < conflictUntil) revert ConflictStop(conflictUntil);
    }

    function _requireUnpaid(uint256 nonce) private view {
        if (nonce >= NONCE_LIMIT) revert NonceOutOfRange(nonce);
        if (isPaid(nonce)) revert AlreadyPaid(nonce);
    }

    /// @dev The reserve covers `needed` (checked before any proof: a short reserve costs no proof gas).
    function _requireReserve(uint256 needed) private view {
        uint256 balance = SNPAD.balanceOf(address(this));
        if (balance < needed) revert ReserveShort(needed, balance);
    }

    function _requireValidRoot(bytes32 root) private view {
        if (knownRoot[root].epoch != currentEpoch) revert UnknownRoot(root);
    }

    /// @dev A matured change is executable in [executableAt, executableAt + CHANGE_WINDOW].
    function _requireWindow(uint256 executableAt) private view {
        if (block.timestamp < executableAt) revert ChangeNotReady(executableAt);
        if (block.timestamp > executableAt + CHANGE_WINDOW) revert ChangeExpired(executableAt + CHANGE_WINDOW);
    }

    function _onlyCompany() private view {
        if (msg.sender != company) revert NotCompany();
    }

    function _transfer(address to, uint256 amount) private {
        if (!SNPAD.transfer(to, amount)) revert TransferFailed();
    }

    /// @dev Big-endian unsigned integer from an RLP-decoded storage value (at most 32 bytes).
    function _toUint(bytes memory b) private pure returns (uint256) {
        if (b.length > 32) revert InvalidStorageRoot();
        // forge-lint: disable-next-line(unsafe-typecast) at most 32 bytes, right-aligned by the shift
        return b.length == 0 ? 0 : uint256(bytes32(b)) >> (256 - 8 * b.length);
    }
}
