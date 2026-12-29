// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./zk/Poseidon2.sol";

// SIDE B (ETH Duality) ZK vault: one Uniswap V4 pool, public swaps and
// ZK privacy notes against the SAME PoolId. Implements the frozen
// interface in zk/SPEC.md (2026-12-26). Sepolia testnet first; NOT
// deployed to mainnet, NOT audited, single-party test trusted setup
// (setup contributor could forge proofs -- stated plainly, see SPEC).
//
// Pool side merges DualityV4.sol (native ETH, hooks = 0) and
// DualityV4Hooked.sol (WETH + hooks): constructor weth == address(0)
// selects the native-ETH pairing, otherwise the WETH pairing with
// address-sorted currency order; hooks may be non-zero either way.
// Both public and privacy swaps go through PoolManager.unlock() flash
// accounting (swap -> settle owed -> take due) in unlockCallback.
//
// Proof side is ported from UNNAMED ShieldRouter
// (~/workspace/unnamed-open-source/contracts/privacy/ShieldRouter.sol):
// Poseidon2 incremental Merkle tree (depth 20), _insertPair merged
// two-leaf insert, knownRoot ring (64), nullifier set, params-hash
// recomputation, and the _verifyCalldata trick (proof + publicSignals
// are the first calldata words, forwarded verbatim to the verifier).
// Differences per SPEC: 5-field no-origin commitment, assetId 0 = ETH /
// 1 = BSIDE, order context (chainId, vault, poolIdHash, deadline) bound
// in public signals AND params hashes and checked field by field,
// relayer fee in the output asset paid to msg.sender, protocol fee on
// the ETH side accrued for claimFees. Owner cannot touch note
// collateral; there is no pause switch.
//
// Privacy boundary: holdings/PnL hidden; single-trade amount, timing,
// deposit and withdraw addresses are public. minAmountOut is the net
// amount credited to the output note after ALL fees; below it the whole
// transaction reverts and the nullifier is NOT consumed.

interface IERC20ZK {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
    function approve(address spender, uint256 amount) external returns (bool);
}

interface IWETHZK {
    function deposit() external payable;
    function withdraw(uint256 amount) external;
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

// ---- Minimal Uniswap V4 types/interfaces (v4-core) ----

struct PoolKeyZK {
    address currency0; // address(0) = native ETH
    address currency1;
    uint24 fee;
    int24 tickSpacing;
    address hooks;
}

struct SwapParamsZK {
    bool zeroForOne;
    int256 amountSpecified; // negative = exact input
    uint160 sqrtPriceLimitX96;
}

struct ModifyLiquidityParamsZK {
    int24 tickLower;
    int24 tickUpper;
    int256 liquidityDelta;
    bytes32 salt;
}

interface IPoolManagerZK {
    function initialize(PoolKeyZK memory key, uint160 sqrtPriceX96) external returns (int24 tick);
    function unlock(bytes calldata data) external returns (bytes memory);
    function swap(PoolKeyZK memory key, SwapParamsZK memory params, bytes calldata hookData)
        external
        returns (int256 delta);
    function modifyLiquidity(PoolKeyZK memory key, ModifyLiquidityParamsZK memory params, bytes calldata hookData)
        external
        returns (int256 callerDelta, int256 feesAccrued);
    function sync(address currency) external;
    function settle() external payable returns (uint256 paid);
    function take(address currency, address to, uint256 amount) external;
}

interface IUnlockCallbackZK {
    function unlockCallback(bytes calldata data) external returns (bytes memory);
}

// Groth16 / BLS12-381 verifiers (EIP-2537 precompiles; prague EVM).
// Public-signal order is frozen in zk/SPEC.md.
interface IVerifierSpendZK {
    function verifyProof(
        uint256[4] calldata pA,
        uint256[8] calldata pB,
        uint256[4] calldata pC,
        uint256[14] calldata pubSignals
    ) external view returns (bool);
}

interface IVerifierWithdrawZK {
    function verifyProof(
        uint256[4] calldata pA,
        uint256[8] calldata pB,
        uint256[4] calldata pC,
        uint256[11] calldata pubSignals
    ) external view returns (bool);
}

/// @notice SIDE B ZK vault + public router for the single ETH/BSIDE pool.
contract DualityV4ZK is IUnlockCallbackZK {
    uint8 public constant ASSET_ETH = 0;
    uint8 public constant ASSET_TOKEN = 1;
    uint256 public constant DEPTH = 20;
    uint256 public constant FIELD_R =
        52435875175126190479447740508185965837690552500527637822603658699938581184513;
    uint256 public constant ROOT_HISTORY_SIZE = 64;
    uint256 public constant MAX_RELAYER_FEE_BPS = 100;

    uint160 internal constant MIN_SQRT_PRICE = 4295128739;
    uint160 internal constant MAX_SQRT_PRICE = 1461446703485210103287273052203988822378723970342;

    IPoolManagerZK public immutable poolManager;
    IERC20ZK public immutable token;
    /// address(0) = native-ETH pool; otherwise the WETH pairing.
    IWETHZK public immutable weth;
    bool public immutable nativeETH;
    /// True when the ETH-side currency (0 or WETH) sorts as currency0.
    bool public immutable ethIsCurrency0;
    PoolKeyZK public poolKey;
    bytes32 public immutable poolId;
    /// uint256(poolId) % FIELD_R, as bound into proofs (SPEC).
    uint256 public immutable poolIdHash;
    address public immutable owner;
    /// Protocol fee on the ETH side of a privacy trade, bps. Testnet 0,
    /// not finalised; constructor parameter only.
    uint256 public immutable feeBps;
    address public immutable feeRecipient;
    IVerifierSpendZK public immutable verifierSpend;
    IVerifierWithdrawZK public immutable verifierWithdraw;
    /// Relayer fee, bps of the output asset, paid to msg.sender of
    /// privacyTrade/withdraw. Owner-adjustable, capped at 100 bps.
    uint256 public relayerFeeBps;
    bool public poolInitialized;

    // Poseidon2 incremental Merkle tree over note commitments.
    uint256 public nextLeafIndex;
    uint256[DEPTH] public filledSubtrees;
    uint256[DEPTH + 1] public zeros;
    uint256 public currentRoot;
    uint256[ROOT_HISTORY_SIZE] public rootHistory;
    uint256 public rootHistoryIndex;
    mapping(uint256 => bool) public knownRoot;
    mapping(uint256 => bool) public nullifierUsed;

    uint256 public outstandingETH;
    uint256 public outstandingToken;
    uint256 public accruedFeesETH;

    bool private _locked;
    bool private _inUnlock;
    modifier lock() {
        require(!_locked, "reentrancy");
        _locked = true;
        _;
        _locked = false;
    }
    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    event PoolInitialized(bytes32 indexed poolId, uint160 sqrtPriceX96);
    event LiquidityAdded(address indexed provider, uint128 liquidity, uint256 ethIn, uint256 tokenIn);
    event PublicSwap(address indexed sender, bool ethToToken, uint256 amountIn, uint256 amountOut);
    event Deposit(uint8 indexed asset, uint256 amount, uint256 commitment, uint256 leafIndex, address depositor);
    event PrivacyTrade(
        bool ethToToken,
        uint256 amountIn,
        uint256 amountOutNet,
        uint256 feeETH,
        uint256 relayerFee,
        uint256 nullifierHash,
        uint256 outCommitment,
        uint256 changeCommitment,
        uint256 outLeafIndex,
        uint256 changeLeafIndex
    );
    /// amount is the gross amountW from the proof; recipient receives
    /// amount minus the relayer fee. changeLeafIndex is
    /// type(uint256).max when there is no change note.
    event Withdraw(
        uint8 indexed asset,
        uint256 amount,
        address indexed recipient,
        uint256 nullifierHash,
        uint256 changeCommitment,
        uint256 changeLeafIndex
    );
    /// Emitted for EVERY leaf inserted; frontends rebuild the tree from it.
    event LeafInserted(uint256 indexed leafIndex, uint256 commitment);
    event FeesClaimed(uint256 amount);
    event RelayerFeeSet(uint256 oldBps, uint256 newBps);

    /// @param weth_ address(0) = native ETH pairing (Sepolia pool);
    ///        otherwise WETH pairing, currency order by address sort.
    /// @param hooks_ V4 hooks contract, may be address(0).
    /// @param fee_ V4 pool fee tier (e.g. 3000); part of PoolId.
    constructor(
        address poolManager_,
        address token_,
        address weth_,
        uint24 fee_,
        int24 tickSpacing_,
        address hooks_,
        uint256 feeBps_,
        address feeRecipient_,
        address verifierSpend_,
        address verifierWithdraw_,
        uint256 relayerFeeBps_
    ) {
        require(poolManager_ != address(0) && token_ != address(0), "zero address");
        require(verifierSpend_ != address(0) && verifierWithdraw_ != address(0), "zero verifier");
        require(feeRecipient_ != address(0), "zero feeRecipient");
        require(feeBps_ <= 1000, "fee too high");
        require(relayerFeeBps_ <= MAX_RELAYER_FEE_BPS, "relayer fee too high");
        poolManager = IPoolManagerZK(poolManager_);
        token = IERC20ZK(token_);
        weth = IWETHZK(weth_);
        nativeETH = weth_ == address(0);
        ethIsCurrency0 = weth_ < token_;
        poolKey = PoolKeyZK({
            currency0: ethIsCurrency0 ? weth_ : token_,
            currency1: ethIsCurrency0 ? token_ : weth_,
            fee: fee_,
            tickSpacing: tickSpacing_,
            hooks: hooks_
        });
        poolId = keccak256(abi.encode(poolKey));
        poolIdHash = uint256(poolId) % FIELD_R;
        owner = msg.sender;
        feeBps = feeBps_;
        feeRecipient = feeRecipient_;
        verifierSpend = IVerifierSpendZK(verifierSpend_);
        verifierWithdraw = IVerifierWithdrawZK(verifierWithdraw_);
        relayerFeeBps = relayerFeeBps_;
        // Empty-tree hashes, precomputed (zeros[i+1] = merkleHash(zeros[i],
        // zeros[i])); same constants as ShieldRouter, hardcoded to save
        // deployment gas.
        zeros[0] = 0;
        zeros[1] = 21790712064407260877231947764154017015079614793883121831723701239006939232505;
        zeros[2] = 13450275975260466980577158856609179272614957267698382936888521569678941782854;
        zeros[3] = 48075962198971244799597647415122443399491109348127625488064983450990357392473;
        zeros[4] = 6949225631461168833303377613450783450342654979907834055095982528264642910416;
        zeros[5] = 5539232936499215809323587947505508180500499034600052207720654466518288403007;
        zeros[6] = 29226595780636775206005716008075202821694662330744191286072396087600662833036;
        zeros[7] = 44061048636320140811256109072890866284113610783899152639504910393764828781269;
        zeros[8] = 37821198691781086442640173152067444629493488400935022296701248906152011201919;
        zeros[9] = 34415563653607182562951574289614380516393620419466192962733865231528603108232;
        zeros[10] = 12535708828846295389891929530005515332201977419519978788857769946219752127908;
        zeros[11] = 11963022222916190746921035047079047319677721324928990458712232992826726910981;
        zeros[12] = 44141694524129665553292109083467065793937674563193589644137653553216413211363;
        zeros[13] = 13035646806277284887100975555330271348864115658494831087926753458272506181274;
        zeros[14] = 44382044953437275098990686626058803499816548743772143062045017855866748503390;
        zeros[15] = 49971423934575844085493469361327175772406710471887350753443720706897858000921;
        zeros[16] = 18910980073655774435299593811582502197791725554327010108620744509519349694067;
        zeros[17] = 50349517935339004001979175411978345463568853833076494678054723355653842178982;
        zeros[18] = 40896876960795621515505302818700193046791899358713657601499701178207392487736;
        zeros[19] = 28883148946284389698400222678041190876794928672872725571484071768500107177801;
        zeros[20] = 4988953460311486804362982269428183585025395289454504412677688698005141537292;
        for (uint256 i = 0; i < DEPTH; i++) filledSubtrees[i] = zeros[i];
        currentRoot = zeros[DEPTH];
        _pushRoot(currentRoot);
    }

    // ---------- views / hash helpers (frontend alignment) ----------

    function isKnownRoot(uint256 root) public view returns (bool) {
        return knownRoot[root];
    }

    /// commitment = H(8,5)([16, assetId, amount, ownerId, blinding])
    function commitmentOf(uint256 assetId, uint256 amount, uint256 ownerId, uint256 blinding)
        public
        pure
        returns (uint256)
    {
        return Poseidon2.noteCommitment(assetId, amount, ownerId, blinding);
    }

    function tradeParamsHashOf(
        uint256 assetOutId,
        uint256 minAmountOut,
        uint256 outOwnerId,
        uint256 outBlinding,
        uint256 chainId,
        uint256 vault,
        uint256 poolIdHash_,
        uint256 deadline
    ) public pure returns (uint256) {
        return Poseidon2.tradeParamsHash(
            assetOutId, minAmountOut, outOwnerId, outBlinding, chainId, vault, poolIdHash_, deadline
        );
    }

    function withdrawParamsHashOf(
        uint256 recipient,
        uint256 amountW,
        uint256 assetId,
        uint256 chainId,
        uint256 vault,
        uint256 poolIdHash_,
        uint256 deadline
    ) public pure returns (uint256) {
        return Poseidon2.withdrawParamsHash(recipient, amountW, assetId, chainId, vault, poolIdHash_, deadline);
    }

    // ---------- pool setup / liquidity (public side) ----------

    /// @notice Initialise the pool in PoolManager. Not needed (and will
    /// revert in PoolManager) when reusing an already-initialised pool,
    /// e.g. the existing Sepolia pool; swaps do not gate on this flag.
    function initializePool(uint160 sqrtPriceX96) external lock returns (int24 tick) {
        require(!poolInitialized, "already initialized");
        poolInitialized = true;
        tick = poolManager.initialize(poolKey, sqrtPriceX96);
        emit PoolInitialized(poolId, sqrtPriceX96);
    }

    /// @notice Add liquidity to the one pool. Caller prefunds ETH via
    /// msg.value (excess refunded) and approves TOKEN; exact amounts owed
    /// are settled inside the unlock callback. LP position belongs to
    /// this contract (production LP ownership/locking is an open
    /// decision, as in the prototype).
    function addLiquidity(int24 tickLower, int24 tickUpper, uint128 liquidity)
        external
        payable
        lock
        returns (uint256 ethIn, uint256 tokenIn)
    {
        if (!nativeETH && msg.value > 0) weth.deposit{value: msg.value}();
        bytes memory res = _unlock(
            abi.encode(uint8(1), msg.sender, tickLower, tickUpper, liquidity, true, uint256(0), uint256(0), address(0))
        );
        (ethIn, tokenIn) = abi.decode(res, (uint256, uint256));
        uint256 held = _ethBalance();
        uint256 owed = outstandingETH + accruedFeesETH;
        if (held > owed) _payETH(msg.sender, held - owed);
        emit LiquidityAdded(msg.sender, liquidity, ethIn, tokenIn);
    }

    // ---------- public swaps (same PoolId, own funds) ----------

    function publicSwapETHForToken(uint256 minOut, address recipient, uint256 deadline)
        external
        payable
        lock
        returns (uint256 amountOut)
    {
        require(block.timestamp <= deadline, "expired");
        require(msg.value > 0 && recipient != address(0), "bad swap");
        if (!nativeETH) weth.deposit{value: msg.value}();
        amountOut = _swapExactIn(true, msg.value, minOut, address(this), recipient);
        emit PublicSwap(msg.sender, true, msg.value, amountOut);
    }

    function publicSwapTokenForETH(uint256 amountIn, uint256 minOut, address recipient, uint256 deadline)
        external
        lock
        returns (uint256 amountOut)
    {
        require(block.timestamp <= deadline, "expired");
        require(amountIn > 0 && recipient != address(0), "bad swap");
        if (nativeETH) {
            amountOut = _swapExactIn(false, amountIn, minOut, msg.sender, recipient);
        } else {
            amountOut = _swapExactIn(false, amountIn, minOut, msg.sender, address(this));
            _payETH(recipient, amountOut); // unwrap WETH, send native ETH
        }
        emit PublicSwap(msg.sender, false, amountIn, amountOut);
    }

    // ---------- deposits ----------

    function depositETH(uint256 ownerId, uint256 blinding) external payable lock returns (uint256 leafIndex) {
        require(msg.value > 0, "zero deposit");
        require(msg.value < (1 << 128), "amount too large");
        require(ownerId < FIELD_R && blinding < FIELD_R, "field overflow");
        if (!nativeETH) weth.deposit{value: msg.value}();
        uint256 commitment = Poseidon2.noteCommitment(ASSET_ETH, msg.value, ownerId, blinding);
        outstandingETH += msg.value;
        leafIndex = _insert(commitment);
        emit Deposit(ASSET_ETH, msg.value, commitment, leafIndex, msg.sender);
    }

    function depositToken(uint256 amount, uint256 ownerId, uint256 blinding)
        external
        lock
        returns (uint256 leafIndex)
    {
        require(amount > 0, "zero deposit");
        require(ownerId < FIELD_R && blinding < FIELD_R, "field overflow");
        uint256 balBefore = token.balanceOf(address(this));
        require(token.transferFrom(msg.sender, address(this), amount), "token in");
        uint256 actual = token.balanceOf(address(this)) - balBefore; // tax-safe
        require(actual > 0, "nothing received");
        require(actual < (1 << 128), "amount too large");
        uint256 commitment = Poseidon2.noteCommitment(ASSET_TOKEN, actual, ownerId, blinding);
        outstandingToken += actual;
        leafIndex = _insert(commitment);
        emit Deposit(ASSET_TOKEN, actual, commitment, leafIndex, msg.sender);
    }

    // ---------- privacy trade against the SAME V4 pool ----------

    /// pub (SPEC, frozen): [root, nullifierHash, assetInId, amountX,
    /// changeCommitment, tradeParamsHash, assetOutId, chainId, vault,
    /// poolIdHash, deadline, minAmountOut, outOwnerId, outBlinding]
    /// Change leaf is always inserted (even for a zero change note),
    /// paired with the output leaf: order change, out.
    function privacyTrade(uint256[16] calldata proof, uint256[14] calldata pub)
        external
        lock
        returns (uint256 amountOutNet)
    {
        bool ethToToken = _validateTrade(pub);
        if (!_verifySpend(proof, pub)) revert("invalid proof");
        nullifierUsed[pub[1]] = true;
        amountOutNet = _executeTrade(pub, ethToToken);
    }

    struct TradeResult {
        uint256 amountOutNet;
        uint256 feeETH;
        uint256 relayerFee;
        uint256 outCommitment;
        uint256 changeIdx;
        uint256 outIdx;
    }

    function _executeTrade(uint256[14] calldata pub, bool ethToToken) internal returns (uint256) {
        TradeResult memory r;
        uint256 amountX = pub[3];
        if (ethToToken) {
            require(outstandingETH >= amountX, "insufficient outstanding");
            r.feeETH = (amountX * feeBps) / 10000;
            require(amountX > r.feeETH, "zero swap input");
            uint256 balBefore = token.balanceOf(address(this));
            _swapExactIn(true, amountX - r.feeETH, 0, address(this), address(this));
            uint256 grossOut = token.balanceOf(address(this)) - balBefore;
            r.relayerFee = (grossOut * relayerFeeBps) / 10000;
            r.amountOutNet = grossOut - r.relayerFee;
            outstandingETH -= amountX;
            outstandingToken += r.amountOutNet;
        } else {
            require(outstandingToken >= amountX, "insufficient outstanding");
            uint256 balBefore = _ethBalance();
            _swapExactIn(false, amountX, 0, address(this), address(this));
            uint256 grossETH = _ethBalance() - balBefore;
            r.feeETH = (grossETH * feeBps) / 10000;
            r.relayerFee = ((grossETH - r.feeETH) * relayerFeeBps) / 10000;
            r.amountOutNet = grossETH - r.feeETH - r.relayerFee;
            outstandingToken -= amountX;
            outstandingETH += r.amountOutNet;
        }
        // Below minOut the whole tx reverts: nullifier not consumed.
        require(r.amountOutNet >= pub[11], "below minOut");
        require(r.amountOutNet > 0 && r.amountOutNet < (1 << 128), "bad output amount");
        accruedFeesETH += r.feeETH;
        r.outCommitment = Poseidon2.noteCommitment(pub[6], r.amountOutNet, pub[12], pub[13]);
        (r.changeIdx, r.outIdx) = _insertPair(pub[4], r.outCommitment);
        // Relayer fee last, in the output asset.
        if (r.relayerFee > 0) {
            if (ethToToken) {
                require(token.transfer(msg.sender, r.relayerFee), "relayer fee out");
            } else {
                _payETH(msg.sender, r.relayerFee);
            }
        }
        emit PrivacyTrade(
            ethToToken, amountX, r.amountOutNet, r.feeETH, r.relayerFee, pub[1], r.outCommitment, pub[4], r.outIdx,
            r.changeIdx
        );
        return r.amountOutNet;
    }

    function _validateTrade(uint256[14] calldata pub) internal view returns (bool ethToToken) {
        require(knownRoot[pub[0]], "unknown root");
        require(!nullifierUsed[pub[1]], "nullifier used");
        require(pub[1] < FIELD_R && pub[4] < FIELD_R, "field overflow");
        require(pub[12] < FIELD_R && pub[13] < FIELD_R, "field overflow");
        if (pub[2] == ASSET_ETH && pub[6] == ASSET_TOKEN) {
            ethToToken = true;
        } else if (pub[2] == ASSET_TOKEN && pub[6] == ASSET_ETH) {
            ethToToken = false;
        } else {
            revert("invalid asset pair");
        }
        require(pub[3] > 0 && pub[3] < (1 << 128), "bad amountX");
        require(pub[11] < (1 << 128), "bad minAmountOut");
        _validateContext(pub[7], pub[8], pub[9], pub[10]);
        uint256 paramsHash =
            Poseidon2.tradeParamsHash(pub[6], pub[11], pub[12], pub[13], pub[7], pub[8], pub[9], pub[10]);
        require(paramsHash == pub[5], "params hash mismatch");
    }

    // ---------- withdraw ----------

    /// pub (SPEC, frozen): [root, nullifierHash, recipient, amountW,
    /// changeCommitment, assetId, chainId, vault, poolIdHash, deadline,
    /// withdrawParamsHash]. Change inserted only when non-zero.
    /// Recipient receives amountW minus the relayer fee (msg.sender).
    function withdraw(uint256[16] calldata proof, uint256[11] calldata pub) external lock {
        require(knownRoot[pub[0]], "unknown root");
        require(!nullifierUsed[pub[1]], "nullifier used");
        require(pub[1] < FIELD_R && pub[4] < FIELD_R, "field overflow");
        require(pub[5] == ASSET_ETH || pub[5] == ASSET_TOKEN, "invalid asset");
        require(pub[2] != 0 && pub[2] < (1 << 160), "bad recipient");
        require(pub[3] > 0 && pub[3] < (1 << 128), "bad amountW");
        _validateContext(pub[6], pub[7], pub[8], pub[9]);
        uint256 paramsHash = Poseidon2.withdrawParamsHash(pub[2], pub[3], pub[5], pub[6], pub[7], pub[8], pub[9]);
        require(paramsHash == pub[10], "params hash mismatch");
        if (!_verifyWithdraw(proof, pub)) revert("invalid proof");
        nullifierUsed[pub[1]] = true;

        uint8 asset = uint8(pub[5]);
        address recipient = address(uint160(pub[2]));
        uint256 amountW = pub[3];
        uint256 relayerFee = (amountW * relayerFeeBps) / 10000;
        if (asset == ASSET_ETH) {
            require(outstandingETH >= amountW, "insufficient outstanding");
            outstandingETH -= amountW;
        } else {
            require(outstandingToken >= amountW, "insufficient outstanding");
            outstandingToken -= amountW;
        }
        uint256 changeIdx = type(uint256).max;
        if (pub[4] != 0) changeIdx = _insert(pub[4]);
        if (asset == ASSET_ETH) {
            _payETH(recipient, amountW - relayerFee);
            if (relayerFee > 0) _payETH(msg.sender, relayerFee);
        } else {
            require(token.transfer(recipient, amountW - relayerFee), "token out");
            if (relayerFee > 0) require(token.transfer(msg.sender, relayerFee), "relayer fee out");
        }
        emit Withdraw(asset, amountW, recipient, pub[1], pub[4], changeIdx);
    }

    function _validateContext(uint256 chainId, uint256 vault, uint256 poolIdHash_, uint256 deadline) internal view {
        require(chainId == block.chainid, "wrong chainId");
        require(vault == uint256(uint160(address(this))), "wrong vault");
        require(poolIdHash_ == poolIdHash, "wrong poolIdHash");
        require(block.timestamp <= deadline, "expired");
    }

    // ---------- fees / admin (owner cannot touch note collateral) ----------

    function claimFees() external lock onlyOwner {
        uint256 amount = accruedFeesETH;
        require(amount > 0, "no fees");
        accruedFeesETH = 0;
        _payETH(feeRecipient, amount);
        emit FeesClaimed(amount);
    }

    function setRelayerFeeBps(uint256 newBps) external onlyOwner {
        require(newBps <= MAX_RELAYER_FEE_BPS, "relayer fee too high");
        emit RelayerFeeSet(relayerFeeBps, newBps);
        relayerFeeBps = newBps;
    }

    // ---------- V4 unlock machinery ----------

    function _ethBalance() internal view returns (uint256) {
        return nativeETH ? address(this).balance : weth.balanceOf(address(this));
    }

    /// Pay native ETH: from balance, or unwrap WETH first on WETH pools.
    function _payETH(address to, uint256 amount) internal {
        if (amount == 0) return;
        if (!nativeETH) weth.withdraw(amount);
        (bool ok,) = to.call{value: amount}("");
        require(ok, "eth out");
    }

    function _swapExactIn(bool ethToToken, uint256 amountIn, uint256 minOut, address payer, address recipient)
        internal
        returns (uint256 amountOut)
    {
        bytes memory res = _unlock(
            abi.encode(uint8(0), payer, int24(0), int24(0), uint128(0), ethToToken, amountIn, minOut, recipient)
        );
        amountOut = abi.decode(res, (uint256));
    }

    function _unlock(bytes memory data) internal returns (bytes memory) {
        require(!_inUnlock, "nested unlock");
        _inUnlock = true;
        bytes memory res = poolManager.unlock(data);
        _inUnlock = false;
        return res;
    }

    struct UnlockData {
        uint8 kind;
        address payer;
        int24 tickLower;
        int24 tickUpper;
        uint128 liquidity;
        bool ethToToken;
        uint256 amountIn;
        uint256 minOut;
        address recipient;
    }

    /// @notice PoolManager callback. Only reachable for unlocks this
    /// contract initiated, gated on _inUnlock. Settles every negative
    /// delta and takes every positive delta so flash accounting ends
    /// at zero. Currency order is resolved from ethIsCurrency0, so the
    /// same code serves native (ETH = currency0) and WETH pools.
    function unlockCallback(bytes calldata data) external returns (bytes memory) {
        require(msg.sender == address(poolManager), "only PoolManager");
        require(_inUnlock, "unexpected callback");
        UnlockData memory d = abi.decode(data, (UnlockData));
        if (d.kind == 1) return _liquidityCallback(d);
        return _swapCallback(d);
    }

    function _liquidityCallback(UnlockData memory d) internal returns (bytes memory) {
        (int256 liqDelta,) = poolManager.modifyLiquidity(
            poolKey,
            ModifyLiquidityParamsZK({
                tickLower: d.tickLower,
                tickUpper: d.tickUpper,
                liquidityDelta: int256(uint256(d.liquidity)),
                salt: bytes32(0)
            }),
            ""
        );
        uint256 ethIn = _settleCurrencyDelta(liqDelta, true, d.payer);
        uint256 tokenIn = _settleCurrencyDelta(liqDelta, false, d.payer);
        return abi.encode(ethIn, tokenIn);
    }

    function _swapCallback(UnlockData memory d) internal returns (bytes memory) {
        bool zeroForOne = d.ethToToken ? ethIsCurrency0 : !ethIsCurrency0;
        int256 delta = poolManager.swap(
            poolKey,
            SwapParamsZK({
                zeroForOne: zeroForOne,
                amountSpecified: -int256(d.amountIn),
                sqrtPriceLimitX96: zeroForOne ? MIN_SQRT_PRICE + 1 : MAX_SQRT_PRICE - 1
            }),
            ""
        );
        int128 dIn = zeroForOne ? int128(delta >> 128) : int128(delta);
        int128 dOut = zeroForOne ? int128(delta) : int128(delta >> 128);
        require(dOut > 0, "no output");
        uint256 amountOut = uint256(uint128(dOut));
        require(amountOut >= d.minOut, "below minOut");
        require(_owed(dIn) == d.amountIn, "partial fill");
        _settle(d.ethToToken ? address(weth) : address(token), d.amountIn, d.payer);
        poolManager.take(d.ethToToken ? address(token) : address(weth), d.recipient, amountOut);
        return abi.encode(amountOut);
    }

    function _owed(int128 d) internal pure returns (uint256) {
        require(d < 0, "expected owed delta");
        return uint256(uint128(-d));
    }

    /// @dev Settle (or take, if positive) one side's liquidity delta.
    /// ETH side is settled from the vault (payer prefunded msg.value);
    /// token side from the payer's allowance. Positive deltas are taken
    /// to the payer (WETH, not unwrapped, on WETH pools).
    function _settleCurrencyDelta(int256 delta, bool isETHSide, address payer) internal returns (uint256 paid) {
        bool isCurrency0 = isETHSide == ethIsCurrency0;
        int128 d = isCurrency0 ? int128(delta >> 128) : int128(delta);
        address currency = isETHSide ? address(weth) : address(token);
        if (d < 0) {
            paid = uint256(uint128(-d));
            _settle(currency, paid, isETHSide ? address(this) : payer);
        } else if (d > 0) {
            poolManager.take(currency, payer, uint256(uint128(d)));
        }
    }

    function _settle(address currency, uint256 amount, address payer) internal {
        if (amount == 0) return;
        if (currency == address(0)) {
            // Native ETH: payer prefunded this contract (public swap
            // msg.value / addLiquidity msg.value / vault reserves).
            poolManager.settle{value: amount}();
        } else {
            poolManager.sync(currency);
            if (payer == address(this)) {
                require(IERC20ZK(currency).transfer(address(poolManager), amount), "settle");
            } else {
                require(IERC20ZK(currency).transferFrom(payer, address(poolManager), amount), "settle");
            }
            poolManager.settle();
        }
    }

    // ---------- Merkle tree + proof verification (ShieldRouter port) ----------

    function _pushRoot(uint256 root) internal {
        uint256 old = rootHistory[rootHistoryIndex];
        if (old != 0 && old != root) knownRoot[old] = false;
        rootHistory[rootHistoryIndex] = root;
        rootHistoryIndex = (rootHistoryIndex + 1) % ROOT_HISTORY_SIZE;
        knownRoot[root] = true;
        currentRoot = root;
    }

    function _insert(uint256 leaf) internal returns (uint256 index) {
        index = nextLeafIndex;
        require(index < (1 << DEPTH), "tree full");
        uint256 cur = leaf;
        uint256 idx = index;
        for (uint256 i = 0; i < DEPTH; i++) {
            if (idx % 2 == 0) {
                filledSubtrees[i] = cur;
                cur = Poseidon2.merkleHash(cur, zeros[i]);
            } else {
                cur = Poseidon2.merkleHash(filledSubtrees[i], cur);
            }
            idx /= 2;
        }
        nextLeafIndex = index + 1;
        _pushRoot(cur);
        emit LeafInserted(index, leaf);
    }

    /// @dev Insert two consecutive leaves with one merged path walk
    /// (same construction as ShieldRouter._insertPair).
    function _insertPair(uint256 leafA, uint256 leafB) internal returns (uint256 indexA, uint256 indexB) {
        indexA = nextLeafIndex;
        indexB = indexA + 1;
        require(indexB < (1 << DEPTH), "tree full");
        uint256 curA = leafA;
        uint256 curB = leafB;
        uint256 idxA = indexA;
        uint256 idxB = indexB;
        bool merged = false;
        uint256 cur;
        uint256 idx;
        for (uint256 i = 0; i < DEPTH; i++) {
            if (!merged) {
                if (idxB == idxA + 1 && idxA % 2 == 0) {
                    filledSubtrees[i] = curA;
                    cur = Poseidon2.merkleHash(curA, curB);
                    idx = idxA / 2;
                    merged = true;
                    continue;
                }
                if (idxA % 2 == 0) {
                    filledSubtrees[i] = curA;
                    curA = Poseidon2.merkleHash(curA, zeros[i]);
                } else {
                    curA = Poseidon2.merkleHash(filledSubtrees[i], curA);
                }
                if (idxB % 2 == 0) {
                    filledSubtrees[i] = curB;
                    curB = Poseidon2.merkleHash(curB, zeros[i]);
                } else {
                    curB = Poseidon2.merkleHash(filledSubtrees[i], curB);
                }
                idxA /= 2;
                idxB /= 2;
            } else {
                if (idx % 2 == 0) {
                    filledSubtrees[i] = cur;
                    cur = Poseidon2.merkleHash(cur, zeros[i]);
                } else {
                    cur = Poseidon2.merkleHash(filledSubtrees[i], cur);
                }
                idx /= 2;
            }
        }
        require(merged, "pair merge");
        nextLeafIndex = indexB + 1;
        _pushRoot(cur);
        emit LeafInserted(indexA, leafA);
        emit LeafInserted(indexB, leafB);
    }

    /// @dev Proof + public signals must be the first arguments of the
    /// calling function so they sit contiguously in calldata.
    function _verifyCalldata(address verifier, bytes4 selector, uint256 wordCount) internal view returns (bool ok) {
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, selector)
            calldatacopy(add(ptr, 4), 4, mul(wordCount, 32))
            let success := staticcall(gas(), verifier, ptr, add(4, mul(wordCount, 32)), ptr, 32)
            ok := and(success, eq(mload(ptr), 1))
            mstore(0x40, add(ptr, add(64, mul(wordCount, 32))))
        }
    }

    function _verifySpend(uint256[16] calldata, uint256[14] calldata) internal view returns (bool) {
        return _verifyCalldata(address(verifierSpend), IVerifierSpendZK.verifyProof.selector, 30);
    }

    function _verifyWithdraw(uint256[16] calldata, uint256[11] calldata) internal view returns (bool) {
        return _verifyCalldata(address(verifierWithdraw), IVerifierWithdrawZK.verifyProof.selector, 27);
    }

    receive() external payable {}
}
