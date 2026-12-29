// ---
// web: https://personalitymd.fun
// x: https://x.com/personality_v4
// file: V4Types.sol
// name: personality.md
// part: annex to 3 of 4
// ---
//
// # V4Types.sol
//
// The Uniswap v4 types, interfaces and libraries the Paymaster is built against, cut
// down to what it uses. Verified alongside the Paymaster, never deployed on its own.
//
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// No periphery import, so nothing here drifts when a package moves. Nothing in this file
// is specific to personality.md, and nothing in it should be edited: every byte is hashed
// into the metadata trailer that binds the mined salt, so one character moves the hook.

struct SwapParams { bool zeroForOne; int256 amountSpecified; uint160 sqrtPriceLimitX96; }
struct ModifyLiquidityParams { int24 tickLower; int24 tickUpper; int256 liquidityDelta; bytes32 salt; }

type Currency is address;

type BalanceDelta is int256;
library BalanceDeltaLibrary {
    function amount0(BalanceDelta self) internal pure returns (int128) { return int128(BalanceDelta.unwrap(self) >> 128); }
    function amount1(BalanceDelta self) internal pure returns (int128) { return int128(BalanceDelta.unwrap(self)); }
}
using BalanceDeltaLibrary for BalanceDelta global;

type BeforeSwapDelta is int256;
library BeforeSwapDeltaLibrary { BeforeSwapDelta public constant ZERO_DELTA = BeforeSwapDelta.wrap(0); }

function toBeforeSwapDelta(int128 deltaSpecified, int128 deltaUnspecified) pure returns (BeforeSwapDelta) {
    return BeforeSwapDelta.wrap((int256(deltaSpecified) << 128) | int256(uint256(uint128(deltaUnspecified))));
}

library SafeCast {
    function toInt128(uint256 x) internal pure returns (int128) {
        require(x <= uint256(uint128(type(int128).max)), "toInt128 overflow");
        return int128(uint128(x));
    }
    function toUint128(uint256 x) internal pure returns (uint128) {
        require(x <= type(uint128).max, "toUint128 overflow");
        return uint128(x);
    }
}

interface IHooks {
    function beforeInitialize(address, PoolKey calldata, uint160) external returns (bytes4);
    function afterInitialize(address, PoolKey calldata, uint160, int24) external returns (bytes4);
    function beforeAddLiquidity(address, PoolKey calldata, ModifyLiquidityParams calldata, bytes calldata) external returns (bytes4);
    function afterAddLiquidity(address, PoolKey calldata, ModifyLiquidityParams calldata, BalanceDelta, BalanceDelta, bytes calldata) external returns (bytes4, BalanceDelta);
    function beforeRemoveLiquidity(address, PoolKey calldata, ModifyLiquidityParams calldata, bytes calldata) external returns (bytes4);
    function afterRemoveLiquidity(address, PoolKey calldata, ModifyLiquidityParams calldata, BalanceDelta, BalanceDelta, bytes calldata) external returns (bytes4, BalanceDelta);
    function beforeSwap(address, PoolKey calldata, SwapParams calldata, bytes calldata) external returns (bytes4, BeforeSwapDelta, uint24);
    function afterSwap(address, PoolKey calldata, SwapParams calldata, BalanceDelta, bytes calldata) external returns (bytes4, int128);
    function beforeDonate(address, PoolKey calldata, uint256, uint256, bytes calldata) external returns (bytes4);
    function afterDonate(address, PoolKey calldata, uint256, uint256, bytes calldata) external returns (bytes4);
}

struct PoolKey { Currency currency0; Currency currency1; uint24 fee; int24 tickSpacing; IHooks hooks; }

interface IPoolManager {
    function initialize(PoolKey memory key, uint160 sqrtPriceX96) external returns (int24);
    function swap(PoolKey memory key, SwapParams memory params, bytes calldata hookData) external returns (BalanceDelta);

    /// @notice Mint (positive delta) or burn (negative delta) liquidity owned by the caller.
    /// @return callerDelta What the caller owes (negative) or is owed (positive), fees included.
    /// @return feesAccrued The fee component of callerDelta, broken out.
    function modifyLiquidity(PoolKey memory key, ModifyLiquidityParams memory params, bytes calldata hookData)
        external returns (BalanceDelta callerDelta, BalanceDelta feesAccrued);

    function take(Currency currency, address to, uint256 amount) external;
    /// @dev Native currency is paid by attaching value; an ERC20 needs sync() then transfer then settle().
    function settle() external payable returns (uint256);
    function sync(Currency currency) external;
    function unlock(bytes calldata data) external returns (bytes memory);

    /// @notice ERC-6909 claims. The fee is minted as a claim inside the swap and burned for
    ///         real currency later, out of band, so nothing is ever taken from a thin reserve.
    function mint(address to, uint256 id, uint256 amount) external;
    function burn(address from, uint256 id, uint256 amount) external;
    function balanceOf(address owner, uint256 id) external view returns (uint256);
    function donate(PoolKey memory key, uint256 amount0, uint256 amount1, bytes calldata hookData)
        external returns (BalanceDelta);

    /// @notice Raw storage read. Used here only to pull slot0 out of the pool state.
    function extsload(bytes32 slot) external view returns (bytes32);
}

interface IUnlockCallback {
    function unlockCallback(bytes calldata data) external returns (bytes memory);
}

library Hooks {
    uint160 public constant BEFORE_INITIALIZE_FLAG               = 1 << 13;
    uint160 public constant AFTER_INITIALIZE_FLAG                = 1 << 12;
    uint160 public constant BEFORE_ADD_LIQUIDITY_FLAG            = 1 << 11;
    uint160 public constant AFTER_ADD_LIQUIDITY_FLAG             = 1 << 10;
    uint160 public constant BEFORE_REMOVE_LIQUIDITY_FLAG         = 1 << 9;
    uint160 public constant AFTER_REMOVE_LIQUIDITY_FLAG          = 1 << 8;
    uint160 public constant BEFORE_SWAP_FLAG                     = 1 << 7;
    uint160 public constant AFTER_SWAP_FLAG                      = 1 << 6;
    uint160 public constant BEFORE_DONATE_FLAG                   = 1 << 5;
    uint160 public constant AFTER_DONATE_FLAG                    = 1 << 4;
    uint160 public constant BEFORE_SWAP_RETURNS_DELTA_FLAG       = 1 << 3;
    uint160 public constant AFTER_SWAP_RETURNS_DELTA_FLAG        = 1 << 2;
    uint160 public constant AFTER_ADD_LIQUIDITY_RETURNS_DELTA_FLAG    = 1 << 1;
    uint160 public constant AFTER_REMOVE_LIQUIDITY_RETURNS_DELTA_FLAG = 1 << 0;
    uint160 public constant ALL_HOOK_MASK = 0x3FFF;

    struct Permissions {
        bool beforeInitialize; bool afterInitialize;
        bool beforeAddLiquidity; bool afterAddLiquidity;
        bool beforeRemoveLiquidity; bool afterRemoveLiquidity;
        bool beforeSwap; bool afterSwap;
        bool beforeDonate; bool afterDonate;
        bool beforeSwapReturnDelta; bool afterSwapReturnDelta;
        bool afterAddLiquidityReturnDelta; bool afterRemoveLiquidityReturnDelta;
    }

    function permissionsToFlags(Permissions memory p) internal pure returns (uint160 f) {
        if (p.beforeInitialize) f |= BEFORE_INITIALIZE_FLAG;
        if (p.afterInitialize) f |= AFTER_INITIALIZE_FLAG;
        if (p.beforeAddLiquidity) f |= BEFORE_ADD_LIQUIDITY_FLAG;
        if (p.afterAddLiquidity) f |= AFTER_ADD_LIQUIDITY_FLAG;
        if (p.beforeRemoveLiquidity) f |= BEFORE_REMOVE_LIQUIDITY_FLAG;
        if (p.afterRemoveLiquidity) f |= AFTER_REMOVE_LIQUIDITY_FLAG;
        if (p.beforeSwap) f |= BEFORE_SWAP_FLAG;
        if (p.afterSwap) f |= AFTER_SWAP_FLAG;
        if (p.beforeDonate) f |= BEFORE_DONATE_FLAG;
        if (p.afterDonate) f |= AFTER_DONATE_FLAG;
        if (p.beforeSwapReturnDelta) f |= BEFORE_SWAP_RETURNS_DELTA_FLAG;
        if (p.afterSwapReturnDelta) f |= AFTER_SWAP_RETURNS_DELTA_FLAG;
        if (p.afterAddLiquidityReturnDelta) f |= AFTER_ADD_LIQUIDITY_RETURNS_DELTA_FLAG;
        if (p.afterRemoveLiquidityReturnDelta) f |= AFTER_REMOVE_LIQUIDITY_RETURNS_DELTA_FLAG;
    }

    function validateHookPermissions(IHooks self, Permissions memory perms) internal pure {
        require((uint160(address(self)) & ALL_HOOK_MASK) == permissionsToFlags(perms), "Hooks: address flags mismatch");
    }
}

abstract contract BaseHook is IHooks {
    error NotPoolManager();
    IPoolManager public immutable poolManager;
    constructor(IPoolManager _pm) { poolManager = _pm; Hooks.validateHookPermissions(IHooks(address(this)), getHookPermissions()); }
    modifier onlyPoolManager() { if (msg.sender != address(poolManager)) revert NotPoolManager(); _; }
    function getHookPermissions() public pure virtual returns (Hooks.Permissions memory);

    function beforeInitialize(address, PoolKey calldata, uint160) external virtual override returns (bytes4) { revert("ni"); }
    function afterInitialize(address, PoolKey calldata, uint160, int24) external virtual override returns (bytes4) { revert("ni"); }
    function beforeAddLiquidity(address, PoolKey calldata, ModifyLiquidityParams calldata, bytes calldata) external virtual override returns (bytes4) { revert("ni"); }
    function afterAddLiquidity(address, PoolKey calldata, ModifyLiquidityParams calldata, BalanceDelta, BalanceDelta, bytes calldata) external virtual override returns (bytes4, BalanceDelta) { revert("ni"); }
    function beforeRemoveLiquidity(address, PoolKey calldata, ModifyLiquidityParams calldata, bytes calldata) external virtual override returns (bytes4) { revert("ni"); }
    function afterRemoveLiquidity(address, PoolKey calldata, ModifyLiquidityParams calldata, BalanceDelta, BalanceDelta, bytes calldata) external virtual override returns (bytes4, BalanceDelta) { revert("ni"); }
    function beforeSwap(address, PoolKey calldata, SwapParams calldata, bytes calldata) external virtual override returns (bytes4, BeforeSwapDelta, uint24) { revert("ni"); }
    function afterSwap(address, PoolKey calldata, SwapParams calldata, BalanceDelta, bytes calldata) external virtual override returns (bytes4, int128) { revert("ni"); }
    function beforeDonate(address, PoolKey calldata, uint256, uint256, bytes calldata) external virtual override returns (bytes4) { revert("ni"); }
    function afterDonate(address, PoolKey calldata, uint256, uint256, bytes calldata) external virtual override returns (bytes4) { revert("ni"); }
}

// ---------------------------------------------------------------------------
// pool state
// ---------------------------------------------------------------------------

/// @dev The PoolManager keeps `mapping(PoolId => Pool.State) _pools` at storage slot 6, and slot0
///      is the first word of that struct: sqrtPriceX96 (160) | tick (24) | protocolFee (24) | lpFee (24).
///      Reading it directly avoids a StateView dependency for what is two words of arithmetic.
library PoolState {
    uint256 internal constant POOLS_SLOT = 6;

    function slot0(IPoolManager pm, bytes32 poolId)
        internal view returns (uint160 sqrtPriceX96, int24 tick)
    {
        bytes32 data = pm.extsload(keccak256(abi.encodePacked(poolId, POOLS_SLOT)));
        assembly ("memory-safe") {
            sqrtPriceX96 := and(data, 0xffffffffffffffffffffffffffffffffffffffff)
            tick := signextend(2, shr(160, data))
        }
    }

    function toId(PoolKey memory key) internal pure returns (bytes32) {
        return keccak256(abi.encode(key));
    }
}

// ---------------------------------------------------------------------------
// tick math
// ---------------------------------------------------------------------------

/// @dev Uniswap's tick <-> sqrtPrice map. sqrtPriceX96 = sqrt(1.0001^tick) * 2^96, computed by
///      binary decomposition of |tick| against precomputed 128.128 factors.
library TickMath {
    int24 internal constant MIN_TICK = -887272;
    int24 internal constant MAX_TICK = 887272;
    uint160 internal constant MIN_SQRT_PRICE = 4295128739;
    uint160 internal constant MAX_SQRT_PRICE = 1461446703485210103287273052203988822378723970342;

    error InvalidTick();

    function getSqrtPriceAtTick(int24 tick) internal pure returns (uint160 sqrtPriceX96) {
        unchecked {
            uint256 absTick = tick < 0 ? uint256(-int256(tick)) : uint256(int256(tick));
            if (absTick > uint256(int256(MAX_TICK))) revert InvalidTick();

            uint256 ratio = absTick & 0x1 != 0
                ? 0xfffcb933bd6fad37aa2d162d1a594001
                : 0x100000000000000000000000000000000;
            if (absTick & 0x2 != 0) ratio = (ratio * 0xfff97272373d413259a46990580e213a) >> 128;
            if (absTick & 0x4 != 0) ratio = (ratio * 0xfff2e50f5f656932ef12357cf3c7fdcc) >> 128;
            if (absTick & 0x8 != 0) ratio = (ratio * 0xffe5caca7e10e4e61c3624eaa0941cd0) >> 128;
            if (absTick & 0x10 != 0) ratio = (ratio * 0xffcb9843d60f6159c9db58835c926644) >> 128;
            if (absTick & 0x20 != 0) ratio = (ratio * 0xff973b41fa98c081472e6896dfb254c0) >> 128;
            if (absTick & 0x40 != 0) ratio = (ratio * 0xff2ea16466c96a3843ec78b326b52861) >> 128;
            if (absTick & 0x80 != 0) ratio = (ratio * 0xfe5dee046a99a2a811c461f1969c3053) >> 128;
            if (absTick & 0x100 != 0) ratio = (ratio * 0xfcbe86c7900a88aedcffc83b479aa3a4) >> 128;
            if (absTick & 0x200 != 0) ratio = (ratio * 0xf987a7253ac413176f2b074cf7815e54) >> 128;
            if (absTick & 0x400 != 0) ratio = (ratio * 0xf3392b0822b70005940c7a398e4b70f3) >> 128;
            if (absTick & 0x800 != 0) ratio = (ratio * 0xe7159475a2c29b7443b29c7fa6e889d9) >> 128;
            if (absTick & 0x1000 != 0) ratio = (ratio * 0xd097f3bdfd2022b8845ad8f792aa5825) >> 128;
            if (absTick & 0x2000 != 0) ratio = (ratio * 0xa9f746462d870fdf8a65dc1f90e061e5) >> 128;
            if (absTick & 0x4000 != 0) ratio = (ratio * 0x70d869a156d2a1b890bb3df62baf32f7) >> 128;
            if (absTick & 0x8000 != 0) ratio = (ratio * 0x31be135f97d08fd981231505542fcfa6) >> 128;
            if (absTick & 0x10000 != 0) ratio = (ratio * 0x9aa508b5b7a84e1c677de54f3e99bc9) >> 128;
            if (absTick & 0x20000 != 0) ratio = (ratio * 0x5d6af8dedb81196699c329225ee604) >> 128;
            if (absTick & 0x40000 != 0) ratio = (ratio * 0x2216e584f5fa1ea926041bedfe98) >> 128;
            if (absTick & 0x80000 != 0) ratio = (ratio * 0x48a170391f7dc42444e8fa2) >> 128;

            // the decomposition computes 1/sqrt for a positive tick, so invert there
            if (tick > 0) ratio = type(uint256).max / ratio;

            // 128.128 -> Q64.96, rounding up so the result never quotes a price better than true
            sqrtPriceX96 = uint160((ratio >> 32) + (ratio % (1 << 32) == 0 ? 0 : 1));
        }
    }
}
