// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "./V4Types.sol";

interface ICWCBurn {
    function burn(uint256 amount) external;
}

interface IWorldPort {
    function fund() external payable;
    function spawn(address buyer, uint256 entropy) external;
}

//   C W C - 1   C R Y P T O G R A P H I C   W O R L D   C O M P U T E R
//   web  https://cryptographicworldcomputer.xyz      x  https://x.com/CWC_eth
//   post https://vitalik.eth.limo/general/2026/09/27/the_cryptographic_world_computer.html
//   ========================================================================================
//   DATASHEET  ·  SECTION 3  ·  SEQUENCER
//   The Uniswap v4 hook. Where transactions enter the world computer.
//   ========================================================================================
//
//   3.1  FUNCTION
//
//        Every swap on the ETH/CWC pool pays a 1% toll on whichever side the router did
//        not pin, held as ERC-6909 claims so nothing moves inside the swap. Anyone may call
//        squeeze(): the ether funds the World's pot, and the CWC is burned.
//
//        Every buy of 0.01 ETH or more also launches one glider into the world, owned by
//        the transaction's origin. The World picks where from the swap's own hash. The
//        call is capped at 150,000 gas and its failure is swallowed: a full epoch, a full
//        owner registry or any fault in the World can cost a buyer their glider, never
//        their swap.
//
//   3.2  WHICH SIDE PAYS
//
//        The toll lands on the UNSPECIFIED currency. An exact-input buy and an exact-output
//        sell leave CWC unspecified, so they burn supply; an exact-output buy and an
//        exact-input sell leave ether unspecified, so they fund the world. A toll under 100
//        wei rounds to nothing.
//
//   3.3  PIN CONFIGURATION
//
//        The pool is pinned on every field of its key: native ether against CWC, one fee,
//        one tick spacing, this hook, and an opening price within fifty ticks of the one
//        mined into this address. Anyone may open it; the only pool they can open is that
//        one. Permissions 0x1044: afterInitialize | afterSwap | afterSwapReturnDelta.
//
//   3.4  TIMING
//
//        squeeze() runs outside the swap on purpose. The PoolManager keeps one transient
//        sync slot per unlock; a hook that settles inside someone else's swap steals the
//        credit for input a pre-paying router already moved, and that router reverts.
//
// ────────────────────────────────────────────────────────────────────────────────────────

/// @title Sequencer
/// @notice The v4 hook. Takes a 1% toll, funds the World with ether, burns CWC, launches gliders.
contract Sequencer is BaseHook, IUnlockCallback {
    uint160 public constant FLAGS = 0x1044;
    uint16 public constant TOLL_BPS = 100;
    uint256 private constant BPS = 10_000;
    uint256 public constant SPAWN_MIN = 0.01 ether;
    uint256 public constant SPAWN_GAS = 150_000;
    uint256 public constant SPAWN_RESERVE = 60_000;

    Currency public immutable CURRENCY0; // native ether, always sorts first
    Currency public immutable CURRENCY1; // CWC
    uint24 public immutable POOL_FEE;
    address public immutable CWC;
    address public immutable WORLD;
    int24 public immutable OPENING_TICK;
    int24 public constant OPENING_SLACK = 50;
    int24 public immutable TICK_SPACING;

    bool public opened;

    uint128 public stockEth;
    uint128 public stockCwc;

    uint256 public toWorld;
    uint256 public burned;
    uint256 public launched;

    error BadSpacing();
    error PoolTaken();
    error WrongOpeningPrice(uint160 sqrtPriceX96, uint160 lo, uint160 hi);
    error NothingToSqueeze();
    error NotPoolManagerCallback();
    error OnlyPoolManager();
    error GasForGlider();

    event Absorbed(bool isEth, uint256 amount);
    event Squeezed(uint256 ethToWorld, uint256 cwcBurned);
    event Launched(address indexed buyer, uint256 ethIn);

    constructor(IPoolManager pm, address cwc, address world, uint24 poolFee, int24 spacing, int24 openingTick)
        BaseHook(pm)
    {
        CURRENCY0 = Currency.wrap(address(0));
        CURRENCY1 = Currency.wrap(cwc);
        CWC = cwc;
        WORLD = world;
        POOL_FEE = poolFee;
        if (spacing <= 0) revert BadSpacing();
        TICK_SPACING = spacing;
        TickMath.getSqrtPriceAtTick(openingTick - OPENING_SLACK);
        TickMath.getSqrtPriceAtTick(openingTick + OPENING_SLACK);
        OPENING_TICK = openingTick;
    }

    function getHookPermissions() public pure override returns (Hooks.Permissions memory p) {
        p.afterInitialize = true;
        p.afterSwap = true;
        p.afterSwapReturnDelta = true;
    }

    /// @dev Every field of the key is pinned, tick spacing included: `opened` is one flag,
    ///      so a pool matching on everything but the spacing would take it and lock the real
    ///      pool out for good. An adversarial review proved that on HORIZON's fork.
    function isBoundPool(PoolKey calldata key) public view returns (bool) {
        return Currency.unwrap(key.currency0) == Currency.unwrap(CURRENCY0)
            && Currency.unwrap(key.currency1) == Currency.unwrap(CURRENCY1) && key.fee == POOL_FEE
            && key.tickSpacing == TICK_SPACING && address(key.hooks) == address(this);
    }

    /// @dev The price is pinned rather than the caller: the Uniswap app opens pools through
    ///      the PositionManager, so gating `sender` would either admit the world or break it.
    function afterInitialize(address, PoolKey calldata key, uint160 sqrtPriceX96, int24)
        external
        override
        onlyPoolManager
        returns (bytes4)
    {
        if (isBoundPool(key)) {
            if (opened) revert PoolTaken();
            uint160 lo = TickMath.getSqrtPriceAtTick(OPENING_TICK - OPENING_SLACK);
            uint160 hi = TickMath.getSqrtPriceAtTick(OPENING_TICK + OPENING_SLACK);
            if (sqrtPriceX96 < lo || sqrtPriceX96 > hi) revert WrongOpeningPrice(sqrtPriceX96, lo, hi);
            opened = true;
        }
        return IHooks.afterInitialize.selector;
    }

    function afterSwap(address, PoolKey calldata key, SwapParams calldata params, BalanceDelta delta, bytes calldata)
        external
        override
        onlyPoolManager
        returns (bytes4, int128)
    {
        if (!isBoundPool(key)) return (IHooks.afterSwap.selector, int128(0));

        // A buy is ether in. delta is the swapper's view before this hook's toll, so for a
        // buy amount0 is negative whichever of the two amounts the router pinned.
        if (params.zeroForOne) {
            int128 a0 = delta.amount0();
            uint256 ethIn = a0 < 0 ? uint256(uint128(-a0)) : 0;
            if (ethIn >= SPAWN_MIN) {
                // Without this a wallet's gas estimate would find that the cheapest way for the
                // swap to succeed is with the glider's call starved and swallowed, and would send
                // every buy with exactly that little gas. Demanding the full budget up front
                // makes the estimate include it.
                if (gasleft() < SPAWN_GAS + SPAWN_RESERVE) revert GasForGlider();
                uint256 entropy = uint256(keccak256(abi.encode(block.prevrandao, tx.origin, ethIn, block.number, launched)));
                try IWorldPort(WORLD).spawn{gas: SPAWN_GAS}(tx.origin, entropy) {
                    launched++;
                    emit Launched(tx.origin, ethIn);
                } catch {}
            }
        }

        // afterSwap's int128 lands on the UNSPECIFIED currency, which depends on direction AND
        // exact-in vs exact-out. Charging only one case lets every exact-output swap through free.
        bool exactIn = params.amountSpecified < 0;
        bool specifiedIsZero = exactIn ? params.zeroForOne : !params.zeroForOne;
        bool unspecifiedIsEth = !specifiedIsZero;

        int128 un = unspecifiedIsEth ? delta.amount0() : delta.amount1();
        uint256 mag = un < 0 ? uint256(uint128(-un)) : uint256(uint128(un));
        uint256 toll = (mag * TOLL_BPS) / BPS;
        if (toll == 0) return (IHooks.afterSwap.selector, int128(0));

        // ERC-6909 claims, never take(): the swap's input has not physically arrived during the
        // callback, so take() underflows the PoolManager once one side runs thin.
        poolManager.mint(address(this), _id(unspecifiedIsEth ? CURRENCY0 : CURRENCY1), toll);
        unchecked {
            if (unspecifiedIsEth) stockEth += uint128(toll);
            else stockCwc += uint128(toll);
        }
        emit Absorbed(unspecifiedIsEth, toll);
        return (IHooks.afterSwap.selector, int128(int256(toll)));
    }

    /// @notice Send absorbed ether to the World's pot and burn absorbed CWC. Anyone may call.
    function squeeze() external {
        if (stockEth == 0 && stockCwc == 0) revert NothingToSqueeze();
        (uint256 e, uint256 x) = abi.decode(poolManager.unlock(""), (uint256, uint256));
        if (x > 0) {
            ICWCBurn(CWC).burn(x);
            burned += x;
        }
        if (e > 0) {
            toWorld += e;
            IWorldPort(WORLD).fund{value: e}();
        }
        emit Squeezed(e, x);
    }

    function unlockCallback(bytes calldata) external override returns (bytes memory) {
        if (msg.sender != address(poolManager)) revert NotPoolManagerCallback();
        uint128 e = stockEth;
        uint128 x = stockCwc;
        stockEth = 0;
        stockCwc = 0;
        if (e > 0) {
            poolManager.burn(address(this), _id(CURRENCY0), e);
            poolManager.take(CURRENCY0, address(this), e);
        }
        if (x > 0) {
            poolManager.burn(address(this), _id(CURRENCY1), x);
            poolManager.take(CURRENCY1, address(this), x);
        }
        return abi.encode(uint256(e), uint256(x));
    }

    function _id(Currency c) private pure returns (uint256) {
        return uint256(uint160(Currency.unwrap(c)));
    }

    /// @dev Only the PoolManager pays this contract ether, and only during squeeze.
    receive() external payable {
        if (msg.sender != address(poolManager)) revert OnlyPoolManager();
    }
}
