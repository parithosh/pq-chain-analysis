// SPDX-License-Identifier: MIT
/*
 * ==========================================================
 *
 *              #########     ##########
 *             ###     ###    ###     ###
 *             ###     ###    ###     ###
 *             ###     ###    ##########
 *             ###     ###    ###
 *             ###     ###    ###
 *              #########     ###
 *
 *          Launch on Ethereum. Own it on Bitcoin
 *
 * ==========================================================
 *
 *   OpDeploy
 *   Website: https://opdeploy.tech/
 *   X:       https://x.com/opdeploytech
 */
pragma solidity 0.8.39;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";

/// @title OpDeployCoin
/// @notice The Ethereum side of a OpDeploy coin. Supply is fixed at launch. The bridge can burn
///         tokens when a holder redeems the Bitcoin Rune, and can mint back at most what was burned,
///         so total supply can never exceed the launch supply.
/// @dev Tokens can be sent anywhere from launch, except to the coin's future Uniswap V2 pool until it
///      graduates. This stops anyone distorting the opening price there. There is no owner and no tax.
contract OpDeployCoin is ERC20, ERC20Permit {
    address public immutable launchpad;
    address public immutable bridge;
    /// @notice The coin's Uniswap V2 pool address, known before the pool exists.
    address public immutable pool;

    /// @notice One-way switch flipped by the launchpad at graduation. Until then the pool cannot receive tokens.
    bool public poolOpen;
    /// @notice Amount currently held as Runes on Bitcoin by redeemers.
    uint256 public redeemedOut;

    error OnlyLaunchpad();
    error OnlyBridge();
    error PoolNotOpen();
    error ExceedsRedeemed();

    /// @param pairCodeHash_ hash of Uniswap V2's pair creation code, which fixes the pool's address
    constructor(
        string memory name_,
        string memory symbol_,
        uint256 supply,
        address bridge_,
        address factory_,
        address weth_,
        bytes32 pairCodeHash_
    ) ERC20(name_, symbol_) ERC20Permit(name_) {
        launchpad = msg.sender;
        bridge = bridge_;
        (address a, address b) = address(this) < weth_ ? (address(this), weth_) : (weth_, address(this));
        bytes32 salt = keccak256(abi.encodePacked(a, b));
        pool = address(uint160(uint256(keccak256(abi.encodePacked(hex"ff", factory_, salt, pairCodeHash_)))));
        _mint(msg.sender, supply);
    }

    function openPool() external {
        if (msg.sender != launchpad) revert OnlyLaunchpad();
        poolOpen = true;
    }

    function bridgeBurn(address from, uint256 amount) external {
        if (msg.sender != bridge) revert OnlyBridge();
        redeemedOut += amount;
        _burn(from, amount);
    }

    function bridgeMint(address to, uint256 amount) external {
        if (msg.sender != bridge) revert OnlyBridge();
        if (amount > redeemedOut) revert ExceedsRedeemed();
        redeemedOut -= amount;
        _mint(to, amount);
    }

    function _update(address from, address to, uint256 value) internal override {
        if (to == pool && !poolOpen) revert PoolNotOpen();
        super._update(from, to, value);
    }
}
