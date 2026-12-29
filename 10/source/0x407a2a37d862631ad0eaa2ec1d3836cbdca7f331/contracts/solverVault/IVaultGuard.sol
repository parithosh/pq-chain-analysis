// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// @notice An ERC20 allowance one {SolverVault-execute} call grants its target, restored to its prior value after.
struct Approval {
    address token;
    uint256 amount;
}

/**
 * @notice Venue rules for one `(target, selector)` the vault may call. Reverts to reject.
 * @dev The vault enforces what is generic (auth, replay, call-scoped approvals). A guard enforces what
 * only the calldata shows: above all, that any claim, repayment or deposit the call creates lands at
 * an address we control. Amounts are the signer's policy.
 */
interface IVaultGuard {
    function check(address vault, address target, uint256 value, bytes calldata data) external view;

    /// @notice Whether anyone may trigger `(target, selector)` without a signature, through
    /// {SolverVault-executePermissionless}. Only for calls that send nothing out of the vault and land every
    /// proceed in it (e.g. OIF `finalise`). Never for anything that pulls vault funds, such as a fill: the vault
    /// may hold a standing approval to that target.
    function permissionlessSafe(address target, bytes4 selector) external view returns (bool);
}
