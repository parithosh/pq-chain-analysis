// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import {IVaultGuard} from '../IVaultGuard.sol';

/// @dev Mirrors the OIF (LI.FI) settler types byte-for-byte; checked against the verified
/// `OutputSettlerSimple` / `InputSettlerEscrowLIFI` sources deployed 2026-08-07.
struct MandateOutput {
    bytes32 oracle;
    bytes32 settler;
    uint256 chainId;
    bytes32 token;
    uint256 amount;
    bytes32 recipient;
    bytes callbackData;
    bytes context;
}

struct StandardOrder {
    address user;
    uint256 nonce;
    uint256 originChainId;
    uint32 expires;
    uint32 fillDeadline;
    address inputOracle;
    uint256[2][] inputs;
    MandateOutput[] outputs;
}

struct SolveParams {
    uint32 timestamp;
    bytes32 solver;
}

interface IOifOutputSettler {
    function fillOrderOutputs(bytes32 orderId, MandateOutput[] calldata outputs, uint48 fillDeadline, bytes calldata fillerData)
        external
        payable;
}

interface IOifInputSettler {
    function finalise(
        StandardOrder calldata order,
        SolveParams[] calldata solveParams,
        bytes32 destination,
        bytes calldata call
    ) external;
}

/**
 * @title OifGuard
 * @notice Guard for filling and claiming LI.FI (Open Intents Framework) orders from a {SolverVault}.
 *
 * The fill is a one-sided payment: the vault pays the user on this chain and is repaid on the order's
 * origin chain to whoever the fill names as solver. So the one thing that must never be signer-chosen
 * is that name — this guard pins it, and the claim's destination, to the vault itself:
 *   - `fillOrderOutputs`: `fillerData`'s solver == vault; every output is for this chain and this
 *     settler, with a clean token address.
 *   - `finalise`: destination == vault; the first solve param (the claim owner) names the vault; no
 *     callback.
 *
 * What it cannot check: that the order is real and escrowed on the origin chain, or that its price is
 * fair. Those stay with the signer's policy.
 *
 * Proving a fill (`setAttestation`, `PolymerOracle.receiveMessage`) is permissionless and moves no
 * funds, so a gas wallet sends it directly — it never goes through the vault.
 */
contract OifGuard is IVaultGuard {
    address public immutable outputSettler;
    address public immutable inputSettler;

    constructor(address _outputSettler, address _inputSettler) {
        require(_outputSettler != address(0) && _inputSettler != address(0), 'Invalid settler');
        outputSettler = _outputSettler;
        inputSettler = _inputSettler;
    }

    function check(address vault, address target, uint256, bytes calldata data) external view {
        bytes4 selector = bytes4(data[:4]);
        bytes32 self = bytes32(uint256(uint160(vault)));

        if (selector == IOifOutputSettler.fillOrderOutputs.selector) {
            require(target == outputSettler, 'Wrong settler');
            (, MandateOutput[] memory outputs,, bytes memory fillerData) =
                abi.decode(data[4:], (bytes32, MandateOutput[], uint48, bytes));
            require(outputs.length > 0, 'No outputs');
            require(fillerData.length >= 32 && bytes32(fillerData) == self, 'Solver must be vault');

            bytes32 settler = bytes32(uint256(uint160(target)));
            for (uint256 i = 0; i < outputs.length; i++) {
                require(outputs[i].chainId == block.chainid, 'Wrong chain');
                require(outputs[i].settler == settler, 'Wrong output settler');
                require(outputs[i].token >> 160 == 0, 'Dirty token');
            }
            return;
        }

        if (selector == IOifInputSettler.finalise.selector) {
            require(target == inputSettler, 'Wrong settler');
            (, SolveParams[] memory solveParams, bytes32 destination, bytes memory callData) =
                abi.decode(data[4:], (StandardOrder, SolveParams[], bytes32, bytes));
            require(destination == self, 'Destination must be vault');
            require(callData.length == 0, 'No callback');
            // Only the first solver owns the claim. Later outputs may legitimately name someone else
            // (another solver filled them first), and requiring the vault there would strand the claim.
            require(solveParams.length > 0 && solveParams[0].solver == self, 'Solver must be vault');
            return;
        }

        revert('Selector not allowed');
    }

    /// @notice Only `finalise`: it moves nothing out, and `check` pins the claim to the vault. Anyone may
    /// trigger it, so a stalled or compromised host can't stop us claiming before the user can refund.
    /// `fillOrderOutputs` pays out of the vault and never qualifies.
    function permissionlessSafe(address target, bytes4 selector) external view returns (bool) {
        return target == inputSettler && selector == IOifInputSettler.finalise.selector;
    }
}
