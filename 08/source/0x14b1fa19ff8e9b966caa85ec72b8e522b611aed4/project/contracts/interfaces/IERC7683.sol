// SPDX-License-Identifier: MIT
pragma solidity 0.8.33;

/**
 * @title ERC-7683 resolver types (current draft)
 * @notice The solver-facing interface of ERC-7683 "Cross Chain Intents" as of
 *         the draft redesigned around resolvers (ethereum/ERCs commit
 *         96d110fbbe, 2026-05-13), which requires ERC-7930 interoperable
 *         addresses. Copied from the draft verbatim; only {IResolver} is
 *         implemented — the other interfaces exist solely so that steps,
 *         variable roles, payments, attributes and formulas can be built with
 *         `abi.encodeCall`, which is exactly the "ABI calldata" the draft
 *         specifies for them. The deprecated first draft (IOriginSettler,
 *         IDestinationSettler, GaslessCrossChainOrder, ResolvedCrossChainOrder)
 *         is not here.
 */
interface IResolver {
    struct ResolvedOrder {
        /// Array of `IStep` ABI calldata.
        bytes[] steps;
        /// Array of `IVariableRole` ABI calldata.
        bytes[] variables;
        /// Array of `IPayment` ABI calldata.
        bytes[] payments;
        Assumption[] assumptions;
    }

    struct Assumption {
        string name;
        bytes data;
    }

    function resolve(bytes calldata payload) external view returns (ResolvedOrder memory);
}

interface IStep {
    /// @param arguments Each element is either an ABI-encoded variable index, or a framed ABI encoding of a value.
    /// @param attributes Each element is `IAttribute` ABI calldata.
    function Call(bytes calldata target, bytes4 selector, bytes[] calldata arguments, bytes[] calldata attributes) external;
}

interface IVariableRole {
    function PaymentRecipient() external;
    function PaymentChain() external;
    function StepCaller(uint256 stepIdx) external;
    function ExecutionOutput(string calldata field, uint256 stepIdx) external;
    function Witness(string calldata kind, bytes calldata data, uint256[] calldata variables) external;
    /// @param arguments Each element is a variable index or a framed ABI encoding.
    /// @param blockNumber `uint256(-1)` means none.
    function Query(bytes calldata target, bytes4 selector, bytes[] calldata arguments, uint256 blockNumber) external;
    /// @param topicMatch Bitmask of topics to filter by; e.g., `0x01` filters by `topic0` only.
    /// @param blockNumber `uint256(-1)` means none.
    function QueryEvents(
        bytes calldata emitter,
        bytes1 topicMatch,
        bytes32 topic0,
        bytes32 topic1,
        bytes32 topic2,
        bytes32 topic3,
        uint256 blockNumber
    ) external;
}

interface IPayment {
    /// @param amountFormula `IFormula` ABI calldata.
    function ERC20(
        bytes calldata token,
        bytes calldata sender,
        bytes calldata amountFormula,
        uint256 recipientVarIdx,
        uint256 onStepIdx,
        uint256 estimatedDelaySeconds
    ) external;
}

interface IAttribute {
    /// @param amountFormula `IFormula` ABI calldata.
    function SpendsERC20(bytes calldata token, bytes calldata amountFormula, bytes calldata spender, bytes calldata recipient) external;
    /// @param amountFormula `IFormula` ABI calldata.
    function SpendsGas(bytes calldata amountFormula) external;
    /// @param lowerBound Empty, or `IFormula` ABI calldata.
    /// @param upperBound Empty, or `IFormula` ABI calldata.
    function TimingBounds(string calldata field, bytes calldata lowerBound, bytes calldata upperBound) external;
    function NeedsStep(uint256 stepIdx) external;
    function NeedsVariable(uint256 varIdx) external;
    function RevertPolicy(string calldata policy, bytes calldata expectedReason) external;
}

interface IFormula {
    function Constant(uint256 val) external;
    function Variable(uint256 varIdx) external;
}
