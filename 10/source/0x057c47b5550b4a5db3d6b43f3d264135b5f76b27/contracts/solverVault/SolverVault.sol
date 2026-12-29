// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import '@openzeppelin-upgradeable/proxy/utils/Initializable.sol';
import '@openzeppelin-upgradeable/proxy/utils/UUPSUpgradeable.sol';
import '@openzeppelin-upgradeable/access/Ownable2StepUpgradeable.sol';
import '@openzeppelin-upgradeable/utils/ReentrancyGuardUpgradeable.sol';
import '@openzeppelin-upgradeable/utils/cryptography/EIP712Upgradeable.sol';
import '@openzeppelin/utils/cryptography/ECDSA.sol';
import '@openzeppelin/utils/cryptography/MessageHashUtils.sol';
import '@openzeppelin/utils/Address.sol';
import '@openzeppelin/token/ERC20/IERC20.sol';
import '@openzeppelin/token/ERC20/utils/SafeERC20.sol';

import {IVaultGuard, Approval} from './IVaultGuard.sol';

/// @dev The one view {SolverVault-isValidSignature} needs from an owner that is a SignerRegistry.
interface ISignerAdmins {
    function isAdmin(address account) external view returns (bool);
}

/**
 * @title SolverVault
 * @notice Holds market-making inventory on one EVM chain. Funds leave only through calls that the
 * `signer` authorized, a whitelisted gas wallet submitted, and an owner-registered guard accepted.
 *
 * Roles:
 *   - owner (Safe): registers guards, sets signer and gas wallets; can rescue.
 *   - signer (enclave key, no gas): authorizes each call with an EIP-712 `Execute` signature.
 *   - gas wallets: submit signed calls; cannot change or replay them.
 *
 * What holds even if the signer is compromised or fed false data:
 *   - only `(target, selector)` pairs with a guard can be called, and the guard pins where the
 *     call's proceeds or claims land;
 *   - each listed token is approved to the target for exactly the signed amount for the call only,
 *     then put back to what it was before, so no signed allowance outlives its call;
 *   - each nonce is usable once, and a signature is accepted only while its deadline is at most
 *     {MAX_SIGNATURE_LIFETIME} after the time it is submitted. That bounds the deadline, not how old
 *     the signature is: a signature whose deadline the signer set far ahead stays usable until then,
 *     once it is inside that window. Freshness therefore rests on the signer's clock and policy.
 *
 * Standing allowances are owner-only ({setApproval}), for targets that only ever pull from their own
 * caller (e.g. OIF's OutputSettlerSimple). The allowance is then usable only inside a signed
 * `execute`, and fills skip the per-call approve.
 *
 * How much may be spent is the signer's policy, not the vault's: the enclave tracks balances across
 * chains and venues, which one vault cannot see.
 *
 * Deploy at the same address on every chain (CREATE2, identical init data): cross-chain venues pay
 * the repayment on the origin chain to the identity named when filling on the destination chain.
 */
contract SolverVault is
    Initializable,
    UUPSUpgradeable,
    Ownable2StepUpgradeable,
    ReentrancyGuardUpgradeable,
    EIP712Upgradeable
{
    using SafeERC20 for IERC20;

    address public signer;
    mapping(address => bool) public gasWallets;
    /// @dev Retired digest-keyed replay set, superseded by {nonceBitmap}. Kept so the slots after it
    /// don't move under already-deployed proxies.
    mapping(bytes32 => bool) private __retiredUsedDigests;
    /// @notice Guard per `(target, selector)`; unset = not callable. A plain native send (empty `data`)
    /// uses selector `0x00000000`.
    mapping(address => mapping(bytes4 => address)) public guards;
    /// @notice Used `execute` nonces, 256 per word: nonce `n` is bit `n & 255` of word `n >> 8`.
    /// Unordered, but consecutive nonces share a word, so after a word's first use each nonce costs a
    /// warm write instead of a fresh storage slot.
    mapping(uint256 => uint256) public nonceBitmap;
    /// @notice `(target, selector)` pairs anyone may call through {executePermissionless}. Needs both the owner
    /// and the pair's guard ({IVaultGuard-permissionlessSafe}) to agree.
    mapping(address => mapping(bytes4 => bool)) public permissionless;

    uint256 public constant MAX_SIGNATURE_LIFETIME = 1 hours;

    bytes32 public constant APPROVAL_TYPEHASH = keccak256('Approval(address token,uint256 amount)');
    /// @notice EIP-1271: what a trusted key signs, under the vault's own EIP-712 domain, for the vault to
    /// vouch for the plain-text `message`. The wallet shows the text itself, not a hash.
    bytes32 public constant MESSAGE_TYPEHASH = keccak256('SolverVaultMessage(string message)');
    bytes4 internal constant EIP1271_MAGIC = 0x1626ba7e;
    /// @dev Shortest text {isValidSignature} vouches for: longer than any raw digest or packed tuple.
    uint256 internal constant MIN_MESSAGE_LENGTH = 40;
    bytes32 public constant EXECUTE_TYPEHASH = keccak256(
        'Execute(address target,uint256 value,bytes data,Approval[] approvals,uint256 nonce,uint256 deadline)Approval(address token,uint256 amount)'
    );

    event SignerSet(address indexed signer);
    event GasWalletSet(address indexed gasWallet, bool allowed);
    event GuardSet(address indexed target, bytes4 indexed selector, address guard);
    event Executed(bytes32 indexed digest, address indexed target, bytes4 indexed selector);
    event Rescued(address indexed token, address indexed to, uint256 amount);
    event StandingApprovalSet(address indexed token, address indexed spender, uint256 amount);
    event PermissionlessSet(address indexed target, bytes4 indexed selector, bool allowed);
    event ExecutedPermissionless(address indexed caller, address indexed target, bytes4 indexed selector);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    /// @param _owner Explicit (not `msg.sender`) so a CREATE2 factory yields the same address everywhere.
    function initialize(address _owner, address _signer) external initializer {
        __UUPSUpgradeable_init();
        __Ownable_init(_owner);
        __ReentrancyGuard_init();
        __EIP712_init('SolverVault', '1');
        _setSigner(_signer);
    }

    function _authorizeUpgrade(address) internal override onlyOwner {}

    /// @dev Native refunds and inflows.
    receive() external payable {}

    // ─── EIP-1271 ──────────────────────────────────────────────────────

    /// @notice EIP-1271, for plain-text (EIP-191) messages only: the vault vouches for `hash` when it is
    /// the EIP-191 hash of a readable `message` that an owner-trusted key signed as
    /// `SolverVaultMessage(message)` under this vault's EIP-712 domain. `signature` is
    /// `abi.encode(string message, bytes ecdsaSignature)`.
    ///
    /// Plain text only, on purpose: tokens such as Circle USDC accept EIP-1271 for `permit` and
    /// `transferWithAuthorization`, whose digests are EIP-712 and have no EIP-191 preimage, and the
    /// message must be printable ASCII of at least {MIN_MESSAGE_LENGTH} bytes, which rules out the
    /// EIP-191-over-raw-bytes schemes (a bare digest, packed parameters) some contracts authorise
    /// withdrawals with. Moving the vault's funds stays with {execute}. Trusted keys
    /// are the owner's SignerRegistry admins, else the owner itself; never the enclave signer. Every
    /// failure returns 0xffffffff rather than reverting.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        (bool decoded, string memory message, bytes memory ecdsaSignature) = _decodeMessageSignature(signature);
        if (!decoded || !_isPrintable(bytes(message))) return 0xffffffff;
        if (MessageHashUtils.toEthSignedMessageHash(bytes(message)) != hash) return 0xffffffff;
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(messageDigest(message), ecdsaSignature);
        if (err != ECDSA.RecoverError.NoError || !_isTrustedSigner(recovered)) return 0xffffffff;
        return EIP1271_MAGIC;
    }

    /// @notice The EIP-712 digest a trusted key signs for `message`, for off-chain tooling.
    function messageDigest(string memory message) public view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(MESSAGE_TYPEHASH, keccak256(bytes(message)))));
    }

    /// @dev Printable ASCII (0x20-0x7e) and newline, at least {MIN_MESSAGE_LENGTH} bytes.
    function _isPrintable(bytes memory text) private pure returns (bool) {
        if (text.length < MIN_MESSAGE_LENGTH) return false;
        for (uint256 i = 0; i < text.length; i++) {
            bytes1 c = text[i];
            if ((c < 0x20 || c > 0x7e) && c != 0x0a) return false;
        }
        return true;
    }

    /// @dev `abi.decode` reverts on malformed input; this must answer "invalid" instead.
    function _decodeMessageSignature(bytes calldata signature)
        private
        view
        returns (bool ok, string memory message, bytes memory ecdsaSignature)
    {
        try this.decodeMessageSignature(signature) returns (string memory m, bytes memory sig) {
            return (true, m, sig);
        } catch {
            return (false, '', '');
        }
    }

    /// @dev External only so {_decodeMessageSignature} can catch a malformed payload.
    function decodeMessageSignature(bytes calldata signature) external pure returns (string memory, bytes memory) {
        return abi.decode(signature, (string, bytes));
    }

    /// @dev The owner, or an admin of it. Read with a raw staticcall that trusts only a 32-byte `true`
    /// (a `try` would still revert on short return data), and only from an owner that says no for the
    /// zero address, so a contract whose fallback answers "yes" to everything trusts nobody.
    function _isTrustedSigner(address account) private view returns (bool) {
        address o = owner();
        if (account == o) return true;
        if (o.code.length == 0) return false;
        return _adminFlag(o, account) == 1 && _adminFlag(o, address(0)) == 0;
    }

    /// @dev `isAdmin(account)` as a raw word; `type(uint256).max` when the answer isn't one word.
    function _adminFlag(address registry, address account) private view returns (uint256) {
        (bool ok, bytes memory ret) = registry.staticcall(abi.encodeCall(ISignerAdmins.isAdmin, (account)));
        return ok && ret.length == 32 ? abi.decode(ret, (uint256)) : type(uint256).max;
    }

    // ─── Execute ───────────────────────────────────────────────────────

    /// @notice Gas wallet: make one signer-authorized, guard-checked call from this vault.
    /// @param approvals ERC20 allowances the target gets for this call only; native goes in `value`.
    function execute(
        address target,
        uint256 value,
        bytes calldata data,
        Approval[] calldata approvals,
        uint256 nonce,
        uint256 deadline,
        bytes calldata signature
    ) external nonReentrant {
        require(gasWallets[msg.sender], 'Not gas wallet');
        require(block.timestamp <= deadline, 'Expired');
        require(deadline <= block.timestamp + MAX_SIGNATURE_LIFETIME, 'Deadline too far');
        require(data.length == 0 || data.length >= 4, 'Bad calldata');
        bytes32 digest = _verify(
            keccak256(
                abi.encode(EXECUTE_TYPEHASH, target, value, keccak256(data), _hashApprovals(approvals), nonce, deadline)
            ),
            signature
        );
        _useNonce(nonce);

        bytes4 selector = data.length == 0 ? bytes4(0) : bytes4(data[:4]);
        address guard = guards[target][selector];
        require(guard != address(0), 'No guard');
        IVaultGuard(guard).check(address(this), target, value, data);

        _callWithApprovals(target, value, data, approvals);

        emit Executed(digest, target, selector);
    }

    /// @dev Restore, not zero: a call-scoped approval must neither outlive the call nor wipe an owner-set
    /// standing one. Restored in reverse so a token listed twice ends at its original allowance.
    function _callWithApprovals(address target, uint256 value, bytes calldata data, Approval[] calldata approvals)
        private
    {
        uint256[] memory prior = new uint256[](approvals.length);
        for (uint256 i = 0; i < approvals.length; i++) {
            prior[i] = IERC20(approvals[i].token).allowance(address(this), target);
            IERC20(approvals[i].token).forceApprove(target, approvals[i].amount);
        }
        // `functionCallWithValue` rejects code-less targets, and deposit addresses are EOAs.
        if (data.length == 0) Address.sendValue(payable(target), value);
        else Address.functionCallWithValue(target, data, value);
        for (uint256 i = approvals.length; i > 0; i--) {
            IERC20(approvals[i - 1].token).forceApprove(target, prior[i - 1]);
        }
    }

    /// @notice Anyone: make one guarded call the owner and its guard both marked permissionless, such as
    /// claiming a filled LI.FI order. No value and no approvals, so it can't send vault funds out; the guard
    /// still checks the calldata (for `finalise`: the claim lands in this vault).
    function executePermissionless(address target, bytes calldata data) external nonReentrant {
        require(data.length >= 4, 'Bad calldata');
        bytes4 selector = bytes4(data[:4]);
        require(permissionless[target][selector], 'Not permissionless');
        address guard = guards[target][selector];
        require(guard != address(0), 'No guard');
        // Asked again at call time: a guard swapped since `setPermissionless` must agree too.
        require(IVaultGuard(guard).permissionlessSafe(target, selector), 'Not permissionless-safe');
        IVaultGuard(guard).check(address(this), target, 0, data);
        Address.functionCall(target, data);
        emit ExecutedPermissionless(msg.sender, target, selector);
    }

    /// @dev Verify the signer over `structHash`.
    function _verify(bytes32 structHash, bytes calldata signature) private view returns (bytes32 digest) {
        digest = _hashTypedDataV4(structHash);
        require(ECDSA.recover(digest, signature) == signer, 'Bad signature');
    }

    /// @dev Mark `nonce` used. The nonce is inside the signed struct, so this is the replay protection.
    function _useNonce(uint256 nonce) private {
        uint256 word = nonce >> 8;
        uint256 bit = 1 << (nonce & 0xff);
        uint256 used = nonceBitmap[word];
        require(used & bit == 0, 'Used');
        nonceBitmap[word] = used | bit;
    }

    function isNonceUsed(uint256 nonce) external view returns (bool) {
        return nonceBitmap[nonce >> 8] & (1 << (nonce & 0xff)) != 0;
    }

    /// @dev EIP-712 array encoding: keccak256 of the concatenated struct hashes.
    function _hashApprovals(Approval[] calldata approvals) private pure returns (bytes32) {
        bytes32[] memory hashes = new bytes32[](approvals.length);
        for (uint256 i = 0; i < approvals.length; i++) {
            hashes[i] = keccak256(abi.encode(APPROVAL_TYPEHASH, approvals[i].token, approvals[i].amount));
        }
        return keccak256(abi.encodePacked(hashes));
    }

    // ─── Admin ─────────────────────────────────────────────────────────

    function setSigner(address _signer) external onlyOwner {
        _setSigner(_signer);
    }

    function setGasWallet(address gasWallet, bool allowed) external onlyOwner {
        require(gasWallet != address(0), 'Invalid gas wallet');
        gasWallets[gasWallet] = allowed;
        emit GasWalletSet(gasWallet, allowed);
    }

    /// @notice Register, replace or (with `guard = address(0)`) remove the guard for `(target, selector)`.
    function setGuard(address target, bytes4 selector, address guard) external onlyOwner {
        require(target != address(this), 'Self call');
        guards[target][selector] = guard;
        emit GuardSet(target, selector, guard);
    }

    /// @notice Set (or with `amount = 0` revoke) a standing allowance from this vault to `spender`.
    /// @dev Only for targets that pull solely from their caller, so the allowance is usable only inside a
    /// signed, guarded `execute`. `selector` names the guarded call it serves; revoking needs no guard,
    /// so a retired target can always be cleaned up.
    function setApproval(address token, address spender, bytes4 selector, uint256 amount) external onlyOwner {
        require(amount == 0 || guards[spender][selector] != address(0), 'No guard');
        IERC20(token).forceApprove(spender, amount);
        emit StandingApprovalSet(token, spender, amount);
    }

    /// @notice Allow (or stop) anyone calling `(target, selector)` through {executePermissionless}.
    function setPermissionless(address target, bytes4 selector, bool allowed) external onlyOwner {
        if (allowed) {
            address guard = guards[target][selector];
            require(guard != address(0), 'No guard');
            require(IVaultGuard(guard).permissionlessSafe(target, selector), 'Not permissionless-safe');
        }
        permissionless[target][selector] = allowed;
        emit PermissionlessSet(target, selector, allowed);
    }

    /// @dev An ownerless vault could never rotate a leaked signer or rescue funds.
    function renounceOwnership() public pure override {
        revert('Disabled');
    }

    /// @notice Owner escape hatch. The owner already controls every rule above, so this adds no power.
    function rescue(address token, uint256 amount, address to) external onlyOwner nonReentrant {
        require(to != address(0), 'Invalid to');
        if (token == address(0)) {
            Address.sendValue(payable(to), amount);
        } else {
            IERC20(token).safeTransfer(to, amount);
        }
        emit Rescued(token, to, amount);
    }

    function _setSigner(address _signer) private {
        require(_signer != address(0), 'Invalid signer');
        signer = _signer;
        emit SignerSet(_signer);
    }
}
