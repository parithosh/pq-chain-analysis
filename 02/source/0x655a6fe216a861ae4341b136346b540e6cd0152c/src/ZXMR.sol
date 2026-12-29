// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

import {CustodyRegistry} from "./CustodyRegistry.sol";
import {EIP712} from "./EIP712.sol";
import {ERC20} from "./ERC20.sol";
import {SchnorrLib} from "./SchnorrLib.sol";

contract ZXMR is ERC20 {
    struct Leaf {
        bytes32 depositId;
        address recipient;
        uint64 amount;
        uint64 fee;
    }

    struct AuthorizeRoot {
        bytes32 slot;
        bytes32 root;
        uint64 lowestSlot;
    }

    struct Revoke {
        bytes32 slot;
        bytes32 idsRoot;
    }

    string public constant name = "Wrapped Monero";
    string public constant symbol = "zXMR";
    uint8 public constant decimals = 12;
    uint256 public constant MAX_ADDRESS_BYTES = 106;
    uint256 public constant MAX_BURNS_PER_BLOCK = 64;
    uint256 public constant MAX_REQUESTS_PER_BLOCK = 16;
    bytes32 internal constant AUTHORIZE_TYPEHASH =
        keccak256("AuthorizeRoot(bytes32 slot,bytes32 root,uint64 lowestSlot)");
    bytes32 internal constant REVOKE_TYPEHASH = keccak256("Revoke(bytes32 slot,bytes32 idsRoot)");
    bytes32 internal constant VOUCH_TYPEHASH = keccak256("Vouch(bytes32 slot,bytes32 key)");

    CustodyRegistry public immutable registry;
    bytes32 public immutable ledger;
    mapping(bytes32 => bytes32) public slots;
    address public immutable staking;
    mapping(bytes32 => bool) public usedDepositIds;
    uint64 public lowestSlot;
    mapping(bytes32 => mapping(bytes32 => bool)) public authorized;
    uint64 internal burnBlock;
    uint32 internal burnsInBlock;
    uint64 internal requestBlock;
    uint32 internal requestsInBlock;

    event RootAuthorized(bytes32 indexed slot, bytes32 indexed root, uint64 lowestSlot);
    event LeavesPublished(bytes32 indexed root, Leaf[] leaves);
    event Claimed(bytes32 indexed depositId, address indexed recipient, uint64 amount, uint64 fee);
    event Revoked(bytes32 indexed depositId);
    event Burned(address indexed from, uint256 amount, string xmrAddress, uint64 index);
    event Requested(address indexed recipient, uint64 index);
    event SlotBound(bytes32 indexed slot, bytes32 evmKey);

    error SlotUnbound();
    error LeavesMismatch();
    error DuplicateLeaf();
    error BadSignature();
    error NotAuthorized();
    error Used();
    error BadProof();
    error AddressTooLong();
    error BlockFull();
    error NoRecipient();
    error SlotConflict();
    error HasRegistry();
    error NumberAboveSlot();
    error SlotClosed();

    constructor(address registry_, address staking_, bytes32 ledger_, bytes32 slot_, bytes32 key_) {
        require(staking_ != address(0) && (registry_ == address(0)) == (key_ != bytes32(0)));
        registry = CustodyRegistry(registry_);
        staking = staking_;
        ledger = ledger_;
        if (key_ != bytes32(0)) {
            slots[slot_] = key_;
            emit SlotBound(slot_, key_);
        }
    }

    function request(address recipient) external {
        if (recipient == address(0)) revert NoRecipient();
        uint32 carried = requestBlock == block.number ? requestsInBlock : 0;
        if (carried >= MAX_REQUESTS_PER_BLOCK) revert BlockFull();
        (requestBlock, requestsInBlock) = (uint64(block.number), carried + 1);
        emit Requested(recipient, carried);
    }

    function authorize(
        bytes32 slot,
        bytes32 root,
        uint64 lowestSlot_,
        Leaf[] calldata leaves,
        address r,
        bytes32 s,
        bytes[] calldata payloads
    ) public {
        if (authorized[slot][root]) return;
        if (address(registry) == address(0)) {
            bind(payloads);
        } else {
            for (uint256 i = 0; i < payloads.length; i++) {
                registry.applyPayload(payloads[i]);
            }
        }
        bytes32 key = _authority(slot);
        if (leavesRoot(leaves) != root) revert LeavesMismatch();
        _requireSigned(key, authorizeDigest(AuthorizeRoot(slot, root, lowestSlot_)), r, s);
        if (lowestSlot_ > uint256(slot)) revert NumberAboveSlot();
        if (lowestSlot_ > lowestSlot) lowestSlot = lowestSlot_;
        authorized[slot][root] = true;
        emit RootAuthorized(slot, root, lowestSlot);
        emit LeavesPublished(root, leaves);
        for (uint256 i = 0; i < leaves.length; i++) {
            Leaf calldata leaf = leaves[i];
            if (leaf.recipient != staking || usedDepositIds[leaf.depositId]) continue;
            usedDepositIds[leaf.depositId] = true;
            _mint(staking, leaf.amount);
            emit Claimed(leaf.depositId, staking, leaf.amount, leaf.fee);
        }
    }

    function claim(bytes32 slot, bytes32 root, Leaf calldata leaf, bytes32[] calldata proof) public {
        if (!authorized[slot][root]) revert NotAuthorized();
        if (usedDepositIds[leaf.depositId]) revert Used();
        if (!proven(root, leafHash(leaf), proof)) revert BadProof();
        usedDepositIds[leaf.depositId] = true;
        _mint(leaf.recipient, leaf.amount - leaf.fee);
        _mint(staking, leaf.fee);
        emit Claimed(leaf.depositId, leaf.recipient, leaf.amount, leaf.fee);
    }

    function claimWithAuthorization(
        bytes32 slot,
        bytes32 root,
        uint64 lowestSlot_,
        Leaf[] calldata leaves,
        address r,
        bytes32 s,
        bytes[] calldata payloads,
        Leaf calldata leaf,
        bytes32[] calldata proof
    ) external {
        authorize(slot, root, lowestSlot_, leaves, r, s, payloads);
        claim(slot, root, leaf, proof);
    }

    function bind(bytes[] calldata payloads) public {
        if (address(registry) != address(0)) revert HasRegistry();
        for (uint256 i = 0; i < payloads.length; i++) {
            (bytes32 by, bytes32 slot, bytes32 key, address r, bytes32 s) =
                abi.decode(payloads[i], (bytes32, bytes32, bytes32, address, bytes32));
            bytes32 bound = slots[slot];
            if (bound == key) continue;
            if (bound != bytes32(0)) revert SlotConflict();
            _requireSigned(_authority(by), vouchDigest(slot, key), r, s);
            slots[slot] = key;
            emit SlotBound(slot, key);
        }
    }

    function revoke(bytes32 slot, bytes32[] calldata ids, address r, bytes32 s) external {
        _requireSigned(_authority(slot), revokeDigest(Revoke(slot, _root(ids))), r, s);
        for (uint256 i = 0; i < ids.length; i++) {
            if (usedDepositIds[ids[i]]) continue;
            usedDepositIds[ids[i]] = true;
            emit Revoked(ids[i]);
        }
    }

    function burn(uint256 amount, string calldata xmrAddress) external {
        if (bytes(xmrAddress).length > MAX_ADDRESS_BYTES) revert AddressTooLong();
        uint32 carried = burnBlock == block.number ? burnsInBlock : 0;
        if (carried >= MAX_BURNS_PER_BLOCK) revert BlockFull();
        (burnBlock, burnsInBlock) = (uint64(block.number), carried + 1);
        _burn(msg.sender, amount);
        emit Burned(msg.sender, amount, xmrAddress, carried);
    }

    function leafHash(Leaf calldata leaf) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(leaf.depositId, leaf.recipient, uint256(leaf.amount), uint256(leaf.fee)));
    }

    function leavesRoot(Leaf[] calldata leaves) public pure returns (bytes32) {
        bytes32[] memory hashes = new bytes32[](leaves.length);
        for (uint256 i = 0; i < leaves.length; i++) {
            hashes[i] = leafHash(leaves[i]);
        }
        return _root(hashes);
    }

    function proven(bytes32 root, bytes32 leaf, bytes32[] calldata proof) public pure returns (bool) {
        bytes32 node = leaf;
        for (uint256 i = 0; i < proof.length; i++) {
            node = _pair(node, proof[i]);
        }
        return node == root;
    }

    function authorizeDigest(AuthorizeRoot memory value) public view returns (bytes32) {
        return EIP712.digest(keccak256(abi.encode(AUTHORIZE_TYPEHASH, value)));
    }

    function revokeDigest(Revoke memory value) public view returns (bytes32) {
        return EIP712.digest(keccak256(abi.encode(REVOKE_TYPEHASH, value)));
    }

    function vouchDigest(bytes32 slot, bytes32 key) public view returns (bytes32) {
        return EIP712.digest(ledger, keccak256(abi.encode(VOUCH_TYPEHASH, slot, key)));
    }

    function _authority(bytes32 slot) internal view returns (bytes32 key) {
        if (uint256(slot) < lowestSlot) revert SlotClosed();
        key = address(registry) == address(0) ? slots[slot] : registry.slots(slot);
        if (key == bytes32(0)) revert SlotUnbound();
    }

    function _requireSigned(bytes32 key, bytes32 digest, address r, bytes32 s) internal pure {
        if (!SchnorrLib.verify(key, keccak256(abi.encodePacked(digest)), r, s)) revert BadSignature();
    }

    function _root(bytes32[] memory level) internal pure returns (bytes32) {
        uint256 n = level.length;
        if (n == 0) return bytes32(0);
        for (uint256 i = 1; i < n; i++) {
            bytes32 node = level[i];
            uint256 j = i;
            for (; j > 0 && level[j - 1] > node; j--) {
                level[j] = level[j - 1];
            }
            if (j > 0 && level[j - 1] == node) revert DuplicateLeaf();
            level[j] = node;
        }
        for (; n > 1; n = (n + 1) / 2) {
            for (uint256 i = 0; i < n / 2; i++) {
                level[i] = _pair(level[2 * i], level[2 * i + 1]);
            }
            if (n % 2 == 1) level[n / 2] = level[n - 1];
        }
        return level[0];
    }

    function _pair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encodePacked(a, b)) : keccak256(abi.encodePacked(b, a));
    }
}
