// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

import {EIP712} from "./EIP712.sol";
import {Roster, Locked} from "./Roster.sol";
import {Sig} from "./Sig.sol";
import {ZFIStaking} from "./ZFIStaking.sol";

contract CustodyRegistry {
    struct BirthCertificate {
        bytes32 slot;
        bytes32 evmKey;
        bytes32 spendPub;
        bytes32 viewPub;
        bytes32 membersRoot;
        bytes32 committeeRoot;
    }

    struct LineageHop {
        bytes32 fromRoot;
        bytes32 toRoot;
        uint64 fromEpoch;
        uint64 toEpoch;
    }

    uint8 internal constant PAYLOAD_BIRTH = 1;
    uint8 internal constant PAYLOAD_HOP = 2;
    bytes32 internal constant CERTIFICATE_TYPEHASH = keccak256(
        "BirthCertificate(bytes32 slot,bytes32 evmKey,bytes32 spendPub,bytes32 viewPub,bytes32 membersRoot,bytes32 committeeRoot)"
    );
    bytes32 internal constant HOP_TYPEHASH =
        keccak256("LineageHop(bytes32 fromRoot,bytes32 toRoot,uint64 fromEpoch,uint64 toEpoch)");
    bytes32 internal constant REMOVAL_TYPEHASH = keccak256("Removal(address node,uint64 epoch,bytes32 tip)");
    bytes32 internal constant ADOPTION_TYPEHASH = keccak256("Adoption(address token,uint64 epoch,bytes32 tip)");

    ZFIStaking public immutable staking;
    uint64 public immutable lagBlocks;
    bytes32 public tip;
    address[] public tipRoster;
    uint64 public tipEpoch;
    mapping(address => uint64) public leftAt;
    mapping(bytes32 => bytes32) public slots;

    event SlotBound(bytes32 indexed slot, bytes32 evmKey);
    event TipAdvanced(bytes32 indexed fromRoot, bytes32 indexed toRoot);

    error NotTip();
    error CommitteeRootMismatch();
    error SlotConflict();
    error InsufficientQuorum(uint256 credited, uint256 need);
    error BadPayload();
    error StaleEpoch(uint64 given, uint64 current);
    error InTip();
    error ThinRoster(uint256 held, uint256 need);
    error TipStranded(uint256 held, uint256 need);

    constructor(address[] memory genesisCommittee, address staking_, uint64 lagBlocks_) {
        require(staking_ != address(0));
        tip = Roster.root(genesisCommittee);
        tipRoster = genesisCommittee;
        staking = ZFIStaking(staking_);
        lagBlocks = lagBlocks_;
    }

    function quorum(uint256 n) external pure returns (uint256) {
        return Roster.quorum(n);
    }

    function certificateDigest(BirthCertificate memory cert) public view returns (bytes32) {
        return EIP712.digest(keccak256(abi.encode(CERTIFICATE_TYPEHASH, cert)));
    }

    function hopDigest(LineageHop memory hop_) public view returns (bytes32) {
        return EIP712.digest(keccak256(abi.encode(HOP_TYPEHASH, hop_)));
    }

    function removalDigest(address node, uint64 epoch, bytes32 root) public view returns (bytes32) {
        return EIP712.digest(keccak256(abi.encode(REMOVAL_TYPEHASH, node, epoch, root)));
    }

    function adoptionDigest(address token, uint64 epoch, bytes32 root) public view returns (bytes32) {
        return EIP712.digest(keccak256(abi.encode(ADOPTION_TYPEHASH, token, epoch, root)));
    }

    function checkAdoption(bytes calldata evidence) external view returns (address token) {
        address[] memory roster;
        bytes[] memory signatures;
        (token, roster, signatures) = abi.decode(evidence, (address, address[], bytes[]));
        _requireTip(roster);
        _requireQuorum(adoptionDigest(token, tipEpoch, tip), roster, signatures);
    }

    function birth(BirthCertificate calldata cert, address[] calldata committee, bytes[] calldata signatures) external {
        _birth(cert, committee, signatures);
    }

    function hop(address[] calldata fromRoster, address[] calldata toRoster, uint64 epoch, bytes[] calldata signatures)
        external
    {
        _hop(fromRoster, toRoster, epoch, signatures);
    }

    function checkRelease(address node) external view {
        if (_member(tipRoster, node)) revert InTip();
        uint64 left = leftAt[node];
        if (left != 0 && block.number < left + lagBlocks) revert Locked(left + lagBlocks);
    }

    function checkRemoval(bytes calldata evidence) external view returns (address node) {
        address[] memory roster;
        bytes[] memory signatures;
        (node, roster, signatures) = abi.decode(evidence, (address, address[], bytes[]));
        _requireTip(roster);
        uint256 held = _requireQuorum(removalDigest(node, tipEpoch, tip), roster, signatures);
        if (_member(roster, node) && staking.bondHeld(node)) held--;
        uint256 need = Roster.witnesses(roster.length);
        if (held < need) revert TipStranded(held, need);
    }

    function applyPayload(bytes calldata payload) external {
        (uint8 kind, bytes memory args) = abi.decode(payload, (uint8, bytes));
        if (kind == PAYLOAD_BIRTH) {
            (BirthCertificate memory cert, address[] memory committee, bytes[] memory signatures) =
                abi.decode(args, (BirthCertificate, address[], bytes[]));
            _birth(cert, committee, signatures);
        } else if (kind == PAYLOAD_HOP) {
            (address[] memory fromRoster, address[] memory toRoster, uint64 epoch, bytes[] memory signatures) =
                abi.decode(args, (address[], address[], uint64, bytes[]));
            _hop(fromRoster, toRoster, epoch, signatures);
        } else {
            revert BadPayload();
        }
    }

    function _birth(BirthCertificate memory cert, address[] memory committee, bytes[] memory signatures) internal {
        bytes32 bound = slots[cert.slot];
        if (bound == cert.evmKey) return;
        if (bound != bytes32(0)) revert SlotConflict();
        bytes32 root = Roster.root(committee);
        if (root != tip) revert NotTip();
        if (cert.committeeRoot != root) revert CommitteeRootMismatch();
        _requireQuorum(certificateDigest(cert), committee, signatures);
        slots[cert.slot] = cert.evmKey;
        emit SlotBound(cert.slot, cert.evmKey);
    }

    function _hop(address[] memory fromRoster, address[] memory toRoster, uint64 epoch, bytes[] memory signatures)
        internal
    {
        bytes32 toRoot = Roster.root(toRoster);
        bytes32 fromRoot = tip;
        if (toRoot == fromRoot) return;
        _requireTip(fromRoster);
        if (epoch <= tipEpoch) revert StaleEpoch(epoch, tipEpoch);
        _requireQuorum(hopDigest(LineageHop(fromRoot, toRoot, tipEpoch, epoch)), fromRoster, signatures);
        uint256 held = 0;
        for (uint256 i = 0; i < toRoster.length; i++) {
            if (staking.bondHeld(toRoster[i])) held++;
        }
        if (held < toRoster.length) revert ThinRoster(held, toRoster.length);
        for (uint256 i = 0; i < fromRoster.length; i++) {
            leftAt[fromRoster[i]] = uint64(block.number);
        }
        tip = toRoot;
        tipRoster = toRoster;
        tipEpoch = epoch;
        emit TipAdvanced(fromRoot, toRoot);
    }

    function _requireTip(address[] memory roster) internal view {
        if (Roster.root(roster) != tip) revert NotTip();
    }

    function _member(address[] memory roster, address node) internal pure returns (bool) {
        for (uint256 i = 0; i < roster.length; i++) {
            if (roster[i] == node) return true;
        }
        return false;
    }

    function _requireQuorum(bytes32 digest, address[] memory roster, bytes[] memory signatures)
        internal
        view
        returns (uint256 held)
    {
        uint256 credited = 0;
        for (uint256 i = 0; i < roster.length; i++) {
            if (!staking.bondHeld(roster[i])) continue;
            held++;
            if (i < signatures.length && Sig.recover(digest, signatures[i]) == roster[i]) credited++;
        }
        uint256 need = Roster.heldQuorum(roster.length, held);
        if (credited < need) revert InsufficientQuorum(credited, need);
    }
}
