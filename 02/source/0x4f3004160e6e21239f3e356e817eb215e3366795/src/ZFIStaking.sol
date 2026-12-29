// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

import {ZFI} from "./ZFI.sol";
import {ERC20} from "./ERC20.sol";
import {EIP712} from "./EIP712.sol";
import {Roster, Locked} from "./Roster.sol";
import {Sig} from "./Sig.sol";
import {CustodyRegistry} from "./CustodyRegistry.sol";
import {ZXMR} from "./ZXMR.sol";

contract ZFIStaking {
    struct Vote {
        uint8 kind;
        bytes32 chainId;
        uint64 height;
        uint32 round;
        bytes32 blockHash;
    }

    struct Freeze {
        bytes32 chainId;
        uint64 height;
    }

    struct Entry {
        bool held;
        uint64 stakedAt;
        uint64 exitAt;
        uint64 period;
    }

    struct Waiting {
        uint256 token;
        bytes32 slot;
        bytes32 root;
        uint64 lowestSlot;
        ZXMR.Leaf[] leaves;
        address r;
        bytes32 s;
        bytes[] payloads;
    }

    struct Ends {
        uint256[] feesEnd;
        uint256 rewardEnd;
    }

    struct Position {
        uint256 amount;
        uint256[] feesAt;
        uint256 rewardAt;
        uint256[] feesOwed;
        uint256 rewardOwed;
        uint64 unlockAt;
        uint64 period;
    }

    uint8 public constant KIND_EQUIVOCATION = 1;
    uint8 public constant KIND_FREEZE_EQUIVOCATION = 2;
    uint8 public constant KIND_REMOVAL = 3;
    uint8 public constant VOTE_PRECOMMIT = 2;
    bytes32 internal constant VOTE_TYPEHASH =
        keccak256("Vote(uint8 kind,bytes32 chainId,uint64 height,uint32 round,bytes32 blockHash)");
    bytes32 internal constant FREEZE_TYPEHASH = keccak256("Freeze(bytes32 chainId,uint64 height)");
    uint256 public constant SCALE = 1e36;
    uint256 internal constant BPS = 10_000;
    uint256 internal constant COMMISSION_BPS = 2000;
    uint256 internal constant YEAR = 365 days;

    ZFI public immutable zfi;
    uint256 public immutable bond;
    uint64 public immutable lockBlocks;
    uint64 public immutable drainBlocks;
    uint64 public immutable cooldownBlocks;
    uint64 public immutable windowBlocks;
    uint256 public immutable deploymentTime;
    address public immutable deployer;

    uint16[20] internal rates = [
        6000,
        5500,
        5000,
        4500,
        4000,
        3600,
        3200,
        2800,
        2400,
        2000,
        1800,
        1600,
        1400,
        1200,
        1000,
        800,
        600,
        400,
        300,
        300
    ];

    mapping(address => Entry) internal entries;
    address[] internal listed;
    mapping(address => uint256) internal position;
    address[] internal exitingList;
    mapping(address => uint256) internal exitingPosition;
    mapping(address => bool) public blacklisted;
    CustodyRegistry public registry;
    address[] internal tokens;
    mapping(address => mapping(uint64 => Ends)) internal ends;
    mapping(address => mapping(address => Position)) public positions;
    mapping(address => uint256) public delegatedTo;
    uint256 public totalWeight;
    uint256 public principal;
    uint256[] internal feesPerShare;
    uint256 internal rewardPerShare;
    uint256[] public feesBooked;
    uint256 public rewardBooked;
    uint256 internal rewardClock;

    event Staked(address indexed node, uint256 amount);
    event ExitRequested(address indexed node);
    event ExitReleased(address indexed node, uint256 amount);
    event Slashed(address indexed node, uint8 kind, address indexed caller, uint256 amount);
    event Delegated(address indexed node, address indexed holder, uint256 amount);
    event UndelegateRequested(address indexed node, address indexed holder, uint256 amount, uint64 unlockAt);
    event DelegationWithdrawn(address indexed node, address indexed holder, uint256 amount);
    event Claimed(
        address indexed node, address indexed holder, address to, uint256[] fees, uint256 zfiPaid, uint256 zfiBurned
    );
    event FeeTokenAdded(address indexed token);

    error AlreadyStaked();
    error Blacklisted();
    error NotBonded();
    error NotExiting();
    error TooEarly();
    error UnknownKind();
    error BadSignature();
    error NotConflicting();
    error NotSlashable();
    error NotDeployer();
    error RegistrySet();
    error NotRegistry();
    error RegistryUnset();
    error ZxmrSet();
    error NotZxmr();
    error SelfDelegation();
    error InCooldown();
    error NoDelegation();
    error NotUndelegating();
    error TokenListed();

    constructor(
        address zfi_,
        uint256 bond_,
        uint64 lockBlocks_,
        uint64 drainBlocks_,
        uint64 cooldownBlocks_,
        uint64 windowBlocks_
    ) {
        require(zfi_ != address(0) && bond_ > 0 && windowBlocks_ > 0);
        zfi = ZFI(zfi_);
        bond = bond_;
        lockBlocks = lockBlocks_;
        drainBlocks = drainBlocks_;
        cooldownBlocks = cooldownBlocks_;
        windowBlocks = windowBlocks_;
        deploymentTime = block.timestamp;
        deployer = msg.sender;
    }

    function setRegistry(address registry_) external {
        if (msg.sender != deployer) revert NotDeployer();
        if (address(registry) != address(0)) revert RegistrySet();
        if (address(CustodyRegistry(registry_).staking()) != address(this)) revert NotRegistry();
        registry = CustodyRegistry(registry_);
    }

    function setZxmr(address zxmr_) external {
        if (msg.sender != deployer) revert NotDeployer();
        if (tokens.length != 0) revert ZxmrSet();
        if (ZXMR(zxmr_).staking() != address(this)) revert NotZxmr();
        _appendFeeToken(zxmr_);
    }

    function addFeeToken(bytes calldata evidence) external {
        if (address(registry) == address(0)) revert RegistryUnset();
        address token = registry.checkAdoption(evidence);
        if (token == address(zfi)) revert TokenListed();
        for (uint256 i = 0; i < tokens.length; i++) {
            if (tokens[i] == token) revert TokenListed();
        }
        _appendFeeToken(token);
    }

    function zxmr() public view returns (ZXMR) {
        return ZXMR(tokens.length == 0 ? address(0) : tokens[0]);
    }

    function feeTokens() external view returns (address[] memory) {
        return tokens;
    }

    function claimable(address node, address holder) external view returns (uint256[] memory fees, uint256 reward) {
        (uint256[] memory fi,, uint256 ri,,) = _indices();
        (fees, reward,,) = _owed(node, holder, fi, ri);
        for (uint256 i = 0; i < fees.length; i++) {
            fees[i] /= SCALE;
        }
        reward /= SCALE;
    }

    function pool() external view returns (uint256) {
        return _pool() / SCALE;
    }

    function claimWith(address node, address to, Waiting[] calldata waiting)
        external
        returns (uint256[] memory, uint256, uint256)
    {
        for (uint256 i = 0; i < waiting.length; i++) {
            Waiting calldata w = waiting[i];
            if (w.token >= tokens.length) continue;
            try ZXMR(tokens[w.token]).authorize(
                w.slot, w.root, w.lowestSlot, w.leaves, w.r, w.s, w.payloads
            ) {} catch {}
        }
        return claim(node, to);
    }

    function claim(address node, address to)
        public
        returns (uint256[] memory fees, uint256 zfiPaid, uint256 zfiBurned)
    {
        _settle(node, msg.sender);
        Position storage p = positions[node][msg.sender];
        uint256 reward = p.rewardOwed;
        (p.rewardOwed, rewardBooked) = (0, rewardBooked - reward);
        fees = new uint256[](tokens.length);
        uint256[] memory owed = new uint256[](fees.length);
        for (uint256 i = 0; i < fees.length; i++) {
            (owed[i], p.feesOwed[i], feesBooked[i]) = (p.feesOwed[i], 0, feesBooked[i] - p.feesOwed[i]);
        }
        bool paid = false;
        for (uint256 i = 0; i < fees.length; i++) {
            uint256 whole = owed[i] / SCALE;
            if (whole == 0) continue;
            require(ERC20(tokens[i]).transfer(to, whole));
            (fees[i], paid) = (whole, true);
        }
        uint256 zfi_ = reward / SCALE;
        if (!paid && zfi_ == 0) return (fees, 0, 0);
        (zfiPaid, zfiBurned) = msg.sender == node ? (zfi_, uint256(0)) : (uint256(0), zfi_);
        emit Claimed(node, msg.sender, to, fees, zfiPaid, zfiBurned);
        if (zfiPaid != 0) require(zfi.transfer(to, zfiPaid));
        if (zfiBurned != 0) zfi.burn(zfiBurned);
    }

    function stake() external {
        if (blacklisted[msg.sender]) revert Blacklisted();
        Entry storage e = entries[msg.sender];
        if (e.held) revert AlreadyStaked();
        (uint256[] memory fi, uint256 ri) = _settle(msg.sender, msg.sender);
        (e.held, e.stakedAt, e.exitAt, e.period) = (true, uint64(block.number), 0, e.period + 1);
        Position storage p = positions[msg.sender][msg.sender];
        _write(p.feesAt, fi);
        (p.amount, p.rewardAt, p.period) = (bond, ri, e.period);
        (totalWeight, principal) = (totalWeight + bond, principal + bond);
        listed.push(msg.sender);
        position[msg.sender] = listed.length;
        emit Staked(msg.sender, bond);
        require(zfi.transferFrom(msg.sender, address(this), bond));
    }

    function delegate(address node, uint256 amount) external {
        if (msg.sender == node) revert SelfDelegation();
        if (!_listed(node)) revert NotBonded();
        Position storage p = positions[node][msg.sender];
        if (p.unlockAt != 0) revert InCooldown();
        (uint256[] memory fi, uint256 ri) = _settle(node, msg.sender);
        uint256 enter = amount;
        if (!_open(node, p)) {
            _write(p.feesAt, fi);
            (p.period, p.rewardAt) = (entries[node].period, ri);
            enter += p.amount;
        }
        p.amount += amount;
        (delegatedTo[node], totalWeight, principal) =
        (delegatedTo[node] + enter, totalWeight + enter, principal + amount);
        emit Delegated(node, msg.sender, amount);
        require(zfi.transferFrom(msg.sender, address(this), amount));
    }

    function requestUndelegate(address node) external {
        if (msg.sender == node) revert SelfDelegation();
        Position storage p = positions[node][msg.sender];
        if (p.amount == 0) revert NoDelegation();
        if (p.unlockAt != 0) revert InCooldown();
        _settle(node, msg.sender);
        if (_open(node, p)) (delegatedTo[node], totalWeight) = (delegatedTo[node] - p.amount, totalWeight - p.amount);
        p.unlockAt = uint64(block.number) + cooldownBlocks;
        emit UndelegateRequested(node, msg.sender, p.amount, p.unlockAt);
    }

    function withdrawDelegation(address node) external {
        if (msg.sender == node) revert SelfDelegation();
        Position storage p = positions[node][msg.sender];
        if (p.unlockAt == 0) revert NotUndelegating();
        if (block.number < p.unlockAt) revert TooEarly();
        uint256 amount = p.amount;
        (p.amount, p.unlockAt, principal) = (0, 0, principal - amount);
        emit DelegationWithdrawn(node, msg.sender, amount);
        require(zfi.transfer(msg.sender, amount));
    }

    function exitWindow(address node) public view returns (uint64 opens, uint64 closes) {
        if (!_listed(node)) revert NotBonded();
        uint64 stakedAt = entries[node].stakedAt;
        uint64 cycle = lockBlocks + windowBlocks;
        uint64 k = (uint64(block.number) - stakedAt) / cycle;
        opens = stakedAt + k * cycle + lockBlocks;
        closes = opens + windowBlocks;
    }

    function requestExit() external {
        (uint64 opens,) = exitWindow(msg.sender);
        if (block.number < opens) revert Locked(opens);
        (uint256[] memory fi, uint256 ri) = _settle(msg.sender, msg.sender);
        entries[msg.sender].exitAt = uint64(block.number);
        _close(msg.sender, fi, ri);
        exitingList.push(msg.sender);
        exitingPosition[msg.sender] = exitingList.length;
        emit ExitRequested(msg.sender);
    }

    function releaseExit() external {
        if (exitingPosition[msg.sender] == 0) revert NotExiting();
        Entry storage entry = entries[msg.sender];
        if (block.number < entry.exitAt + drainBlocks) revert TooEarly();
        if (address(registry) != address(0)) registry.checkRelease(msg.sender);
        _unlist(exitingList, exitingPosition, msg.sender);
        entry.held = false;
        (positions[msg.sender][msg.sender].amount, principal) = (0, principal - bond);
        emit ExitReleased(msg.sender, bond);
        require(zfi.transfer(msg.sender, bond));
    }

    function slash(uint8 kind, bytes calldata evidence) external {
        address signer;
        if (kind == KIND_EQUIVOCATION) {
            signer = _equivocator(evidence);
        } else if (kind == KIND_FREEZE_EQUIVOCATION) {
            signer = _freezeEquivocator(evidence);
        } else if (kind == KIND_REMOVAL) {
            if (address(registry) == address(0)) revert RegistryUnset();
            signer = registry.checkRemoval(evidence);
        } else {
            revert UnknownKind();
        }
        Entry storage entry = entries[signer];
        if (!entry.held) revert NotSlashable();
        (uint256[] memory fi, uint256 ri) = _settle(signer, signer);
        Position storage p = positions[signer][signer];
        for (uint256 i = 0; i < p.feesOwed.length; i++) {
            (feesBooked[i], p.feesOwed[i]) = (feesBooked[i] - p.feesOwed[i], 0);
        }
        (rewardBooked, p.amount, p.rewardOwed) = (rewardBooked - p.rewardOwed, 0, 0);
        if (_listed(signer)) _close(signer, fi, ri);
        else _unlist(exitingList, exitingPosition, signer);
        (entry.held, principal) = (false, principal - bond);
        blacklisted[signer] = true;
        uint256 reward = slashReward(bond);
        emit Slashed(signer, kind, msg.sender, bond);
        require(zfi.transfer(msg.sender, reward));
        zfi.burn(bond - reward);
    }

    function slashReward(uint256 bond_) public pure returns (uint256) {
        return bond_ / 10;
    }

    function isBonded(address node) external view returns (bool) {
        return _listed(node);
    }

    function bondHeld(address node) external view returns (bool) {
        return entries[node].held;
    }

    function bonded() public view returns (address[] memory) {
        return _ascending(listed);
    }

    function exiting() public view returns (address[] memory) {
        return _ascending(exitingList);
    }

    function bondedRoot() external view returns (bytes32) {
        return rosterRoot(bonded());
    }

    function rosterRoot(address[] memory members) public pure returns (bytes32) {
        return Roster.root(members);
    }

    function voteDigest(Vote memory v) public view returns (bytes32) {
        return EIP712.digest(keccak256(abi.encode(VOTE_TYPEHASH, v.kind, v.chainId, v.height, v.round, v.blockHash)));
    }

    function freezeDigest(Freeze memory f) public view returns (bytes32) {
        return EIP712.digest(keccak256(abi.encode(FREEZE_TYPEHASH, f.chainId, f.height)));
    }

    function _equivocator(bytes calldata evidence) internal view returns (address signer) {
        (Vote memory a, bytes memory sigA, Vote memory b, bytes memory sigB) =
            abi.decode(evidence, (Vote, bytes, Vote, bytes));
        if (
            a.chainId != b.chainId || a.height != b.height || a.round != b.round || a.kind != b.kind
                || a.blockHash == b.blockHash
        ) revert NotConflicting();
        signer = _recover(voteDigest(a), sigA);
        if (signer != _recover(voteDigest(b), sigB)) revert NotConflicting();
    }

    function _freezeEquivocator(bytes calldata evidence) internal view returns (address signer) {
        (Freeze memory f, bytes memory sigF, Vote memory v, bytes memory sigV) =
            abi.decode(evidence, (Freeze, bytes, Vote, bytes));
        if (f.chainId != v.chainId || f.height != v.height || v.kind != VOTE_PRECOMMIT || v.blockHash == bytes32(0)) {
            revert NotConflicting();
        }
        signer = _recover(freezeDigest(f), sigF);
        if (signer != _recover(voteDigest(v), sigV)) revert NotConflicting();
    }

    function _recover(bytes32 digest, bytes memory sig) internal pure returns (address signer) {
        signer = Sig.recover(digest, sig);
        if (signer == address(0)) revert BadSignature();
    }

    function _split(uint256 index, uint256 booked, uint256 free, uint256 most)
        internal
        view
        returns (uint256, uint256)
    {
        uint256 shares = totalWeight * BPS;
        if (shares == 0) return (index, booked);
        uint256 step = free / shares;
        if (step > most) step = most;
        return (index + step, booked + step * shares);
    }

    function _clock(uint256 t) internal view returns (uint256 rated) {
        uint256 elapsed = t - deploymentTime;
        uint256 year = elapsed / YEAR;
        if (year > 19) year = 19;
        for (uint256 i = 0; i < year; i++) {
            rated += rates[i] * YEAR;
        }
        return (rated + rates[year] * (elapsed - year * YEAR)) * SCALE / (BPS * BPS * YEAR);
    }

    function _pool() internal view returns (uint256) {
        return (zfi.balanceOf(address(this)) - principal) * SCALE - rewardBooked;
    }

    function _free(address token, uint256 booked) internal view returns (uint256) {
        uint256 held = ERC20(token).balanceOf(address(this));
        if (held > type(uint256).max / SCALE || held * SCALE < booked) return 0;
        return held * SCALE - booked;
    }

    function _indices()
        internal
        view
        returns (uint256[] memory fi, uint256[] memory fb, uint256 ri, uint256 rb, uint256 clock)
    {
        (fi, fb) = (new uint256[](tokens.length), new uint256[](tokens.length));
        for (uint256 i = 0; i < tokens.length; i++) {
            (fi[i], fb[i]) = _split(feesPerShare[i], feesBooked[i], _free(tokens[i], feesBooked[i]), type(uint256).max);
        }
        clock = _clock(block.timestamp);
        (ri, rb) = _split(rewardPerShare, rewardBooked, _pool(), clock - rewardClock);
    }

    function _weight(Position storage p) internal view returns (uint256) {
        return p.unlockAt == 0 ? p.amount : 0;
    }

    function _listed(address node) internal view returns (bool) {
        return position[node] != 0;
    }

    function _open(address node, Position storage p) internal view returns (bool) {
        return _listed(node) && p.period == entries[node].period;
    }

    function _at(uint256[] storage list, uint256 i) internal view returns (uint256) {
        return i < list.length ? list[i] : 0;
    }

    function _owed(address node, address holder, uint256[] memory fi, uint256 ri)
        internal
        view
        returns (uint256[] memory fees, uint256 reward, uint256[] memory feesTo, uint256 rewardTo)
    {
        Position storage p = positions[node][holder];
        Ends storage end = ends[node][p.period];
        bool open = _open(node, p);
        uint256 w = _weight(p);
        uint256 feeShares = holder == node ? w * BPS + delegatedTo[node] * COMMISSION_BPS : w * (BPS - COMMISSION_BPS);
        (fees, feesTo) = (new uint256[](fi.length), new uint256[](fi.length));
        for (uint256 i = 0; i < fi.length; i++) {
            feesTo[i] = open ? fi[i] : _at(end.feesEnd, i);
            fees[i] = _at(p.feesOwed, i) + feeShares * (feesTo[i] - _at(p.feesAt, i));
        }
        rewardTo = open ? ri : end.rewardEnd;
        reward = p.rewardOwed + w * BPS * (rewardTo - p.rewardAt);
    }

    function _settle(address node, address holder) internal returns (uint256[] memory fi, uint256 ri) {
        uint256[] memory fb;
        (fi, fb, ri, rewardBooked, rewardClock) = _indices();
        _write(feesPerShare, fi);
        _write(feesBooked, fb);
        rewardPerShare = ri;
        _book(node, node, fi, ri);
        if (holder != node) _book(node, holder, fi, ri);
    }

    function _book(address node, address holder, uint256[] memory fi, uint256 ri) internal {
        Position storage p = positions[node][holder];
        (uint256[] memory fees, uint256 reward, uint256[] memory feesTo, uint256 rewardTo) = _owed(node, holder, fi, ri);
        _write(p.feesOwed, fees);
        _write(p.feesAt, feesTo);
        (p.rewardOwed, p.rewardAt) = (reward, rewardTo);
    }

    function _write(uint256[] storage list, uint256[] memory values) internal {
        for (uint256 i = 0; i < values.length; i++) {
            if (i < list.length) list[i] = values[i];
            else list.push(values[i]);
        }
    }

    function _appendFeeToken(address token) internal {
        tokens.push(token);
        feesPerShare.push(0);
        feesBooked.push(0);
        emit FeeTokenAdded(token);
    }

    function _close(address node, uint256[] memory fi, uint256 ri) internal {
        Ends storage end = ends[node][entries[node].period];
        _write(end.feesEnd, fi);
        end.rewardEnd = ri;
        totalWeight -= bond + delegatedTo[node];
        delegatedTo[node] = 0;
        _unlist(listed, position, node);
    }

    function _unlist(address[] storage list, mapping(address => uint256) storage pos, address node) internal {
        uint256 index = pos[node] - 1;
        address last = list[list.length - 1];
        list[index] = last;
        pos[last] = index + 1;
        list.pop();
        delete pos[node];
    }

    function _ascending(address[] storage stored) internal pure returns (address[] memory list) {
        list = stored;
        uint256 n = list.length;
        for (uint256 i = n / 2; i > 0; i--) {
            _sift(list, i - 1, n);
        }
        for (uint256 end = n; end > 1; end--) {
            (list[0], list[end - 1]) = (list[end - 1], list[0]);
            _sift(list, 0, end - 1);
        }
    }

    function _sift(address[] memory list, uint256 root, uint256 n) internal pure {
        while (true) {
            uint256 child = 2 * root + 1;
            if (child >= n) return;
            if (child + 1 < n && list[child + 1] > list[child]) child++;
            if (list[root] >= list[child]) return;
            (list[root], list[child]) = (list[child], list[root]);
            root = child;
        }
    }
}
