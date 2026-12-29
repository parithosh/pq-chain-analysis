// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "./Physics.sol";
import "./CWC.sol";
import "./Verifier.sol";
import "./Sequencer.sol";

//   C W C - 1   C R Y P T O G R A P H I C   W O R L D   C O M P U T E R
//   web  https://cryptographicworldcomputer.xyz      x  https://x.com/CWC_eth
//   post https://vitalik.eth.limo/general/2026/09/27/the_cryptographic_world_computer.html
//   ========================================================================================
//   DATASHEET  ·  SECTION 2  ·  WORLD
//   The state machine. Orders what enters the world, holds what the world is worth.
//   ========================================================================================
//
//   2.1  OVERVIEW
//
//        CWC-1 is a world of 512 x 512 cells that Ethereum orders and verifies but never
//        executes. The chain keeps exactly three kinds of fact:
//
//          ORDER     every write, in the order it landed. Writes do not commute, so the
//                    order is the one thing that must live on chain.
//          CLAIMS    one word per epoch saying what the world became. Anyone may post one
//                    against a bond; anyone may dispute it in the Verifier (Section 5).
//          MONEY     the pot the Sequencer (Section 3) fills, and what it owes.
//
//        Everything else, all 67,108,864 cell updates of an epoch, happens off chain, in
//        any node, including a browser tab.
//
//   2.2  THE EPOCH                                                  one day, 86,400 s
//
//        |<----------- writes land ----------->|<-- claim window, 12 h -->|
//        e starts                          cutoff  propose ....... finalize, draw
//
//        An epoch's computation is its prestate, then every write of the epoch in chain
//        order, then 256 generations. Epochs finalize strictly in order.
//
//   2.3  WRITES
//
//        SPAWNED   every buy of 0.01 ETH or more through the pool launches one glider,
//                  owned by the transaction's origin, at a place the swap's own hash
//                  picks. Up to 512 an epoch. Free: the buy already paid the toll.
//        DIRECT    anyone burns CWC to place up to 32 tile patterns at once. Up to 2,048
//                  an epoch, each tile charged for at least 8 cells. Price per cell =
//                  base * 2^(cells charged this epoch / 2,048), linear inside each
//                  doubling. The base moves 12.5% an epoch toward 2,048 cells, and decays
//                  by 1/8 for every empty epoch. Taking every slot to lock others out
//                  means climbing 8 doublings of that price: most of the supply at the
//                  launch base.
//
//        A write fills only DEAD cells. Nobody can write over anybody.
//
//   2.4  THE DRAW
//
//        When an epoch finalizes, the pot releases 10%. The proposer is paid 5% of that,
//        and never less than 0.002 ETH while the release covers it, for posting the
//        truth; the rest becomes 16 prizes. Prize j goes to the owner of
//        live cell number keccak256(seed, j) mod (live cells), counted in tree order, so
//        every live cell has the same chance and a dead cell has none. The seed is the
//        drand quicknet round one minute after cutoff: nobody can know it early and
//        nobody can choose it. Anyone may settle any prize; it is always paid to the
//        cell's owner. Prizes wait 30 epochs, then return to the pot.
//
//   2.5  ABSOLUTE MAXIMUM RATINGS
//
//        owners          65,535 ids, ever. After that, new addresses cannot write and
//                        their buys launch nothing. The buys still go through.
//        writes          512 spawned + 2,048 direct per epoch.
//        gliders         go to tx.origin. A trade through a relayer or a 4337 bundler
//                        launches the relayer's glider. Write directly instead.
//        claim bond      0.03 ETH, returned with the reward on finalization.
//
//   2.6  ERRATA
//
//        E1  A false claim nobody disputes within 12 hours becomes the world. Every
//            node, including the site, checks every claim; a dispute costs 0.03 ETH and
//            wins the liar's 0.03 ETH. The window is sized to daily prizes, not to
//            billions.
//        E2  If nobody proposes, nothing finalizes and the pot waits. The first winner
//            of an epoch has the best reason to propose it.
//        E3  The last writer before cutoff sees every earlier write of the epoch. That is
//            what ordering is worth, and the price of a cell rises with demand.
//
// ────────────────────────────────────────────────────────────────────────────────────────

interface IBeacon {
    function roundAt(uint256 t) external pure returns (uint64);
    function randomness(uint64 round, bytes calldata signature) external view returns (bytes32);
}

contract World {
    // ── 2.x constants ────────────────────────────────────────────────────────────────────
    uint256 public constant EPOCH = 1 days;
    uint256 public constant GENERATIONS = 256;
    uint256 public constant SPAWN_CAP = 512;
    uint256 public constant WRITE_CAP = 2048;
    uint256 public constant MIN_CHARGE = 8;
    uint256 public constant MAX_BATCH = 32;
    uint256 public constant SPAWN_MIN = 0.01 ether;
    uint256 public constant SAMPLES = 16;
    uint256 public constant RELEASE_BPS = 1000;
    uint256 public constant REWARD_BPS = 500;
    uint256 public constant REWARD_FLOOR = 0.002 ether;
    uint256 public constant CLAIM_BOND = 0.03 ether;
    uint256 public constant WINDOW = 12 hours;
    uint256 public constant SEED_DELAY = 60;
    uint256 public constant PRIZE_LIFE = 30 days;
    uint256 public constant TARGET = 2048;
    uint256 public constant BASE_START = 1_000 ether;
    uint256 public constant BASE_FLOOR = 10 ether;
    uint256 public constant BASE_CEIL = 1_000_000_000 ether;
    uint16 public constant MAX_OWNERS = type(uint16).max;
    uint256 private constant BPS = 10_000;

    uint8 public constant LIVE = 1;
    uint8 public constant FINAL = 2;
    uint8 public constant DEAD = 3;

    address public immutable TOKEN;
    address public immutable SEQUENCER;
    address public immutable VERIFIER;
    address public immutable BEACON;
    uint256 public immutable GENESIS;
    bytes32 public immutable GENESIS_WORLD;

    // ── owners ───────────────────────────────────────────────────────────────────────────
    uint16 public owners;
    mapping(address => uint16) public idOf;
    mapping(uint16 => address) public addressOf;

    // ── writes ───────────────────────────────────────────────────────────────────────────
    /// @dev packed: tile << 96 | owner << 80 | spawned << 64 | mask
    mapping(uint256 => uint256[]) private _writes;
    /// @dev per epoch: spawns | direct writes << 32 | direct cells << 64
    mapping(uint256 => uint256) private _counts;
    uint256 public base;
    uint256 public baseEpoch;

    // ── claims ───────────────────────────────────────────────────────────────────────────
    struct Claim {
        address proposer;
        uint64 postedAt;
        uint32 epoch;
        uint32 openGames;
        uint8 status;
        bytes32 pre;
        bytes32 post;
        bytes32 rootHash;
        uint32 rootCount;
        uint32 writes;
    }
    struct Final {
        bytes32 world;
        bytes32 rootHash;
        uint32 rootCount;
        uint64 at;
        uint128 prize;
        uint16 drawn;
    }
    mapping(uint256 => Claim) public claims;
    uint256 public claimCount;
    mapping(uint256 => uint256) public liveClaim;
    uint256 public frontier;
    mapping(uint256 => Final) public finals;
    mapping(uint256 => bytes32) public seeds;

    // ── money ────────────────────────────────────────────────────────────────────────────
    uint256 public pot;
    mapping(address => uint256) public owed;

    event Registered(uint16 indexed id, address indexed who);
    event Written(uint256 indexed epoch, uint256 index, uint16 indexed id, uint16 tile, uint64 mask, bool spawned);
    event Seeded(uint256 indexed epoch, uint64 round, bytes32 seed);
    event Proposed(uint256 indexed epoch, uint256 indexed claim, address proposer, bytes32 rootHash, uint32 rootCount);
    event Killed(uint256 indexed epoch, uint256 indexed claim, address challenger);
    event Finalized(uint256 indexed epoch, uint256 indexed claim, uint256 prize, uint256 reward);
    event Drawn(uint256 indexed epoch, uint256 sample, uint16 indexed owner, address to, uint256 prize);
    event Recycled(uint256 indexed epoch, uint256 amount);
    event Funded(address indexed from, uint256 amount);
    event Withdrawn(address indexed to, uint256 amount);

    error OnlySequencer();
    error OnlyVerifier();
    error BadGenesis();
    error BadBatch();
    error BadTile();
    error Full();
    error NoRoom();
    error WrongBond();
    error NotYourTurn();
    error TooEarly();
    error Taken();
    error NotLive();
    error NotDrawable();
    error AlreadyDrawn();
    error Expired();
    error BadProof();
    error NotThatCell();
    error Nothing();
    error SendFailed();
    error Use_fund();

    constructor(
        IPoolManager pm,
        address beacon,
        uint24 poolFee,
        int24 spacing,
        int24 openingTick,
        bytes32 hookSalt,
        uint256 genesis,
        address supplyTo
    ) {
        if (genesis > block.timestamp || block.timestamp >= genesis + EPOCH) revert BadGenesis();
        BEACON = beacon;
        GENESIS = genesis;
        GENESIS_WORLD = Physics.emptyWorld();
        base = BASE_START;
        address token = address(new CWC(supplyTo));
        TOKEN = token;
        VERIFIER = address(new Verifier());
        SEQUENCER = address(new Sequencer{salt: hookSalt}(pm, token, address(this), poolFee, spacing, openingTick));
    }

    // ── clock ────────────────────────────────────────────────────────────────────────────

    function currentEpoch() public view returns (uint256) {
        return (block.timestamp - GENESIS) / EPOCH;
    }

    function cutoff(uint256 e) public view returns (uint256) {
        return GENESIS + (e + 1) * EPOCH;
    }

    // ── owners ───────────────────────────────────────────────────────────────────────────

    function _id(address a) private returns (uint16 id) {
        id = idOf[a];
        if (id != 0) return id;
        if (owners == MAX_OWNERS) return 0;
        id = ++owners;
        idOf[a] = id;
        addressOf[id] = a;
        emit Registered(id, a);
    }

    // ── writes ───────────────────────────────────────────────────────────────────────────

    function _push(uint256 e, uint256 tile, uint64 mask, uint16 id, bool spawned) private {
        uint256 index = _writes[e].length;
        _writes[e].push((tile << 96) | (uint256(id) << 80) | (spawned ? uint256(1) << 64 : 0) | uint256(mask));
        emit Written(e, index, id, uint16(tile), mask, spawned);
    }

    /// @notice Launch a glider for a buyer. The Sequencer calls this and swallows any failure.
    function spawn(address buyer, uint256 entropy) external {
        if (msg.sender != SEQUENCER) revert OnlySequencer();
        uint256 e = currentEpoch();
        uint256 c = _counts[e];
        uint256 spawns = c & 0xffffffff;
        if (spawns >= SPAWN_CAP) return;
        uint16 id = _id(buyer);
        if (id == 0) return;
        uint256 h = uint256(keccak256(abi.encode(entropy, e, spawns)));
        uint256 shape = _glider((h >> 12) & 3);
        uint256 oy = ((h >> 14) & 0xff) % 6;
        uint256 ox = ((h >> 22) & 0xff) % 6;
        _counts[e] = c + 1;
        _push(e, h & 4095, uint64(shape << (oy * 8 + ox)), id, true);
    }

    /// @dev The four gliders at offset (0, 0), bit i = cell i = row * 8 + col.
    ///      0 SE, 1 SW, 2 NE, 3 NW. Offsets 0..5 keep every one inside its tile.
    function _glider(uint256 o) private pure returns (uint256) {
        if (o == 0) return 0x70402;
        if (o == 1) return 0x70102;
        if (o == 2) return 0x20407;
        return 0x20107;
    }

    /// @notice Burn CWC to place up to 32 tile patterns. Masked cells that are dead become yours.
    function write(uint16[] calldata tiles, uint64[] calldata masks) external {
        uint256 n = tiles.length;
        if (n == 0 || n > MAX_BATCH || masks.length != n) revert BadBatch();
        uint256 e = currentEpoch();
        _roll(e);
        uint256 c = _counts[e];
        uint256 direct = (c >> 32) & 0xffffffff;
        uint256 cells = (c >> 64) & 0xffffffff;
        if (direct + n > WRITE_CAP) revert Full();
        uint16 id = _id(msg.sender);
        if (id == 0) revert NoRoom();
        uint256 total;
        for (uint256 i = 0; i < n; i++) {
            if (tiles[i] >= 4096 || masks[i] == 0) revert BadTile();
            uint256 p = _pop(masks[i]);
            total += p < MIN_CHARGE ? MIN_CHARGE : p;
            _push(e, tiles[i], masks[i], id, false);
        }
        uint256 cost = _costAt(base, cells, total);
        _counts[e] = (c & 0xffffffff) | ((direct + n) << 32) | ((cells + total) << 64);
        CWC(TOKEN).burnFrom(msg.sender, cost);
    }

    /// @notice The cells a batch of masks is charged for: each tile at least MIN_CHARGE.
    function chargedCells(uint64[] calldata masks) external pure returns (uint256 total) {
        for (uint256 i = 0; i < masks.length; i++) {
            uint256 p = _pop(masks[i]);
            total += p < MIN_CHARGE ? MIN_CHARGE : p;
        }
    }

    /// @notice What the next cell costs once `u` cells have been written this epoch.
    function priceAt(uint256 u) public view returns (uint256) {
        return _costAt(base, u, 1);
    }

    /// @notice What a write charged for `cells` cells would burn right now, with the epoch's roll
    ///         applied. write() burns exactly this for chargedCells(masks) of its batch.
    function quote(uint256 cells) external view returns (uint256) {
        if (cells > WRITE_CAP * 64) cells = WRITE_CAP * 64;
        uint256 e = currentEpoch();
        if (e == baseEpoch) return _costAt(base, (_counts[e] >> 64) & 0xffffffff, cells);
        return _costAt(_rolled(e), 0, cells);
    }

    /// @dev p cells starting at usage u, base b. Inside one doubling the per-cell price is
    ///      P * (1 + (f + i) / TARGET), so the run sums in closed form, floored once:
    ///      k * P + P * (k * f + k * (k - 1) / 2) / TARGET. A run that crosses a doubling is
    ///      split there. A batch is at most 32 * 64 cells, so this loops at most twice.
    function _costAt(uint256 b, uint256 u, uint256 p) private pure returns (uint256 cost) {
        while (p > 0) {
            uint256 whole = u / TARGET;
            uint256 f = u % TARGET;
            uint256 k = p < TARGET - f ? p : TARGET - f;
            uint256 unit = b << (whole > 40 ? 40 : whole);
            cost += k * unit + (unit * (k * f + (k * (k - 1)) / 2)) / TARGET;
            u += k;
            p -= k;
        }
    }

    function _rolled(uint256 e) private view returns (uint256 b) {
        b = base;
        uint256 used = (_counts[baseEpoch] >> 64) & 0xffffffff;
        if (used >= TARGET) {
            uint256 up = used - TARGET;
            if (up > TARGET) up = TARGET;
            b += (b * up) / TARGET / 8;
        } else {
            b -= (b * (TARGET - used)) / TARGET / 8;
        }
        uint256 empties = e - baseEpoch - 1;
        if (empties > 32) empties = 32;
        for (uint256 i = 0; i < empties; i++) b = (b * 7) / 8;
        if (b < BASE_FLOOR) b = BASE_FLOOR;
        if (b > BASE_CEIL) b = BASE_CEIL;
    }

    function _roll(uint256 e) private {
        if (e == baseEpoch) return;
        base = _rolled(e);
        baseEpoch = e;
    }

    function _pop(uint64 m) private pure returns (uint256 n) {
        unchecked {
            while (m != 0) {
                m &= m - 1;
                n++;
            }
        }
    }

    // ── seeds ────────────────────────────────────────────────────────────────────────────

    /// @notice Record an epoch's seed from the drand quicknet round one minute after cutoff.
    function seed(uint256 e, bytes calldata signature) external {
        _seed(e, signature);
    }

    function _seed(uint256 e, bytes calldata signature) private {
        if (seeds[e] != 0) return;
        uint256 cut = cutoff(e);
        if (block.timestamp < cut) revert TooEarly();
        uint64 round = IBeacon(BEACON).roundAt(cut + SEED_DELAY);
        bytes32 r = IBeacon(BEACON).randomness(round, signature);
        bytes32 s = keccak256(abi.encode(r, e));
        seeds[e] = s;
        emit Seeded(e, round, s);
    }

    // ── claims ───────────────────────────────────────────────────────────────────────────

    /// @notice Say what epoch `e` became, against a 0.03 ETH bond. Optionally seed it too.
    function propose(uint256 e, bytes32 rootHash, uint32 rootCount, bytes calldata signature)
        external payable returns (uint256 id)
    {
        if (msg.value != CLAIM_BOND) revert WrongBond();
        if (e != frontier) revert NotYourTurn();
        if (block.timestamp < cutoff(e)) revert TooEarly();
        if (liveClaim[e] != 0) revert Taken();
        if (signature.length != 0) _seed(e, signature);
        id = ++claimCount;
        Claim storage c = claims[id];
        c.proposer = msg.sender;
        c.postedAt = uint64(block.timestamp);
        c.epoch = uint32(e);
        c.status = LIVE;
        c.pre = e == 0 ? GENESIS_WORLD : finals[e - 1].world;
        c.post = Physics.commit(rootHash, rootCount);
        c.rootHash = rootHash;
        c.rootCount = rootCount;
        c.writes = uint32(_writes[e].length);
        liveClaim[e] = id;
        emit Proposed(e, id, msg.sender, rootHash, rootCount);
    }

    /// @notice Make an undisputed claim the world, release the pot and open the draw.
    function finalize(uint256 e) external {
        uint256 id = liveClaim[e];
        if (id == 0) revert NotLive();
        Claim storage c = claims[id];
        if (c.status != LIVE || c.openGames != 0) revert NotLive();
        if (block.timestamp < c.postedAt + WINDOW) revert TooEarly();
        c.status = FINAL;
        frontier = e + 1;
        uint256 release = (pot * RELEASE_BPS) / BPS;
        uint256 reward = (release * REWARD_BPS) / BPS;
        if (reward < REWARD_FLOOR) reward = release < REWARD_FLOOR ? release : REWARD_FLOOR;
        uint256 prize = c.rootCount == 0 ? 0 : (release - reward) / SAMPLES;
        pot -= reward + prize * SAMPLES;
        finals[e] = Final(c.post, c.rootHash, c.rootCount, uint64(block.timestamp), uint128(prize), 0);
        owed[c.proposer] += CLAIM_BOND + reward;
        emit Finalized(e, id, prize, reward);
    }

    // ── the draw ─────────────────────────────────────────────────────────────────────────

    /// @notice The live cell that prize `j` of epoch `e` lands on, as an index in tree order.
    function sampleIndex(uint256 e, uint256 j) public view returns (uint256) {
        Final storage f = finals[e];
        if (f.at == 0 || seeds[e] == 0 || f.rootCount == 0 || j >= SAMPLES) revert NotDrawable();
        return uint256(keccak256(abi.encode(seeds[e], j))) % f.rootCount;
    }

    /// @notice Settle prize `j` of epoch `e` by proving which cell it landed on. Anyone may
    ///         call; the prize is credited to the cell's owner.
    function collect(uint256 e, uint256 j, uint256 t, uint256[4] calldata tile, Physics.Node[12] calldata sibs) external {
        Final storage f = finals[e];
        uint256 r = sampleIndex(e, j);
        if ((f.drawn >> j) & 1 == 1) revert AlreadyDrawn();
        if (block.timestamp >= f.at + PRIZE_LIFE) revert Expired();
        if (t >= 4096) revert BadTile();
        uint256[4] memory w = tile;
        (bytes32 lh, uint32 lc) = Physics.leaf(w);
        (bytes32 rh, uint32 rc, uint256 before) = Physics.foldWithOffset(t, lh, lc, sibs);
        if (rh != f.rootHash || rc != f.rootCount) revert BadProof();
        if (r < before || r >= before + lc) revert NotThatCell();
        uint16 who = Physics.nthOwner(w, r - before);
        f.drawn |= uint16(1 << j);
        address to = addressOf[who];
        uint256 prize = f.prize;
        owed[to] += prize;
        emit Drawn(e, j, who, to, prize);
    }

    /// @notice Return prizes nobody settled within 30 days to the pot.
    function recycle(uint256 e) external {
        Final storage f = finals[e];
        if (f.at == 0 || block.timestamp < f.at + PRIZE_LIFE) revert TooEarly();
        uint256 left;
        for (uint256 j = 0; j < SAMPLES; j++) if ((f.drawn >> j) & 1 == 0) left++;
        if (left == 0) revert Nothing();
        f.drawn = type(uint16).max;
        uint256 amount = left * f.prize;
        pot += amount;
        emit Recycled(e, amount);
    }

    // ── money ────────────────────────────────────────────────────────────────────────────

    function fund() external payable {
        pot += msg.value;
        emit Funded(msg.sender, msg.value);
    }

    function withdraw() external {
        uint256 amount = owed[msg.sender];
        if (amount == 0) revert Nothing();
        owed[msg.sender] = 0;
        (bool ok,) = msg.sender.call{value: amount}("");
        if (!ok) revert SendFailed();
        emit Withdrawn(msg.sender, amount);
    }

    receive() external payable {
        revert Use_fund();
    }

    // ── the Verifier's side door ─────────────────────────────────────────────────────────

    function claimFor(uint256 id)
        external view
        returns (uint256 epoch, bytes32 pre, bytes32 post, uint256 steps, uint256 writes, uint8 status, uint64 postedAt, address proposer)
    {
        Claim storage c = claims[id];
        return (c.epoch, c.pre, c.post, uint256(c.writes) + GENERATIONS, c.writes, c.status, c.postedAt, c.proposer);
    }

    function writeAt(uint256 e, uint256 k) public view returns (uint16 tile, uint64 mask, uint16 owner) {
        uint256 w = _writes[e][k];
        return (uint16(w >> 96), uint64(w), uint16(w >> 80));
    }

    function opened(uint256 id) external {
        if (msg.sender != VERIFIER) revert OnlyVerifier();
        Claim storage c = claims[id];
        if (c.status != LIVE || block.timestamp >= c.postedAt + WINDOW) revert NotLive();
        c.openGames++;
    }

    function closed(uint256 id) external {
        if (msg.sender != VERIFIER) revert OnlyVerifier();
        claims[id].openGames--;
    }

    function kill(uint256 id, address challenger) external {
        if (msg.sender != VERIFIER) revert OnlyVerifier();
        Claim storage c = claims[id];
        if (c.status != LIVE) revert NotLive();
        c.status = DEAD;
        liveClaim[c.epoch] = 0;
        owed[challenger] += CLAIM_BOND;
        emit Killed(c.epoch, id, challenger);
    }

    function credit(address to) external payable {
        if (msg.sender != VERIFIER) revert OnlyVerifier();
        owed[to] += msg.value;
    }

    // ── reading ──────────────────────────────────────────────────────────────────────────

    function writesOf(uint256 e) external view returns (uint256[] memory) {
        return _writes[e];
    }

    function countsOf(uint256 e) external view returns (uint256 spawns, uint256 direct, uint256 cells) {
        uint256 c = _counts[e];
        return (c & 0xffffffff, (c >> 32) & 0xffffffff, (c >> 64) & 0xffffffff);
    }
}
