// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "./Physics.sol";

interface IWorldCourt {
    function claimFor(uint256 id)
        external view
        returns (uint256 epoch, bytes32 pre, bytes32 post, uint256 steps, uint256 writes, uint8 status, uint64 postedAt, address proposer);
    function writeAt(uint256 e, uint256 k) external view returns (uint16 tile, uint64 mask, uint16 owner);
    function opened(uint256 id) external;
    function closed(uint256 id) external;
    function kill(uint256 id, address challenger) external;
    function credit(address to) external payable;
}

//   C W C - 1   C R Y P T O G R A P H I C   W O R L D   C O M P U T E R
//   web  https://cryptographicworldcomputer.xyz      x  https://x.com/CWC_eth
//   post https://vitalik.eth.limo/general/2026/09/27/the_cryptographic_world_computer.html
//   ========================================================================================
//   DATASHEET  ·  SECTION 5  ·  VERIFIER
//   Verification without re-execution. Any disagreement, narrowed to one tile.
//   ========================================================================================
//
//   5.1  FUNCTION
//
//        A claim says: from world P, after this epoch's W writes and 256 generations, the
//        world is Q. Anyone who computes otherwise opens a game against it with a 0.03 ETH
//        bond. The proposer defends. Moves alternate; each side has one hour per move;
//        whoever runs out of time loses. Any number of games may run against one claim at
//        once, each independent, so nobody can hold the door shut with a friendly loser.
//
//   5.2  THE GAME                                          T = W + 256 steps, at most 2,816
//
//        BISECT    The interval of steps [lo, hi] starts as [0, T]; the challenger agrees
//                  with the world at lo and disputes it at hi. The defender posts the world
//                  at up to 15 points inside it; the challenger names the first segment
//                  whose end they dispute. Three rounds reach a single step.
//
//        A WRITE   If that step is a write, the challenger proves the tile it touched
//                  against the agreed world and the chain applies the write. One tile.
//
//        DESCEND   If it is a generation, the defender opens their world and reveals the
//                  16 nodes four levels down; the challenger names one that is wrong. Three
//                  rounds reach a single tile of 8 x 8.
//
//        RESOLVE   The challenger proves the nine tiles around it against the agreed world,
//                  and the chain runs one generation on one tile (Physics, Section 4).
//
//        The chain executes one tile whatever the size of the dispute. At most 13 moves.
//
//   5.3  WHY IT IS SOUND
//
//        Invariant: the challenger agrees with the world at lo and disputes it at hi. An
//        honest challenger against a false claim can always keep it, because the sequence
//        from lo to hi starts true and ends false, and so has a first false point. At a
//        node, if every revealed child were true they would hash to the true node; the
//        chain has checked they hash to the defender's, so one of them is false. At the
//        end the chain computes the truth from agreed data and compares. A dishonest
//        challenger against a true claim reaches a step where both ends are true and
//        loses there.
//
//   5.4  SETTLEMENT
//
//        Defender loses:   the claim dies. The challenger gets their bond and the
//                          claimant's 0.03 ETH. Every other game against it is void and
//                          refunds its challenger.
//        Challenger loses: the defender gets the challenger's 0.03 ETH. The claim lives on.
//
//   5.5  ERRATA
//
//        E1  Only the proposer can defend. A proposer who walks away loses to anyone,
//            even a wrong challenger. The world is recomputable, so the truth can always
//            be proposed again, but that proposer's bond is gone.
//        E2  A challenger can delay finalization by at most one game's length per bond.
//            Games may only open inside the claim's 12-hour window.
//
// ────────────────────────────────────────────────────────────────────────────────────────

contract Verifier {
    uint256 public constant BOND = 0.03 ether;
    uint256 public constant MOVE = 1 hours;
    uint256 public constant FAN = 16;

    uint8 public constant BISECT_DEF = 1;
    uint8 public constant BISECT_CH = 2;
    uint8 public constant DESC_DEF = 3;
    uint8 public constant DESC_CH = 4;
    uint8 public constant WRITE_CH = 5;
    uint8 public constant DONE = 6;

    uint8 private constant LIVE = 1;

    address public immutable WORLD;

    struct Game {
        uint64 claim;
        uint32 lo;
        uint32 hi;
        uint64 deadline;
        uint8 phase;
        uint8 depth;
        uint16 index;
        uint32 nodeCount;
        address challenger;
        bytes32 cLo;
        bytes32 cHi;
        bytes32 nodeHash;
        bytes32 list;
    }

    mapping(uint256 => Game) public games;
    uint256 public count;

    event Challenged(uint256 indexed game, uint256 indexed claim, address challenger);
    event Bisected(uint256 indexed game, uint256 lo, uint256 hi, bytes32[] points);
    event Picked(uint256 indexed game, uint256 lo, uint256 hi);
    event Revealed(uint256 indexed game, uint256 depth, uint256 index, Physics.Node[16] kids);
    event Chosen(uint256 indexed game, uint256 depth, uint256 index);
    event Resolved(uint256 indexed game, bool defenderWon, bytes32 truth);
    event TimedOut(uint256 indexed game, bool defenderWon);
    event Voided(uint256 indexed game);

    error WrongBond();
    error NotYourMove();
    error TooLate();
    error NotYet();
    error Gone();
    error StillLive();
    error WrongLength();
    error WrongList();
    error BadIndex();
    error BadOpening();
    error BadReveal();
    error BadProof();
    error Finished();

    constructor() {
        WORLD = msg.sender;
    }

    // ── opening ──────────────────────────────────────────────────────────────────────────

    function challenge(uint256 claimId) external payable returns (uint256 gid) {
        if (msg.value != BOND) revert WrongBond();
        (, bytes32 pre, bytes32 post, uint256 steps,,,,) = IWorldCourt(WORLD).claimFor(claimId);
        IWorldCourt(WORLD).opened(claimId);
        gid = ++count;
        Game storage g = games[gid];
        g.claim = uint64(claimId);
        g.hi = uint32(steps);
        g.cLo = pre;
        g.cHi = post;
        g.phase = BISECT_DEF;
        g.deadline = uint64(block.timestamp + MOVE);
        g.challenger = msg.sender;
        emit Challenged(gid, claimId, msg.sender);
    }

    // ── bisection ────────────────────────────────────────────────────────────────────────

    /// @notice Defender: the world at the dissection points strictly inside [lo, hi].
    function bisect(uint256 gid, bytes32[] calldata points) external {
        Game storage g = games[gid];
        _turn(g, BISECT_DEF);
        uint256 n = g.hi - g.lo;
        uint256 q = n < FAN ? n : FAN;
        if (points.length != q - 1) revert WrongLength();
        g.list = keccak256(abi.encodePacked(points));
        g.phase = BISECT_CH;
        g.deadline = uint64(block.timestamp + MOVE);
        emit Bisected(gid, g.lo, g.hi, points);
    }

    /// @notice Challenger: segment `s` is the first whose end you dispute.
    function pick(uint256 gid, bytes32[] calldata points, uint256 s) external {
        Game storage g = games[gid];
        (uint256 writes,) = _turn(g, BISECT_CH);
        if (keccak256(abi.encodePacked(points)) != g.list) revert WrongList();
        uint256 lo = g.lo;
        uint256 n = g.hi - lo;
        uint256 q = n < FAN ? n : FAN;
        if (s >= q) revert BadIndex();
        uint256 a = lo + (s * n) / q;
        uint256 b = lo + ((s + 1) * n) / q;
        if (s != 0) g.cLo = points[s - 1];
        if (s != q - 1) g.cHi = points[s];
        g.lo = uint32(a);
        g.hi = uint32(b);
        if (b - a == 1) {
            if (a < writes) {
                g.phase = WRITE_CH;
            } else {
                g.phase = DESC_DEF;
                g.depth = 0;
                g.index = 0;
            }
        } else {
            g.phase = BISECT_DEF;
        }
        g.deadline = uint64(block.timestamp + MOVE);
        emit Picked(gid, a, b);
    }

    // ── descent ──────────────────────────────────────────────────────────────────────────

    /// @notice Defender: the 16 nodes four levels below the current one. At the root, also
    ///         open the disputed world into its root hash and live count.
    function reveal(uint256 gid, bytes32 rootHash, uint32 rootCount, Physics.Node[16] calldata kids) external {
        Game storage g = games[gid];
        _turn(g, DESC_DEF);
        if (g.depth == 0) {
            if (Physics.commit(rootHash, rootCount) != g.cHi) revert BadOpening();
            g.nodeHash = rootHash;
            g.nodeCount = rootCount;
        }
        (bytes32 h, uint32 c) = Physics.fold16(kids);
        if (h != g.nodeHash || c != g.nodeCount) revert BadReveal();
        g.list = keccak256(abi.encode(kids));
        g.phase = DESC_CH;
        g.deadline = uint64(block.timestamp + MOVE);
        emit Revealed(gid, g.depth, g.index, kids);
    }

    /// @notice Challenger: node `j` of the sixteen is wrong. Not at the last level; resolve there.
    function choose(uint256 gid, Physics.Node[16] calldata kids, uint256 j) external {
        Game storage g = games[gid];
        _turn(g, DESC_CH);
        if (g.depth >= 8) revert NotYourMove();
        if (keccak256(abi.encode(kids)) != g.list) revert WrongList();
        if (j >= 16) revert BadIndex();
        g.nodeHash = kids[j].hash;
        g.nodeCount = kids[j].count;
        g.index = uint16(uint256(g.index) * 16 + j);
        g.depth += 4;
        g.phase = DESC_DEF;
        g.deadline = uint64(block.timestamp + MOVE);
        emit Chosen(gid, g.depth, g.index);
    }

    // ── resolution: one tile ─────────────────────────────────────────────────────────────

    /// @notice Challenger: leaf `j` of the last sixteen is wrong. Prove the nine tiles around it
    ///         in the agreed world; the chain computes the truth and compares.
    function resolveGeneration(
        uint256 gid,
        Physics.Node[16] calldata kids,
        uint256 j,
        bytes32 preRoot,
        uint32 preCount,
        uint256[4][9] calldata tiles,
        Physics.Node[12][9] calldata proofs
    ) external {
        Game storage g = games[gid];
        _turn(g, DESC_CH);
        if (g.depth != 8) revert NotYourMove();
        if (keccak256(abi.encode(kids)) != g.list) revert WrongList();
        if (j >= 16) revert BadIndex();
        if (Physics.commit(preRoot, preCount) != g.cLo) revert BadOpening();
        uint256[9] memory ids = Physics.nine(uint256(g.index) * 16 + j);
        uint256[4][9] memory tm = tiles;
        for (uint256 q = 0; q < 9; q++) {
            (bytes32 lh, uint32 lc) = Physics.leaf(tm[q]);
            (bytes32 rh, uint32 rc) = Physics.fold(ids[q], lh, lc, proofs[q]);
            if (rh != preRoot || rc != preCount) revert BadProof();
        }
        (bytes32 nh, uint32 nc) = Physics.leaf(Physics.stepTile(tm));
        bool defenderRight = nh == kids[j].hash && nc == kids[j].count;
        emit Resolved(gid, defenderRight, nh);
        if (defenderRight) _challengerLoses(gid, g);
        else _defenderLoses(gid, g);
    }

    /// @notice Challenger: the disputed step is a write. Prove the tile it touched in the agreed
    ///         world; the chain applies the write and compares the world that results.
    function resolveWrite(
        uint256 gid,
        bytes32 preRoot,
        uint32 preCount,
        uint256[4] calldata tile,
        Physics.Node[12] calldata proof
    ) external {
        Game storage g = games[gid];
        _turn(g, WRITE_CH);
        (uint256 epoch,,,,,,,) = IWorldCourt(WORLD).claimFor(g.claim);
        (uint16 t, uint64 mask, uint16 owner) = IWorldCourt(WORLD).writeAt(epoch, g.lo);
        if (Physics.commit(preRoot, preCount) != g.cLo) revert BadOpening();
        uint256[4] memory w = tile;
        (bytes32 lh, uint32 lc) = Physics.leaf(w);
        (bytes32 rh, uint32 rc) = Physics.fold(t, lh, lc, proof);
        if (rh != preRoot || rc != preCount) revert BadProof();
        (bytes32 nh, uint32 nc) = Physics.leaf(Physics.applyWrite(w, mask, owner));
        (bytes32 th, uint32 tc) = Physics.fold(t, nh, nc, proof);
        bytes32 truth = Physics.commit(th, tc);
        bool defenderRight = truth == g.cHi;
        emit Resolved(gid, defenderRight, truth);
        if (defenderRight) _challengerLoses(gid, g);
        else _defenderLoses(gid, g);
    }

    // ── clocks and endings ───────────────────────────────────────────────────────────────

    /// @notice Anyone: the side to move let its hour run out, and loses.
    function timeout(uint256 gid) external {
        Game storage g = games[gid];
        uint8 p = g.phase;
        if (p == 0 || p == DONE) revert Finished();
        if (block.timestamp <= g.deadline) revert NotYet();
        (,,,,, uint8 status,,) = IWorldCourt(WORLD).claimFor(g.claim);
        if (status != LIVE) revert Gone();
        bool defenderToMove = p == BISECT_DEF || p == DESC_DEF;
        emit TimedOut(gid, !defenderToMove);
        if (defenderToMove) _defenderLoses(gid, g);
        else _challengerLoses(gid, g);
    }

    /// @notice Anyone: another game killed this claim, so refund this challenger.
    function void(uint256 gid) external {
        Game storage g = games[gid];
        uint8 p = g.phase;
        if (p == 0 || p == DONE) revert Finished();
        (,,,,, uint8 status,,) = IWorldCourt(WORLD).claimFor(g.claim);
        if (status == LIVE) revert StillLive();
        g.phase = DONE;
        IWorldCourt(WORLD).credit{value: BOND}(g.challenger);
        emit Voided(gid);
    }

    function _turn(Game storage g, uint8 phase) private view returns (uint256 writes, address proposer) {
        if (g.phase != phase) revert NotYourMove();
        if (block.timestamp > g.deadline) revert TooLate();
        uint8 status;
        (,,,, writes, status,, proposer) = IWorldCourt(WORLD).claimFor(g.claim);
        if (status != LIVE) revert Gone();
        bool defenderMove = phase == BISECT_DEF || phase == DESC_DEF;
        if (msg.sender != (defenderMove ? proposer : g.challenger)) revert NotYourMove();
    }

    function _defenderLoses(uint256, Game storage g) private {
        g.phase = DONE;
        IWorldCourt(WORLD).kill(g.claim, g.challenger);
        IWorldCourt(WORLD).credit{value: BOND}(g.challenger);
    }

    function _challengerLoses(uint256, Game storage g) private {
        g.phase = DONE;
        (,,,,,,, address proposer) = IWorldCourt(WORLD).claimFor(g.claim);
        IWorldCourt(WORLD).closed(g.claim);
        IWorldCourt(WORLD).credit{value: BOND}(proposer);
    }
}
