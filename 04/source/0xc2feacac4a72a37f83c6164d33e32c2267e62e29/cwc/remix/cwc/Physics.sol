// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

//   C W C - 1   C R Y P T O G R A P H I C   W O R L D   C O M P U T E R
//   web  https://cryptographicworldcomputer.xyz      x  https://x.com/CWC_eth
//   post https://vitalik.eth.limo/general/2026/09/27/the_cryptographic_world_computer.html
//   ========================================================================================
//   DATASHEET  ·  SECTION 4  ·  PHYSICS
//   The laws. The only arithmetic in CWC that decides who is right.
//   ========================================================================================
//
//   4.1  FUNCTION
//
//        Ethereum never runs the world. It runs Physics exactly once per dispute, on one
//        8 x 8 tile, and that single evaluation settles who told the truth about all
//        16,777,216 cell updates of an epoch. Everything here is pure: no storage, no
//        calls, no clock.
//
//   4.2  DATA FORMATS
//
//        Cell      uint16 owner id. 0 is dead.
//        Tile      64 cells, row-major, big-endian: four uint256 words. Cell i lives in
//                  word i / 16, bits (15 - i % 16) * 16 up. Hashed as its 128 bytes.
//        Leaf      (keccak256(tile), live cells in it)
//        Node      (keccak256(L.hash ++ uint32 L.count ++ R.hash ++ uint32 R.count),
//                   L.count + R.count). Binary Merkle-sum tree, 4,096 leaves, depth 12.
//        World     keccak256(root.hash ++ uint32 root.count). One word for 262,144 cells.
//
//   4.3  ONE GENERATION (B3/S23 WITH OWNERS)
//
//        A live cell with 2 or 3 live neighbours survives and keeps its owner. A dead
//        cell with exactly 3 is born to (b == c) ? b : a, where a, b, c are those three
//        owners in the order NW N NE W E SW S SE. Majority rule, ties to the first.
//        The world is a torus: tile 63 borders tile 0 on both axes.
//
//   4.4  ONE WRITE
//
//        Every masked cell that is dead becomes the writer's. A live cell is never
//        overwritten by a write; the only way to take ground is through the physics.
//
//   4.5  CONFORMANCE
//
//        cwc/js/world.js is the reference. stepTile agrees with its global step on
//        1,800 random tiles, torus edges included, and sim_cwc.js replays the engine
//        against this library on a fork. MEASURED: see Section 7 in DEPLOY.md.
//
// ────────────────────────────────────────────────────────────────────────────────────────

library Physics {
    uint256 internal constant DEPTH = 12;

    struct Node {
        bytes32 hash;
        uint32 count;
    }

    error BadTile();

    // ── 4.2 hashing ──────────────────────────────────────────────────────────────────────

    function node(bytes32 lh, uint32 lc, bytes32 rh, uint32 rc) internal pure returns (bytes32 h) {
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, lh)
            mstore(add(p, 0x20), shl(224, lc))
            mstore(add(p, 0x24), rh)
            mstore(add(p, 0x44), shl(224, rc))
            h := keccak256(p, 72)
        }
    }

    function commit(bytes32 rootHash, uint32 rootCount) internal pure returns (bytes32 c) {
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, rootHash)
            mstore(add(p, 0x20), shl(224, rootCount))
            c := keccak256(p, 36)
        }
    }

    /// @dev Live cells among the 64 lanes of a tile.
    function census(uint256[4] memory w) internal pure returns (uint32 n) {
        unchecked {
            for (uint256 k = 0; k < 4; k++) {
                uint256 v = w[k];
                for (uint256 j = 0; j < 16; j++) {
                    if ((v >> (j * 16)) & 0xffff != 0) n++;
                }
            }
        }
    }

    function leaf(uint256[4] memory w) internal pure returns (bytes32 h, uint32 n) {
        assembly ("memory-safe") {
            h := keccak256(w, 128)
        }
        n = census(w);
    }

    /// @dev Fold a leaf up its twelve siblings to (root hash, root count).
    function fold(uint256 t, bytes32 h, uint32 c, Node[12] calldata sibs) internal pure returns (bytes32, uint32) {
        for (uint256 d = 0; d < DEPTH; d++) {
            bytes32 sh = sibs[d].hash;
            uint32 sc = sibs[d].count;
            if ((t >> d) & 1 == 1) h = node(sh, sc, h, c);
            else h = node(h, c, sh, sc);
            c += sc;
        }
        return (h, c);
    }

    /// @dev As fold, and also the number of live cells in every leaf before this one.
    function foldWithOffset(uint256 t, bytes32 h, uint32 c, Node[12] calldata sibs)
        internal pure returns (bytes32, uint32, uint256 before)
    {
        for (uint256 d = 0; d < DEPTH; d++) {
            bytes32 sh = sibs[d].hash;
            uint32 sc = sibs[d].count;
            if ((t >> d) & 1 == 1) {
                h = node(sh, sc, h, c);
                before += sc;
            } else {
                h = node(h, c, sh, sc);
            }
            c += sc;
        }
        return (h, c, before);
    }

    /// @dev Rebuild the node four levels above sixteen descendants.
    function fold16(Node[16] calldata kids) internal pure returns (bytes32, uint32) {
        bytes32[16] memory h;
        uint32[16] memory c;
        for (uint256 i = 0; i < 16; i++) {
            h[i] = kids[i].hash;
            c[i] = kids[i].count;
        }
        for (uint256 n = 8; n >= 1; n >>= 1) {
            for (uint256 i = 0; i < n; i++) {
                h[i] = node(h[2 * i], c[2 * i], h[2 * i + 1], c[2 * i + 1]);
                c[i] = c[2 * i] + c[2 * i + 1];
            }
        }
        return (h[0], c[0]);
    }

    // ── 4.3 one generation, on one tile ──────────────────────────────────────────────────

    /// @dev The tile ids around t, in the order stepTile reads them: NW N NE / W C E / SW S SE.
    function nine(uint256 t) internal pure returns (uint256[9] memory out) {
        uint256 row = t >> 6;
        uint256 col = t & 63;
        uint256 k;
        for (uint256 dy = 0; dy < 3; dy++) {
            for (uint256 dx = 0; dx < 3; dx++) {
                out[k++] = (((row + dy + 63) & 63) << 6) | ((col + dx + 63) & 63);
            }
        }
    }

    function _lane(uint256[4] memory w, uint256 i) private pure returns (uint256) {
        return (w[i >> 4] >> ((15 - (i & 15)) * 16)) & 0xffff;
    }

    /// @dev The successor of the centre tile of a 3 x 3 block.
    function stepTile(uint256[4][9] memory tiles) internal pure returns (uint256[4] memory out) {
        // The 10 x 10 window: the tile and a one-cell ring from its eight neighbours.
        uint256[100] memory win;
        unchecked {
            for (uint256 wy = 0; wy < 10; wy++) {
                uint256 ry = wy == 0 ? 0 : wy == 9 ? 2 : 1;
                uint256 cy = wy == 0 ? 7 : wy == 9 ? 0 : wy - 1;
                for (uint256 wx = 0; wx < 10; wx++) {
                    uint256 rx = wx == 0 ? 0 : wx == 9 ? 2 : 1;
                    uint256 cx = wx == 0 ? 7 : wx == 9 ? 0 : wx - 1;
                    win[wy * 10 + wx] = _lane(tiles[ry * 3 + rx], cy * 8 + cx);
                }
            }
            uint256[8] memory v;
            for (uint256 r = 0; r < 8; r++) {
                for (uint256 c = 0; c < 8; c++) {
                    uint256 top = r * 10 + c;        // window index of the NW neighbour
                    v[0] = win[top];
                    v[1] = win[top + 1];
                    v[2] = win[top + 2];
                    v[3] = win[top + 10];
                    v[4] = win[top + 12];
                    v[5] = win[top + 20];
                    v[6] = win[top + 21];
                    v[7] = win[top + 22];
                    uint256 n;
                    uint256 a;
                    uint256 b;
                    uint256 cc;
                    for (uint256 q = 0; q < 8; q++) {
                        uint256 x = v[q];
                        if (x == 0) continue;
                        if (n == 0) a = x;
                        else if (n == 1) b = x;
                        else if (n == 2) cc = x;
                        n++;
                    }
                    uint256 me = win[top + 11];
                    uint256 o;
                    if (me != 0) o = (n == 2 || n == 3) ? me : 0;
                    else if (n == 3) o = b == cc ? b : a;
                    if (o != 0) {
                        uint256 i = r * 8 + c;
                        out[i >> 4] |= o << ((15 - (i & 15)) * 16);
                    }
                }
            }
        }
    }

    // ── 4.4 one write ────────────────────────────────────────────────────────────────────

    function applyWrite(uint256[4] memory w, uint64 mask, uint16 owner) internal pure returns (uint256[4] memory out) {
        out = w;
        unchecked {
            for (uint256 i = 0; i < 64; i++) {
                if ((mask >> i) & 1 == 0) continue;
                uint256 shift = (15 - (i & 15)) * 16;
                if ((out[i >> 4] >> shift) & 0xffff == 0) out[i >> 4] |= uint256(owner) << shift;
            }
        }
    }

    /// @dev The owner of the r-th live cell of a tile, in cell order.
    function nthOwner(uint256[4] memory w, uint256 r) internal pure returns (uint16) {
        unchecked {
            for (uint256 i = 0; i < 64; i++) {
                uint256 o = _lane(w, i);
                if (o == 0) continue;
                if (r == 0) return uint16(o);
                r--;
            }
        }
        revert BadTile();
    }

    /// @dev The world with nothing in it: every leaf the hash of 128 zero bytes, every count 0.
    function emptyWorld() internal pure returns (bytes32) {
        uint256[4] memory z;
        (bytes32 h,) = leaf(z);
        for (uint256 d = 0; d < DEPTH; d++) h = node(h, 0, h, 0);
        return commit(h, 0);
    }
}
