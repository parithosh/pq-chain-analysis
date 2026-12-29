//   I S O B A R
//   ==========================================================================
//   web      https://isobarv4.xyz
//   x        https://x.com/isobarEVM
//   drand    https://api.drand.sh/v2/beacons/quicknet/info
//   RFC 9380 https://www.rfc-editor.org/rfc/rfc9380.html
//   EIP-2537 https://eips.ethereum.org/EIPS/eip-2537
//   --------------------------------------------------------------------------
//   Beacon.sol · THE TIME SIGNAL
//   4 of 8 · proves a drand quicknet round on chain, and does nothing else
//   ==========================================================================
//
//   GENERAL SYNOPSIS
//
//       Every three seconds the drand League of Entropy publishes a BLS
//       signature over the round number. Nobody can know it before it is
//       published, and nobody can choose it: a BLS signature is unique, so
//       there is exactly one valid value per round and no second one to shop
//       for. Its SHA-256 is the round's randomness.
//
//       This contract checks such a signature against the League's public key
//       using the BLS12-381 precompiles that Ethereum gained in the Pectra
//       upgrade (EIP-2537): hash the round to G1 (RFC 9380, SSWU, via
//       MAP_FP_TO_G1 and G1ADD), decompress the signature, and ask the PAIRING
//       precompile one question.
//
//       ISOBAR uses it for one thing: to choose, after an epoch has closed,
//       which of its seven cutoff hours the Forecast settles on. See
//       Forecast.sol, SEA AREA 3.
//
//   WHAT IT TRUSTS
//
//       The public key, which is set once in the constructor and is an
//       immutable. On mainnet it MUST be drand quicknet's, which is
//
//           83cf0f28 96adee7e ... (G2, compressed)
//
//       check_isobar_deploy.js reads the eight words back off chain and refuses
//       the deployment if they are anything else. The key is a parameter only
//       so that the fork simulation can sign rounds for times drand has not
//       reached yet; the simulation separately proves real quicknet rounds
//       against a deployment carrying the real key.
//
//   WHAT IT NEEDS FROM THE CHAIN
//
//       The seven EIP-2537 precompiles at 0x0b to 0x11. Before Pectra those
//       addresses are empty accounts, a call to which SUCCEEDS and returns
//       nothing, so every return SIZE is checked and a missing precompile
//       reverts PrecompileFailed instead of silently rejecting every round.
//
//       The verification core is carried over unchanged from the TICKERWARS
//       beacon, where it was proven against real quicknet rounds on a Prague
//       fork. The only edit is that the key comes from immutables.
//
// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

contract Beacon {
    uint256 public constant DRAND_GENESIS = 1692803367;
    uint256 public constant DRAND_PERIOD = 3;
    bytes public constant DST = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_";

    uint256 internal constant P_HI = 0x1a0111ea397fe69a4b1ba7b6434bacd7;
    uint256 internal constant P_LO = 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;
    uint256 internal constant HALF_HI = 0x0d0088f51cbff34d258dd3db21a5d66b;
    uint256 internal constant HALF_LO = 0xb23ba5c279c2895fb39869507b587b120f55ffff58a9ffffdcff7fffffffd555;
    uint256 internal constant SQRT_HI = 0x0680447a8e5ff9a692c6e9ed90d2eb35;
    uint256 internal constant SQRT_LO = 0xd91dd2e13ce144afd9cc34a83dac3d8907aaffffac54ffffee7fbfffffffeaab;
    uint256 internal constant X_MASK = 0x1fffffffffffffffffffffffffffffff;

    // -G2 generator, EIP-2537 layout: x.c0, x.c1, y.c0, y.c1, each as (top 16 bytes, low 32)
    uint256 internal constant NG_0 = 0x024aa2b2f08f0a91260805272dc51051;
    uint256 internal constant NG_1 = 0xc6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8;
    uint256 internal constant NG_2 = 0x13e02b6052719f607dacd3a088274f65;
    uint256 internal constant NG_3 = 0x596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e;
    uint256 internal constant NG_4 = 0x0d1b3cc2c7027888be51d9ef691d77bc;
    uint256 internal constant NG_5 = 0xb679afda66c73f17f9ee3837a55024f78c71363275a75d75d86bab79f74782aa;
    uint256 internal constant NG_6 = 0x13fa4d4a0ad8b1ce186ed5061789213d;
    uint256 internal constant NG_7 = 0x993923066dddaf1040bc3ff59f825c78df74f2d75467e25e0f55f8a00fa030ed;

    uint256 internal constant MODEXP = 0x05;
    uint256 internal constant G1ADD = 0x0b;
    uint256 internal constant PAIRING = 0x0f;
    uint256 internal constant MAP_FP_TO_G1 = 0x10;
    uint256 public constant PAIRING_GAS = 150000;

    // the League's public key, same layout as NG_*
    uint256 public immutable PK_0;
    uint256 public immutable PK_1;
    uint256 public immutable PK_2;
    uint256 public immutable PK_3;
    uint256 public immutable PK_4;
    uint256 public immutable PK_5;
    uint256 public immutable PK_6;
    uint256 public immutable PK_7;

    error Rejected(uint64 round, uint8 code);
    error PrecompileFailed();

    constructor(uint256[8] memory pk) {
        (PK_0, PK_1, PK_2, PK_3) = (pk[0], pk[1], pk[2], pk[3]);
        (PK_4, PK_5, PK_6, PK_7) = (pk[4], pk[5], pk[6], pk[7]);
    }

    /// @notice The first round emitted at or after time `t`.
    function roundAt(uint256 t) public pure returns (uint64) {
        if (t <= DRAND_GENESIS) return 1;
        return uint64((t - DRAND_GENESIS + DRAND_PERIOD - 1) / DRAND_PERIOD + 1);
    }

    /// @notice When round `r` is emitted.
    function roundTime(uint64 r) public pure returns (uint256) {
        return DRAND_GENESIS + (uint256(r) - 1) * DRAND_PERIOD;
    }

    function verify(uint64 round, bytes calldata signature) external view returns (bool) {
        return _check(round, signature) == 0;
    }

    /// @notice 0 if valid, otherwise why not: 1 length, 2 not compressed, 3 infinity,
    ///         4 x out of range, 5 not on curve, 6 pairing says no, 7 pairing rejected input.
    function checkCode(uint64 round, bytes calldata signature) external view returns (uint8) {
        return _check(round, signature);
    }

    /// @notice The round's randomness, sha256(signature), or a revert if the signature is not
    ///         the League's for that round.
    function randomness(uint64 round, bytes calldata signature) external view returns (bytes32) {
        uint8 code = _check(round, signature);
        if (code != 0) revert Rejected(round, code);
        return sha256(signature);
    }

    function _check(uint64 round, bytes calldata sig) private view returns (uint8) {
        if (sig.length != 48) return 1;

        // 4.1, decompress. Read the 48 bytes as (top 16, low 32); the two reads
        // overlap by design so no shifting of the low half is needed.
        uint256 w0;
        uint256 xLo;
        assembly {
            w0 := calldataload(sig.offset)
            xLo := calldataload(add(sig.offset, 0x10))
        }
        uint256 flags = w0 >> 248;
        if (flags & 0x80 == 0) return 2;
        if (flags & 0x40 != 0) return 3;
        bool signBit = (flags & 0x20) != 0;

        uint256 xHi = (w0 >> 128) & X_MASK;
        if (xHi > P_HI || (xHi == P_HI && xLo >= P_LO)) return 4;

        uint256 yHi;
        uint256 yLo;
        {
            // rhs = x^3 + 4 mod p. b = 4 for BLS12-381 G1.
            (uint256 rHi, uint256 rLo) = _powSmall(xHi, xLo, 3);
            (rHi, rLo) = _addFour(rHi, rLo);
            (yHi, yLo) = _sqrt(rHi, rLo);
            (uint256 cHi, uint256 cLo) = _powSmall(yHi, yLo, 2);
            if (cHi != rHi || cLo != rLo) return 5;
        }
        // The sign flag names which of the two roots was serialised.
        bool larger = yHi > HALF_HI || (yHi == HALF_HI && yLo > HALF_LO);
        if (larger != signBit) (yHi, yLo) = _negate(yHi, yLo);

        // 4.2 / 4.3, build the 768-byte pairing input and ask once.
        //      0x000  H(round)          G1, 128 bytes
        //      0x080  public key        G2, 256 bytes
        //      0x180  signature         G1, 128 bytes
        //      0x200  -G2 generator     G2, 256 bytes
        uint256 pin;
        assembly {
            pin := mload(0x40)
            mstore(0x40, add(pin, 0x300))
        }
        _hashToG1(sha256(abi.encodePacked(round)), pin);

        uint256[8] memory pk = [PK_0, PK_1, PK_2, PK_3, PK_4, PK_5, PK_6, PK_7];
        uint256 out;
        uint256 called;
        uint256 size;
        assembly {
            mcopy(add(pin, 0x080), pk, 0x100)

            mstore(add(pin, 0x180), xHi)
            mstore(add(pin, 0x1a0), xLo)
            mstore(add(pin, 0x1c0), yHi)
            mstore(add(pin, 0x1e0), yLo)

            mstore(add(pin, 0x200), NG_0)
            mstore(add(pin, 0x220), NG_1)
            mstore(add(pin, 0x240), NG_2)
            mstore(add(pin, 0x260), NG_3)
            mstore(add(pin, 0x280), NG_4)
            mstore(add(pin, 0x2a0), NG_5)
            mstore(add(pin, 0x2c0), NG_6)
            mstore(add(pin, 0x2e0), NG_7)

            let scratch := mload(0x40)
            // bounded, not gas(). A rejecting precompile keeps
            // everything it is given.
            called := staticcall(PAIRING_GAS, PAIRING, pin, 0x300, scratch, 0x20)
            size := returndatasize()
            out := mload(scratch)
        }
        // 4.4, the precompile validates the subgroup, and it says so by REVERTING.
        // A point on the curve but outside the prime-order subgroup arrives here and
        // must be reported as a bad signature, which it is, not as a broken chain.
        if (called == 0) return 7;
        // 4.6, a call that succeeded but returned the wrong size is the empty
        // account of a chain without EIP-2537. Say so rather than silently rejecting
        // every honest beacon for the life of the contract.
        if (size != 0x20) revert PrecompileFailed();
        return out == 1 ? 0 : 6;
    }

    /// @dev RFC 9380 hash_to_curve for BLS12381G1_XMD:SHA-256_SSWU_RO_. Writes the
    ///      128-byte result at `out`, and uses `out + 0x80 .. out + 0x100` as scratch
    ///      for the second field point before G1ADD collapses the pair.
    function _hashToG1(bytes32 m, uint256 out) private view {
        bytes memory dstPrime = abi.encodePacked(DST, uint8(43));
        // expand_message_xmd, SHA-256, 128 bytes out, r_in_bytes 64.
        bytes32 b0 = sha256(abi.encodePacked(uint256(0), uint256(0), m, uint16(128), uint8(0), dstPrime));
        bytes32 b1 = sha256(abi.encodePacked(b0, uint8(1), dstPrime));
        bytes32 b2 = sha256(abi.encodePacked(b0 ^ b1, uint8(2), dstPrime));
        bytes32 b3 = sha256(abi.encodePacked(b0 ^ b2, uint8(3), dstPrime));
        bytes32 b4 = sha256(abi.encodePacked(b0 ^ b3, uint8(4), dstPrime));

        // u0 = b1 || b2 mod p, u1 = b3 || b4 mod p, then map and add.
        _mapTo(b1, b2, out);
        _mapTo(b3, b4, out + 0x80);
        bool ok;
        assembly {
            ok := staticcall(gas(), G1ADD, out, 0x100, out, 0x80)
            ok := and(ok, eq(returndatasize(), 0x80))
        }
        if (!ok) revert PrecompileFailed();
    }

    /// @dev Reduce the 64-byte value `hi || lo` modulo p and map it into G1. The
    ///      reduction is modexp with exponent 1, which EIP-2565 prices at its 200-gas
    ///      floor, cheaper, and far shorter, than 512-bit division in Solidity.
    function _mapTo(bytes32 hi, bytes32 lo, uint256 out) private view {
        bool ok;
        assembly {
            let m := mload(0x40)
            // modulus first: its leading write reaches back over the base and the
            // exponent byte, both of which are written after it.
            mstore(add(m, 0xb1), P_LO)
            mstore(add(m, 0x91), P_HI)
            mstore(add(m, 0x60), hi)
            mstore(add(m, 0x80), lo)
            mstore8(add(m, 0xa0), 1)
            mstore(m, 0x40)
            mstore(add(m, 0x20), 1)
            mstore(add(m, 0x40), 0x30)
            // 48-byte result lands in the low 48 of a zeroed 64-byte field slot,
            // which is exactly MAP_FP_TO_G1's input encoding.
            let fp := add(m, 0x100)
            mstore(fp, 0)
            ok := staticcall(gas(), MODEXP, m, 0xd1, add(fp, 0x10), 0x30)
            ok := and(ok, eq(returndatasize(), 0x30))
            ok := and(ok, staticcall(gas(), MAP_FP_TO_G1, fp, 0x40, out, 0x80))
            ok := and(ok, eq(returndatasize(), 0x80))
        }
        if (!ok) revert PrecompileFailed();
    }

    /// @dev (hi || lo)^e mod p for a one-byte exponent. 200 gas.
    function _powSmall(uint256 hi, uint256 lo, uint256 e) private view returns (uint256, uint256) {
        uint256 rHi;
        uint256 rLo;
        bool ok;
        assembly {
            let m := mload(0x40)
            mstore(add(m, 0xa1), P_LO)
            mstore(add(m, 0x81), P_HI)
            mstore(add(m, 0x50), hi)
            mstore(add(m, 0x70), lo)
            mstore8(add(m, 0x90), e)
            mstore(m, 0x30)
            mstore(add(m, 0x20), 1)
            mstore(add(m, 0x40), 0x30)
            let o := add(m, 0x100)
            mstore(o, 0)
            ok := staticcall(gas(), MODEXP, m, 0xc1, add(o, 0x10), 0x30)
            ok := and(ok, eq(returndatasize(), 0x30))
            rHi := mload(o)
            rLo := mload(add(o, 0x20))
        }
        if (!ok) revert PrecompileFailed();
        return (rHi, rLo);
    }

    /// @dev (hi || lo)^((p+1)/4) mod p, the Fp square root. ~4,600 gas, the second
    ///      most expensive step after the pairing.
    function _sqrt(uint256 hi, uint256 lo) private view returns (uint256, uint256) {
        uint256 rHi;
        uint256 rLo;
        bool ok;
        assembly {
            let m := mload(0x40)
            mstore(add(m, 0xd0), P_LO)
            mstore(add(m, 0xb0), P_HI)
            mstore(add(m, 0xa0), SQRT_LO)
            mstore(add(m, 0x80), SQRT_HI)
            mstore(add(m, 0x50), hi)
            mstore(add(m, 0x70), lo)
            mstore(m, 0x30)
            mstore(add(m, 0x20), 0x30)
            mstore(add(m, 0x40), 0x30)
            let o := add(m, 0x100)
            mstore(o, 0)
            ok := staticcall(gas(), MODEXP, m, 0xf0, add(o, 0x10), 0x30)
            ok := and(ok, eq(returndatasize(), 0x30))
            rHi := mload(o)
            rLo := mload(add(o, 0x20))
        }
        if (!ok) revert PrecompileFailed();
        return (rHi, rLo);
    }

    /// @dev (hi || lo) + 4 mod p. The conditional subtraction fires only for the
    ///      four residues p-4 .. p-1 and is here for those four.
    function _addFour(uint256 hi, uint256 lo) private pure returns (uint256, uint256) {
        unchecked {
            uint256 nLo = lo + 4;
            if (nLo < 4) hi += 1;
            if (hi > P_HI || (hi == P_HI && nLo >= P_LO)) {
                uint256 borrow = nLo < P_LO ? 1 : 0;
                nLo -= P_LO;
                hi = hi - P_HI - borrow;
            }
            return (hi, nLo);
        }
    }

    /// @dev p - (hi || lo), for a value already reduced and non-zero.
    function _negate(uint256 hi, uint256 lo) private pure returns (uint256, uint256) {
        unchecked {
            uint256 borrow = P_LO < lo ? 1 : 0;
            return (P_HI - hi - borrow, P_LO - lo);
        }
    }
}
