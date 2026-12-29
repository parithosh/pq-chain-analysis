// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

library SchnorrLib {
    uint256 internal constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    function challenge(bytes32 px, bytes32 messageHash, address r) internal pure returns (uint256) {
        return uint256(keccak256(abi.encodePacked(r, px, messageHash))) % N;
    }

    function verify(bytes32 px, bytes32 messageHash, address r, bytes32 s) internal pure returns (bool) {
        uint256 x = uint256(px);
        if (x == 0 || x >= N || uint256(s) == 0 || uint256(s) >= N || r == address(0)) return false;
        uint256 e = challenge(px, messageHash, r);
        if (e == 0) return false;
        return ecrecover(bytes32(N - mulmod(uint256(s), x, N)), 27, px, bytes32(N - mulmod(e, x, N))) == r;
    }
}
