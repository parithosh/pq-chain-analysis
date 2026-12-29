// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

error NotRoster();

error Locked(uint64 until);

library Roster {
    function root(address[] memory members) internal pure returns (bytes32) {
        if (members.length == 0 || members[0] == address(0)) revert NotRoster();
        for (uint256 i = 1; i < members.length; i++) {
            if (members[i - 1] >= members[i]) revert NotRoster();
        }
        return keccak256(abi.encode(members));
    }

    function faults(uint256 n) internal pure returns (uint256) {
        return n == 0 ? 0 : (n - 1) / 3;
    }

    function quorum(uint256 n) internal pure returns (uint256) {
        return n == 0 ? 0 : 2 * faults(n) + 1;
    }

    function witnesses(uint256 n) internal pure returns (uint256) {
        return faults(n) + 1;
    }

    function heldQuorum(uint256 n, uint256 held) internal pure returns (uint256) {
        uint256 q = quorum(held);
        uint256 w = witnesses(n);
        return q > w ? q : w;
    }
}
