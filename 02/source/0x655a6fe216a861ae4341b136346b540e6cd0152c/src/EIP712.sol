// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

library EIP712 {
    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    function separator() internal view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("ZNode"), keccak256("1"), block.chainid, address(this)));
    }

    function digest(bytes32 structHash) internal view returns (bytes32) {
        return digest(separator(), structHash);
    }

    function digest(bytes32 domainSeparator, bytes32 structHash) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", domainSeparator, structHash));
    }
}
