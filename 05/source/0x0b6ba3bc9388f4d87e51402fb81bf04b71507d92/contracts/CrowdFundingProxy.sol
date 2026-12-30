// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.9;

import "@thirdweb-dev/contracts/extension/ProxyForUpgradeable.sol";

contract CrowdFundingProxy is ProxyForUpgradeable {
  constructor(address _implementation, bytes memory _data) payable ProxyForUpgradeable(_implementation, _data) {}
}