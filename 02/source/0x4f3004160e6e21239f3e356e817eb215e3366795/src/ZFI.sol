// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

import {ERC20} from "./ERC20.sol";

contract ZFI is ERC20 {
    string public constant name = "ZeroFi";
    string public constant symbol = "ZFI";
    uint8 public constant decimals = 18;

    constructor() {
        _mint(msg.sender, 1e9 ether);
    }

    function burn(uint256 value) external {
        _burn(msg.sender, value);
    }
}
