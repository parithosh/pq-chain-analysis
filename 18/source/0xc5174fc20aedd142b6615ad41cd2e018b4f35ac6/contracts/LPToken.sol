// SPDX-License-Identifier: BUSL-1.1

pragma solidity ^0.8.0;

// libraries
import '@openzeppelin/contracts/utils/math/Math.sol';

contract LPToken {
  using Math for uint256;

  //---------------------------------------------------------------------------
  // CONSTANTS
  string public name;
  string public symbol;

  //---------------------------------------------------------------------------
  // VARIABLES
  uint256 public decimals;
  uint256 public totalSupply;
  mapping(address => uint256) public balanceOf;
  mapping(address => mapping(address => uint256)) public allowance;
  mapping(address => uint256) public nonces;

  //---------------------------------------------------------------------------
  // EVENTS
  event Approval(address indexed owner, address indexed spender, uint256 value);
  event Transfer(address indexed from, address indexed to, uint256 value);

  function _mint(address to, uint256 value) internal {
    totalSupply = totalSupply + value;
    balanceOf[to] = balanceOf[to] + value;
    emit Transfer(address(0), to, value);
  }

  function _burn(address from, uint256 value) internal {
    balanceOf[from] = balanceOf[from] - (value);
    totalSupply = totalSupply - (value);
    emit Transfer(from, address(0), value);
  }

  function _approve(address owner, address spender, uint256 value) private {
    allowance[owner][spender] = value;
    emit Approval(owner, spender, value);
  }

  function _transfer(address from, address to, uint256 value) private {
    balanceOf[from] = balanceOf[from] - (value);
    balanceOf[to] = balanceOf[to] + (value);
    emit Transfer(from, to, value);
  }

  function approve(address spender, uint256 value) external returns (bool) {
    _approve(msg.sender, spender, value);
    return true;
  }

  function transfer(address to, uint256 value) external returns (bool) {
    _transfer(msg.sender, to, value);
    return true;
  }

  function transferFrom(address from, address to, uint256 value) external returns (bool) {
    if (allowance[from][msg.sender] != uint256(int256(-1))) {
      allowance[from][msg.sender] = allowance[from][msg.sender] - (value);
    }
    _transfer(from, to, value);
    return true;
  }

  function increaseAllowance(address spender, uint256 addedValue) public virtual returns (bool) {
    _approve(msg.sender, spender, allowance[msg.sender][spender] + (addedValue));
    return true;
  }

  function decreaseAllowance(address spender, uint256 subtractedValue) public virtual returns (bool) {
    _approve(msg.sender, spender, allowance[msg.sender][spender] - (subtractedValue));
    return true;
  }
}
