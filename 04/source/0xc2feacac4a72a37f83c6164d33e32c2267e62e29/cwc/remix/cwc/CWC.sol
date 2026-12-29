// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

//   C W C - 1   C R Y P T O G R A P H I C   W O R L D   C O M P U T E R
//   web  https://cryptographicworldcomputer.xyz      x  https://x.com/CWC_eth
//   post https://vitalik.eth.limo/general/2026/09/27/the_cryptographic_world_computer.html
//   ========================================================================================
//   DATASHEET  ·  SECTION 1  ·  CWC
//   The gas token of the world computer.
//   ========================================================================================
//
//   1.1  FUNCTION
//
//        1,000,000,000 CWC, minted once, at construction, to one address. No owner, no
//        mint, no pause, no fee, no blacklist. ERC-20 with EIP-2612 permit.
//
//   1.2  WHERE IT GOES
//
//        Burned when you write to the world (World.write, Section 2.3), and burned when a
//        swap pays its 1% toll in CWC (Sequencer, Section 3). Both leave the supply for good.
//
// ────────────────────────────────────────────────────────────────────────────────────────

contract CWC {
    string public constant name = "Cryptographic World Computer";
    string public constant symbol = "CWC";
    uint8 public constant decimals = 18;
    uint256 public constant SUPPLY = 1_000_000_000 ether;

    string public constant THESIS =
        "A world that Ethereum orders and verifies but never executes. CWC is the gas it burns.";

    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => uint256) public nonces;

    bytes32 private constant PERMIT_TYPEHASH =
        keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)");
    uint256 private immutable CHAIN_ID;
    bytes32 private immutable DOMAIN;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    error InsufficientBalance();
    error InsufficientAllowance();
    error PermitExpired();
    error BadSignature();

    constructor(address to) {
        CHAIN_ID = block.chainid;
        DOMAIN = _domain();
        totalSupply = SUPPLY;
        balanceOf[to] = SUPPLY;
        emit Transfer(address(0), to, SUPPLY);
    }

    function transfer(address to, uint256 value) external returns (bool) {
        _move(msg.sender, to, value);
        return true;
    }

    function transferFrom(address from, address to, uint256 value) external returns (bool) {
        _spend(from, value);
        _move(from, to, value);
        return true;
    }

    function approve(address spender, uint256 value) external returns (bool) {
        allowance[msg.sender][spender] = value;
        emit Approval(msg.sender, spender, value);
        return true;
    }

    /// @notice Burn your own CWC. The Sequencer calls this from squeeze() on the toll it has
    ///         collected in CWC; World.write burns through burnFrom.
    function burn(uint256 value) external {
        _burn(msg.sender, value);
    }

    function burnFrom(address from, uint256 value) external {
        _spend(from, value);
        _burn(from, value);
    }

    function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s)
        external
    {
        if (block.timestamp > deadline) revert PermitExpired();
        bytes32 digest = keccak256(abi.encodePacked(
            "\x19\x01", DOMAIN_SEPARATOR(),
            keccak256(abi.encode(PERMIT_TYPEHASH, owner, spender, value, nonces[owner]++, deadline))
        ));
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) revert BadSignature();
        address signer = ecrecover(digest, v, r, s);
        if (signer == address(0) || signer != owner) revert BadSignature();
        allowance[owner][spender] = value;
        emit Approval(owner, spender, value);
    }

    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return block.chainid == CHAIN_ID ? DOMAIN : _domain();
    }

    function _domain() private view returns (bytes32) {
        return keccak256(abi.encode(
            keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
            keccak256(bytes(name)), keccak256("1"), block.chainid, address(this)
        ));
    }

    function _spend(address from, uint256 value) private {
        uint256 a = allowance[from][msg.sender];
        if (a != type(uint256).max) {
            if (a < value) revert InsufficientAllowance();
            unchecked { allowance[from][msg.sender] = a - value; }
        }
    }

    function _move(address from, address to, uint256 value) private {
        uint256 b = balanceOf[from];
        if (b < value) revert InsufficientBalance();
        unchecked {
            balanceOf[from] = b - value;
            balanceOf[to] += value;
        }
        emit Transfer(from, to, value);
    }

    function _burn(address from, uint256 value) private {
        uint256 b = balanceOf[from];
        if (b < value) revert InsufficientBalance();
        unchecked {
            balanceOf[from] = b - value;
            totalSupply -= value;
        }
        emit Transfer(from, address(0), value);
    }
}
