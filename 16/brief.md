# contract-738014d1-fixed-signer
Status candidate · pattern PQ-17 · category migration-notice · severity CRITICAL (not judged) · study ecrecover-caller-census
Contract 0x738014d1320c063b3c0ee041b5655a03b0897562 (no name) · code bytecode · proxy of none · upgradeable no · admin none · block 26680000

## Claims (← the checks behind each)
- **title**: Depositors' money locks if this contract's fixed signer takes real code ← no check
- **what**: Users deposit ETH and USDC here and withdraw only with a message signed by one key stored at deployment. No function writes it again. If that key's account takes real code, every withdrawal fails for good and depositors can't make it vouch. The owner can take the balance, but only for itself. ← sel-withdraw, signer, withdrawal, real-call, other-signer, deposit, amended, no-slot-5-write
- **evidence-1**: [withdraw](https://etherscan.io/address/0x738014d1320c063b3c0ee041b5655a03b0897562#code) recovers the signer of a message and compares it with the stored signer; no setter writes that slot. ← signer-read, signer-slot, other-signer, no-slot-5-write
- **evidence-2**: The [signer](https://etherscan.io/address/0x02125EE0E3b6D3515Eb54b54E772a15e6298F669) has no code and has never sent a transaction. ← signer, signer-code, signer-nonce
- **evidence-3**: A [withdrawal](https://etherscan.io/tx/0xea13d21bb806c9c3df542813df8d790ceb5c59876d9e703424e31044365d0812) was sent by a user, not by the signer. ← withdrawal
- **justification**: If the key takes real code, depositors can't withdraw; no function replaces the key or returns deposits without it. ← no-setter, other-signer, amended, not-a-proxy, no-upgrade-to, no-upgrade-call, no-delegatecall, no-slot-5-write
- **action**: Return every deposit before the signer's account takes real code, and move users to a contract with a replaceable signer. ← amended
- **notes**: withdraw (0xfe55892d) builds a message hash from the caller and its arguments, applies the Ethereum signed-message prefix, recovers the signer and requires it to equal signerAccount, kept in slot 5. The code reads slot 5 in two places, the getter and an internal function, and its SSTORE sites write other slots only, so only the constructor set it. There is no DELEGATECALL and no proxy slot. Users send withdraw; they lose the signed exit when the key does not vouch, and cannot make it vouch: third-party. Amended text: those who lose can't make the signer vouch, and no function called directly replaces it: unfixed third-party (patterns.md PQ-17). Rated CRITICAL (#6011): a depositor has no exit of its own, and the owner's sweep is its own choice. Nothing can be updated. ← signer-read, signer-slot, no-setter, no1271, real-call, owner-exit, held-usdc, not-a-proxy, no-upgrade-to, no-upgrade-call, no-delegatecall, no-slot-5-write
- **whose**: whose None ← deposit

## Checks, re-run on the node at the block
- `sel-withdraw` says 'the runtime code has the withdraw selector' (selector 0x738014d1320c063b3c0ee041b5655a03b0897562, fn withdraw(uint256,uint256,uint256,bytes)) → ok: 0xfe55892d present
- `signer-read` says 'an internal function returns the address in slot 5, the stored signer' (bytecode 0x738014d1320c063b3c0ee041b5655a03b0897562, has 600560009054906101000a900473ffffffffffffffffffffffffffffffffffffffff16905090565b) → ok: present in 12,319 bytes
- `signer` says 'the signer key at the block' (call 0x738014d1320c063b3c0ee041b5655a03b0897562, fn signerAccount()(address), is 0x02125EE0E3b6D3515Eb54b54E772a15e6298F669) → ok: 0x02125ee0e3b6d3515eb54b54e772a15e6298f669
- `signer-slot` says 'slot 5 holds the signer' (storage 0x738014d1320c063b3c0ee041b5655a03b0897562, slot 0x5, is 0x00000000000000000000000002125ee0e3b6d3515eb54b54e772a15e6298f669) → ok: 0x00000000000000000000000002125ee0e3b6d3515eb54b54e772a15e6298f669
- `signer-code` says 'the signer account has no code' (code 0x02125ee0e3b6d3515eb54b54e772a15e6298f669, is empty) → ok: empty, 0 bytes
- `signer-nonce` says 'the signer has never sent a transaction, so it is presumed live' (nonce 0x02125ee0e3b6d3515eb54b54e772a15e6298f669, is 0) → ok: 0
- `no-setter` says 'no setSignerAccount selector in the runtime code' (selector 0x738014d1320c063b3c0ee041b5655a03b0897562, fn setSignerAccount(address), absent true) → ok: 0x3bdaf7c7 absent
- `no1271` says 'no ERC-1271 selector in the runtime code' (bytecode 0x738014d1320c063b3c0ee041b5655a03b0897562, has 1626ba7e, absent true) → ok: absent in 12,319 bytes
- `withdrawal` says 'a user, not the signer, sent a signed withdrawal' (tx 0xea13d21bb806c9c3df542813df8d790ceb5c59876d9e703424e31044365d0812, to 0x738014d1320c063b3c0ee041b5655a03b0897562, ok true) → ok: block 26,319,085, to 0x738014d1320c063b3c0ee041b5655a03b0897562, succeeded
- `real-call` says 'the real signed call passes in the block before it was sent' (call 0x738014d1320c063b3c0ee041b5655a03b0897562, data 0xfe55892d000000000000000000000000000000000000000000000000000000000000020a000000000000000000000000000000000000000000000000010346ec5fb54000000000000000000000000000000000000000000000000000000000006ae70924000000000000000000000000000000000000000000000000000000000000008000000000000000000000000000000000000000000000000000000000000000414fe24d927c80e7f124082c198309b0c363315ed76618258117e0d2d5f46bd7776f0e9b4fdcedb9b951f5eeb187564ef076c40373f1d3ba18c0a15d25f7a770961c00000000000000000000000000000000000000000000000000000000000000, from 0x14eccebd344acbf7bba6742ef6a68ab5b5a578a1, at 26319084, is 0x) → ok: 0x
- `other-signer` says 'the same call is refused once the stored signer is another address, so it must recover to that key' (call 0x738014d1320c063b3c0ee041b5655a03b0897562, data 0xfe55892d000000000000000000000000000000000000000000000000000000000000020a000000000000000000000000000000000000000000000000010346ec5fb54000000000000000000000000000000000000000000000000000000000006ae70924000000000000000000000000000000000000000000000000000000000000008000000000000000000000000000000000000000000000000000000000000000414fe24d927c80e7f124082c198309b0c363315ed76618258117e0d2d5f46bd7776f0e9b4fdcedb9b951f5eeb187564ef076c40373f1d3ba18c0a15d25f7a770961c00000000000000000000000000000000000000000000000000000000000000, from 0x14eccebd344acbf7bba6742ef6a68ab5b5a578a1, at 26319084, override {'0x738014d1320c063b3c0ee041b5655a03b0897562': {'stateDiff': {'0x0000000000000000000000000000000000000000000000000000000000000005': '0x0000000000000000000000002222222222222222222222222222222222222222'}}}, reverts_with Invalid User) → ok: reverted (eth_call: {'code': 3, 'message': 'execution reverted: Invalid User', 'data': '0x08c379a0000000000000000000000000000000000000000000000000000000000000002000000000)
- `owner-exit` says 'the owner can take the whole USDC balance by a direct call' (call 0x738014d1320c063b3c0ee041b5655a03b0897562, data 0x1ad09cba00000000000000000000000000000000000000000000000000000000000f4241, from 0x1915ef9060fdf093451a10686b396ff9ca55596d, is 0x) → ok: 0x
- `deposit` says 'a user deposited the USDC held here' (tx 0xb3617e73a35a38d7af7b81e8bf0ae386e38a7437330bf4600886afc7e06f7444, to 0x738014d1320c063b3c0ee041b5655a03b0897562, ok true) → ok: block 20,159,683, to 0x738014d1320c063b3c0ee041b5655a03b0897562, succeeded
- `amended` says 'real code recovers nothing unless its own code vouched; EIP-7702 delegations recover' (ref https://github.com/ethereum/EIPs/blob/aa898f9d7fb96663cb153d90f97319749a0bffa0/EIPS/eip-8151.md) → skip: a written record, not re-run
- `held-usdc` says 'the contract holds 1.000001 USDC' (call 0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48, fn balanceOf(address)(uint256), args ['0x738014d1320c063b3c0ee041b5655a03b0897562'], is 1000001) → ok: 1000001
- `not-a-proxy` says 'no implementation is stored: it is not an EIP-1967 proxy' (storage 0x738014d1320c063b3c0ee041b5655a03b0897562, slot 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc, is 0) → ok: 0x0000000000000000000000000000000000000000000000000000000000000000
- `no-upgrade-to` says 'it has no upgradeTo function' (selector 0x738014d1320c063b3c0ee041b5655a03b0897562, fn upgradeTo(address), absent true) → ok: 0x3659cfe6 absent
- `no-upgrade-call` says 'it has no upgradeToAndCall function' (selector 0x738014d1320c063b3c0ee041b5655a03b0897562, fn upgradeToAndCall(address,bytes), absent true) → ok: 0x4f1ef286 absent
- `no-delegatecall` says 'its code never hands a call over to other code (no GAS, DELEGATECALL in it)' (bytecode 0x738014d1320c063b3c0ee041b5655a03b0897562, has 5af4, absent true) → ok: absent in 12,319 bytes
- `no-slot-5-write` says 'no instruction pair in the code writes to slot 5, where the signer stands' (bytecode 0x738014d1320c063b3c0ee041b5655a03b0897562, has 600555, absent true) → ok: absent in 12,319 bytes

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 12,319 bytes
- contract.proxy_of: ok: empty
- contract.upgradeable: ok: no
- contract.admin: ok: empty
- contract.name: ok: empty
- contract.code: ok: file bytecode, not verified on Sourcify and Etherscan
- amount in check held-usdc says: ok: 1.000001 USDC: check held-usdc reads 1.00 (1000001 at 6 decimals)

## Other findings filed for this contract
- none

## Cited transactions
- 0xb3617e73a35a38d7af7b81e8bf0ae386e38a7437330bf4600886afc7e06f7444: None → None  · failed: not traced: debug_traceTransaction: {'code': -32601, 'message': 'debug_traceTransaction is not available through the gateway'} · no precompile call
- 0xea13d21bb806c9c3df542813df8d790ceb5c59876d9e703424e31044365d0812: None → None  · failed: not traced: debug_traceTransaction: {'code': -32601, 'message': 'debug_traceTransaction is not available through the gateway'} · no precompile call
