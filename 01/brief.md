# contract-6ccb32d3-rotate-signer-before-migrating
Status candidate · pattern PQ-17 · category migration-notice · severity HIGH (not judged) · study None
Contract 0x6ccb32d31c3459a2346e3046e35c0b9712cea002 (no name) · code bytecode · proxy of 0xfb133585e9e4a0d4437466de6f0d6db45a30e575 · upgradeable yes · admin 0xabd3b7bad1256cfa03b54454e6988c69663a199d · block 26660000

## Claims (← the checks behind each)
- **title**: Users' bridged tokens are stuck if seven Wormhole guardians take real code ← no check
- **what**: This bridge adaptor passes on tokens users sent from other chains only with a verified Wormhole message. Once seven of the 19 guardians' accounts have real code, no message passes, and users can't make a guardian vouch. Its one recovery function pays the operator. Only an upgrade can still help. ← impl, core, verify, ecdsa, quorum, idx, recover
- **evidence-1**: [Proxy](https://etherscan.io/address/0x6ccb32d31c3459a2346e3046e35c0b9712cea002#code) runs the [implementation](code/415b85e11adf466a0e9a77d63f3cbec1a3bf2ae21200279faa1d25f1754e1a75.sol). ← core, verify, ecdsa, quorum
- **evidence-2**: [Wormhole core](https://etherscan.io/address/0x3c3d457f1522d3540ab3325aa5f1864e34cba9d0#code) recovers guardian signatures with ecrecover; 13 of 19 guardians form a quorum. ← ecdsa, quorum
- **evidence-3**: [Verifier setting](https://etherscan.io/address/0x6ccb32d31c3459a2346e3046e35c0b9712cea002#code) can only be replaced by an implementation upgrade. ← admin, admin-owner, no-setter
- **justification**: If seven guardians' accounts take real code, users' transfers here are stuck unless the live admin upgrades it. ← admin, admin-owner, no-setter, ecdsa, quorum, actor, upgrade-runs, upgrade-refused, actor-live
- **action**: Upgrade the implementation to a replaceable verifier before any Wormhole guardian account takes real code. ← admin, admin-owner, no-setter, actor, upgrade-runs, upgrade-refused, actor-live
- **notes**: The message path calls the Wormhole core's parseAndVerifyVM before changing state. Relayers supply the guardian signatures. Only an implementation upgrade could replace the Wormhole verifier. Under EIP-8151 a guardian whose account has real code recovers nothing here and cannot vouch, so once seven of the 19 have migrated the 13-signature quorum fails and the path stops for users; with six or fewer, the rest can still rotate the set. The check set reads the verifier, the verification path, the fixed setting and the guardian quorum. The implementation's recoverTokens (0x069c9fae) moves up to the token balance to the address in storage slot 1, 0xb741a359, the same account that owns the proxy admin, without any Wormhole message. The decompiled implementation and a path walk of its bytecode agree: anyone may call it, and the payee is fixed in storage. Funds can leave only to the operator, which users can't make pay them: impact funds-locked. Amended text: those who lose can't make the signer vouch, and no function called directly replaces it: unfixed third-party (patterns.md PQ-17). Rated HIGH (#6011): recoverTokens pays only the operator's account, whose choice to pass it on is no way out for users. Rated like wormholebridge-4800c8d6 and securitizebridge-56cf2ea9, which their live admin can also upgrade. ← idx, recover, recover-to, actor, upgrade-runs, upgrade-refused, actor-live
- **upgradeable**: upgradeable yes ← admin
- **admin**: admin 0xabd3b7bad1256cfa03b54454e6988c69663a199d ← admin

## Checks, re-run on the node at the block
- `impl` says 'the proxy runs this implementation' (storage 0x6ccb32d31c3459a2346e3046e35c0b9712cea002, slot 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc, is 0x000000000000000000000000fb133585e9e4a0d4437466de6f0d6db45a30e575) → ok: 0x000000000000000000000000fb133585e9e4a0d4437466de6f0d6db45a30e575
- `core` says 'the contract reads Wormhole core as its verifier' (call 0x6ccb32d31c3459a2346e3046e35c0b9712cea002, fn wormhole()(address), is 0x98f3c9e6e3face36baad05fe09d375ef1464288b) → ok: 0x98f3c9e6e3face36baad05fe09d375ef1464288b
- `verify` says 'the implementation exposes the message entry point whose decompiled body calls parseAndVerifyVM' (bytecode 0xfb133585e9e4a0d4437466de6f0d6db45a30e575, has f235fae7) → ok: present in 12,547 bytes
- `admin` says 'the proxy admin can upgrade the implementation' (storage 0x6ccb32d31c3459a2346e3046e35c0b9712cea002, slot 0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103, is 0x000000000000000000000000abd3b7bad1256cfa03b54454e6988c69663a199d) → ok: 0x000000000000000000000000abd3b7bad1256cfa03b54454e6988c69663a199d
- `admin-owner` says 'the proxy admin is controlled by a live owner' (call 0xabd3b7bad1256cfa03b54454e6988c69663a199d, fn owner()(address), is 0xb741a35956aa2365c767734a5ad6b8b60a41f8dd) → ok: 0xb741a35956aa2365c767734a5ad6b8b60a41f8dd
- `no-setter` says 'the implementation has no external Wormhole setter' (selector 0xfb133585e9e4a0d4437466de6f0d6db45a30e575, fn setWormhole(address), absent true) → ok: 0xd49f53b8 absent
- `ecdsa` says 'the core recovers each guardian signature with ecrecover' (source 0x3c3d457f1522d3540ab3325aa5f1864e34cba9d0, file /contracts/Messages.sol, line 93, has if(ecrecover(hash, sig.v, sig.r, sig.s) != guardianSet.keys[sig.guardianIndex]){) → ok: /contracts/Messages.sol lines 93-93 (the run's source cache): if(ecrecover(hash, sig.v, sig.r, sig.s) != guardianSet.keys[sig.guardianIndex]){
- `quorum` says '19 guardians need 13 signatures' (call 0x98f3c9e6e3face36baad05fe09d375ef1464288b, fn quorum(uint256)(uint256), args ['19'], is 13) → ok: 13
- `idx` says 'the current guardian set is set 8' (call 0x98f3c9e6e3face36baad05fe09d375ef1464288b, fn getCurrentGuardianSetIndex()(uint32), is 8) → ok: 8
- `recover` says 'recoverTokens(USDT, 0) runs with no message; the bytecode pays the address in slot 1' (call 0x6ccb32d31c3459a2346e3046e35c0b9712cea002, data 0x069c9fae000000000000000000000000dac17f958d2ee523a2206206994597c13d831ec70000000000000000000000000000000000000000000000000000000000000000, from 0x1111111111111111111111111111111111111111, is 0x) → ok: 0x
- `recover-to` says 'recoverTokens pays 0xb741a359, the account that owns the proxy admin' (storage 0x6ccb32d31c3459a2346e3046e35c0b9712cea002, slot 0x1, is 0x000000000000000000000000b741a35956aa2365c767734a5ad6b8b60a41f8dd) → ok: 0x000000000000000000000000b741a35956aa2365c767734a5ad6b8b60a41f8dd
- `actor` says "the proxy admin's owner is a plain account without code" (code 0xb741a35956aa2365c767734a5ad6b8b60a41f8dd, is empty) → ok: empty, 0 bytes
- `upgrade-runs` says 'an upgrade call from the owner goes through' (call 0xabd3b7bad1256cfa03b54454e6988c69663a199d, data 0x9623609d0000000000000000000000006ccb32d31c3459a2346e3046e35c0b9712cea002000000000000000000000000fb133585e9e4a0d4437466de6f0d6db45a30e57500000000000000000000000000000000000000000000000000000000000000600000000000000000000000000000000000000000000000000000000000000000, from 0xb741a35956aa2365c767734a5ad6b8b60a41f8dd, is 0x) → ok: 0x
- `upgrade-refused` says 'the same call from another account is refused' (call 0xabd3b7bad1256cfa03b54454e6988c69663a199d, data 0x9623609d0000000000000000000000006ccb32d31c3459a2346e3046e35c0b9712cea002000000000000000000000000fb133585e9e4a0d4437466de6f0d6db45a30e57500000000000000000000000000000000000000000000000000000000000000600000000000000000000000000000000000000000000000000000000000000000, from 0x9999999999999999999999999999999999999999, reverts true) → ok: reverted (eth_call: {'code': 3, 'message': 'execution reverted', 'data': '0x118cdaa7000000)
- `actor-live` says 'that account is live: it has sent transactions' (nonce 0xb741a35956aa2365c767734a5ad6b8b60a41f8dd, min 185) → ok: 185

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 1,167 bytes
- contract.proxy_of: ok: 0xfb133585e9e4a0d4437466de6f0d6db45a30e575
- contract.upgradeable: ok: yes
- contract.admin: ok: 0xabd3b7bad1256cfa03b54454e6988c69663a199d
- contract.name: ok: empty
- contract.code: ok: file bytecode, not verified on Sourcify and Etherscan

## Other findings filed for this contract
- none

## Cited transactions
- none
