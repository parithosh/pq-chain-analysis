# contract-f4830e4f-rotate-signer-before-migrating
Status candidate · pattern PQ-17 · category migration-notice · severity HIGH (not judged) · study None
Contract 0xf4830e4f739c8eb04efdbf346bae5c82163da83f (no name) · code decompiled · proxy of none · upgradeable no · admin 0x01a494079dcb715f622340301463ce50cd69a4d0 · block 26660000

## Claims (← the checks behind each)
- **title**: Allbridge transfers are stuck if seven Wormhole guardians take real code ← no check
- **what**: This messenger tells an older Allbridge bridge which Wormhole messages arrived; it pays users only then. Nobody can make a guardian vouch, so once seven of the 19 guardians' accounts take real code, no message passes. Transfers on their way lock unless the bridge's owner sets another messenger. ← bridge-now, bridge-asks, set-messenger, core, ecdsa, quorum, idx
- **evidence-1**: [Contract](code/2ca0f37ceb7d68fb11bd071b45fbb10b2347d07b44a9c0a5b6f0604178d00a8b.sol) verifies messages with Wormhole core before acting. ← core, ecdsa, quorum
- **evidence-2**: [Wormhole core](https://etherscan.io/address/0x3c3d457f1522d3540ab3325aa5f1864e34cba9d0#code) recovers guardian signatures with ecrecover; 13 of 19 guardians form a quorum. ← ecdsa, quorum
- **evidence-3**: [Verifier setting](code/2ca0f37ceb7d68fb11bd071b45fbb10b2347d07b44a9c0a5b6f0604178d00a8b.sol) has no function that replaces Wormhole core. ← no-setter
- **justification**: If seven guardians' accounts take real code, transfers on their way lock unless Allbridge sets another messenger. ← bridge-now, set-messenger, no-setter, ecdsa, quorum, actor, not-a-proxy, no-upgrade-to, no-upgrade-call, no-delegatecall, actor-live
- **action**: Allbridge: set a Wormhole messenger that needs no guardian on this bridge before guardians' accounts take real code. ← set-messenger, no-setter, actor, actor-live
- **notes**: The message path calls the Wormhole core's parseAndVerifyVM before changing state. Relayers supply the guardian signatures. The Wormhole verifier is fixed in the code. Under EIP-8151 a guardian whose account has real code recovers nothing here and cannot vouch, so once seven of the 19 have migrated the 13-signature quorum fails and the path stops for users; with six or fewer, the rest can still rotate the set. The check set reads the verifier, the verification path, the fixed setting and the guardian quorum. withdrawGasTokens (0x1268cee8) is owner-only and sends the requested ETH to the caller, so the ETH the messenger holds is the operator's gas money and the owner can take it out without any message: whose operator. Users' transfers wait in the bridge: impact funds-locked. Amended text: those who lose can't make the signer vouch, and no function called directly replaces it: unfixed third-party (patterns.md PQ-17). Rated HIGH (#6011): contract-4074ab30, the messenger of Allbridge's newer bridge, has the same code and the same rating. ← bridge-now, bridge-asks, set-messenger, set-messenger-other, idx, withdraw, owner, actor, not-a-proxy, no-upgrade-to, no-upgrade-call, no-delegatecall, actor-live
- **admin**: admin 0x01a494079dcb715f622340301463ce50cd69a4d0 ← owner
- **whose**: whose None ← withdraw, owner

## Checks, re-run on the node at the block
- `bridge-now` says 'the bridge asks this messenger' (call 0xa314330482f325d38a83b492ef6b006224a3bea9, fn wormholeMessenger()(address), is 0xf4830e4f739c8eb04efdbf346bae5c82163da83f) → ok: 0xf4830e4f739c8eb04efdbf346bae5c82163da83f
- `bridge-asks` says 'the bridge pays a transfer only if its messenger reports the message' (source 0xa314330482f325d38a83b492ef6b006224a3bea9, file Bridge.sol, line 3300, has require(this.hasReceivedMessage(messageWithSender, messenger), "Bridge: no message");) → ok: Bridge.sol lines 3300-3300 (Sourcify): require(this.hasReceivedMessage(messageWithSender, messenger), "Bridge: no message");
- `set-messenger` says "the bridge's owner can set another messenger by a direct call" (call 0xa314330482f325d38a83b492ef6b006224a3bea9, data 0x9bb557420000000000000000000000001111111111111111111111111111111111111111, from 0x01a494079dcb715f622340301463ce50cd69a4d0, is 0x) → ok: 0x
- `set-messenger-other` says 'nobody else can' (call 0xa314330482f325d38a83b492ef6b006224a3bea9, data 0x9bb557420000000000000000000000001111111111111111111111111111111111111111, from 0x1111111111111111111111111111111111111111, reverts true) → ok: reverted (eth_call: {'code': 3, 'message': 'execution reverted: Ownable: caller is not the)
- `core` says 'the messenger reads Wormhole core as its verifier' (call 0xf4830e4f739c8eb04efdbf346bae5c82163da83f, fn wormhole()(address), is 0x98f3c9e6e3face36baad05fe09d375ef1464288b) → ok: 0x98f3c9e6e3face36baad05fe09d375ef1464288b
- `no-setter` says 'there is no external Wormhole setter' (selector 0xf4830e4f739c8eb04efdbf346bae5c82163da83f, fn setWormhole(address), absent true) → ok: 0xd49f53b8 absent
- `ecdsa` says 'the core recovers each guardian signature with ecrecover' (source 0x3c3d457f1522d3540ab3325aa5f1864e34cba9d0, file /contracts/Messages.sol, line 93, has if(ecrecover(hash, sig.v, sig.r, sig.s) != guardianSet.keys[sig.guardianIndex]){) → ok: /contracts/Messages.sol lines 93-93 (the run's source cache): if(ecrecover(hash, sig.v, sig.r, sig.s) != guardianSet.keys[sig.guardianIndex]){
- `quorum` says '19 guardians need 13 signatures' (call 0x98f3c9e6e3face36baad05fe09d375ef1464288b, fn quorum(uint256)(uint256), args ['19'], is 13) → ok: 13
- `idx` says 'the current guardian set is set 8' (call 0x98f3c9e6e3face36baad05fe09d375ef1464288b, fn getCurrentGuardianSetIndex()(uint32), is 8) → ok: 8
- `withdraw` says 'the runtime exposes withdrawGasTokens, which the decompiled code limits to the owner and pays to it' (selector 0xf4830e4f739c8eb04efdbf346bae5c82163da83f, fn withdrawGasTokens(uint256)) → ok: 0x1268cee8 present
- `owner` says 'the owner is the operator account named as admin' (call 0xf4830e4f739c8eb04efdbf346bae5c82163da83f, fn owner()(address), is 0x01a494079dcb715f622340301463ce50cd69a4d0) → ok: 0x01a494079dcb715f622340301463ce50cd69a4d0
- `actor` says "the bridge's owner is a plain account without code" (code 0x01a494079dcb715f622340301463ce50cd69a4d0, is empty) → ok: empty, 0 bytes
- `not-a-proxy` says 'no implementation is stored: it is not an EIP-1967 proxy' (storage 0xf4830e4f739c8eb04efdbf346bae5c82163da83f, slot 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc, is 0) → ok: 0x0000000000000000000000000000000000000000000000000000000000000000
- `no-upgrade-to` says 'it has no upgradeTo function' (selector 0xf4830e4f739c8eb04efdbf346bae5c82163da83f, fn upgradeTo(address), absent true) → ok: 0x3659cfe6 absent
- `no-upgrade-call` says 'it has no upgradeToAndCall function' (selector 0xf4830e4f739c8eb04efdbf346bae5c82163da83f, fn upgradeToAndCall(address,bytes), absent true) → ok: 0x4f1ef286 absent
- `no-delegatecall` says 'its code never hands a call over to other code (no GAS, DELEGATECALL in it)' (bytecode 0xf4830e4f739c8eb04efdbf346bae5c82163da83f, has 5af4, absent true) → ok: absent in 4,617 bytes
- `actor-live` says 'that account is live: it has sent transactions' (nonce 0x01a494079dcb715f622340301463ce50cd69a4d0, min 1670) → ok: 1670

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 4,617 bytes
- contract.proxy_of: ok: empty
- contract.upgradeable: ok: no
- contract.admin: ok: 0x01a494079dcb715f622340301463ce50cd69a4d0
- contract.name: ok: empty
- contract.code: ok: file decompiled, not verified on Sourcify and Etherscan

## Other findings filed for this contract
- `contract-f4830e4f-guardian-signatures` (this address) · PQ-5 · confirmed · Allbridge pools pay out on forgeable Wormhole signatures — This contract tells the first Allbridge Core bridge which transfers from other chains are genuine, and the bridge then pays from its liquidity pools. Wormhole accepts ECDSA signatures from 13 of 19 guardians. A quantum attacker who derives 13 guardian keys can invent transfers and drain the pools.

## Cited transactions
- none
