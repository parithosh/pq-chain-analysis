# nttmanager-0b6ba3bc-guardian-signatures
Status candidate · pattern PQ-5 · category quantum-exposure · severity CRITICAL (not judged) · study None
Contract 0x0b6ba3bc9388f4d87e51402fb81bf04b71507d92 (NttManager) · code verified · proxy of 0x15cb5cce95f3f2d8115ea09175500c6f71041e5f · upgradeable yes · admin 0x000000000000000000000000000000000000dead · block 26700000

## Claims (← the checks behind each)
- **title**: WUD bridge releases locked tokens on forgeable Wormhole signatures ← no check
- **what**: This manager locks WUD for other chains and pays it out on a transfer message. Either of two transceivers can approve; the first asks Wormhole's core bridge, which wants ECDSA signatures of 13 guardians. With those keys alone, a quantum attacker can take any WUD it locks. It holds none at the block. ← transceivers, threshold, t-core, mode, symbol, pay, t-verify, second-gateway, custody, ecdsa, quorum
- **evidence-1**: [The manager](https://etherscan.io/address/0x15cb5cce95f3f2d8115ea09175500c6f71041e5f#code) pays out WUD to the recipient in a message once one of its two transceivers has approved it. ← transceivers, threshold, t-core, mode, symbol, approved, pay, t-verify
- **evidence-2**: [Wormhole's core bridge](https://etherscan.io/address/0x3c3d457f1522d3540ab3325aa5f1864e34cba9d0#code) recovers each guardian signature with ECDSA and needs 13 of the 19 current guardians. ← core-impl, ecdsa, quorum
- **evidence-3**: The guardians [install a new set](https://etherscan.io/address/0x3c3d457f1522d3540ab3325aa5f1864e34cba9d0#code) by a message the current set signs; guardian set 8 has replaced set 7. ← set-now, set-before, rotate, current-only
- **justification**: Forged messages release any WUD it locks; its owner is the dead address, so nobody can change the check. ← threshold, pay, owner-dead, ecdsa, set-before, rotate
- **action**: Move holders to a bridge with post-quantum checks: this manager's owner is the dead address and cannot change it. ← owner-dead, rotate
- **notes**: The transceiver's receiveMessage calls the core bridge's parseAndVerifyVM and hands the payload to the manager, which counts the approval. executeMsg then pays the token to the recipient in the payload. Transfers above the inbound rate limit are queued and can be completed later, so the limit delays a theft. The second transceiver asks Axelar's gateway, whose validators approve calls with ECDSA signatures too, so either set of keys is a way in by itself. The core bridge accepts a message on 13 of the 19 current guardians' signatures, each recovered with ecrecover. The guardians replace their set by a message the current set signs, so the lasting fix sits there: post-quantum guardian keys, checked by an upgraded core bridge (see its card). The core bridge's address is fixed in the transceiver, and the manager's owner is the dead address, so no call reconfigures it or upgrades it; the manager has no pause. Rated CRITICAL (exposure rubric): the manager's owner is the dead address, so nothing reconfigures or upgrades it, and by R1/R2 (the owner, 2026-12-25) the guardians changing their own keys is not a fix — they are not this contract's administration. ← approved, owner-dead, second-gateway, custody, core-impl, set-now, current-only
- **upgradeable**: upgradeable yes ← upgrade
- **admin**: admin 0x000000000000000000000000000000000000dead ← owner-dead, upgrade, owner

## Checks, re-run on the node at the block
- `transceivers` says 'the manager trusts these two transceivers' (call 0x0b6ba3bc9388f4d87e51402fb81bf04b71507d92, fn getTransceivers()(address[]), is ['0xaead87b2a10c11ed8ef1267365034b671d7397cb', '0x6de3abc4a670da7aedb80eddbe8284f0ebddcbb4']) → ok: ('0xaead87b2a10c11ed8ef1267365034b671d7397cb', '0x6de3abc4a670da7aedb80eddbe8284f0ebddcbb4')
- `threshold` says 'the number of transceivers that must approve a message' (call 0x0b6ba3bc9388f4d87e51402fb81bf04b71507d92, fn getThreshold()(uint8), is 2) → ok: 2
- `t-core` says "the Wormhole transceiver's verifier is the core bridge" (call 0xaead87b2a10c11ed8ef1267365034b671d7397cb, fn wormhole()(address), is 0x98f3c9e6e3face36baad05fe09d375ef1464288b) → ok: 0x98f3c9e6e3face36baad05fe09d375ef1464288b
- `mode` says 'the manager pays out tokens it has locked' (call 0x0b6ba3bc9388f4d87e51402fb81bf04b71507d92, fn getMode()(uint8), is 0) → ok: 0
- `symbol` says 'the token is WUD' (call 0x5fdcd48f09fb67de3d202cd854b372aec1100ed5, fn symbol()(string), is WUD) → ok: WUD
- `approved` says 'a transfer runs only once enough transceivers approved it' (source 0x15cb5cce95f3f2d8115ea09175500c6f71041e5f, file src/NttManager/ManagerBase.sol, line 170, has if (!isMessageApproved(digest)) {) → ok: src/NttManager/ManagerBase.sol lines 170-170 (Sourcify): if (!isMessageApproved(digest)) {
- `pay` says 'the token goes to the recipient named in the message' (source 0x15cb5cce95f3f2d8115ea09175500c6f71041e5f, file src/NttManager/NttManager.sol, line 662, has IERC20(token).safeTransfer(recipient, untrimmedAmount);) → ok: src/NttManager/NttManager.sol lines 662-662 (Sourcify): IERC20(token).safeTransfer(recipient, untrimmedAmount);
- `t-verify` says 'the transceiver has the core bridge verify each message' (source 0x6763572fb405bc6adf900e08ad79d0ecc89e4ab3, file src/Transceiver/WormholeTransceiver/WormholeTransceiver.sol, line 148, has wormhole.parseAndVerifyVM(encodedMessage);) → ok: src/Transceiver/WormholeTransceiver/WormholeTransceiver.sol lines 148-148 (Sourcify): wormhole.parseAndVerifyVM(encodedMessage);
- `owner-dead` says 'the owner is the dead address, so nobody can upgrade or reconfigure the manager' (call 0x0b6ba3bc9388f4d87e51402fb81bf04b71507d92, fn owner()(address), is 0x000000000000000000000000000000000000dead) → ok: 0x000000000000000000000000000000000000dead
- `second-gateway` says "the second transceiver asks Axelar's gateway" (call 0x6de3abc4a670da7aedb80eddbe8284f0ebddcbb4, fn gateway()(address), is 0x4f4495243837681061c4743b74b3eedf548d56a5) → ok: 0x4f4495243837681061c4743b74b3eedf548d56a5
- `custody` says 'the manager holds no WUD at the block' (call 0x5fdcd48f09fb67de3d202cd854b372aec1100ed5, fn balanceOf(address)(uint256), args ['0x0b6ba3bc9388f4d87e51402fb81bf04b71507d92'], is 0) → ok: 0
- `core-impl` says 'the core bridge runs implementation 0x3c3d457f' (storage 0x98f3c9e6e3face36baad05fe09d375ef1464288b, slot 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc, is 0x0000000000000000000000003c3d457f1522d3540ab3325aa5f1864e34cba9d0) → ok: 0x0000000000000000000000003c3d457f1522d3540ab3325aa5f1864e34cba9d0
- `ecdsa` says 'the core bridge recovers each guardian signature with ecrecover' (source 0x3c3d457f1522d3540ab3325aa5f1864e34cba9d0, file contracts/Messages.sol, line 93, has if(ecrecover(hash, sig.v, sig.r, sig.s) != guardianSet.keys[sig.guardianIndex]){) → ok: /contracts/Messages.sol lines 93-93 (the run's source cache): if(ecrecover(hash, sig.v, sig.r, sig.s) != guardianSet.keys[sig.guardianIndex]){
- `quorum` says 'a message needs 13 of 19 guardian signatures' (call 0x98f3c9e6e3face36baad05fe09d375ef1464288b, fn quorum(uint256)(uint256), args ['19'], is 13) → ok: 13
- `set-now` says 'guardian set 8 is current at the block' (call 0x98f3c9e6e3face36baad05fe09d375ef1464288b, fn getCurrentGuardianSetIndex()(uint32), is 8) → ok: 8
- `set-before` says 'set 7 was current 100,000 blocks earlier, so the guardians still sign and replace their set' (call 0x98f3c9e6e3face36baad05fe09d375ef1464288b, fn getCurrentGuardianSetIndex()(uint32), at 26600000, is 7) → ok: 7
- `rotate` says 'a new guardian set is installed by a governance message' (source 0x3c3d457f1522d3540ab3325aa5f1864e34cba9d0, file contracts/Governance.sol, line 79, has function submitNewGuardianSet(bytes memory _vm) public {) → ok: /contracts/Governance.sol lines 79-79 (the run's source cache): function submitNewGuardianSet(bytes memory _vm) public {
- `current-only` says 'only the current guardian set signs that message' (source 0x3c3d457f1522d3540ab3325aa5f1864e34cba9d0, file contracts/Governance.sol, line 198, has if (vm.guardianSetIndex != getCurrentGuardianSetIndex()) {) → ok: /contracts/Governance.sol lines 198-198 (the run's source cache): if (vm.guardianSetIndex != getCurrentGuardianSetIndex()) {
- `upgrade` says 'the owner can upgrade the manager' (source 0x15cb5cce95f3f2d8115ea09175500c6f71041e5f, file src/NttManager/ManagerBase.sol, line 331, has function upgrade() → ok: src/NttManager/ManagerBase.sol lines 331-331 (Sourcify): function upgrade(
- `owner` says 'the manager owner is this address' (call 0x0b6ba3bc9388f4d87e51402fb81bf04b71507d92, fn owner()(address), is 0x000000000000000000000000000000000000dead) → ok: 0x000000000000000000000000000000000000dead

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 209 bytes
- contract.proxy_of: ok: 0x15cb5cce95f3f2d8115ea09175500c6f71041e5f
- contract.upgradeable: ok: file yes, tool empty; backed by check upgrade
- contract.admin: ok: file 0x000000000000000000000000000000000000dead, tool empty; backed by check owner-dead, upgrade, owner
- contract.name: ok: nttmanager
- contract.code: ok: file verified, verified on Sourcify

## Other findings filed for this contract
- `nttmanager-0b6ba3bc-rotate-signer-before-migrating` (this address) · PQ-17 · confirmed · NTT manager transfers stop if Wormhole guardians take real code — This token manager pays out users' tokens when a Wormhole message arrives. Whoever submits it can't make a guardian vouch, so once seven of the 19 guardians' accounts take real code, no message passes and the tokens stay locked. Its owner is a dead address, so nobody can change that.

## Cited transactions
- none
