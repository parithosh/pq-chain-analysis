# tokenbridge-fde17774-rotate-signer-before-migrating
Status candidate · pattern PQ-17 · category migration-notice · severity HIGH (not judged) · study None
Contract 0xfde177747c29d02d2a0a487ee287f56f98c5cae3 (TokenBridge) · code verified · proxy of 0xbcd2619ab95f49b1a660c383756a4c83359ce05d · upgradeable yes · admin 0x2a6c19f62d7f8fa814ace7b9b1ba27b27f64c65b · block 26660000

## Claims (← the checks behind each)
- **title**: ASG bridged here stays unpaid if seven Wormhole guardians take real code ← no check
- **what**: This bridge pays out the ASG users send from other chains only when a Wormhole message says so. Once seven of the 19 guardians' accounts take real code, no message passes, and only the owner's upgrade can bring another verifier. The owner can take the tokens; users can't make it pay them. ← impl, core, verify, ecdsa, quorum, idx
- **evidence-1**: [Contract](https://etherscan.io/address/0xfde177747c29d02d2a0a487ee287f56f98c5cae3#code) verifies messages with Wormhole core before acting. ← core, verify, ecdsa, quorum
- **evidence-2**: [Wormhole core](https://etherscan.io/address/0x3c3d457f1522d3540ab3325aa5f1864e34cba9d0#code) recovers guardian signatures with ecrecover; 13 of 19 guardians form a quorum. ← ecdsa, quorum
- **evidence-3**: [Verifier setting](https://etherscan.io/address/0xfde177747c29d02d2a0a487ee287f56f98c5cae3#code) can only be replaced by an implementation upgrade. ← admin, admin-owner, no-setter
- **justification**: If seven guardians' accounts take real code, users' transfers here are stuck unless the live owner upgrades it. ← admin, admin-owner, no-setter, ecdsa, quorum, actor, upgrade-runs, upgrade-refused, actor-live
- **action**: Upgrade to a replaceable verifier before seven Wormhole guardians' accounts take real code. ← admin, admin-owner, no-setter, actor, upgrade-runs, upgrade-refused, actor-live
- **notes**: Whose money: the ETH came in plain transfers, and no function pays it out or credits it to a user, so it is counted as the operator's; the 0.5186 ASG is users'. The message path calls the Wormhole core's parseAndVerifyVM before changing state. Relayers supply the guardian signatures. Only an implementation upgrade could replace the Wormhole verifier. Under EIP-8151 a guardian whose account has real code recovers nothing here and cannot vouch, so once seven of the 19 have migrated the 13-signature quorum fails and the path stops for users; with six or fewer, the rest can still rotate the set. The check set reads the verifier, the verification path, the fixed setting and the guardian quorum. An owner's own choice to pay is no way out for users (the census on #6055). An update exists, the live owner's upgrade, and only it prevents the lock: HIGH. ← idx, owner-withdraw, actor, token, held-token, held-eth, upgrade-runs, upgrade-refused, eth-receive, eth-in, actor-live
- **upgradeable**: upgradeable yes ← admin
- **admin**: admin 0x2a6c19f62d7f8fa814ace7b9b1ba27b27f64c65b ← admin
- **whose**: whose None ← pays-users, eth-receive, eth-in

## Checks, re-run on the node at the block
- `impl` says 'the proxy runs this implementation' (storage 0xfde177747c29d02d2a0a487ee287f56f98c5cae3, slot 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc, is 0x000000000000000000000000bcd2619ab95f49b1a660c383756a4c83359ce05d) → ok: 0x000000000000000000000000bcd2619ab95f49b1a660c383756a4c83359ce05d
- `core` says 'the contract reads Wormhole core as its verifier' (call 0xfde177747c29d02d2a0a487ee287f56f98c5cae3, fn wormhole_core_bridge_address()(address), is 0x98f3c9e6e3face36baad05fe09d375ef1464288b) → ok: 0x98f3c9e6e3face36baad05fe09d375ef1464288b
- `verify` says 'the implementation accepts a message only after Wormhole verifies its guardian signatures' (source 0xbcd2619ab95f49b1a660c383756a4c83359ce05d, file contracts/TokenBridge.sol, line 165, has (IWormhole.VM memory vm, bool valid, string memory reason) = core_bridge.parseAndVerifyVM(encodedToken);) → ok: contracts/TokenBridge.sol lines 165-165 (Sourcify): (IWormhole.VM memory vm, bool valid, string memory reason) = core_bridge.parseAndVerifyVM(encodedToken);
- `admin` says 'the proxy admin can upgrade the implementation' (storage 0xfde177747c29d02d2a0a487ee287f56f98c5cae3, slot 0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103, is 0x0000000000000000000000002a6c19f62d7f8fa814ace7b9b1ba27b27f64c65b) → ok: 0x0000000000000000000000002a6c19f62d7f8fa814ace7b9b1ba27b27f64c65b
- `admin-owner` says 'the proxy admin is controlled by a live owner' (call 0x2a6c19f62d7f8fa814ace7b9b1ba27b27f64c65b, fn owner()(address), is 0x84ecf06572ffcf2d445832eda18d7d43a9c88e77) → ok: 0x84ecf06572ffcf2d445832eda18d7d43a9c88e77
- `no-setter` says 'the implementation has no external Wormhole setter' (selector 0xbcd2619ab95f49b1a660c383756a4c83359ce05d, fn setWormhole(address), absent true) → ok: 0xd49f53b8 absent
- `ecdsa` says 'the core recovers each guardian signature with ecrecover' (source 0x3c3d457f1522d3540ab3325aa5f1864e34cba9d0, file /contracts/Messages.sol, line 93, has if(ecrecover(hash, sig.v, sig.r, sig.s) != guardianSet.keys[sig.guardianIndex]){) → ok: /contracts/Messages.sol lines 93-93 (the run's source cache): if(ecrecover(hash, sig.v, sig.r, sig.s) != guardianSet.keys[sig.guardianIndex]){
- `quorum` says '19 guardians need 13 signatures' (call 0x98f3c9e6e3face36baad05fe09d375ef1464288b, fn quorum(uint256)(uint256), args ['19'], is 13) → ok: 13
- `idx` says 'the current guardian set is set 8' (call 0x98f3c9e6e3face36baad05fe09d375ef1464288b, fn getCurrentGuardianSetIndex()(uint32), is 8) → ok: 8
- `pays-users` says 'a verified message pays the bridged tokens to the user it names' (source 0xbcd2619ab95f49b1a660c383756a4c83359ce05d, file contracts/TokenBridge.sol, line 188, has SafeToken.safeTransfer(out.dstToken, out.dstUser, amt);) → ok: contracts/TokenBridge.sol lines 188-188 (Sourcify): SafeToken.safeTransfer(out.dstToken, out.dstUser, amt);
- `owner-withdraw` says 'the owner moves any token out by a direct call' (source 0xbcd2619ab95f49b1a660c383756a4c83359ce05d, file contracts/TokenBridge.sol, lines [207, 208], has function withdrawEmergency(address token_, address to, uint256 value) external onlyOwner { SafeToken.safeTransfer(token_, to, value);) → ok: contracts/TokenBridge.sol lines 207-208 (Sourcify): function withdrawEmergency(address token_, address to, uint256 value) external onlyOwner { SafeToken.safeTransfer(token_
- `actor` says "the proxy admin's owner is a plain account without code" (code 0x84ecf06572ffcf2d445832eda18d7d43a9c88e77, is empty) → ok: empty, 0 bytes
- `token` says 'ASG is the one token the bridge takes and pays' (call 0xfde177747c29d02d2a0a487ee287f56f98c5cae3, fn token()(address), is 0xb533687ef77459093368c43e95f8df1c2b5a1f7a) → ok: 0xb533687ef77459093368c43e95f8df1c2b5a1f7a
- `held-token` says 'the bridge holds 0.5186 ASG' (call 0xb533687ef77459093368c43e95f8df1c2b5a1f7a, fn balanceOf(address)(uint256), args ['0xfde177747c29d02d2a0a487ee287f56f98c5cae3'], is 518649979000000000) → ok: 518649979000000000
- `held-eth` says 'the bridge holds 0.0007 ETH' (call 0xca11bde05977b3631167028862be2a173976ca11, fn getEthBalance(address)(uint256), args ['0xfde177747c29d02d2a0a487ee287f56f98c5cae3'], is 696750439205280) → ok: 696750439205280
- `upgrade-runs` says 'an upgrade call from the owner goes through' (call 0x2a6c19f62d7f8fa814ace7b9b1ba27b27f64c65b, data 0x99a88ec4000000000000000000000000fde177747c29d02d2a0a487ee287f56f98c5cae3000000000000000000000000bcd2619ab95f49b1a660c383756a4c83359ce05d, from 0x84ecf06572ffcf2d445832eda18d7d43a9c88e77, is 0x) → ok: 0x
- `upgrade-refused` says 'the same call from another account is refused' (call 0x2a6c19f62d7f8fa814ace7b9b1ba27b27f64c65b, data 0x99a88ec4000000000000000000000000fde177747c29d02d2a0a487ee287f56f98c5cae3000000000000000000000000bcd2619ab95f49b1a660c383756a4c83359ce05d, from 0x9999999999999999999999999999999999999999, reverts true) → ok: reverted (eth_call: {'code': 3, 'message': 'execution reverted: Ownable: caller is not the)
- `eth-receive` says 'the bridge takes plain ETH and records nobody for it' (source 0xbcd2619ab95f49b1a660c383756a4c83359ce05d, file contracts/TokenBridge.sol, line 65, has receive() external payable {}) → ok: contracts/TokenBridge.sol lines 65-65 (Sourcify): receive() external payable {}
- `eth-in` says 'ETH came in a plain transfer to the bridge' (tx 0x6f4e06967e7eae56ad4aa41be4e6d698418032ddd8aa629b1f705bedfce2d57e, to 0xfde177747c29d02d2a0a487ee287f56f98c5cae3, ok true) → ok: block 19,562,820, to 0xfde177747c29d02d2a0a487ee287f56f98c5cae3, succeeded
- `actor-live` says 'that account is live: it has sent transactions' (nonce 0x84ecf06572ffcf2d445832eda18d7d43a9c88e77, min 38) → ok: 38

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 2,227 bytes
- contract.proxy_of: ok: 0xbcd2619ab95f49b1a660c383756a4c83359ce05d
- contract.upgradeable: ok: yes
- contract.admin: ok: 0x2a6c19f62d7f8fa814ace7b9b1ba27b27f64c65b
- contract.name: ok: tokenbridge
- contract.code: ok: file verified, verified on Sourcify
- amount in check held-token says: ok: 0.5186 ASG: check held-token reads 0.51864998 (518649979000000000 at 18 decimals)
- amount in check held-eth says: ok: 0.0007 ETH: check held-eth reads 0.00069675 (696750439205280 at 18 decimals)

## Other findings filed for this contract
- `tokenbridge-fde17774-guardian-signatures` (this address) · PQ-5 · confirmed · Token bridge pays its token out on forgeable Wormhole signatures — This bridge holds tokens users sent to other chains and pays them out on a Wormhole message. Wormhole accepts ECDSA signatures from 13 of 19 guardians. A quantum attacker who derives 13 guardian keys can take every token it holds.
- `tokenbridge-ee0cce98-signer-quorum` (0xee0cce9859a90fa6e2b7518205bef4c799b716d7, a proxy that runs this code) · PQ-5 · confirmed · Token bridge releases tokens on forgeable Wormhole guardian signatures — This bridge locks the ASG users send to another chain and pays ASG to the user a Wormhole message names. Wormhole believes ECDSA signatures of 13 of its 19 guardians. A quantum attacker who derives 13 keys can send itself the ASG locked here, none at the block.

## Cited transactions
- 0x6f4e06967e7eae56ad4aa41be4e6d698418032ddd8aa629b1f705bedfce2d57e: None → None  · failed: not traced: debug_traceTransaction: {'code': -32601, 'message': 'debug_traceTransaction is not available through the gateway'} · no precompile call
