# galntpool-33a48e64-rotate-signer-before-migrating
Status candidate · pattern PQ-17 · category migration-notice · severity HIGH (not judged) · study None
Contract 0x33a48e64e4c7163ccbb78ade0a0a4a28e91cade4 (GalntPool) · code verified · proxy of 0xc5174fc20aedd142b6615ad41cd2e018b4f35ac6 · upgradeable yes · admin 0xc94e526b2d597702c8fc10dabf7aaacaf89c2d49 · block 26660000

## Claims (← the checks behind each)
- **title**: Transfers into this pool stay unpaid if seven Wormhole guardians take real code ← no check
- **what**: Users' transfers from other chains are paid out here only when a Wormhole message says so. Once seven of the 19 guardians' accounts take real code, no message passes, and only the owner's upgrade can bring another verifier. Liquidity providers can still withdraw their own money. ← impl, core, verify, ecdsa, quorum, idx
- **evidence-1**: [Contract](https://etherscan.io/address/0x33a48e64e4c7163ccbb78ade0a0a4a28e91cade4#code) verifies messages with Wormhole core before acting. ← core, verify, ecdsa, quorum
- **evidence-2**: [Wormhole core](https://etherscan.io/address/0x3c3d457f1522d3540ab3325aa5f1864e34cba9d0#code) recovers guardian signatures with ecrecover; 13 of 19 guardians form a quorum. ← ecdsa, quorum
- **evidence-3**: [Verifier setting](https://etherscan.io/address/0x33a48e64e4c7163ccbb78ade0a0a4a28e91cade4#code) can only be replaced by an implementation upgrade. ← admin, admin-owner, no-setter
- **justification**: If seven guardians' accounts take real code, transfers on their way here are stuck unless the live owner upgrades it. ← admin, admin-owner, no-setter, ecdsa, quorum, actor, upgrade-runs, upgrade-refused, actor-live
- **action**: Upgrade to a replaceable verifier before seven Wormhole guardians' accounts take real code. ← admin, admin-owner, no-setter, actor, upgrade-runs, upgrade-refused, actor-live
- **notes**: The message path calls the Wormhole core's parseAndVerifyVM before changing state. Relayers supply the guardian signatures. Only an implementation upgrade could replace the Wormhole verifier. Under EIP-8151 a guardian whose account has real code recovers nothing here and cannot vouch, so once seven of the 19 have migrated the 13-signature quorum fails and the path stops for users; with six or fewer, the rest can still rotate the set. The check set reads the verifier, the verification path, the fixed setting and the guardian quorum. An update exists, the live owner's upgrade, and only it prevents the lock: HIGH. ← idx, balance-0, lp-exit, actor, upgrade-runs, upgrade-refused, actor-live
- **upgradeable**: upgradeable yes ← admin
- **admin**: admin 0xc94e526b2d597702c8fc10dabf7aaacaf89c2d49 ← admin
- **whose**: whose None ← balance-0

## Checks, re-run on the node at the block
- `impl` says 'the proxy runs this implementation' (storage 0x33a48e64e4c7163ccbb78ade0a0a4a28e91cade4, slot 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc, is 0x000000000000000000000000c5174fc20aedd142b6615ad41cd2e018b4f35ac6) → ok: 0x000000000000000000000000c5174fc20aedd142b6615ad41cd2e018b4f35ac6
- `core` says 'the contract reads Wormhole core as its verifier' (call 0x33a48e64e4c7163ccbb78ade0a0a4a28e91cade4, fn wormhole()(address), is 0x98f3c9e6e3face36baad05fe09d375ef1464288b) → ok: 0x98f3c9e6e3face36baad05fe09d375ef1464288b
- `verify` says 'the implementation accepts a message only after Wormhole verifies its guardian signatures' (source 0xc5174fc20aedd142b6615ad41cd2e018b4f35ac6, file contracts/GallantPool.sol, line 194, has (IWormhole.VM memory vm, bool valid, string memory reason) = wormhole.parseAndVerifyVM(encodedVM);) → ok: contracts/GallantPool.sol lines 194-194 (Sourcify): (IWormhole.VM memory vm, bool valid, string memory reason) = wormhole.parseAndVerifyVM(encodedVM);
- `admin` says 'the proxy admin can upgrade the implementation' (storage 0x33a48e64e4c7163ccbb78ade0a0a4a28e91cade4, slot 0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103, is 0x000000000000000000000000c94e526b2d597702c8fc10dabf7aaacaf89c2d49) → ok: 0x000000000000000000000000c94e526b2d597702c8fc10dabf7aaacaf89c2d49
- `admin-owner` says 'the proxy admin is controlled by a live owner' (call 0xc94e526b2d597702c8fc10dabf7aaacaf89c2d49, fn owner()(address), is 0xd937666c647b2723a5b000e9ee1d461ff3dbee70) → ok: 0xd937666c647b2723a5b000e9ee1d461ff3dbee70
- `no-setter` says 'the implementation has no external Wormhole setter' (selector 0xc5174fc20aedd142b6615ad41cd2e018b4f35ac6, fn setWormhole(address), absent true) → ok: 0xd49f53b8 absent
- `ecdsa` says 'the core recovers each guardian signature with ecrecover' (source 0x3c3d457f1522d3540ab3325aa5f1864e34cba9d0, file /contracts/Messages.sol, line 93, has if(ecrecover(hash, sig.v, sig.r, sig.s) != guardianSet.keys[sig.guardianIndex]){) → ok: /contracts/Messages.sol lines 93-93 (the run's source cache): if(ecrecover(hash, sig.v, sig.r, sig.s) != guardianSet.keys[sig.guardianIndex]){
- `quorum` says '19 guardians need 13 signatures' (call 0x98f3c9e6e3face36baad05fe09d375ef1464288b, fn quorum(uint256)(uint256), args ['19'], is 13) → ok: 13
- `idx` says 'the current guardian set is set 8' (call 0x98f3c9e6e3face36baad05fe09d375ef1464288b, fn getCurrentGuardianSetIndex()(uint32), is 8) → ok: 8
- `balance-0` says 'the contract holds this USDC balance' (call 0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48, fn balanceOf(address)(uint256), args ['0x33a48e64e4c7163ccbb78ade0a0a4a28e91cade4'], is 30512312) → ok: 30512312
- `lp-exit` says 'a liquidity provider withdraws its liquidity by a direct call, with no message' (source 0xc5174fc20aedd142b6615ad41cd2e018b4f35ac6, file contracts/GallantPool.sol, line 125, has function removeLiquidity(uint256 _lpAmount) external {) → ok: contracts/GallantPool.sol lines 125-125 (Sourcify): function removeLiquidity(uint256 _lpAmount) external {
- `actor` says "the proxy admin's owner is a plain account without code" (code 0xd937666c647b2723a5b000e9ee1d461ff3dbee70, is empty) → ok: empty, 0 bytes
- `upgrade-runs` says 'an upgrade call from the owner goes through' (call 0xc94e526b2d597702c8fc10dabf7aaacaf89c2d49, data 0x99a88ec400000000000000000000000033a48e64e4c7163ccbb78ade0a0a4a28e91cade4000000000000000000000000c5174fc20aedd142b6615ad41cd2e018b4f35ac6, from 0xd937666c647b2723a5b000e9ee1d461ff3dbee70, is 0x) → ok: 0x
- `upgrade-refused` says 'the same call from another account is refused' (call 0xc94e526b2d597702c8fc10dabf7aaacaf89c2d49, data 0x99a88ec400000000000000000000000033a48e64e4c7163ccbb78ade0a0a4a28e91cade4000000000000000000000000c5174fc20aedd142b6615ad41cd2e018b4f35ac6, from 0x9999999999999999999999999999999999999999, reverts true) → ok: reverted (eth_call: {'code': 3, 'message': 'execution reverted: Ownable: caller is not the)
- `actor-live` says 'that account is live: it has sent transactions' (nonce 0xd937666c647b2723a5b000e9ee1d461ff3dbee70, min 14) → ok: 14

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 2,227 bytes
- contract.proxy_of: ok: 0xc5174fc20aedd142b6615ad41cd2e018b4f35ac6
- contract.upgradeable: ok: yes
- contract.admin: ok: 0xc94e526b2d597702c8fc10dabf7aaacaf89c2d49
- contract.name: ok: galntpool
- contract.code: ok: file verified, verified on Sourcify

## Other findings filed for this contract
- `galntpool-33a48e64-guardian-signatures` (this address) · PQ-5 · confirmed · Gallant bridge pool pays USDC out on forgeable Wormhole signatures — This pool holds liquidity providers' USDC and pays it to the recipient named in a Wormhole message. Wormhole accepts ECDSA signatures from 13 of 19 guardians. A quantum attacker who derives 13 guardian keys can take the pool's USDC and mint itself pool shares.

## Cited transactions
- none
