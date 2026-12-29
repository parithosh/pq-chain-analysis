# swiftsource-5bd484dd-signer-quorum
Status candidate · pattern PQ-5 · category quantum-exposure · severity CRITICAL (not judged) · study None
Contract 0x5bd484dde8db2f79782edbc76f0c3c405d1ff350 (SwiftSource) · code verified · proxy of none · upgradeable no · admin none · block 26700000

## Claims (← the checks behind each)
- **title**: Swap source contract refunds orders on forgeable Wormhole guardian signatures ← no check
- **what**: This contract locks the tokens of users' cross-chain swap orders. It releases or refunds them on a Wormhole message, which needs ECDSA signatures of ten of 19 guardians. A quantum attacker who derives ten keys can release locked orders to itself. ← core, verify, ecdsa, quorum, balance-0, balance-1, unlock-pays
- **evidence-1**: [The contract](https://etherscan.io/address/0x5bd484dde8db2f79782edbc76f0c3c405d1ff350#code) acts on a message only after the Wormhole core verifies it. ← core, verify
- **evidence-2**: [The core](https://etherscan.io/address/0x3c3d457f1522d3540ab3325aa5f1864e34cba9d0#code) recovers each guardian signature with ecrecover; ten of 19 are enough. ← ecdsa, quorum
- **evidence-3**: [Mayan's guardian account](https://etherscan.io/address/0x5bd484dde8db2f79782edbc76f0c3c405d1ff350#code) can pause new orders, but no function changes the verifier of unlocks, and the contract is not a proxy. ← immutable, no-setter, fixed-core, pause-orders, refund-message
- **justification**: Forged guardian signatures release every open deposit; Mayan can pause new orders, but can't change the check. ← verify, immutable, ecdsa, core-upgrade, fixed-core, pause-orders
- **action**: Pause new orders, close the open ones, and move to a contract that checks post-quantum signatures. ← ecdsa
- **notes**: Each release path calls parseAndVerifyVM on the immutable core and checks the emitter, then pays the locked tokens. ← idx, core-proxy, core-upgrade, unlock-pays, not-paused, refund-core, refund-setter, fixed-core, pause-orders, refund-message, rescue-message
- **whose**: whose None ← balance-0, balance-1, lock-in, fees-out

## Checks, re-run on the node at the block
- `core` says 'the contract reads Wormhole core as its verifier' (call 0x5bd484dde8db2f79782edbc76f0c3c405d1ff350, fn wormhole()(address), is 0x98f3c9e6e3face36baad05fe09d375ef1464288b) → ok: 0x98f3c9e6e3face36baad05fe09d375ef1464288b
- `verify` says 'the contract accepts a message only after Wormhole verifies its guardian signatures' (source 0x5bd484dde8db2f79782edbc76f0c3c405d1ff350, file src/swift/SwiftSource.sol, line 259, has (vm, valid,reason) = wormhole.parseAndVerifyVM(encodedVm);) → ok: src/swift/SwiftSource.sol lines 259-259 (Sourcify): (vm, valid,reason) = wormhole.parseAndVerifyVM(encodedVm);
- `immutable` says 'the Wormhole verifier is fixed at construction' (source 0x5bd484dde8db2f79782edbc76f0c3c405d1ff350, file src/swift/SwiftSource.sol, line 30, has IWormhole public immutable wormhole;) → ok: src/swift/SwiftSource.sol lines 30-30 (Sourcify): IWormhole public immutable wormhole;
- `no-setter` says 'there is no external Wormhole setter' (selector 0x5bd484dde8db2f79782edbc76f0c3c405d1ff350, fn setWormhole(address), absent true) → ok: 0xd49f53b8 absent
- `ecdsa` says 'the core recovers each guardian signature with ecrecover' (source 0x3c3d457f1522d3540ab3325aa5f1864e34cba9d0, file /contracts/Messages.sol, line 93, has if(ecrecover(hash, sig.v, sig.r, sig.s) != guardianSet.keys[sig.guardianIndex]){) → ok: /contracts/Messages.sol lines 93-93 (the run's source cache): if(ecrecover(hash, sig.v, sig.r, sig.s) != guardianSet.keys[sig.guardianIndex]){
- `quorum` says 'how many signatures the guardians need' (call 0x98f3c9e6e3face36baad05fe09d375ef1464288b, fn quorum(uint256)(uint256), args ['19'], is 13) → ok: 13
- `idx` says 'the current guardian set is set 8' (call 0x98f3c9e6e3face36baad05fe09d375ef1464288b, fn getCurrentGuardianSetIndex()(uint32), is 8) → ok: 8
- `balance-0` says 'the contract holds this USDC balance' (call 0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48, fn balanceOf(address)(uint256), args ['0x5bd484dde8db2f79782edbc76f0c3c405d1ff350'], is 649525280) → ok: 649525280
- `balance-1` says 'the contract holds this WETH balance' (call 0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2, fn balanceOf(address)(uint256), args ['0x5bd484dde8db2f79782edbc76f0c3c405d1ff350'], is 21979302483198922) → ok: 21979302483198922
- `core-proxy` says 'the Wormhole core is a proxy of the implementation 0x3c3d457f' (storage 0x98f3c9e6e3face36baad05fe09d375ef1464288b, slot 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc, is 0x0000000000000000000000003c3d457f1522d3540ab3325aa5f1864e34cba9d0) → ok: 0x0000000000000000000000003c3d457f1522d3540ab3325aa5f1864e34cba9d0
- `core-upgrade` says 'the core upgrades on a governance message its guardians sign' (source 0x3c3d457f1522d3540ab3325aa5f1864e34cba9d0, file /contracts/Governance.sol, line 27, has function submitContractUpgrade(bytes memory _vm) public {) → ok: /contracts/Governance.sol lines 27-27 (the run's source cache): function submitContractUpgrade(bytes memory _vm) public {
- `lock-in` says "an order locks its trader's tokens in the contract" (source 0x5bd484dde8db2f79782edbc76f0c3c405d1ff350, file src/swift/SwiftSource.sol, line 87, has amountIn = pullTokensFrom(tokenIn, amountIn, msg.sender);) → ok: src/swift/SwiftSource.sol lines 87-87 (Sourcify): amountIn = pullTokensFrom(tokenIn, amountIn, msg.sender);
- `fees-out` says 'fees leave for the fee manager when an order unlocks, so what stays is locked orders' (source 0x5bd484dde8db2f79782edbc76f0c3c405d1ff350, file src/swift/SwiftSource.sol, line 242, has try IERC20(tokenIn).transfer(address(feeManager), totalFee) {} catch {}) → ok: src/swift/SwiftSource.sol lines 242-242 (Sourcify): try IERC20(tokenIn).transfer(address(feeManager), totalFee) {} catch {}
- `unlock-pays` says "an unlock pays the order's tokens to the receiver the message names" (source 0x5bd484dde8db2f79782edbc76f0c3c405d1ff350, file src/swift/SwiftSource.sol, line 245, has IERC20(tokenIn).safeTransfer(receiver, deNormalizeAmount(netAmount, decimals));) → ok: src/swift/SwiftSource.sol lines 245-245 (Sourcify): IERC20(tokenIn).safeTransfer(receiver, deNormalizeAmount(netAmount, decimals));
- `not-paused` says 'the contract is not paused; the flag gates only new orders' (call 0x5bd484dde8db2f79782edbc76f0c3c405d1ff350, fn paused()(bool), is false) → ok: False
- `refund-core` says 'fast refunds use the same Wormhole core' (call 0x5bd484dde8db2f79782edbc76f0c3c405d1ff350, fn refundVerifier()(address), is 0x98f3c9e6e3face36baad05fe09d375ef1464288b) → ok: 0x98f3c9e6e3face36baad05fe09d375ef1464288b
- `refund-setter` says 'the refund verifier can be replaced on a Wormhole message; the unlock verifier cannot' (source 0x5bd484dde8db2f79782edbc76f0c3c405d1ff350, file src/swift/SwiftSource.sol, line 417, has function setRefundVerifier(bytes memory encodedVm) public {) → ok: src/swift/SwiftSource.sol lines 417-417 (Sourcify): function setRefundVerifier(bytes memory encodedVm) public {
- `fixed-core` says 'the core bridge address is fixed at construction' (source 0x5bd484dde8db2f79782edbc76f0c3c405d1ff350, file SwiftSource.sol, line 30, has IWormhole public immutable wormhole;) → ok: src/swift/SwiftSource.sol lines 30-30 (Sourcify): IWormhole public immutable wormhole;
- `pause-orders` says 'a pause is checked when an order is created' (source 0x5bd484dde8db2f79782edbc76f0c3c405d1ff350, file SwiftSource.sol, line 79, has if (paused) {) → ok: src/swift/SwiftSource.sol lines 79-79 (Sourcify): if (paused) {
- `refund-message` says 'a refund needs a verified message too' (source 0x5bd484dde8db2f79782edbc76f0c3c405d1ff350, file SwiftSource.sol, line 259, has wormhole.parseAndVerifyVM(encodedVm);) → ok: src/swift/SwiftSource.sol lines 259-259 (Sourcify): (vm, valid,reason) = wormhole.parseAndVerifyVM(encodedVm);
- `rescue-message` says "the guardian account's rescue needs a verified message too" (source 0x5bd484dde8db2f79782edbc76f0c3c405d1ff350, file SwiftSource.sol, line 386, has IWormhole(wormhole).parseAndVerifyVM(encodedVm);) → ok: src/swift/SwiftSource.sol lines 386-386 (Sourcify): (IWormhole.VM memory vm, bool valid, string memory reason) = IWormhole(wormhole).parseAndVerifyVM(encodedVm);

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 22,504 bytes
- contract.proxy_of: ok: empty
- contract.upgradeable: ok: no
- contract.admin: ok: empty
- contract.name: ok: swiftsource
- contract.code: ok: file verified, verified on Sourcify

## Other findings filed for this contract
- `swiftsource-5bd484dd-rotate-signer-before-migrating` (this address) · PQ-17 · confirmed · SwiftSource refunds stop if Wormhole guardians take real code — This contract holds users' deposits for cross-chain swaps until a Wormhole message releases them. Once seven of the 19 guardians' accounts take real code, no message passes, because whoever submits it can't make a guardian vouch. Open deposits lock, unless Mayan has set a refund verifier that works.

## Cited transactions
- none
