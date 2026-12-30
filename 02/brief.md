# zklighterstaterootupgradeverifier-54ceaef9-plonk-verifier
Status candidate · pattern PQ-7 · category classical-exposure · severity LOW (not judged) · study None
Contract 0x54ceaef9cd1e5c87827165d39c77e62bbfcca1c3 (ZkLighterStateRootUpgradeVerifier) · code verified · proxy of none · upgradeable no · admin none · block 26740000

## Claims (← the checks behind each)
- **title**: Lighter's used-up upgrade verifier would accept forged proofs ← no check
- **what**: Lighter's exchange used this contract once, to check a change of its state root during an upgrade. A quantum attacker could forge a proof that it accepts. That one use removed it from the exchange, so a proof accepted here changes nothing. A later upgrade could name it again. ← c1, live-tx, slot-empty, clears
- **evidence-1**: [Verify](https://etherscan.io/address/0x54ceaef9cd1e5c87827165d39c77e62bbfcca1c3#code) ends in a BN254 pairing check, which a quantum attacker can satisfy for a false statement. ← c1
- **evidence-2**: [The exchange](https://etherscan.io/address/0x3b4d794a66304f130a4db8f2551b0070dfcf5ca7#readProxyContract) clears this verifier after one use and refuses a state-root change while none is named; [the use](https://etherscan.io/tx/0x32e27cb6fc11031270f7c41cc679f02e5fb48182d67a8508d5a283a1fd9e1375) was at block 26,471,953. ← live-tx, slot-empty, clears
- **justification**: Shut: its one use cleared it from the exchange, and only the upgrade gatekeeper can name it again. ← c1, slot-empty, only-upgrade, main-verifier, master, gk-master, safe-threshold
- **action**: Never name this verifier again in an upgrade of the exchange. ← c1, only-upgrade, master, gk-master
- **notes**: updateStateRoot is open to an active validator. It asks stateRootUpgradeVerifier (slot 494) for a proof that the new root follows from the old, then sets the slot to zero; with the slot empty it reverts. Only the exchange's upgrade function fills the slot, and its gatekeeper calls that. The verifier is a gnark PLONK verifier over BN254, so the setup's trapdoor satisfies its pairing check for any statement. ← validator-only, team, slot-empty, before, clears, only-upgrade, target, main-verifier, master, gk-master, safe-threshold, safe-owners, notice
- **project**: project lighter ← team

## Checks, re-run on the node at the block
- `validator-only` says "only a validator may submit a root; a stranger's call reverts with ZkLighter_Governance_InvalidValidator()." (call 0x3b4d794a66304f130a4db8f2551b0070dfcf5ca7, data 0x7271277e000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001c00000000000000000000000000000000000000000000000000000000000000000, from 0x00000000000000000000000000000000000dead1, reverts_with 0xe4e4145d) → ok: reverted (eth_call: {'code': 3, 'message': 'execution reverted', 'data': '0xe4e4145d'})
- `c1` says 'the proof check ends in a BN254 pairing staticcall to precompile 0x08.' (source 0x54ceaef9cd1e5c87827165d39c77e62bbfcca1c3, file contracts/ZkLighterStateRootUpgradeVerifier.sol, line 891, has let l_success := staticcall(gas(), 8, mPtr, 0x180, 0x00, 0x20)) → ok: contracts/ZkLighterStateRootUpgradeVerifier.sol lines 891-891 (Sourcify): let l_success := staticcall(gas(), 8, mPtr, 0x180, 0x00, 0x20)
- `live-tx` says 'an updateStateRoot call through ZkLighter reached this verifier and succeeded, at block 26,471,953.' (tx 0x32e27cb6fc11031270f7c41cc679f02e5fb48182d67a8508d5a283a1fd9e1375, to 0x3b4d794a66304f130a4db8f2551b0070dfcf5ca7, ok true) → ok: block 26,471,953, to 0x3b4d794a66304f130a4db8f2551b0070dfcf5ca7, succeeded
- `team` says 'the verified source names the zkLighter team as author' (source 0x54ceaef9cd1e5c87827165d39c77e62bbfcca1c3, file contracts/interfaces/IZkLighterStateRootUpgradeVerifier.sol, line 6, has @author zkLighter Team) → ok: contracts/interfaces/IZkLighterStateRootUpgradeVerifier.sol lines 6-6 (Sourcify): /// @author zkLighter Team
- `slot-empty` says 'the exchange names no verifier for a state-root upgrade now' (storage 0x3b4d794a66304f130a4db8f2551b0070dfcf5ca7, slot 494, is 0x0000000000000000000000000000000000000000000000000000000000000000) → ok: 0x0000000000000000000000000000000000000000000000000000000000000000
- `before` says 'one block before its one use, the slot named this contract' (storage 0x3b4d794a66304f130a4db8f2551b0070dfcf5ca7, slot 494, at 26471952, is 0x00000000000000000000000054ceaef9cd1e5c87827165d39c77e62bbfcca1c3) → ok: 0x00000000000000000000000054ceaef9cd1e5c87827165d39c77e62bbfcca1c3
- `clears` says 'each use clears the slot, and without a verifier the call reverts' (source 0xabe5f0ea56cb91a7f6e18fe6905520c7935c250a, file AdditionalZkLighter.sol, line 57, has stateRootUpgradeVerifier = IZkLighterStateRootUpgradeVerifier(address(0));) → ok: contracts/AdditionalZkLighter.sol lines 57-57 (the run's source cache): stateRootUpgradeVerifier = IZkLighterStateRootUpgradeVerifier(address(0));
- `only-upgrade` says 'only an upgrade names a verifier there' (source 0xabe5f0ea56cb91a7f6e18fe6905520c7935c250a, file ZkLighter.sol, line 72, has stateRootUpgradeVerifier = IZkLighterStateRootUpgradeVerifier(_stateRootUpgradeVerifier);) → ok: contracts/ZkLighter.sol lines 72-72 (the run's source cache): stateRootUpgradeVerifier = IZkLighterStateRootUpgradeVerifier(_stateRootUpgradeVerifier);
- `target` says 'the exchange runs the code cited' (call 0x3b4d794a66304f130a4db8f2551b0070dfcf5ca7, fn getTarget()(address), is 0xabe5f0ea56cb91a7f6e18fe6905520c7935c250a) → ok: 0xabe5f0ea56cb91a7f6e18fe6905520c7935c250a
- `main-verifier` says 'the everyday state checks use another contract' (storage 0x3b4d794a66304f130a4db8f2551b0070dfcf5ca7, slot 4, is 0x000000000000000000000000ac3ce44b6ff4e402858c99d5699ff63131572baa) → ok: 0x000000000000000000000000ac3ce44b6ff4e402858c99d5699ff63131572baa
- `master` says "only the exchange's upgrade gatekeeper can change its code or settings" (call 0x3b4d794a66304f130a4db8f2551b0070dfcf5ca7, fn getMaster()(address), is 0x94da8a995d0d82ef0fe7e509c6d76c22603b6f67) → ok: 0x94da8a995d0d82ef0fe7e509c6d76c22603b6f67
- `gk-master` says "the gatekeeper's master is the Safe 0x97a90ec9" (call 0x94da8a995d0d82ef0fe7e509c6d76c22603b6f67, fn getMaster()(address), is 0x97a90ec950b6bcd9b190b566525b2bb92a2c03a2) → ok: 0x97a90ec950b6bcd9b190b566525b2bb92a2c03a2
- `safe-threshold` says 'that Safe needs 3 signatures' (call 0x97a90ec950b6bcd9b190b566525b2bb92a2c03a2, fn getThreshold()(uint256), is 3) → ok: 3
- `safe-owners` says 'of these owners' (call 0x97a90ec950b6bcd9b190b566525b2bb92a2c03a2, fn getOwners()(address[]), is ['0x2994d343b6b17ec23e9e4a08082184fd43f763a3', '0x67d6c2569ab98a1f535e36b3bab1fbd825fa536e', '0xa0b3781b830df57b1f018c434c58551c2fc6b3af', '0x6fee6cdd595d12ec6cd1803474b3615f1d2fb9ed', '0xf65f409d8f3fa3635287783256394d7eb7ad7835']) → ok: ('0x2994d343b6b17ec23e9e4a08082184fd43f763a3', '0x67d6c2569ab98a1f535e36b3bab1fbd825fa536e', '0xa0b3781b830df57b1f018c434c58551c2fc6b3af', '0x6fee6cdd595d12ec6cd1803474b3615f1d2fb9ed', '0xf65f409d8f3f
- `notice` says 'an upgrade waits three weeks unless the council cuts the notice' (call 0x94da8a995d0d82ef0fe7e509c6d76c22603b6f67, fn approvedUpgradeNoticePeriod()(uint256), is 1814400) → ok: 1814400

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 7,162 bytes
- contract.proxy_of: ok: empty
- contract.upgradeable: ok: no
- contract.admin: ok: empty
- contract.name: ok: zklighterstaterootupgradeverifier
- contract.code: ok: file verified, verified on Sourcify

## Other findings filed for this contract
- none

## Cited transactions
- 0x32e27cb6fc11031270f7c41cc679f02e5fb48182d67a8508d5a283a1fd9e1375: None → None  · failed: not traced: debug_traceTransaction: {'code': -32601, 'message': 'debug_traceTransaction is not available through the gateway'} · no precompile call
