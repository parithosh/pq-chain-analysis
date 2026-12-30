# desertverifier-ec6b495b-plonk-verifier
Status candidate · pattern PQ-7 · category classical-exposure · severity LOW (not judged) · study None
Contract 0xec6b495b02f506fd3027e9235465f3d163c06fdc (DesertVerifier) · code verified · proxy of none · upgradeable no · admin none · block 26740000

## Claims (← the checks behind each)
- **title**: Lighter no longer uses this exit verifier, which forged proofs would pass ← no check
- **what**: Lighter's exchange once asked this contract to check users' exit proofs. A quantum attacker could forge a proof that it accepts. The exchange has since named another verifier, so a proof accepted here pays nothing. An upgrade of the exchange could name it again. ← c1, c2, desert-slot, uses-slot
- **evidence-1**: [check_pairing_kzg](https://etherscan.io/address/0xec6b495b02f506fd3027e9235465f3d163c06fdc#code) accepts a proof on the result of a BN254 pairing check, which a quantum attacker can satisfy for a false statement. ← c1
- **evidence-2**: [The exchange](https://etherscan.io/address/0x3b4d794a66304f130a4db8f2551b0070dfcf5ca7#readProxyContract) asks only the verifier in its storage slot 5, which now holds [another contract](https://etherscan.io/address/0x8f9e35d7d6daee0b0abfe3d3a384f8db3071f68c). ← c2, desert-slot, uses-slot
- **justification**: Shut: the exchange names another exit verifier, and only its upgrade gatekeeper can name this one again. ← c1, desert-slot, only-upgrade, current-code, master, gk-master, safe-threshold
- **action**: Never name this verifier again in an upgrade of the exchange. ← c1, only-upgrade, master, gk-master
- **notes**: The verifier is a gnark PLONK verifier over BN254: the folded KZG openings end in one pairing call to precompile 8. Whoever knows the setup's trapdoor can satisfy it for any statement. The exchange calls desertVerifier.Verify when a user exits in desert mode; desertVerifier is slot 5. It held this contract at block 26,590,000, after 0x97521058, and 0x8f9e35d7 by block 26,700,000. The slot is written only in the exchange's upgrade function, which its gatekeeper calls. ← team, desert-slot, uses-slot, only-upgrade, target, current-code, before, master, gk-master, safe-threshold, safe-owners, notice
- **project**: project lighter ← team

## Checks, re-run on the node at the block
- `c1` says 'check_pairing_kzg calls the BN254 pairing precompile 0x08 to decide the proof.' (source 0xec6b495b02f506fd3027e9235465f3d163c06fdc, file contracts/DesertVerifier.sol, line 904, has let l_success := staticcall(gas(), 8, mPtr, 0x180, 0x00, 0x20)) → ok: contracts/DesertVerifier.sol lines 904-904 (Sourcify): let l_success := staticcall(gas(), 8, mPtr, 0x180, 0x00, 0x20)
- `c2` says 'KZG folding uses the BN254 scalar-multiplication precompile 0x07.' (source 0xec6b495b02f506fd3027e9235465f3d163c06fdc, file contracts/DesertVerifier.sol, line 860, has let check_staticcall := staticcall(gas(), 7, folded_evals_commit, 0x60, folded_evals_commit, 0x40)) → ok: contracts/DesertVerifier.sol lines 860-860 (Sourcify): let check_staticcall := staticcall(gas(), 7, folded_evals_commit, 0x60, folded_evals_commit, 0x40)
- `team` says 'the verified source names the zkLighter team as author' (source 0xec6b495b02f506fd3027e9235465f3d163c06fdc, file contracts/DesertVerifier.sol, line 24, has @author zkLighter Team) → ok: contracts/DesertVerifier.sol lines 24-24 (Sourcify): /// @author zkLighter Team
- `desert-slot` says "the exchange's exit verifier is 0x8f9e35d7, not this contract" (storage 0x3b4d794a66304f130a4db8f2551b0070dfcf5ca7, slot 5, is 0x0000000000000000000000008f9e35d7d6daee0b0abfe3d3a384f8db3071f68c) → ok: 0x0000000000000000000000008f9e35d7d6daee0b0abfe3d3a384f8db3071f68c
- `uses-slot` says 'an exit asks only the verifier in that slot' (source 0xabe5f0ea56cb91a7f6e18fe6905520c7935c250a, file ZkLighter.sol, line 234, has bool success = desertVerifier.Verify(proof, inputs);) → ok: contracts/ZkLighter.sol lines 234-234 (the run's source cache): bool success = desertVerifier.Verify(proof, inputs);
- `only-upgrade` says 'only an upgrade writes that slot' (source 0xabe5f0ea56cb91a7f6e18fe6905520c7935c250a, file ZkLighter.sol, line 65, has desertVerifier = IDesertVerifier(_desertVerifier);) → ok: contracts/ZkLighter.sol lines 65-65 (the run's source cache): desertVerifier = IDesertVerifier(_desertVerifier);
- `target` says 'the exchange runs the code cited' (call 0x3b4d794a66304f130a4db8f2551b0070dfcf5ca7, fn getTarget()(address), is 0xabe5f0ea56cb91a7f6e18fe6905520c7935c250a) → ok: 0xabe5f0ea56cb91a7f6e18fe6905520c7935c250a
- `current-code` says 'the exit verifier in use has code, so exits have a check to pass without this one' (code 0x8f9e35d7d6daee0b0abfe3d3a384f8db3071f68c, is contract) → ok: contract, 7,964 bytes
- `before` says 'at an earlier block the slot named this contract' (storage 0x3b4d794a66304f130a4db8f2551b0070dfcf5ca7, slot 5, at 26590000, is 0x000000000000000000000000ec6b495b02f506fd3027e9235465f3d163c06fdc) → ok: 0x000000000000000000000000ec6b495b02f506fd3027e9235465f3d163c06fdc
- `master` says "only the exchange's upgrade gatekeeper can change its code or settings" (call 0x3b4d794a66304f130a4db8f2551b0070dfcf5ca7, fn getMaster()(address), is 0x94da8a995d0d82ef0fe7e509c6d76c22603b6f67) → ok: 0x94da8a995d0d82ef0fe7e509c6d76c22603b6f67
- `gk-master` says "the gatekeeper's master is the Safe 0x97a90ec9" (call 0x94da8a995d0d82ef0fe7e509c6d76c22603b6f67, fn getMaster()(address), is 0x97a90ec950b6bcd9b190b566525b2bb92a2c03a2) → ok: 0x97a90ec950b6bcd9b190b566525b2bb92a2c03a2
- `safe-threshold` says 'that Safe needs 3 signatures' (call 0x97a90ec950b6bcd9b190b566525b2bb92a2c03a2, fn getThreshold()(uint256), is 3) → ok: 3
- `safe-owners` says 'of these owners' (call 0x97a90ec950b6bcd9b190b566525b2bb92a2c03a2, fn getOwners()(address[]), is ['0x2994d343b6b17ec23e9e4a08082184fd43f763a3', '0x67d6c2569ab98a1f535e36b3bab1fbd825fa536e', '0xa0b3781b830df57b1f018c434c58551c2fc6b3af', '0x6fee6cdd595d12ec6cd1803474b3615f1d2fb9ed', '0xf65f409d8f3fa3635287783256394d7eb7ad7835']) → ok: ('0x2994d343b6b17ec23e9e4a08082184fd43f763a3', '0x67d6c2569ab98a1f535e36b3bab1fbd825fa536e', '0xa0b3781b830df57b1f018c434c58551c2fc6b3af', '0x6fee6cdd595d12ec6cd1803474b3615f1d2fb9ed', '0xf65f409d8f3f
- `notice` says 'an upgrade waits three weeks unless the council cuts the notice' (call 0x94da8a995d0d82ef0fe7e509c6d76c22603b6f67, fn approvedUpgradeNoticePeriod()(uint256), is 1814400) → ok: 1814400

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 7,263 bytes
- contract.proxy_of: ok: empty
- contract.upgradeable: ok: no
- contract.admin: ok: empty
- contract.name: ok: desertverifier
- contract.code: ok: file verified, verified on Sourcify

## Other findings filed for this contract
- none

## Cited transactions
- none
