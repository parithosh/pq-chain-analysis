# wormholeoracle-940a87f1-rotate-signer-before-migrating
Status candidate · pattern PQ-17 · category migration-notice · severity CRITICAL (not judged) · study eip-8151-impact
Contract 0x940a87f18ceb24e58c447851cbb3a57c6fa8d52c (WormholeOracle) · code verified · proxy of none · upgradeable no · admin 0x712e90032d8f44be276a903e1769d64dd1c7f45a · block 26438999

## Claims (← the checks behind each)
- **title**: Solvers who delivered go unpaid if Wormhole guardians take real code ← no check
- **what**: Escrows that use this oracle pay a solver once Wormhole guardians signed that it delivered on the other chain. Nobody can make a guardian vouch: if seven of the 19 take real code, no proof passes, users are refunded at expiry and a solver that already delivered isn't paid. ← ecdsa, invalid, match, set, wormhole, x-store, x-ask, x-pay, x-quorum, x-refund-expiry, x-refund-user
- **evidence-1**: [verifySignatures](https://etherscan.io/address/0x940a87f18ceb24e58c447851cbb3a57c6fa8d52c#code) recovers each signature with ecrecover and reverts unless it equals the guardian key at its index. ← ecdsa, invalid, match
- **justification**: If seven guardians' accounts take real code, solvers who delivered aren't paid; only guardians can change keys first. ← ecdsa, match, set, x-store, x-ask, x-pay, x-quorum, x-refund-expiry, x-refund-user
- **action**: Have solvers settle open orders, and let new orders name another oracle, before seven guardians take real code. ← x-ask, x-refund-user
- **notes**: receiveMessage calls parseAndVerifyVM, which reads the guardian set from the Wormhole core contract (immutable WORMHOLE_STATE) and runs verifySignatures: ecrecover per signature, revert if zero (InvalidSignatory) or if it differs from the key at the given index (VMSignatureInvalid). Under EIP-8151 ecrecover returns nothing for a guardian account with real code, so any VAA carrying that guardian's signature reverts; a relayer can use other guardians' signatures as long as the count meets quorum. Anyone may send receiveMessage with a signed message. The solver loses: it has delivered, and the escrow asks only this oracle, which the order names. The one who loses can't make the signer vouch, and no function called directly replaces it: unfixed third-party (patterns.md, PQ-17). Rated CRITICAL, like contract-705d9f3f: people who did nothing lose funds, and the only change is a guardian set the guardians sign themselves. ← x-store, x-ask, x-pay, x-quorum, x-refund-expiry, x-refund-user

## Checks, re-run on the node at the block
- `ecdsa` says 'each guardian signature is recovered with ecrecover' (source 0x940a87f18ceb24e58c447851cbb3a57c6fa8d52c, file src/integrations/oracles/wormhole/external/callworm/WormholeVerifier.sol, line 124, has address signatory = ecrecover(hash, v, r, s);) → ok: src/integrations/oracles/wormhole/external/callworm/WormholeVerifier.sol lines 124-124 (Sourcify): address signatory = ecrecover(hash, v, r, s);
- `invalid` says 'an empty recovery reverts the message' (source 0x940a87f18ceb24e58c447851cbb3a57c6fa8d52c, file src/integrations/oracles/wormhole/external/callworm/WormholeVerifier.sol, line 128, has if (signatory == address(0)) revert InvalidSignatory();) → ok: src/integrations/oracles/wormhole/external/callworm/WormholeVerifier.sol lines 128-128 (Sourcify): if (signatory == address(0)) revert InvalidSignatory();
- `match` says 'the recovered address must equal the guardian key at that index' (source 0x940a87f18ceb24e58c447851cbb3a57c6fa8d52c, file src/integrations/oracles/wormhole/external/callworm/WormholeVerifier.sol, line 144, has if (signatory != guardianSet.keys[guardianIndex]) revert VMSignatureInvalid();) → ok: src/integrations/oracles/wormhole/external/callworm/WormholeVerifier.sol lines 144-144 (Sourcify): if (signatory != guardianSet.keys[guardianIndex]) revert VMSignatureInvalid();
- `set` says 'the guardian set is read from the Wormhole contract' (source 0x940a87f18ceb24e58c447851cbb3a57c6fa8d52c, file src/integrations/oracles/wormhole/external/callworm/WormholeVerifier.sol, line 55, has getGuardianSet(guardianSetIndex);) → ok: src/integrations/oracles/wormhole/external/callworm/WormholeVerifier.sol lines 55-55 (Sourcify): Structs.GuardianSet memory guardianSet = getGuardianSet(guardianSetIndex);
- `wormhole` says "the oracle points at Wormhole's core contract" (call 0x940a87f18ceb24e58c447851cbb3a57c6fa8d52c, fn WORMHOLE()(address), args [], is 0x98f3c9e6E3fAce36bAAd05FE09d375Ef1464288B) → ok: 0x98f3c9e6e3face36baad05fe09d375ef1464288b
- `x-store` says 'a verified message marks the fill as proven' (source 0x940a87f18ceb24e58c447851cbb3a57c6fa8d52c, file src/integrations/oracles/wormhole/WormholeOracle.sol, line 97, has _attestations[remoteChainId][remoteSenderIdentifier][application][payloadHash] = true;) → ok: src/integrations/oracles/wormhole/WormholeOracle.sol lines 97-97 (Sourcify): _attestations[remoteChainId][remoteSenderIdentifier][application][payloadHash] = true;
- `x-ask` says "the escrow asks the order's oracle for the proof" (source 0x00fc00edbe7c003b006f870068c548940000223e, file src/input/escrow/InputSettlerEscrowLIFI.sol, line 77, has IInputOracle(inputOracle).efficientRequireProven(proofSeries);) → ok: src/input/escrow/InputSettlerEscrowLIFI.sol lines 77-77 (Sourcify): IInputOracle(inputOracle).efficientRequireProven(proofSeries);
- `x-pay` says 'the escrow then pays the deposit out' (source 0x00fc00edbe7c003b006f870068c548940000223e, file src/input/escrow/InputSettlerEscrow.sol, line 622, has SafeERC20.safeTransfer(IERC20(token), destination, amount);) → ok: src/input/escrow/InputSettlerEscrow.sol lines 622-622 (Sourcify): SafeERC20.safeTransfer(IERC20(token), destination, amount);
- `x-quorum` says 'a message needs 13 of 19 guardian signatures' (call 0x98f3c9e6e3face36baad05fe09d375ef1464288b, fn quorum(uint256)(uint256), args ['19'], is 13, at 26700000) → ok: 13
- `x-refund-expiry` says 'refund needs only that the order has expired' (source 0x00fc00edbe7c003b006f870068c548940000223e, file src/input/escrow/InputSettlerEscrow.sol, line 443, has _validateTimestampHasPassed(order.expires);) → ok: src/input/escrow/InputSettlerEscrow.sol lines 443-443 (Sourcify): _validateTimestampHasPassed(order.expires);
- `x-refund-user` says 'the refund pays the inputs back to the order user' (source 0x00fc00edbe7c003b006f870068c548940000223e, file src/input/escrow/InputSettlerEscrow.sol, line 446, has _resolveLock(orderId, order.inputs, order.user, OrderStatus.Refunded);) → ok: src/input/escrow/InputSettlerEscrow.sol lines 446-446 (Sourcify): _resolveLock(orderId, order.inputs, order.user, OrderStatus.Refunded);

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 8,986 bytes
- contract.proxy_of: ok: empty
- contract.upgradeable: ok: no
- contract.admin: ok: 0x712e90032d8f44be276a903e1769d64dd1c7f45a
- contract.name: ok: wormholeoracle
- contract.code: ok: file verified, verified on Sourcify

## Other findings filed for this contract
- `wormholeoracle-940a87f1-guardian-signatures` (this address) · PQ-5 · confirmed · LI.FI intent escrow pays solvers on forgeable Wormhole signatures — This oracle tells LI.FI's intent escrow that an order was filled on another chain. It counts Wormhole's guardians itself: 13 of 19 ECDSA signatures. A quantum attacker who derives 13 guardian keys can prove false fills and collect every open deposit whose order names this oracle.

## Cited transactions
- none
