# thresholdverifier-1f5bd767-rotate-signer-before-migrating
Status candidate · pattern PQ-17 · category migration-notice · severity CRITICAL (not judged) · study None
Contract 0x1f5bd7674b7486a6db574127ddfda18ff055d737 (ThresholdVerifier) · code verified · proxy of none · upgradeable no · admin none · block 26720000

## Claims (← the checks behind each)
- **title**: Bridge payouts stop once either of two signers' accounts takes real code ← no check
- **what**: This contract checks signatures for the Octo bridge: its payouts need both signers. Each signature is checked with ecrecover only. Once either signer's account takes real code, payouts stop, and so does replacing a signer, which needs both signatures too. ← signers, threshold, recover, refuse, rotate, payout, payout-ver, amended
- **evidence-1**: The [source](https://etherscan.io/address/0x1f5bd7674b7486a6db574127ddfda18ff055d737#code) recovers each signature with ecrecover and refuses anyone but its [two signers](https://etherscan.io/address/0x1f5bd7674b7486a6db574127ddfda18ff055d737#readContract); both must sign. ← signers, threshold, recover
- **evidence-2**: [propose_rotation](https://etherscan.io/address/0x1f5bd7674b7486a6db574127ddfda18ff055d737#code) takes new signers only with the present signers' signatures; there is no owner and no upgrade. ← rotate, no-owner, not-a-proxy, no-upgrade-to, no-upgrade-call, no-delegatecall
- **evidence-3**: The [payout contract](https://etherscan.io/address/0x07a355e00eab935ef06ecb229fe5bd7374c9da5d#code) and the [escrow](https://etherscan.io/address/0x2cc027eb8e0bdc04f17cfbd46079f3861cc64426#code) name this verifier in their code. ← payout, payout-ver, settle, settle-ver
- **justification**: Both signers must sign every payout and any change of signers, so one with real code locks the bridge's funds. ← signers, threshold, refuse, rotate, amended
- **action**: Rotate to new keys, or to a set with a spare signer, before either signer's account takes real code. ← threshold, rotate
- **notes**: _verify (line 113) loops over the signatures, calls ecrecover on each, and returns False when one recovers to the zero address or to an address that is not a signer. With a threshold of 2 and two signers, it needs both. propose_rotation and cancel_rotation call the same check, and execute_rotation installs a set already proposed. V1Executor.execute pays a recipient out of the bridge's own tokens, and nothing else moves them, so whatever it holds locks when the verifier refuses. V1Source.settle pays the solver who filled an order; without it the order's sender takes the deposit back after the deadline (refund_expired), so the solver loses what it paid out. Anyone may submit the signatures. Under the amended EIP-8151 a signer with real code recovers to nothing unless its code vouched in the same transaction, which the submitter can't bring about: third-party. ← signers, threshold, recover, refuse, rotate, payout, payout-ver, settle, settle-ver, expired, code-1, code-2, eth-verifier, eth-payout, eth-escrow, no-owner, not-a-proxy, no-upgrade-to, no-upgrade-call, no-delegatecall, received

## Checks, re-run on the node at the block
- `signers` says 'the verifier has two signers' (call 0x1f5bd7674b7486a6db574127ddfda18ff055d737, fn get_signers()(address[]), is ['0x024fbb647d3d7e593c5b4d72bc3da1a219d98902', '0x3baecfb55c0d65da48e53f2c78cd7f2921d9a5bb']) → ok: ('0x024fbb647d3d7e593c5b4d72bc3da1a219d98902', '0x3baecfb55c0d65da48e53f2c78cd7f2921d9a5bb')
- `threshold` says 'both must sign' (call 0x1f5bd7674b7486a6db574127ddfda18ff055d737, fn threshold()(uint256), is 2) → ok: 2
- `recover` says 'each signature is recovered with ecrecover and nothing else' (source 0x1f5bd7674b7486a6db574127ddfda18ff055d737, file contracts/ThresholdVerifier.vy, line 134, has a: address = ecrecover(digest, v, r, s)) → ok: contracts/ThresholdVerifier.vy lines 134-134 (the run's source cache): a: address = ecrecover(digest, v, r, s)
- `refuse` says 'an empty recovery is refused, as is any address that is not a signer' (source 0x1f5bd7674b7486a6db574127ddfda18ff055d737, file contracts/ThresholdVerifier.vy, lines [135, 136], has if a == empty(address) or not self.is_signer[a]:) → ok: contracts/ThresholdVerifier.vy lines 135-136 (the run's source cache): if a == empty(address) or not self.is_signer[a]: return False
- `rotate` says "a new set of signers needs the present set's signatures" (source 0x1f5bd7674b7486a6db574127ddfda18ff055d737, file contracts/ThresholdVerifier.vy, lines [198, 212], has assert self._verify(self._digest(TAG_ROTATE_PROPOSE, ph), sigs), "bad threshold sig") → ok: contracts/ThresholdVerifier.vy lines 198-212 (the run's source cache): def propose_rotation( new_signers: DynArray[address, MAX_SIGNERS], new_threshold: uint256, nonce: uint256, sigs: DynArra
- `payout` says "the payout contract pays only on this verifier's answer" (source 0x07a355e00eab935ef06ecb229fe5bd7374c9da5d, file contracts/V1Executor.vy, line 93, has assert extcall VERIFIER.verify_action(TAG_EXEC, ph, sigs), "bad exec sig") → ok: contracts/V1Executor.vy lines 93-93 (the run's source cache): assert extcall VERIFIER.verify_action(TAG_EXEC, ph, sigs), "bad exec sig"
- `payout-ver` says 'the payout contract trusts this verifier' (call 0x07a355e00eab935ef06ecb229fe5bd7374c9da5d, fn VERIFIER()(address), is 0x1f5bd7674b7486a6db574127ddfda18ff055d737) → ok: 0x1f5bd7674b7486a6db574127ddfda18ff055d737
- `settle` says "the escrow pays the solver only on this verifier's answer" (source 0x2cc027eb8e0bdc04f17cfbd46079f3861cc64426, file contracts/V1Source.vy, line 269, has assert extcall VERIFIER.verify_action(TAG_SETTLE, ph, sigs), "bad settle sig") → ok: contracts/V1Source.vy lines 269-269 (the run's source cache): assert extcall VERIFIER.verify_action(TAG_SETTLE, ph, sigs), "bad settle sig"
- `settle-ver` says 'the escrow trusts this verifier' (call 0x2cc027eb8e0bdc04f17cfbd46079f3861cc64426, fn VERIFIER()(address), is 0x1f5bd7674b7486a6db574127ddfda18ff055d737) → ok: 0x1f5bd7674b7486a6db574127ddfda18ff055d737
- `expired` says 'the sender of a deposit gets it back after its deadline, with no signature' (source 0x2cc027eb8e0bdc04f17cfbd46079f3861cc64426, file contracts/V1Source.vy, lines [301, 309], has self._push_exact(d.token, d.sender, d.amount)) → ok: contracts/V1Source.vy lines 301-309 (the run's source cache): @external @nonreentrant def refund_expired(nonce: uint256): d: Deposit = self.deposits[nonce] assert d.status == STATUS_
- `code-1` says 'the first signer is a plain account today' (code 0x024fbb647d3d7e593c5b4d72bc3da1a219d98902, is empty) → ok: empty, 0 bytes
- `code-2` says 'so is the second' (code 0x3baecfb55c0d65da48e53f2c78cd7f2921d9a5bb, is empty) → ok: empty, 0 bytes
- `amended` says "ecrecover returns nothing for an account with real code unless that account's own code vouched earlier in the transaction" (ref https://github.com/ethereum/EIPs/blob/aa898f9d7fb96663cb153d90f97319749a0bffa0/EIPS/eip-8151.md) → skip: a written record, not re-run
- `eth-verifier` says 'the verifier holds no ETH' (call 0xca11bde05977b3631167028862be2a173976ca11, fn getEthBalance(address)(uint256), args ['0x1f5bd7674b7486a6db574127ddfda18ff055d737'], is 0) → ok: 0
- `eth-payout` says 'the payout contract holds no ETH' (call 0xca11bde05977b3631167028862be2a173976ca11, fn getEthBalance(address)(uint256), args ['0x07a355e00eab935ef06ecb229fe5bd7374c9da5d'], is 0) → ok: 0
- `eth-escrow` says 'the escrow holds no ETH' (call 0xca11bde05977b3631167028862be2a173976ca11, fn getEthBalance(address)(uint256), args ['0x2cc027eb8e0bdc04f17cfbd46079f3861cc64426'], is 0) → ok: 0
- `no-owner` says 'the contract has no owner' (selector 0x1f5bd7674b7486a6db574127ddfda18ff055d737, fn owner(), absent true) → ok: 0x8da5cb5b absent
- `not-a-proxy` says 'no implementation is stored: it is not an EIP-1967 proxy' (storage 0x1f5bd7674b7486a6db574127ddfda18ff055d737, slot 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc, is 0) → ok: 0x0000000000000000000000000000000000000000000000000000000000000000
- `no-upgrade-to` says 'it has no upgradeTo function' (selector 0x1f5bd7674b7486a6db574127ddfda18ff055d737, fn upgradeTo(address), absent true) → ok: 0x3659cfe6 absent
- `no-upgrade-call` says 'nor an upgradeToAndCall function' (selector 0x1f5bd7674b7486a6db574127ddfda18ff055d737, fn upgradeToAndCall(address,bytes), absent true) → ok: 0x4f1ef286 absent
- `no-delegatecall` says 'its code never hands a call over to other code (no GAS, DELEGATECALL in it)' (bytecode 0x1f5bd7674b7486a6db574127ddfda18ff055d737, has 5af4, absent true) → ok: absent in 5,916 bytes
- `received` says 'every token that the verifier, the payout contract and the escrow ever received up to the block: none' (ref https://github.com/ethereum/pq-chain-analysis/blob/486a462b260f009037f976607707675d94d752ba/holdings/README.md) → skip: a written record, not re-run

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 5,916 bytes
- contract.proxy_of: ok: empty
- contract.upgradeable: ok: no
- contract.admin: ok: empty
- contract.name: ok: thresholdverifier
- contract.code: ok: file verified, verified on Sourcify

## Other findings filed for this contract
- none

## Cited transactions
- none
