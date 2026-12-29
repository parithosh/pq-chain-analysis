# multisigpool-2fd7d4a4-fixed-signer
Status candidate · pattern PQ-17 · category migration-notice · severity CRITICAL (not judged) · study eip-8151-impact
Contract 0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22 (MultiSigPool) · code verified · proxy of none · upgradeable no · admin none · block 26438999

## Claims (← the checks behind each)
- **title**: Users' pool deposits lock once one fixed signer takes real code ← no check
- **what**: The pool keeps users' USDC and pays out on orders signed by all three fixed signers; any caller may send an order, so users send theirs. Once one signer's account takes real code, withdrawals fail: a warm signer does not help, and only the signers' own accounts can vouch. It holds no ETH or USDC. ← s3, three, fixed, rec, two, allowed, keep, open, eth, usdc
- **evidence-1**: [withdrawETH](https://etherscan.io/address/0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22#code) recovers each signature with ECDSA and requires a stored signer; the signers cannot be changed. ← fixed, rec, allowed
- **justification**: Users send the fixed signers' orders; only the signers' own accounts can vouch, and nothing replaces them. ← fixed, rec, allowed, keep, open
- **action**: Pay out deposits before any signer's account takes real code, or move users to a pool whose signers can be replaced. ← s0, s1, s2, rec, two
- **notes**: withdrawETH, withdrawErc20 and factTransferErc20 each require the three signatures (line 169, 214, 260), all from different signers, recover each with ECDSA.recover (line 178, 223, 269) and require the recovered address to be in the stored signers list (line 180, 225, 271). signers is set once in the constructor to exactly three distinct addresses (lines 71-76) and no function writes it; the contract has no owner, admin, upgrade or other exit. deposit() pulls USDC (or swaps another token to USDC through 1inch) into the pool itself and only emits an event (lines 107-146), so deposits stay here. OpenZeppelin ECDSA calls ecrecover with all gas, so nothing fails under the change with nobody migrating. At the block the three signers are accounts without code; the pool holds 0 ETH and 0 USDC. ← c0, c1, c2
- **whose**: whose None ← keep

## Checks, re-run on the node at the block
- `s0` says 'signer 0' (call 0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22, fn signers(uint256)(address), args [0], is 0x015155d9f7bb601fbf25084c106531c759c05379) → ok: 0x015155d9f7bb601fbf25084c106531c759c05379
- `s1` says 'signer 1' (call 0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22, fn signers(uint256)(address), args [1], is 0x53203bdbd2f17d9ccc8dd5fd7d4124a7abd4277c) → ok: 0x53203bdbd2f17d9ccc8dd5fd7d4124a7abd4277c
- `s2` says 'signer 2' (call 0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22, fn signers(uint256)(address), args [2], is 0xfa85bea9b0f2d9540040118beacbad7258f45d81) → ok: 0xfa85bea9b0f2d9540040118beacbad7258f45d81
- `s3` says 'only three signers' (call 0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22, fn signers(uint256)(address), args [3], reverts true) → ok: reverted (eth_call: {'code': 3, 'message': 'execution reverted', 'data': '0x'})
- `c0` says 'signer 0 has no code' (code 0x015155d9f7bb601fbf25084c106531c759c05379, is empty) → ok: empty, 0 bytes
- `c1` says 'signer 1 has no code' (code 0x53203bdbd2f17d9ccc8dd5fd7d4124a7abd4277c, is empty) → ok: empty, 0 bytes
- `c2` says 'signer 2 has no code' (code 0xfa85bea9b0f2d9540040118beacbad7258f45d81, is empty) → ok: empty, 0 bytes
- `three` says 'three signers set in the constructor' (source 0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22, file contracts/core/MultiSigPool.sol, line 71, has require(allowedSigners.length == 3) → ok: contracts/core/MultiSigPool.sol lines 71-71 (Sourcify): require(allowedSigners.length == 3, "invalid allSigners length");
- `fixed` says 'the signers have no setter' (source 0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22, file contracts/core/MultiSigPool.sol, line 62, has Signers CANNOT be changed once they are set) → ok: contracts/core/MultiSigPool.sol lines 62-62 (Sourcify): * Signers CANNOT be changed once they are set
- `rec` says 'each withdrawal signature is recovered with ECDSA' (source 0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22, file contracts/core/MultiSigPool.sol, line 178, has address signer = ECDSA.recover(operationHash, signatures[index]);) → ok: contracts/core/MultiSigPool.sol lines 178-178 (Sourcify): address signer = ECDSA.recover(operationHash, signatures[index]);
- `two` says 'how many signatures a withdrawal needs' (source 0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22, file contracts/core/MultiSigPool.sol, lines [169, 171], has require(allSigners[0] != allSigners[1]) → ok: contracts/core/MultiSigPool.sol lines 169-171 (Sourcify): require(allSigners.length >= 2, "invalid allSigners length"); require(allSigners.length == signatures.length, "invalid s
- `allowed` says 'each recovered address must be a stored signer' (source 0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22, file contracts/core/MultiSigPool.sol, line 180, has require(isAllowedSigner(signer), "not allowed signer");) → ok: contracts/core/MultiSigPool.sol lines 180-180 (Sourcify): require(isAllowedSigner(signer), "not allowed signer");
- `keep` says "a user's USDC deposit is kept in the pool" (source 0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22, file contracts/core/MultiSigPool.sol, line 110, has token.safeTransferFrom(msg.sender, address(this), amount);) → ok: contracts/core/MultiSigPool.sol lines 110-110 (Sourcify): token.safeTransferFrom(msg.sender, address(this), amount);
- `open` says 'withdrawETH has no caller check, so a user sends the signed order in its own transaction' (source 0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22, file contracts/core/MultiSigPool.sol, lines [161, 168], has ) public nonReentrant {) → ok: contracts/core/MultiSigPool.sol lines 161-168 (Sourcify): function withdrawETH( address payable to, uint256 amount, uint256 expireTime, uint256 orderId, address[] memory allSigne
- `eth` says 'no ETH held' (call 0xca11bde05977b3631167028862be2a173976ca11, fn getEthBalance(address)(uint256), args ['0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22'], is 0) → ok: 0
- `usdc` says 'no USDC held' (call 0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48, fn balanceOf(address)(uint256), args ['0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22'], is 0) → ok: 0

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 18,834 bytes
- contract.proxy_of: ok: empty
- contract.upgradeable: ok: no
- contract.admin: ok: empty
- contract.name: ok: multisigpool
- contract.code: ok: file verified, verified on Sourcify

## Other findings filed for this contract
- none

## Cited transactions
- none
