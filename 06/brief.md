# coinbrawlethledger-2b82eb21-fixed-signer
Status candidate · pattern PQ-17 · category migration-notice · severity CRITICAL (not judged) · study ecrecover-caller-census
Contract 0x2b82eb21ac2b67d681a710707b6f877c6c66d240 (CoinBrawlEthLedger) · code verified · proxy of none · upgradeable no · admin none · block 26438999

## Claims (← the checks behind each)
- **title**: Duel settlements and co-signed withdrawals stop if the server key gets real code ← no check
- **what**: This ledger settles duels and pays co-signed withdrawals only on an ECDSA signature from its server key, fixed at deployment. Players send withdrawals and cannot make that key vouch. If its account takes real code, both stop, and so does the 48-hour exit, which the same key must sign: balances lock. ← recover-w, recover-s, immutable, ctor, player, exit, signer, exitdelay, exit-bal
- **evidence-1**: [withdraw and settle](https://etherscan.io/address/0x2b82eb21ac2b67d681a710707b6f877c6c66d240#code) compare the ECDSA-recovered address with an immutable signer set only in the constructor. ← recover-w, recover-s, immutable, ctor
- **evidence-2**: [finalizeExit](https://etherscan.io/address/0x2b82eb21ac2b67d681a710707b6f877c6c66d240#code) pays a player's balance after a 48-hour delay, and only with the server key's signature. ← exit, exitdelay
- **justification**: Breaks only if the server key moves to real code; then unsettled wins are lost, and players can no longer exit. ← recover-w, recover-s, exit, exitdelay, exit-bal
- **action**: Settle every signed result and move players to a new ledger with a new key before the server key's account migrates. ← recover-s, immutable, ctor, signer, signer-code
- **notes**: _withdraw (lines 153-164) requires msg.sender to be the player named in the withdrawal, then ECDSA.recover of the EIP-712 withdrawal digest must equal resultSigner. _settle (lines 228-261), reached from settle (anyone) and settleAndWithdraw, requires ECDSA.recover of the result digest to equal resultSigner before moving the loser's stake to the winner. resultSigner is immutable, assigned only in the constructor (line 99), which also required it to have no code then; the contract has no owner, setter or upgrade. If the server key's account takes real code, recover no longer returns it and both paths revert. Withdrawals are sent by players, who cannot make the server's account vouch, so the amended text does not cover them. Settlement can be sent by anyone, including the operator, whose own code could vouch in its own transaction. requestExit then finalizeExit (lines 168-190) pays a whole balance after exitDelay (172,800 seconds), on the same signature, so it stops too. At the block totalBalances is 0; the contract's ETH equals accruedFees, which claimFees pays to the immutable fee recipient with no signature. A signed result for a duel nobody has settled can no longer settle once the key's account has code (settle re-checks it, line 244), and finalizeExit pays the loser its full balance (line 184), so the winner of an unsettled duel loses the winnings; totalBalances is 0 at the block, so no player money is held now. ← no check
- **whose**: whose None ← total, fees, ethbal

## Checks, re-run on the node at the block
- `recover-w` says 'a withdrawal needs an ECDSA signature that recovers resultSigner' (source 0x2b82eb21ac2b67d681a710707b6f877c6c66d240, file project/ethereum-src/CoinBrawlEthLedger.sol, line 159, has if (ECDSA.recover(_hashTypedDataV4(hashWithdrawal(w)), serverSignature) != resultSigner) revert InvalidSignature();) → ok: project/ethereum-src/CoinBrawlEthLedger.sol lines 159-159 (Sourcify): if (ECDSA.recover(_hashTypedDataV4(hashWithdrawal(w)), serverSignature) != resultSigner) revert InvalidSignature();
- `recover-s` says 'settling a duel needs an ECDSA signature of the result that recovers resultSigner' (source 0x2b82eb21ac2b67d681a710707b6f877c6c66d240, file project/ethereum-src/CoinBrawlEthLedger.sol, line 244, has if (ECDSA.recover(_hashTypedDataV4(hashResult(r)), s.resultSignature) != resultSigner) revert InvalidSignature();) → ok: project/ethereum-src/CoinBrawlEthLedger.sol lines 244-244 (Sourcify): if (ECDSA.recover(_hashTypedDataV4(hashResult(r)), s.resultSignature) != resultSigner) revert InvalidSignature();
- `immutable` says 'the server key is an immutable' (source 0x2b82eb21ac2b67d681a710707b6f877c6c66d240, file project/ethereum-src/CoinBrawlEthLedger.sol, line 56, has address public immutable resultSigner;) → ok: project/ethereum-src/CoinBrawlEthLedger.sol lines 56-56 (Sourcify): address public immutable resultSigner;
- `ctor` says 'the constructor is where the server key is set' (source 0x2b82eb21ac2b67d681a710707b6f877c6c66d240, file project/ethereum-src/CoinBrawlEthLedger.sol, line 99, has resultSigner = signer;) → ok: project/ethereum-src/CoinBrawlEthLedger.sol lines 99-99 (Sourcify): resultSigner = signer;
- `player` says 'only the player sends a co-signed withdrawal, not the server' (source 0x2b82eb21ac2b67d681a710707b6f877c6c66d240, file project/ethereum-src/CoinBrawlEthLedger.sol, line 154, has if (msg.sender != w.player) revert NotPlayer();) → ok: project/ethereum-src/CoinBrawlEthLedger.sol lines 154-154 (Sourcify): if (msg.sender != w.player) revert NotPlayer();
- `exit` says 'how a player leaves with its whole balance' (source 0x2b82eb21ac2b67d681a710707b6f877c6c66d240, file project/ethereum-src/CoinBrawlEthLedger.sol, lines [179, 189], has uint256 amount = balanceOf[msg.sender];) → ok: project/ethereum-src/CoinBrawlEthLedger.sol lines 179-189 (Sourcify): function finalizeExit(address receiver) external ethereumOnly nonReentrant { uint256 at = exitAvailableAt[msg.sender]; i
- `signer` says 'the server key' (call 0x2b82eb21ac2b67d681a710707b6f877c6c66d240, fn resultSigner()(address), is 0x609f1c95d0c28a90956712c22358f70754f7b434) → ok: 0x609f1c95d0c28a90956712c22358f70754f7b434
- `signer-code` says "the server key's account has no code at the block" (code 0x609f1c95d0c28a90956712c22358f70754f7b434, is empty) → ok: empty, 0 bytes
- `exitdelay` says 'the exit delay is 172,800 seconds, 48 hours' (call 0x2b82eb21ac2b67d681a710707b6f877c6c66d240, fn exitDelay()(uint256), is 172800) → ok: 172800
- `total` says 'no player balance is held at the block' (call 0x2b82eb21ac2b67d681a710707b6f877c6c66d240, fn totalBalances()(uint256), is 0) → ok: 0
- `fees` says 'the fees owed to the fee recipient' (call 0x2b82eb21ac2b67d681a710707b6f877c6c66d240, fn accruedFees()(uint256), is 208796129270053) → ok: 208796129270053
- `ethbal` says "the contract's ETH equals its accrued fees" (call 0xca11bde05977b3631167028862be2a173976ca11, fn getEthBalance(address)(uint256), args ['0x2b82eb21ac2b67d681a710707b6f877c6c66d240'], is 208796129270053) → ok: 208796129270053
- `exit-bal` says "the exit pays the player's balance as it stands, which an unsettled duel has not changed" (source 0x2b82eb21ac2b67d681a710707b6f877c6c66d240, file project/ethereum-src/CoinBrawlEthLedger.sol, line 184, has uint256 amount = balanceOf[msg.sender];) → ok: project/ethereum-src/CoinBrawlEthLedger.sol lines 184-184 (Sourcify): uint256 amount = balanceOf[msg.sender];

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 12,107 bytes
- contract.proxy_of: ok: empty
- contract.upgradeable: ok: no
- contract.admin: ok: empty
- contract.name: ok: coinbrawlethledger
- contract.code: ok: file verified, verified on Sourcify

## Other findings filed for this contract
- none

## Cited transactions
- none
