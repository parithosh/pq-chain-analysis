# ethbridge-d40ffe9b-canister-key
Status candidate · pattern PQ-4 · category quantum-exposure · severity CRITICAL (not judged) · study None
Contract 0xd40ffe9bfcc977051029c01f0fd4c93f10ed6413 (EthBridge) · code verified · proxy of none · upgradeable no · admin none · block 26600000

## Claims (← the checks behind each)
- **title**: EthBridge pays the token pool out on the fixed canister key's ECDSA signature ← no check
- **what**: bridgeIn pays a voucher only when its ECDSA signature recovers to CANISTER, the key fixed at deployment, so a forged key pays the pool (5,842 USDT, 326 USDC) to any account. It also holds 14,968 TAP of users' discount deposits, which only each depositor can withdraw. ← canister, rec, match, pay, out, cancall, bal, held-usdc, held-tap
- **evidence-1**: [bridgeIn](https://etherscan.io/address/0xd40ffe9bfcc977051029c01f0fd4c93f10ed6413#code) recovers the voucher signature with ECDSA and pays only when it recovers to the fixed CANISTER address. ← rec, match, pay
- **evidence-2**: [feeWithdraw](https://etherscan.io/address/0xd40ffe9bfcc977051029c01f0fd4c93f10ed6413#code) moves only booked fees, so the pool has no other exit than canister-signed vouchers. ← feew
- **evidence-3**: The bridge holds 5,842.64 [USDT](https://etherscan.io/token/0xdac17f958d2ee523a2206206994597c13d831ec7) at the block, of which 2,375.34 are booked fees. ← bal
- **justification**: Forging the fixed canister key pays out the pool; nothing changes the key, and users can't leave without it. ← rec, bal, no-proxy, no-upgrade, no-upgrade-call, no-owner, no-delegatecall
- **action**: Point the ICP canister at a new bridge that checks post-quantum signatures and sign the pool over to it. ← no-proxy, no-upgrade
- **notes**: bridgeIn (EthBridge.sol 1696-1726) hashes (account, value, token, nonce, chainid), refuses a used voucher, recovers the signature with ECDSA.recover (1714) and reverts unless it equals CANISTER (1715), an immutable address set at deployment (1667, 1686), then pays the account from the pool (1723). bridgeOut (1776-1794) pulls users' tokens in. feeWithdraw (1763-1770) moves only bridgeBalance, the booked fees, and withdrawDiscountToken (1730-1741) only a caller's own discount deposit, so no other function sends pooled tokens out. At block 26,600,000 the bridge holds 5,842.64 USDT, of which 2,375.34 are booked fees and the rest users' bridged tokens. The canister key has signed vouchers on chain, so its public key is recoverable from them. The code is immutable: no proxy, no upgrade selector. Every function that sends tokens out: bridgeIn (CANISTER-signed voucher, anyone submits), feeWithdraw (ADMIN_ROLE, only booked fees, to feeReceiver), withdrawDiscountToken (a depositor's own TAP after 180 days); no owner sweep or rescue exists. At the block the bridge also holds 326 USDC and 14,968 TAP (the discount token, users' deposits). Rated CRITICAL (exposure rubric, step 3, under R1, the owner, 2026-12-25): CANISTER is immutable, feeWithdraw pays only booked fees and depositors take back only their discount tokens; the canister signing the pool to a new bridge is an ordinary payout, not a fix. ← feew, disc, cancall, cannonce, tx1, bal, held-usdc, held-tap, fees, no-upgrade-call, no-owner, no-delegatecall
- **whose**: whose None ← out, fees

## Checks, re-run on the node at the block
- `canister` says 'CANISTER is immutable' (source 0xd40ffe9bfcc977051029c01f0fd4c93f10ed6413, file EthBridge.sol, line 1667, has address immutable public CANISTER;) → ok: EthBridge.sol lines 1667-1667 (Sourcify): address immutable public CANISTER;
- `rec` says 'the voucher signature is recovered with ECDSA' (source 0xd40ffe9bfcc977051029c01f0fd4c93f10ed6413, file EthBridge.sol, line 1714, has address signer = ECDSA.recover(messageHash, signature);) → ok: EthBridge.sol lines 1714-1714 (Sourcify): address signer = ECDSA.recover(messageHash, signature);
- `match` says 'the recovered address must be CANISTER' (source 0xd40ffe9bfcc977051029c01f0fd4c93f10ed6413, file EthBridge.sol, line 1715, has if (signer != CANISTER) revert AddressMismatch(CANISTER, signer);) → ok: EthBridge.sol lines 1715-1715 (Sourcify): if (signer != CANISTER) revert AddressMismatch(CANISTER, signer);
- `pay` says 'bridgeIn pays the account from the pool' (source 0xd40ffe9bfcc977051029c01f0fd4c93f10ed6413, file EthBridge.sol, line 1723, has SafeERC20.safeTransfer(ERC20(token), account, amountToBridge);) → ok: EthBridge.sol lines 1723-1723 (Sourcify): SafeERC20.safeTransfer(ERC20(token), account, amountToBridge);
- `out` says "bridgeOut pulls users' tokens into the pool" (source 0xd40ffe9bfcc977051029c01f0fd4c93f10ed6413, file EthBridge.sol, line 1792, has SafeERC20.safeTransferFrom(ERC20(token), _msgSender(), address(this), value);) → ok: EthBridge.sol lines 1792-1792 (Sourcify): SafeERC20.safeTransferFrom(ERC20(token), _msgSender(), address(this), value);
- `feew` says 'feeWithdraw moves only the booked fees' (source 0xd40ffe9bfcc977051029c01f0fd4c93f10ed6413, file EthBridge.sol, lines [1763, 1768], has SafeERC20.safeTransfer(ERC20(token), feeReceiver, balance);) → ok: EthBridge.sol lines 1763-1768 (Sourcify): function feeWithdraw(address token) public payable onlyRole(ADMIN_ROLE) { uint256 balance = bridgeBalance[token]; if (ba
- `disc` says "withdrawDiscountToken returns only a caller's own discount-token deposit" (source 0xd40ffe9bfcc977051029c01f0fd4c93f10ed6413, file EthBridge.sol, line 1739, has SafeERC20.safeTransfer(ERC20(DISCOUNT_TOKEN), _msgSender(), value);) → ok: EthBridge.sol lines 1739-1739 (Sourcify): SafeERC20.safeTransfer(ERC20(DISCOUNT_TOKEN), _msgSender(), value);
- `cancall` says 'the canister key at the block' (call 0xd40ffe9bfcc977051029c01f0fd4c93f10ed6413, fn CANISTER()(address), is 0x0cd939706e49d8efe297cafc365f1d4a6d9622ca) → ok: 0x0cd939706e49d8efe297cafc365f1d4a6d9622ca
- `cannonce` says "the canister's address has never sent a transaction" (nonce 0x0cd939706e49d8efe297cafc365f1d4a6d9622ca, is 0) → ok: 0
- `tx1` says 'a real bridge-in on this address succeeded' (tx 0x16c9a5d30f025f2393d565084d877efe89797ab5ab22a0c7ae8dd690d83fe72c, to 0xd40ffe9bfcc977051029c01f0fd4c93f10ed6413, ok true) → ok: block 26,416,566, to 0xd40ffe9bfcc977051029c01f0fd4c93f10ed6413, succeeded
- `bal` says 'the bridge holds 5,842.64 USDT at the block' (call 0xdac17f958d2ee523a2206206994597c13d831ec7, fn balanceOf(address)(uint256), args ['0xd40ffe9bfcc977051029c01f0fd4c93f10ed6413'], is 5842641317) → ok: 5842641317
- `held-usdc` says 'The bridge holds 326 USDC at the block' (call 0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48, fn balanceOf(address)(uint256), args ['0xd40ffe9bfcc977051029c01f0fd4c93f10ed6413'], is 326000000) → ok: 326000000
- `held-tap` says 'The bridge holds 14,968 TAP at the block' (call 0x5e7f6e008c6d9d7ad4c7eb75bd4ce62864cc7454, fn balanceOf(address)(uint256), args ['0xd40ffe9bfcc977051029c01f0fd4c93f10ed6413'], is 14968000000000000000000) → ok: 14968000000000000000000
- `fees` says "2,375.34 of the held USDT are booked fees; the rest is users' bridged tokens" (call 0xd40ffe9bfcc977051029c01f0fd4c93f10ed6413, fn bridgeBalance(address)(uint256), args ['0xdac17f958d2ee523a2206206994597c13d831ec7'], is 2375338357) → ok: 2375338357
- `no-proxy` says 'the EIP-1967 implementation slot is empty, so the address is not a proxy' (storage 0xd40ffe9bfcc977051029c01f0fd4c93f10ed6413, slot 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc, is 0) → ok: 0x0000000000000000000000000000000000000000000000000000000000000000
- `no-upgrade` says 'the code has no upgrade function' (selector 0xd40ffe9bfcc977051029c01f0fd4c93f10ed6413, fn upgradeTo(address), absent true) → ok: 0x3659cfe6 absent
- `no-upgrade-call` says 'it has no upgradeToAndCall function' (selector 0xd40ffe9bfcc977051029c01f0fd4c93f10ed6413, fn upgradeToAndCall(address,bytes), absent true) → ok: 0x4f1ef286 absent
- `no-owner` says 'it has no owner function' (selector 0xd40ffe9bfcc977051029c01f0fd4c93f10ed6413, fn owner(), absent true) → ok: 0x8da5cb5b absent
- `no-delegatecall` says 'its code never hands a call over to other code (no GAS, DELEGATECALL in it)' (bytecode 0xd40ffe9bfcc977051029c01f0fd4c93f10ed6413, has 5af4, absent true) → ok: absent in 15,392 bytes

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 15,392 bytes
- contract.proxy_of: ok: empty
- contract.upgradeable: ok: no
- contract.admin: ok: empty
- contract.name: ok: ethbridge
- contract.code: ok: file verified, verified on Sourcify
- amount in check bal says: ok: 5,842.64 USDT: check bal reads 5,842.64 (5842641317 at 6 decimals)
- amount in check held-usdc says: ok: 326 USDC: check held-usdc reads 326.00 (326000000 at 6 decimals)
- amount in check held-tap says: ok: 14,968 TAP: check held-tap reads 14,968.00 (14968000000000000000000 at 18 decimals)
- amount in what: ok: 5,842 USDT: check bal reads 5,842.64 (5842641317 at 6 decimals)
- amount in what: ok: 326 USDC: check held-usdc reads 326.00 (326000000 at 6 decimals)
- amount in what: ok: 14,968 TAP: check held-tap reads 14,968.00 (14968000000000000000000 at 18 decimals)

## Other findings filed for this contract
- `ethbridge-d40ffe9b-fixed-signer` (this address) · PQ-17 · candidate · EthBridge users cannot bridge in if its fixed canister key takes code — Bridge-ins pay out pooled tokens only on a voucher signed with ECDSA by CANISTER, a key fixed at deployment; anyone submits it. If that account takes real code, it recovers nothing in the user's transaction (EIP-7702 still works), so bridge-ins stop and the pool locks.
- `ethbridge-d40ffe9b-sender-gas-limits` (this address) · PQ-18 · candidate · EthBridge vouchers redeemed with tight gas limits run out of gas under EIP-8151 — EthBridge pays out a voucher when its signature recovers, by ECDSA, to the immutable CANISTER key; the code fixes no gas amount for the recovery. A real bridgeIn sent 957 gas above the least that passes runs out of gas replayed under EIP-8151; it succeeds today.

## Cited transactions
- 0x16c9a5d30f025f2393d565084d877efe89797ab5ab22a0c7ae8dd690d83fe72c: None → None  · failed: not traced: debug_traceTransaction: {'code': -32601, 'message': 'debug_traceTransaction is not available through the gateway'} · no precompile call
