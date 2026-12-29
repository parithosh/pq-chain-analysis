# bridge-a9870610-tss-key
Status candidate · pattern PQ-4 · category quantum-exposure · severity CRITICAL (not judged) · study None
Contract 0xa98706106f7710d743186031be2245f33acea106 (Bridge) · code verified · proxy of none · upgradeable no · admin none · block 26600000

## Claims (← the checks behind each)
- **title**: Bridge pays redeems on its stored TSS key's ECDSA signature ← no check
- **what**: The bridge holds users' deposits, $82 at the block. redeem pays any address, or mints the wrapped token, once the stored TSS key signs the redeem voucher with ECDSA. Forging the TSS key drains the pool or mints unbacked tokens. ← recover, match, signer, pay-tr, pay-mint, dep, halt-gate, not-halted, held-wbtc
- **evidence-1**: [redeem](https://etherscan.io/address/0xa98706106f7710d743186031be2245f33acea106#code) recovers the voucher signature with ECDSA and requires the stored TSS key. ← recover, match
- **evidence-2**: A redeem [transfers](https://etherscan.io/address/0xa98706106f7710d743186031be2245f33acea106#code) the pool's tokens to the named recipient, or mints the wrapped token the bridge owns. ← pay-tr, pay-mint
- **evidence-3**: [unwrap](https://etherscan.io/address/0xa98706106f7710d743186031be2245f33acea106#code) pulls the user's own tokens in. ← dep
- **justification**: Forging the TSS key drains the pool or mints; the administrator can set only another key or halt, not move the funds. ← recover, setter, no-proxy, no-upgrade, emergency, no-upgrade-call, no-owner, no-delegatecall
- **action**: Move users to a new bridge that checks post-quantum signatures. ← no-proxy, no-upgrade
- **notes**: unwrap (Bridge.sol 1380-1395) pulls the user's tokens into the bridge (1385), burning the ones it owns. redeem (1343-1378) needs a redeemable token, an unused nonce and its delay passed; on the first redeem per nonce it recovers the voucher signature with ECDSA (1356) and requires the stored tss key (1357); the second redeem reuses the recorded params. It then transfers the pool's tokens to the named recipient (1374) or mints the wrapped token (1371). setTss (1474-1490) is callable by the administrator or, once allowKeyGen is set, by anyone with the current TSS key's signature over the rotation, so it only installs other ECDSA keys. At block 26,600,000 the bridge holds $82 of priced tokens, users' deposits. The code is immutable: no proxy, no upgrade selector. The pool's only exit is TSS-signed redeems. Rated CRITICAL (exposure rubric, step 3, under R1, the owner, 2026-12-25): the administrator can set another TSS key after a delay or halt, and emergency only clears the keys; nothing moves the pool but a TSS-signed redeem, an ordinary payout, not a fix. ← setter, signer, signer-code, halt-gate, not-halted, emergency, no-upgrade-call, no-owner, no-delegatecall, held-wbtc
- **whose**: whose None ← dep

## Checks, re-run on the node at the block
- `recover` says 'redeem recovers a signer with ECDSA' (source 0xa98706106f7710d743186031be2245f33acea106, file Bridge.sol, line 1356, has address signer = messageHash.recover(signature);) → ok: Bridge.sol lines 1356-1356 (Sourcify): address signer = messageHash.recover(signature);
- `match` says 'the recovered address must be the signer it keeps in storage' (source 0xa98706106f7710d743186031be2245f33acea106, file Bridge.sol, line 1357, has require(signer == tss, "redeem: Wrong signature");) → ok: Bridge.sol lines 1357-1357 (Sourcify): require(signer == tss, "redeem: Wrong signature");
- `setter` says 'setTss changes the signer' (source 0xa98706106f7710d743186031be2245f33acea106, file Bridge.sol, line 1474, has function setTss) → ok: Bridge.sol lines 1474-1474 (Sourcify): function setTss(address newTss, bytes memory oldSignature, bytes memory newSignature) external {
- `signer` says 'The signer it keeps in storage is 0x0ab98fa0c13032a5feb1f7291c7a181d65c33e3a at the block' (call 0xa98706106f7710d743186031be2245f33acea106, fn tss()(address), is 0x0ab98fa0c13032a5feb1f7291c7a181d65c33e3a) → ok: 0x0ab98fa0c13032a5feb1f7291c7a181d65c33e3a
- `signer-code` says "the signer's account has no code: an ECDSA key controls it" (code 0x0ab98fa0c13032a5feb1f7291c7a181d65c33e3a, is empty) → ok: empty, 0 bytes
- `pay-tr` says "a redeem transfers the pool's tokens to the named recipient" (source 0xa98706106f7710d743186031be2245f33acea106, file Bridge.sol, line 1374, has IERC20(token).safeTransfer(to, amount);) → ok: Bridge.sol lines 1374-1374 (Sourcify): IERC20(token).safeTransfer(to, amount);
- `pay-mint` says 'for wrapped tokens the bridge owns, a redeem mints instead' (source 0xa98706106f7710d743186031be2245f33acea106, file Bridge.sol, line 1371, has IToken(token).mint(to, amount);) → ok: Bridge.sol lines 1371-1371 (Sourcify): IToken(token).mint(to, amount);
- `dep` says "unwrap pulls the user's own tokens into the bridge" (source 0xa98706106f7710d743186031be2245f33acea106, file Bridge.sol, line 1385, has IERC20(token).safeTransferFrom(_msgSender(), address(this), amount);) → ok: Bridge.sol lines 1385-1385 (Sourcify): IERC20(token).safeTransferFrom(_msgSender(), address(this), amount);
- `no-proxy` says 'the EIP-1967 implementation slot is empty, so the address is not a proxy' (storage 0xa98706106f7710d743186031be2245f33acea106, slot 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc, is 0) → ok: 0x0000000000000000000000000000000000000000000000000000000000000000
- `no-upgrade` says 'the code has no upgrade function' (selector 0xa98706106f7710d743186031be2245f33acea106, fn upgradeTo(address), absent true) → ok: 0x3659cfe6 absent
- `halt-gate` says 'redeem runs only while the bridge is not halted' (source 0xa98706106f7710d743186031be2245f33acea106, file Bridge.sol, line 1343, has function redeem(address to, address token, uint256 amount, uint256 nonce, bytes memory signature) external isNotHalted {) → ok: Bridge.sol lines 1343-1343 (Sourcify): function redeem(address to, address token, uint256 amount, uint256 nonce, bytes memory signature) external isNotHalted {
- `not-halted` says 'the bridge is not halted, so redeems run' (call 0xa98706106f7710d743186031be2245f33acea106, fn halted()(bool), is false) → ok: False
- `emergency` says 'emergency clears the administrator and the TSS key and halts; it moves no funds' (source 0xa98706106f7710d743186031be2245f33acea106, file Bridge.sol, lines [1506, 1515], has halted = true;) → ok: Bridge.sol lines 1506-1515 (Sourcify): function emergency() external onlyAdministrator { emit SetAdministrator(address(0), administrator); administrator = addr
- `no-upgrade-call` says 'it has no upgradeToAndCall function' (selector 0xa98706106f7710d743186031be2245f33acea106, fn upgradeToAndCall(address,bytes), absent true) → ok: 0x4f1ef286 absent
- `no-owner` says 'it has no owner function' (selector 0xa98706106f7710d743186031be2245f33acea106, fn owner(), absent true) → ok: 0x8da5cb5b absent
- `no-delegatecall` says 'its code never hands a call over to other code (no GAS, DELEGATECALL in it)' (bytecode 0xa98706106f7710d743186031be2245f33acea106, has 5af4, absent true) → ok: absent in 16,028 bytes
- `held-wbtc` says 'the bridge holds 0.0017 WBTC at the block' (call 0x2260fac5e5542a773aa44fbcfedf7c193bc2c599, fn balanceOf(address)(uint256), args ['0xa98706106f7710d743186031be2245f33acea106'], is 170588) → ok: 170588

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 16,028 bytes
- contract.proxy_of: ok: empty
- contract.upgradeable: ok: no
- contract.admin: ok: empty
- contract.name: ok: bridge
- contract.code: ok: file verified, verified on Sourcify
- amount in check held-wbtc says: ok: 0.0017 WBTC: check held-wbtc reads 0.00170588 (170588 at 8 decimals)

## Other findings filed for this contract
- `bridge-a9870610-rotate-signer-before-migrating` (this address) · PQ-17 · confirmed · Bridge: replace the signer before its account moves to real code — Bridge accepts a call to redeem only with an ECDSA signature of the signer it keeps in storage. If that account takes real code its signatures are refused; an EIP-7702 delegation keeps working. setTss changes the signer.

## Cited transactions
- none
