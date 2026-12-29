# bridge-b323692b-oracle-signatures
Status candidate · pattern PQ-5 · category quantum-exposure · severity CRITICAL (not judged) · study None
Contract 0xb323692b6d4db96af1f52e4499a2bd0ded9af3c5 (Bridge) · code verified · proxy of none · upgradeable no · admin none · block 26600000

## Claims (← the checks behind each)
- **title**: TON bridge unlocks locked tokens on six of nine oracles' ECDSA signatures ← no check
- **what**: This bridge holds tokens users lock to receive wrapped tokens on TON. unlock pays out any amount of a held token once at least six of its nine oracles sign, each signature checked with ecrecover. A quantum attacker who derives six oracle keys can unlock everything the bridge holds. ← threshold, loop, unlock, recover-line, set, lock, payout, ton-tx, held-usdt, held-usdc, held-dai, held-wbtc
- **evidence-1**: [unlock](https://etherscan.io/address/0xb323692b6d4db96af1f52e4499a2bd0ded9af3c5#code) needs two thirds of the oracles to sign, each recovered with ecrecover, then pays the receiver. ← threshold, loop, recover-line, set
- **evidence-2**: unlock has no cap, delay or pause: the [vote](https://etherscan.io/address/0xb323692b6d4db96af1f52e4499a2bd0ded9af3c5#code) is its only guard. ← unlock, payout
- **evidence-3**: The [bridge](https://etherscan.io/address/0xb323692b6d4db96af1f52e4499a2bd0ded9af3c5) has no owner and no upgrade; oracles change only by the same signed vote. ← rotate, no-proxy, no-upgrade
- **justification**: Forged oracle keys unlock every held token; no owner or upgrade changes the check, and users can't leave without it. ← unlock, recover-line, payout, no-proxy, no-upgrade, no-upgrade-call, no-owner, no-delegatecall
- **action**: Deploy a bridge that checks post-quantum oracle signatures and move the locked tokens and users to it. ← rotate, no-upgrade
- **notes**: unlock (Bridge.sol 101-110) is open to anyone. _generalVote (51-70) needs (2n+2)/3 signatures, six of the nine oracles at the block, sorted by signer, each an oracle, each checked by checkSignature (SignatureChecker.sol 7-39) with a plain ecrecover; the digest is then marked finished and the voted amount paid. allowLock and disabledTokens gate only lock, not unlock. voteForNewOracleSet (112-121), voteForSwitchLock and voteForDisableToken take the same vote, so the oracles can replace one another but not the signature scheme. Rated CRITICAL (exposure rubric, step 3, under R1, the owner, 2026-12-25): no upgrade and no owner; a new oracle set is again ECDSA, and six oracles signing the tokens to a new bridge is an ordinary payout, not a fix. Users have no withdrawal of their own. ← rotate, no-upgrade-call, no-owner, no-delegatecall, held-usdt, held-usdc, held-dai, held-wbtc
- **whose**: whose None ← lock

## Checks, re-run on the node at the block
- `threshold` says 'a vote needs signatures from (2n+2)/3 oracles: six of nine' (source 0xb323692b6d4db96af1f52e4499a2bd0ded9af3c5, file contracts/Bridge.sol, line 56, has signatures.length >= (2 * oracleSet.length + 2) / 3,) → ok: contracts/Bridge.sol lines 56-56 (Sourcify): signatures.length >= (2 * oracleSet.length + 2) / 3,
- `loop` says 'every signature in the vote is checked, so each one costs a recovery' (source 0xb323692b6d4db96af1f52e4499a2bd0ded9af3c5, file contracts/Bridge.sol, lines [62, 69], has checkSignature(digest, signatures[i]);) → ok: contracts/Bridge.sol lines 62-69 (Sourcify): for (uint256 i = 0; i < signum; i++) { address signer = signatures[i].signer; require(isOracle[signer], "Unauthorized si
- `unlock` says 'unlock pays tokens out only after the oracle vote passes' (source 0xb323692b6d4db96af1f52e4499a2bd0ded9af3c5, file contracts/Bridge.sol, lines [104, 107], has _generalVote(_id, signatures);) → ok: contracts/Bridge.sol lines 104-107 (Sourcify): bytes32 _id = getSwapDataId(data); _generalVote(_id, signatures); finishedVotings[_id] = true; IERC20(data.token).safeTr
- `recover-line` says 'each signature is recovered with the plain ecrecover' (source 0xb323692b6d4db96af1f52e4499a2bd0ded9af3c5, file contracts/SignatureChecker.sol, line 36, has ecrecover(prefixedHash, v, r, s) == sig.signer,) → ok: contracts/SignatureChecker.sol lines 36-36 (Sourcify): ecrecover(prefixedHash, v, r, s) == sig.signer,
- `set` says 'the bridge has nine oracles' (call 0xb323692b6d4db96af1f52e4499a2bd0ded9af3c5, fn getFullOracleSet()(address[]), is ['0x350c296d70318b050e1e85c315f411c5c4cb1c7b', '0x11703c63ad0edbd152bc963b1065d25a84915c1c', '0x6d5e361f7e15eba73e41904f4fb2a7d2ca045162', '0x43931b8c29e34a8c16695408cd56327f511cf086', '0x7a0d3c42f795ba2db707d421add31deda9f1fec1', '0x88352632350690ef22f9a580e6b413c747c01fb2', '0xeb8975966daf0c86721c14b8bb7dfb89fcbb99ca', '0x48bf4a783ecfb7f9aacab68d28b06fdaff37ac43', '0x954ae64bb0268b06ffefbb6f454867a5f2cb3177']) → ok: ('0x350c296d70318b050e1e85c315f411c5c4cb1c7b', '0x11703c63ad0edbd152bc963b1065d25a84915c1c', '0x6d5e361f7e15eba73e41904f4fb2a7d2ca045162', '0x43931b8c29e34a8c16695408cd56327f511cf086', '0x7a0d3c42f795
- `rotate` says 'oracle changes go through the same vote' (source 0xb323692b6d4db96af1f52e4499a2bd0ded9af3c5, file contracts/Bridge.sol, lines [112, 121], has function voteForNewOracleSet() → ok: contracts/Bridge.sol lines 112-121 (Sourcify): function voteForNewOracleSet( uint256 oracleSetHash, address[] calldata newOracles, Signature[] calldata signatures ) ex
- `lock` says "lock takes the caller's tokens into the bridge, to be credited on TON" (source 0xb323692b6d4db96af1f52e4499a2bd0ded9af3c5, file contracts/Bridge.sol, line 83, has IERC20(token).safeTransferFrom(msg.sender, address(this), amount);) → ok: contracts/Bridge.sol lines 83-83 (Sourcify): IERC20(token).safeTransferFrom(msg.sender, address(this), amount);
- `payout` says 'unlock pays the voted amount of the voted token to the voted receiver' (source 0xb323692b6d4db96af1f52e4499a2bd0ded9af3c5, file contracts/Bridge.sol, line 107, has IERC20(data.token).safeTransfer(data.receiver, data.amount);) → ok: contracts/Bridge.sol lines 107-107 (Sourcify): IERC20(data.token).safeTransfer(data.receiver, data.amount);
- `no-proxy` says 'the EIP-1967 implementation slot is empty, so the address is not a proxy' (storage 0xb323692b6d4db96af1f52e4499a2bd0ded9af3c5, slot 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc, is 0) → ok: 0x0000000000000000000000000000000000000000000000000000000000000000
- `no-upgrade` says 'the code has no upgrade function' (selector 0xb323692b6d4db96af1f52e4499a2bd0ded9af3c5, fn upgradeTo(address), absent true) → ok: 0x3659cfe6 absent
- `ton-tx` says 'the signed swap data names the TON transaction an unlock pays for' (source 0xb323692b6d4db96af1f52e4499a2bd0ded9af3c5, file TonUtils.sol, line 5, has struct TonTxID {) → ok: contracts/TonUtils.sol lines 5-5 (Sourcify): struct TonTxID {
- `no-upgrade-call` says 'it has no upgradeToAndCall function' (selector 0xb323692b6d4db96af1f52e4499a2bd0ded9af3c5, fn upgradeToAndCall(address,bytes), absent true) → ok: 0x4f1ef286 absent
- `no-owner` says 'it has no owner function' (selector 0xb323692b6d4db96af1f52e4499a2bd0ded9af3c5, fn owner(), absent true) → ok: 0x8da5cb5b absent
- `no-delegatecall` says 'its code never hands a call over to other code (no GAS, DELEGATECALL in it)' (bytecode 0xb323692b6d4db96af1f52e4499a2bd0ded9af3c5, has 5af4, absent true) → ok: absent in 8,855 bytes
- `held-usdt` says 'the bridge holds 465,923 USDT at the block' (call 0xdac17f958d2ee523a2206206994597c13d831ec7, fn balanceOf(address)(uint256), args ['0xb323692b6d4db96af1f52e4499a2bd0ded9af3c5'], is 465923267915) → ok: 465923267915
- `held-usdc` says 'the bridge holds 56,562 USDC at the block' (call 0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48, fn balanceOf(address)(uint256), args ['0xb323692b6d4db96af1f52e4499a2bd0ded9af3c5'], is 56562013766) → ok: 56562013766
- `held-dai` says 'the bridge holds 18,018 DAI at the block' (call 0x6b175474e89094c44da98b954eedeac495271d0f, fn balanceOf(address)(uint256), args ['0xb323692b6d4db96af1f52e4499a2bd0ded9af3c5'], is 18018211896961552412318) → ok: 18018211896961552412318
- `held-wbtc` says 'the bridge holds 0.537 WBTC at the block' (call 0x2260fac5e5542a773aa44fbcfedf7c193bc2c599, fn balanceOf(address)(uint256), args ['0xb323692b6d4db96af1f52e4499a2bd0ded9af3c5'], is 53745815) → ok: 53745815

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 8,855 bytes
- contract.proxy_of: ok: empty
- contract.upgradeable: ok: no
- contract.admin: ok: empty
- contract.name: ok: bridge
- contract.code: ok: file verified, verified on Sourcify
- amount in check held-usdt says: ok: 465,923 USDT: check held-usdt reads 465,923.27 (465923267915 at 6 decimals)
- amount in check held-usdc says: ok: 56,562 USDC: check held-usdc reads 56,562.01 (56562013766 at 6 decimals)
- amount in check held-dai says: ok: 18,018 DAI: check held-dai reads 18,018.21 (18018211896961552412318 at 18 decimals)
- amount in check held-wbtc says: ok: 0.537 WBTC: check held-wbtc reads 0.53745815 (53745815 at 8 decimals)

## Other findings filed for this contract
- `bridge-b323692b-rotate-signer-before-migrating` (this address) · PQ-17 · confirmed · Bridge to TON: users' unlocks stop if four oracles' accounts take code — This bridge to TON releases locked tokens when six of nine oracles sign with ECDSA; anyone submits the unlock. Oracles whose accounts take real code recover nothing in that transaction, and the oracle-set vote needs the same signatures, so four such oracles end unlocks. EIP-7702 still works.
- `bridge-b323692b-sender-gas-limits` (this address) · PQ-18 · candidate · TON bridge unlocks relayed with tight gas limits run out of gas under EIP-8151 — This TON bridge releases tokens and changes oracles only on at least six of its nine oracles' signatures, each via ecrecover with no fixed gas amount. 214 of the 424 unlocks found since 3 April 2026 had limits at most 5,850 above gas used; six cold recoveries cost 18,600 more, so they would fail.

## Cited transactions
- none
