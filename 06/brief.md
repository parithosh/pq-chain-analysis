# contract-a1b3bd40-rotate-signer-before-migrating
Status candidate · pattern PQ-17 · category migration-notice · severity CRITICAL (not judged) · study None
Contract 0xa1b3bd4026fa6a5f51a97a9fc40de883bbd869c2 (no name) · code bytecode · proxy of none · upgradeable no · admin none · block 26720000

## Claims (← the checks behind each)
- **title**: Bridge deposits lock once two of three notaries' accounts take real code ← no check
- **what**: This escrow holds users' USDC while it crosses a bridge. Every payout, every refund and every change of notaries needs signatures from two of three notaries, checked with ECDSA only. Once two notaries' accounts take real code, deposits lock: users can't make a notary vouch. ← notaries, threshold, refund, withdraw, rotate, usdc, amended
- **evidence-1**: [Two of the three notaries](https://etherscan.io/address/0xa1b3bd4026fa6a5f51a97a9fc40de883bbd869c2) must sign each release, refund and withdrawal. ← notaries, threshold
- **evidence-2**: [Its code](https://etherscan.io/address/0xa1b3bd4026fa6a5f51a97a9fc40de883bbd869c2#code) recovers each of their signatures with ecrecover and refuses anyone but a stored notary. ← refund, withdraw
- **evidence-3**: [No owner and no upgrade](https://etherscan.io/address/0xa1b3bd4026fa6a5f51a97a9fc40de883bbd869c2#code) can step in: rotate needs the same two signatures. ← rotate, no-owner
- **justification**: Users can't make a notary vouch, and only two notaries' signatures pay a deposit out or replace a notary. ← threshold, refund, withdraw, rotate, amended
- **action**: Rotate to new notary keys before a second notary's account takes real code; plan a refund that needs no notary. ← rotate
- **notes**: Unverified code, 10,587 bytes, read from the bytecode: a later version of the verified BridgeEscrow at 0xd29d3843304f1dd43ca686ef4f6100e03bb6b186 (its own entry), with the same functions and three more. release, refund, void, withdraw, rotate, setCap and unpause each recover the notaries' signatures and check them against the stored list; deposit, fund and pause are the only other functions that write state. Anyone may submit the signatures. Under the amended EIP-8151 a notary whose account has real code recovers to nothing unless its own code vouched earlier in the same transaction; whoever submits loses by the failure and can't bring that about: third-party. ← held-eth, received, notaries, threshold, refund, withdraw, rotate, no-owner, usdc, cap, notary-1, notary-2, notary-3

## Checks, re-run on the node at the block
- `held-eth` says 'the ETH the contract holds at the block: none' (call 0xca11bde05977b3631167028862be2a173976ca11, fn getEthBalance(address)(uint256), args ['0xa1b3bd4026fa6a5f51a97a9fc40de883bbd869c2'], is 0) → ok: 0
- `received` says 'every token this address ever received, and what it held of each at the block: it never received one' (ref https://github.com/ethereum/pq-chain-analysis/blob/118ace45042b21fd0e748db4dd0ded719c92117c/holdings/README.md) → skip: a written record, not re-run
- `notaries` says 'the three notaries' (call 0xa1b3bd4026fa6a5f51a97a9fc40de883bbd869c2, fn notaries()(address[]), is ['0x04d80b867e25e6e1c36b89ae0c4bd2bda5c65939', '0x2b54615848c4a7d9d19ac513e444129746a70b61', '0xd5f8f7ec55518afb38f85bb4bd12fb1310b49c16']) → ok: ('0x04d80b867e25e6e1c36b89ae0c4bd2bda5c65939', '0x2b54615848c4a7d9d19ac513e444129746a70b61', '0xd5f8f7ec55518afb38f85bb4bd12fb1310b49c16')
- `threshold` says 'two of them are enough' (call 0xa1b3bd4026fa6a5f51a97a9fc40de883bbd869c2, fn threshold()(uint8), is 2) → ok: 2
- `refund` says "a refund takes the notaries' signatures" (selector 0xa1b3bd4026fa6a5f51a97a9fc40de883bbd869c2, fn refund(uint64,bytes32,bytes32,uint64,bytes,bytes[])) → ok: 0xaed83bf9 present
- `withdraw` says 'so does a withdrawal' (selector 0xa1b3bd4026fa6a5f51a97a9fc40de883bbd869c2, fn withdraw(address,uint256,uint64,uint64,bytes[])) → ok: 0xd75f1cee present
- `rotate` says 'and so does a change of notaries' (selector 0xa1b3bd4026fa6a5f51a97a9fc40de883bbd869c2, fn rotate(address[],uint8,uint64,uint64,bytes[])) → ok: 0x626c83d5 present
- `no-owner` says 'the contract has no owner' (selector 0xa1b3bd4026fa6a5f51a97a9fc40de883bbd869c2, fn owner(), absent true) → ok: 0x8da5cb5b absent
- `usdc` says 'the escrow holds USDC' (call 0xa1b3bd4026fa6a5f51a97a9fc40de883bbd869c2, fn token()(address), is 0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48) → ok: 0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48
- `cap` says 'it takes deposits up to 50 USDC in all' (call 0xa1b3bd4026fa6a5f51a97a9fc40de883bbd869c2, fn escrowCap()(uint256), is 50000000) → ok: 50000000
- `notary-1` says 'this notary is a plain account today' (code 0x04d80b867e25e6e1c36b89ae0c4bd2bda5c65939, is empty) → ok: empty, 0 bytes
- `notary-2` says 'this notary is a plain account today' (code 0x2b54615848c4a7d9d19ac513e444129746a70b61, is empty) → ok: empty, 0 bytes
- `notary-3` says 'this notary is a plain account today' (code 0xd5f8f7ec55518afb38f85bb4bd12fb1310b49c16, is empty) → ok: empty, 0 bytes
- `amended` says "ecrecover returns nothing for an account with real code unless that account's own code vouched earlier in the transaction" (ref https://github.com/ethereum/EIPs/blob/aa898f9d7fb96663cb153d90f97319749a0bffa0/EIPS/eip-8151.md) → skip: a written record, not re-run

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 10,587 bytes
- contract.proxy_of: ok: empty
- contract.upgradeable: ok: no
- contract.admin: ok: empty
- contract.name: ok: empty
- contract.code: ok: file bytecode, not verified on Sourcify and Etherscan
- amount in check cap says: ok: up to 50 USDC: check cap reads 50.00 (50000000 at 6 decimals)

## Other findings filed for this contract
- none

## Cited transactions
- none
