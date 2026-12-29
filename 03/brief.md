# bridgeescrow-d29d3843-rotate-signer-before-migrating
Status candidate · pattern PQ-17 · category migration-notice · severity CRITICAL (not judged) · study None
Contract 0xd29d3843304f1dd43ca686ef4f6100e03bb6b186 (BridgeEscrow) · code verified · proxy of none · upgradeable no · admin none · block 26720000

## Claims (← the checks behind each)
- **title**: Bridge deposits lock once two of three notaries' accounts take real code ← no check
- **what**: This escrow holds users' USDC while it crosses a bridge. Every payout and every change of notaries needs signatures from two of three notaries, checked with ECDSA only. Once two notaries' accounts take real code, deposits lock: users can't make a notary vouch. ← notaries, threshold, recover, member, refund, withdraw, usdc, amended
- **evidence-1**: The [source](https://etherscan.io/address/0xd29d3843304f1dd43ca686ef4f6100e03bb6b186#code) recovers each approval with ECDSA and accepts only a stored notary; it never asks an account with code. ← threshold, recover, member, refund, withdraw
- **evidence-2**: [Two of the three notaries](https://etherscan.io/address/0xd29d3843304f1dd43ca686ef4f6100e03bb6b186#readContract) must sign each release and withdrawal; a refund needs only the depositor's signature. ← notaries, threshold, recover, refund, withdraw
- **evidence-3**: [No owner and no upgrade](https://etherscan.io/address/0xd29d3843304f1dd43ca686ef4f6100e03bb6b186#code) can step in: rotate needs the same two signatures. ← withdraw, rotate
- **justification**: Users can't make a notary vouch, and only two notaries' signatures pay a deposit out or replace a notary. ← threshold, recover, refund, withdraw, rotate, amended
- **action**: Rotate to new notary keys before a second notary's account takes real code; plan a refund that needs no notary. ← rotate
- **notes**: deposit pulls USDC from the user (lines 276-298 of the published file). It leaves by release, refund or withdraw, and each calls _requireQuorum (line 593), which recovers every signature with OpenZeppelin ECDSA.recover and requires a stored notary, in ascending order, at least `threshold` of them. rotate, setCap and unpause call it too, so the notaries are replaced only on their own signatures. pause is the one direct call, open to any notary. The user's own signature on release and refund goes through SignatureChecker, which asks an account with code (ERC-1271), so a user may migrate. Under the amended EIP-8151 a notary whose account has real code recovers to nothing unless its code vouched in the same transaction. The user or a relayer sends the call and loses if it fails, and can't make a notary vouch: third-party. One migrated notary leaves two, who can still rotate. ← notaries, threshold, recover, member, refund, withdraw, rotate, usdc, notary-1, notary-2, notary-3, deposited, withdrawn, cap, held-usdc

## Checks, re-run on the node at the block
- `notaries` says 'the three notaries' (call 0xd29d3843304f1dd43ca686ef4f6100e03bb6b186, fn notaries()(address[]), is ['0x0222a33fb8ddd39fe7b66f410199a97d130929dd', '0x462580c30e73535e239472f71e5d64a479c55f20', '0xc6f5e790e866587d0db878ad6b972519265ac5f4']) → ok: ('0x0222a33fb8ddd39fe7b66f410199a97d130929dd', '0x462580c30e73535e239472f71e5d64a479c55f20', '0xc6f5e790e866587d0db878ad6b972519265ac5f4')
- `threshold` says 'two of them are enough' (call 0xd29d3843304f1dd43ca686ef4f6100e03bb6b186, fn threshold()(uint8), is 2) → ok: 2
- `recover` says 'each notary signature is recovered with ECDSA, with no other way' (source 0xd29d3843304f1dd43ca686ef4f6100e03bb6b186, file src/BridgeEscrow.sol, line 601, has address signer = ECDSA.recover(dig, signatures[i]);) → ok: src/BridgeEscrow.sol lines 601-601 (the run's source cache): address signer = ECDSA.recover(dig, signatures[i]);
- `member` says 'the recovered address must be a stored notary' (source 0xd29d3843304f1dd43ca686ef4f6100e03bb6b186, file src/BridgeEscrow.sol, line 603, has if (!isNotary(signer)) revert SignerNotNotary();) → ok: src/BridgeEscrow.sol lines 603-603 (the run's source cache): if (!isNotary(signer)) revert SignerNotNotary();
- `refund` says 'what a refund to the depositor needs' (source 0xd29d3843304f1dd43ca686ef4f6100e03bb6b186, file src/BridgeEscrow.sol, lines [415, 419], has Action.REFUND, depositRef, d.amount, d.depositor, deadline) → ok: src/BridgeEscrow.sol lines 415-419 (the run's source cache): _requireQuorum( _approvalStructHash(snapshotHash, paymentId, Action.REFUND, depositRef, d.amount, d.depositor, deadline)
- `withdraw` says "withdraw sends any amount to any address on the notaries' signatures alone" (source 0xd29d3843304f1dd43ca686ef4f6100e03bb6b186, file src/BridgeEscrow.sol, lines [464, 477], has token.safeTransfer(destination, amount);) → ok: src/BridgeEscrow.sol lines 464-477 (the run's source cache): function withdraw(address destination, uint256 amount, uint64 nonce, uint64 deadline, bytes[] calldata signatures) exter
- `rotate` says "only the notaries' own signatures replace the notaries" (source 0xd29d3843304f1dd43ca686ef4f6100e03bb6b186, file src/BridgeEscrow.sol, lines [495, 510], has _requireQuorum(structHash, deadline, signatures);) → ok: src/BridgeEscrow.sol lines 495-510 (the run's source cache): function rotate(address[] calldata newSet, uint8 newThreshold, uint64 newEpoch, uint64 deadline, bytes[] calldata signat
- `usdc` says 'the escrow holds USDC' (call 0xd29d3843304f1dd43ca686ef4f6100e03bb6b186, fn token()(address), is 0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48) → ok: 0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48
- `notary-1` says 'this notary is a plain account today' (code 0x0222a33fb8ddd39fe7b66f410199a97d130929dd, is empty) → ok: empty, 0 bytes
- `notary-2` says 'this notary is a plain account today' (code 0x462580c30e73535e239472f71e5d64a479c55f20, is empty) → ok: empty, 0 bytes
- `notary-3` says 'this notary is a plain account today' (code 0xc6f5e790e866587d0db878ad6b972519265ac5f4, is empty) → ok: empty, 0 bytes
- `amended` says "ecrecover returns nothing for an account with real code unless that account's own code vouched earlier in the transaction" (ref https://github.com/ethereum/EIPs/blob/aa898f9d7fb96663cb153d90f97319749a0bffa0/EIPS/eip-8151.md) → skip: a written record, not re-run
- `deposited` says 'users have deposited 31.9644 USDC so far' (call 0xd29d3843304f1dd43ca686ef4f6100e03bb6b186, fn totalDeposited()(uint256), is 31964400) → ok: 31964400
- `withdrawn` says 'as much was withdrawn' (call 0xd29d3843304f1dd43ca686ef4f6100e03bb6b186, fn totalWithdrawn()(uint256), is 31964400) → ok: 31964400
- `cap` says 'the escrow takes up to 50 USDC' (call 0xd29d3843304f1dd43ca686ef4f6100e03bb6b186, fn escrowCap()(uint256), is 50000000) → ok: 50000000
- `held-usdc` says 'it holds no USDC at the block' (call 0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48, fn balanceOf(address)(uint256), args ['0xd29d3843304f1dd43ca686ef4f6100e03bb6b186'], is 0) → ok: 0

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 9,900 bytes
- contract.proxy_of: ok: empty
- contract.upgradeable: ok: no
- contract.admin: ok: empty
- contract.name: ok: bridgeescrow
- contract.code: ok: file verified, verified on Sourcify
- amount in check deposited says: ok: 31.9644 USDC: check deposited reads 31.96 (31964400 at 6 decimals)
- amount in check cap says: ok: up to 50 USDC: check cap reads 50.00 (50000000 at 6 decimals)

## Other findings filed for this contract
- none

## Cited transactions
- none
