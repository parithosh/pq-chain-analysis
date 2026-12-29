# custodyregistry-655a6fe2-rotate-signer-before-migrating
Status candidate · pattern PQ-17 · category migration-notice · severity CRITICAL (not judged) · study None
Contract 0x655a6fe216a861ae4341b136346b540e6cd0152c (CustodyRegistry) · code verified · proxy of none · upgradeable no · admin none · block 26720000

## Claims (← the checks behind each)
- **title**: Bridge nodes' bonds lock once enough of the committee's accounts take real code ← no check
- **what**: This registry keeps the committee of a Monero bridge. Its nodes can't take back their bonds while they sit on it, and only a quorum of the committee's own signatures, checked with ecrecover, installs a new one. Once enough members' accounts take real code, the other members' bonds lock. ← recover, hop, in-tip, refused, registry, amended, member-13, member-14, quorum
- **evidence-1**: The [source](https://etherscan.io/address/0x655a6fe216a861ae4341b136346b540e6cd0152c#code) recovers each signature with ecrecover, and hop, the only way to a new committee, needs a quorum of them. ← recover, hop
- **evidence-2**: [checkRelease](https://etherscan.io/address/0x655a6fe216a861ae4341b136346b540e6cd0152c#code) refuses every member of the present committee. ← in-tip, refused, member
- **evidence-3**: The [staking contract](https://etherscan.io/address/0xcab94c7fa1af3276e62a65696df6df67127a116c#code) holds 1,000,000 tokens per node and calls it before it pays a bond back. ← staking, registry, bond
- **justification**: Only the committee's own signatures replace the committee, and its members get no bond back while it stands. ← hop, in-tip, amended
- **action**: Hand the committee over to new keys before its members' accounts take real code; add an exit that needs no signatures. ← hop
- **notes**: hop takes the present roster, the next one and signatures over the change, and requires a quorum of the present members who still hold a bond, each recovered with ecrecover. ZFIStaking.releaseExit calls checkRelease first, which reverts for a member of the present roster and for one who left too recently. There is no owner, no upgrade and no exit by time, so a committee that can't reach its quorum stands for good: its members' bonds stay, including those of members who never touched their accounts, and birth can bind no new cluster key for the bridged token to mint with. Anyone may submit the signatures. Under the amended EIP-8151 a member whose account has real code recovers to nothing unless its own code vouched earlier in the same transaction; whoever submits loses by the failure and can't bring that about: third-party. A member with code is no worse off than the others, but the others can't repair it. ← recover, hop, birth, in-tip, refused, member, member-code, staking, registry, bond, member-13, member-14, quorum, no-owner, not-a-proxy, no-upgrade-to, no-upgrade-call, no-delegatecall

## Checks, re-run on the node at the block
- `recover` says 'each committee signature is recovered with ecrecover and must match a member' (source 0x655a6fe216a861ae4341b136346b540e6cd0152c, file CustodyRegistry.sol, line 190, has Sig.recover(digest, signatures[i]) == roster[i]) credited++;) → ok: src/CustodyRegistry.sol lines 190-190 (the run's source cache): if (i < signatures.length && Sig.recover(digest, signatures[i]) == roster[i]) credited++;
- `hop` says "a new committee needs a quorum of the present one's signatures" (source 0x655a6fe216a861ae4341b136346b540e6cd0152c, file CustodyRegistry.sol, lines [147, 155], has _requireQuorum(hopDigest(LineageHop(fromRoot, toRoot, tipEpoch, epoch)), fromRoster, signatures);) → ok: src/CustodyRegistry.sol lines 147-155 (the run's source cache): function _hop(address[] memory fromRoster, address[] memory toRoster, uint64 epoch, bytes[] memory signatures) internal 
- `birth` says 'so does binding the key a cluster mints with' (source 0x655a6fe216a861ae4341b136346b540e6cd0152c, file CustodyRegistry.sol, lines [135, 142], has _requireQuorum(certificateDigest(cert), committee, signatures);) → ok: src/CustodyRegistry.sol lines 135-142 (the run's source cache): function _birth(BirthCertificate memory cert, address[] memory committee, bytes[] memory signatures) internal { bytes32 
- `in-tip` says 'a member of the present committee is refused its release' (source 0x655a6fe216a861ae4341b136346b540e6cd0152c, file CustodyRegistry.sol, lines [103, 104], has if (_member(tipRoster, node)) revert InTip();) → ok: src/CustodyRegistry.sol lines 103-104 (the run's source cache): function checkRelease(address node) external view { if (_member(tipRoster, node)) revert InTip();
- `refused` says 'a member of the present committee is refused at the block' (call 0x655a6fe216a861ae4341b136346b540e6cd0152c, data 0x1a9e6aab00000000000000000000000002048118c0a5ddf0cc4e9c2d66e2ced6f0d65354, reverts true) → ok: reverted (eth_call: {'data': '0x80c756c1', 'code': 3, 'message': 'execution reverted'})
- `member` says 'that account is a member of the present committee' (call 0x655a6fe216a861ae4341b136346b540e6cd0152c, fn tipRoster(uint256)(address), args [0], is 0x02048118c0a5ddf0cc4e9c2d66e2ced6f0d65354) → ok: 0x02048118c0a5ddf0cc4e9c2d66e2ced6f0d65354
- `member-code` says 'it is a plain account today' (code 0x02048118c0a5ddf0cc4e9c2d66e2ced6f0d65354, is empty) → ok: empty, 0 bytes
- `staking` says 'the staking contract that holds the bonds' (call 0x655a6fe216a861ae4341b136346b540e6cd0152c, fn staking()(address), is 0xcab94c7fa1af3276e62a65696df6df67127a116c) → ok: 0xcab94c7fa1af3276e62a65696df6df67127a116c
- `registry` says 'the staking contract asks this registry before it returns a bond' (call 0xcab94c7fa1af3276e62a65696df6df67127a116c, fn registry()(address), is 0x655a6fe216a861ae4341b136346b540e6cd0152c) → ok: 0x655a6fe216a861ae4341b136346b540e6cd0152c
- `bond` says "each node's bond is 1,000,000 of the staking token" (call 0xcab94c7fa1af3276e62a65696df6df67127a116c, fn bond()(uint256), is 1000000000000000000000000) → ok: 1000000000000000000000000
- `amended` says "ecrecover returns nothing for an account with real code unless that account's own code vouched earlier in the transaction" (ref https://github.com/ethereum/EIPs/blob/aa898f9d7fb96663cb153d90f97319749a0bffa0/EIPS/eip-8151.md) → skip: a written record, not re-run
- `member-13` says 'the thirteenth member of the present committee' (call 0x655a6fe216a861ae4341b136346b540e6cd0152c, fn tipRoster(uint256)(address), args ['12'], is 0xe6ad0b37a8cb3267dab32d34ca9c78755c1d3408) → ok: 0xe6ad0b37a8cb3267dab32d34ca9c78755c1d3408
- `member-14` says 'there is no fourteenth' (call 0x655a6fe216a861ae4341b136346b540e6cd0152c, fn tipRoster(uint256)(address), args ['13'], reverts true) → ok: reverted (eth_call: {'data': '0x', 'code': 3, 'message': 'execution reverted'})
- `quorum` says 'thirteen members need nine signatures' (call 0x655a6fe216a861ae4341b136346b540e6cd0152c, fn quorum(uint256)(uint256), args ['13'], is 9) → ok: 9
- `no-owner` says 'the contract has no owner' (selector 0x655a6fe216a861ae4341b136346b540e6cd0152c, fn owner(), absent true) → ok: 0x8da5cb5b absent
- `not-a-proxy` says 'no implementation is stored: it is not an EIP-1967 proxy' (storage 0x655a6fe216a861ae4341b136346b540e6cd0152c, slot 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc, is 0) → ok: 0x0000000000000000000000000000000000000000000000000000000000000000
- `no-upgrade-to` says 'it has no upgradeTo function' (selector 0x655a6fe216a861ae4341b136346b540e6cd0152c, fn upgradeTo(address), absent true) → ok: 0x3659cfe6 absent
- `no-upgrade-call` says 'nor an upgradeToAndCall function' (selector 0x655a6fe216a861ae4341b136346b540e6cd0152c, fn upgradeToAndCall(address,bytes), absent true) → ok: 0x4f1ef286 absent
- `no-delegatecall` says 'its code never hands a call over to other code (no GAS, DELEGATECALL in it)' (bytecode 0x655a6fe216a861ae4341b136346b540e6cd0152c, has 5af4, absent true) → ok: absent in 7,407 bytes

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 7,407 bytes
- contract.proxy_of: ok: empty
- contract.upgradeable: ok: no
- contract.admin: ok: empty
- contract.name: ok: custodyregistry
- contract.code: ok: file verified, verified on Sourcify

## Other findings filed for this contract
- none

## Cited transactions
- none
