# ownedupgradeabilityproxy-d1eeb2f3-rotate-signer-before-migrating
Status candidate · pattern PQ-17 · category migration-notice · severity HIGH (not judged) · study ecrecover-caller-census
Contract 0xd1eeb2f30016fffd746233ee12c486e7ca8efef1 (OwnedUpgradeabilityProxy) · code verified · proxy of 0x9ae461e4039f23972bd3dfeb7a67ed58d0130795 · upgradeable yes · admin 0xe049aa816412d55100d28c5066bfebe536a8591e · block 26438999

## Claims (← the checks behind each)
- **title**: Sora VAL bridge users' money locks if two peers' accounts move to real code ← no check
- **what**: This bridge mints Sora's VAL token and pays out ETH or tokens only when two of its three peers sign with ECDSA. If two peers' accounts take real code, payouts stop, and so does replacing a peer, which needs the same signatures. Users then wait for the proxy owner's upgrade. ← recover, peer, need, peers, enabled, withdraw-sig, withdraw-eth, withdraw-token, mint, addpeer, removepeer, upgrade, powner, token, tokenname
- **evidence-1**: [checkSignatures](https://etherscan.io/address/0x9ae461e4039f23972bd3dfeb7a67ed58d0130795#code) recovers each signature with ecrecover and counts only peers; with three peers it needs two. ← recover, peer, need, peers
- **evidence-2**: [addPeerByPeer and removePeerByPeer](https://etherscan.io/address/0x9ae461e4039f23972bd3dfeb7a67ed58d0130795#code) change the peers only on the same peer signatures. ← addpeer, removepeer
- **evidence-3**: The [proxy](https://etherscan.io/address/0xd1eeb2f30016fffd746233ee12c486e7ca8efef1#code) owner can upgrade the code with upgradeTo. ← impl, upgrade, powner
- **justification**: If two of three peers take real code, payouts lock and so does replacing it; only the proxy owner's upgrade helps. ← peer-a-code, peer-b-code, peer-c-code, recover, peer, need, peers, addpeer, removepeer
- **action**: Rotate a peer's key with addPeerByPeer and removePeerByPeer before it moves to real code; the proxy owner can also upgrade. ← need, addpeer, removepeer
- **notes**: The address is an OwnedUpgradeabilityProxy whose implementation slot points at Master (0x9ae4...0795). withdraw (lines 201-234) and mintTokensByPeers (lines 306-331) require checkSignatures over the payout fields; submitProof enabled the contract (enabled_ set at the block). checkSignatures (lines 244-280) needs peersCount - (peersCount - 1) / 3 signatures; peersCount is 3, so two peers. recoverAddress (line 292) calls ecrecover on the eth_sign hash and line 266 skips any recovered address that is not isPeer; isPeer(0) is false, so an empty recovery never counts. Peers change only through addPeerByPeer and removePeerByPeer (lines 129-170), which need the same quorum. Any caller submits withdraw or mintTokensByPeers with signatures the peers gave it, so the payee cannot make a peer's account vouch: two peers with real code make every payout fail until the peers rotate it (the migrated peer vouching in their own transaction) or the proxy owner, an account without code, upgrades the implementation. owner_ can only add tokens to the whitelist. The three peers are 0x6219…d371, 0x6c9e…1cbf and 0xef22…a171. An update exists, the proxy owner's upgradeTo, and only it prevents the lock: HIGH. ← peer-a, peer-a-code, peer-b, peer-b-code, peer-c, peer-c-code, nullpeer, val
- **proxy_of**: proxy_of 0x9ae461e4039f23972bd3dfeb7a67ed58d0130795 ← impl
- **upgradeable**: upgradeable yes ← impl, upgrade, powner, powner-code
- **admin**: admin 0xe049aa816412d55100d28c5066bfebe536a8591e ← powner, powner-code
- **whose**: whose None ← withdraw-eth, eth
- **project**: project sora ← token, tokenname

## Checks, re-run on the node at the block
- `peer-a` says '0x6219…d371 is one of the three peers at the block' (call 0xd1eeb2f30016fffd746233ee12c486e7ca8efef1, fn isPeer(address)(bool), args ['0x6219d0ba6a0bafa69cd2b1b15633a3fd864dd371'], is true) → ok: True
- `peer-a-code` says 'and its account has no code' (code 0x6219d0ba6a0bafa69cd2b1b15633a3fd864dd371, is empty) → ok: empty, 0 bytes
- `peer-b` says '0x6c9e…1cbf is one of the three peers at the block' (call 0xd1eeb2f30016fffd746233ee12c486e7ca8efef1, fn isPeer(address)(bool), args ['0x6c9e8391a0444c739e7e2edd37a2c6e3381b1cbf'], is true) → ok: True
- `peer-b-code` says 'and its account has no code' (code 0x6c9e8391a0444c739e7e2edd37a2c6e3381b1cbf, is empty) → ok: empty, 0 bytes
- `peer-c` says '0xef22…a171 is one of the three peers at the block' (call 0xd1eeb2f30016fffd746233ee12c486e7ca8efef1, fn isPeer(address)(bool), args ['0xef22d478a53bc8bbe854cef8ba2eb79c49a1a171'], is true) → ok: True
- `peer-c-code` says 'and its account has no code' (code 0xef22d478a53bc8bbe854cef8ba2eb79c49a1a171, is empty) → ok: empty, 0 bytes
- `recover` says 'each signature is recovered with ecrecover' (source 0x9ae461e4039f23972bd3dfeb7a67ed58d0130795, file Master.sol, line 292, has address res = ecrecover(simple_hash, v, r, s);) → ok: Master.sol lines 292-292 (the run's source cache): address res = ecrecover(simple_hash, v, r, s);
- `peer` says 'only a recovered address that is a stored peer counts' (source 0x9ae461e4039f23972bd3dfeb7a67ed58d0130795, file Master.sol, line 266, has if (isPeer[recoveredAddress] != true || uniqueAddresses[recoveredAddress] == true) {) → ok: Master.sol lines 266-266 (the run's source cache): if (isPeer[recoveredAddress] != true || uniqueAddresses[recoveredAddress] == true) {
- `need` says 'the number of peer signatures needed' (source 0x9ae461e4039f23972bd3dfeb7a67ed58d0130795, file Master.sol, line 252, has uint needSigs = peersCount - (peersCount - 1) / 3;) → ok: Master.sol lines 252-252 (the run's source cache): uint needSigs = peersCount - (peersCount - 1) / 3;
- `peers` says 'three peers at the block' (call 0xd1eeb2f30016fffd746233ee12c486e7ca8efef1, fn peersCount()(uint256), is 3) → ok: 3
- `nullpeer` says 'the zero address is not a peer, so an empty recovery does not count' (call 0xd1eeb2f30016fffd746233ee12c486e7ca8efef1, fn isPeer(address)(bool), args ['0x0000000000000000000000000000000000000000'], is false) → ok: False
- `enabled` says 'initialized_ and enabled_ are both set: the payout functions are open' (storage 0xd1eeb2f30016fffd746233ee12c486e7ca8efef1, slot 0x0, is 0x0000000000000000000000000000000000000000000000000000000000000101) → ok: 0x0000000000000000000000000000000000000000000000000000000000000101
- `withdraw-sig` says "withdraw checks the peers' signatures over the payout that any caller submits" (source 0x9ae461e4039f23972bd3dfeb7a67ed58d0130795, file Master.sol, line 217, has keccak256(abi.encodePacked(tokenAddress, amount, to, txHash, from)),) → ok: Master.sol lines 217-217 (the run's source cache): keccak256(abi.encodePacked(tokenAddress, amount, to, txHash, from)),
- `withdraw-eth` says "withdraw pays the bridge's ETH to the recipient the peers signed" (source 0x9ae461e4039f23972bd3dfeb7a67ed58d0130795, file Master.sol, line 226, has to.transfer(amount);) → ok: Master.sol lines 226-226 (the run's source cache): to.transfer(amount);
- `withdraw-token` says 'withdraw pays out whitelisted tokens' (source 0x9ae461e4039f23972bd3dfeb7a67ed58d0130795, file Master.sol, line 231, has coin.transfer(to, amount);) → ok: Master.sol lines 231-231 (the run's source cache): coin.transfer(to, amount);
- `mint` says "mintTokensByPeers mints the bridge's token on the peers' signatures" (source 0x9ae461e4039f23972bd3dfeb7a67ed58d0130795, file Master.sol, line 328, has tokenInstance.mintTokens(beneficiary, amount);) → ok: Master.sol lines 328-328 (the run's source cache): tokenInstance.mintTokens(beneficiary, amount);
- `addpeer` says "a peer is added only with the peers' signatures" (source 0x9ae461e4039f23972bd3dfeb7a67ed58d0130795, file Master.sol, lines [129, 147], has require(checkSignatures(keccak256(abi.encodePacked(newPeerAddress, txHash)),) → ok: Master.sol lines 129-147 (the run's source cache): function addPeerByPeer( address newPeerAddress, bytes32 txHash, uint8[] memory v, bytes32[] memory r, bytes32[] memory s
- `removepeer` says "a peer is removed only with the peers' signatures" (source 0x9ae461e4039f23972bd3dfeb7a67ed58d0130795, file Master.sol, lines [150, 168], has keccak256(abi.encodePacked(peerAddress, txHash)),) → ok: Master.sol lines 150-168 (the run's source cache): function removePeerByPeer( address peerAddress, bytes32 txHash, uint8[] memory v, bytes32[] memory r, bytes32[] memory s
- `impl` says 'the proxy runs Master at this implementation' (call 0xd1eeb2f30016fffd746233ee12c486e7ca8efef1, fn implementation()(address), is 0x9ae461e4039f23972bd3dfeb7a67ed58d0130795) → ok: 0x9ae461e4039f23972bd3dfeb7a67ed58d0130795
- `upgrade` says 'the proxy owner can replace the implementation' (source 0xd1eeb2f30016fffd746233ee12c486e7ca8efef1, file OwnedUpgradeabilityProxy.sol, line 70, has function upgradeTo(address implementation) public onlyProxyOwner {) → ok: OwnedUpgradeabilityProxy.sol lines 70-70 (the run's source cache): function upgradeTo(address implementation) public onlyProxyOwner {
- `powner` says 'the proxy owner at the block' (call 0xd1eeb2f30016fffd746233ee12c486e7ca8efef1, fn proxyOwner()(address), is 0xe049aa816412d55100d28c5066bfebe536a8591e) → ok: 0xe049aa816412d55100d28c5066bfebe536a8591e
- `powner-code` says 'the proxy owner is an account without code' (code 0xe049aa816412d55100d28c5066bfebe536a8591e, is empty) → ok: empty, 0 bytes
- `token` says 'the token this bridge created and mints' (call 0xd1eeb2f30016fffd746233ee12c486e7ca8efef1, fn tokenInstance()(address), is 0xe88f8313e61a97cec1871ee37fbbe2a8bf3ed1e4) → ok: 0xe88f8313e61a97cec1871ee37fbbe2a8bf3ed1e4
- `tokenname` says "the token is Sora's VAL" (call 0xe88f8313e61a97cec1871ee37fbbe2a8bf3ed1e4, fn name()(string), is Sora Validator Token) → ok: Sora Validator Token
- `eth` says 'the bridge holds 0.01 ETH' (call 0xca11bde05977b3631167028862be2a173976ca11, fn getEthBalance(address)(uint256), args ['0xd1eeb2f30016fffd746233ee12c486e7ca8efef1'], is 10000000000000000) → ok: 10000000000000000
- `val` says 'the bridge holds about 377.6 VAL' (call 0xe88f8313e61a97cec1871ee37fbbe2a8bf3ed1e4, fn balanceOf(address)(uint256), args ['0xd1eeb2f30016fffd746233ee12c486e7ca8efef1'], is 377618802956361240227) → ok: 377618802956361240227

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 1,276 bytes
- contract.proxy_of: ok: file 0x9ae461e4039f23972bd3dfeb7a67ed58d0130795, tool empty; backed by check impl
- contract.upgradeable: ok: file yes, tool empty; backed by check impl, upgrade, powner, powner-code
- contract.admin: ok: file 0xe049aa816412d55100d28c5066bfebe536a8591e, tool empty; backed by check powner, powner-code
- contract.name: ok: ownedupgradeabilityproxy
- contract.code: ok: file verified, verified on Sourcify at 0x9ae461e4039f23972bd3dfeb7a67ed58d0130795
- amount in check eth says: ok: 0.01 ETH: check eth reads 0.01000000 (10000000000000000 at 18 decimals)
- amount in check val says: ok: about 377.6 VAL: check val reads 377.62 (377618802956361240227 at 18 decimals)

## Other findings filed for this contract
- `ownedupgradeabilityproxy-d1eeb2f3-signer-quorum` (this address) · PQ-5 · confirmed · Sora's bridge mints VAL and pays out on three forgeable peer signatures — This bridge mints Sora's VAL token and pays out ETH and tokens when all three of its peers sign with ECDSA. Whoever holds the signatures can submit them. A quantum attacker who derives the three keys can mint any amount of VAL and take what the bridge holds.

## Cited transactions
- none
