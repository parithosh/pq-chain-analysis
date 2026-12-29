# world-c2feacac-drand-round
Status candidate · pattern PQ-6 · category classical-exposure · severity CRITICAL (not judged) · study None
Contract 0xc2feacac4a72a37f83c6164d33e32c2267e62e29 (World) · code verified · proxy of none · upgradeable no · admin none · block 26588000

## Claims (← the checks behind each)
- **title**: CWC-1 draws its daily prize cells from a drand round a key holder knows early ← no check
- **what**: CWC-1 orders writes to a cellular world and pays 16 prizes an epoch to the owners of live cells drawn with a drand quicknet round one minute after cutoff. An attacker with that classical computing who recovers drand's key knows that round early and writes so the drawn cells are its own. ← seed, draw, prize, pairing
- **evidence-1**: [seed and collect](https://etherscan.io/address/0xc2feacac4a72a37f83c6164d33e32c2267e62e29#code) take an epoch's seed from the caller's drand signature and credit each prize to the owner of the cell it picks. ← seed, draw
- **evidence-2**: The seed is checked by the [Beacon](https://etherscan.io/address/0x99b960148ee6df965af85f40124f05cdc4a9b5a4#code) that also settles the filed Forecast, with a BLS12-381 pairing against a fixed key. ← beacon, pairing, beacon-code, no-proxy, no-proxy-admin, no-beacon-slot, no-eip1822, no-zos, no-zos-admin
- **justification**: Whoever recovers drand's key knows each epoch's draw before cutoff and can own the prize cells; nothing can change it. ← prize, immutable-beacon, beacon-key, beacon-ctor, beacon-code, beacon-no-owner, beacon-no-upgrade, no-proxy, no-proxy-admin, no-beacon-slot, no-eip1822, no-zos, no-zos-admin, no-owner, no-admin, no-upgrade, no-upgrade-call, no-transfer-owner
- **action**: No setter or upgrade exists for the beacon; a new World with a post-quantum beacon is the only fix. ← immutable-beacon, beacon-key, beacon-ctor, beacon-no-owner, beacon-no-upgrade, no-owner, no-admin, no-upgrade, no-upgrade-call, no-transfer-owner
- **notes**: _seed (World.sol 382-391) reads IBeacon(BEACON).randomness for the quicknet round one minute after the epoch's cutoff (387) and stores keccak256(r, e). sampleIndex (441-445) turns the seed into the index of a live cell for each prize (444), and collect (449-466) credits the prize to that cell's owner (464). The design's defence is that nobody knows the round before cutoff (61), and E3 says the last writer before cutoff sees every earlier write, so a key holder knows the seed, simulates the epoch as every node does, and writes last so the drawn cells are its own. BLS signatures are unique, so the holder learns the draw rather than choosing it. BEACON is immutable (123) and the Beacon's eight PK words are immutables written only by its constructor (88-103); neither the World nor the Beacon has an owner, admin, proxy or upgrade function, so the verification cannot be changed. Rated CRITICAL: the pooled pot is releasable through the draw on the attacker's cells, and no fix exists inside either contract. ← beacon, no-epoch, empty-pot, sequencer, sequencer-code, sequencer-nonce, squeeze-open, squeeze-funds, fund-open, genesis, epoch, owners

## Checks, re-run on the node at the block
- `seed` says "an epoch's seed comes from the drand signature the caller supplies" (source 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, file cwc/remix/cwc/World.sol, line 387, has bytes32 r = IBeacon(BEACON).randomness(round, signature);) → ok: cwc/remix/cwc/World.sol lines 387-387 (Sourcify): bytes32 r = IBeacon(BEACON).randomness(round, signature);
- `draw` says 'the seed picks the live cell each prize lands on' (source 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, file cwc/remix/cwc/World.sol, line 444, has return uint256(keccak256(abi.encode(seeds[e], j))) % f.rootCount;) → ok: cwc/remix/cwc/World.sol lines 444-444 (Sourcify): return uint256(keccak256(abi.encode(seeds[e], j))) % f.rootCount;
- `prize` says "the prize is credited to that cell's owner" (source 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, file cwc/remix/cwc/World.sol, line 464, has owed[to] += prize;) → ok: cwc/remix/cwc/World.sol lines 464-464 (Sourcify): owed[to] += prize;
- `immutable-beacon` says "the beacon's address is fixed at deployment" (source 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, file cwc/remix/cwc/World.sol, line 123, has address public immutable BEACON;) → ok: cwc/remix/cwc/World.sol lines 123-123 (Sourcify): address public immutable BEACON;
- `beacon` says 'World reads the same drand Beacon as the filed Forecast' (call 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, fn BEACON()(address), is 0x99b960148ee6df965af85f40124f05cdc4a9b5a4) → ok: 0x99b960148ee6df965af85f40124f05cdc4a9b5a4
- `no-epoch` says 'no epoch has been finalized at the block' (call 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, fn frontier()(uint256), is 0) → ok: 0
- `empty-pot` says 'the pot is empty at the block' (call 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, fn pot()(uint256), is 0) → ok: 0
- `pairing` says 'the Beacon checks the signature with a BLS12-381 pairing call against its fixed key' (source 0x99b960148ee6df965af85f40124f05cdc4a9b5a4, file isobar/Beacon.sol, line 203, has called := staticcall(PAIRING_GAS, PAIRING, pin, 0x300, scratch, 0x20)) → ok: isobar/Beacon.sol lines 203-203 (Sourcify): called := staticcall(PAIRING_GAS, PAIRING, pin, 0x300, scratch, 0x20)
- `beacon-key` says "the League's public key is eight immutable words, set once at construction" (source 0x99b960148ee6df965af85f40124f05cdc4a9b5a4, file isobar/Beacon.sol, line 88, has uint256 public immutable PK_0;) → ok: isobar/Beacon.sol lines 88-88 (Sourcify): uint256 public immutable PK_0;
- `beacon-ctor` says 'the key comes only from the constructor; nothing can set it again' (source 0x99b960148ee6df965af85f40124f05cdc4a9b5a4, file isobar/Beacon.sol, lines [100, 103], has constructor(uint256[8] memory pk)) → ok: isobar/Beacon.sol lines 100-103 (Sourcify): constructor(uint256[8] memory pk) { (PK_0, PK_1, PK_2, PK_3) = (pk[0], pk[1], pk[2], pk[3]); (PK_4, PK_5, PK_6, PK_7) = 
- `beacon-code` says 'the Beacon is a 4,340-byte contract with no proxy in front of it' (code 0x99b960148ee6df965af85f40124f05cdc4a9b5a4, is contract, bytes 4340) → ok: contract, 4,340 bytes
- `beacon-no-owner` says 'the Beacon has no owner function' (selector 0x99b960148ee6df965af85f40124f05cdc4a9b5a4, fn owner(), absent true) → ok: 0x8da5cb5b absent
- `beacon-no-upgrade` says 'the Beacon has no upgrade function' (selector 0x99b960148ee6df965af85f40124f05cdc4a9b5a4, fn upgradeTo(address), absent true) → ok: 0x3659cfe6 absent
- `sequencer` says 'the World deployed one Sequencer in its constructor and names it here' (call 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, fn SEQUENCER()(address), is 0x5505ba5f69f0f04533a934a759a0837e47175044) → ok: 0x5505ba5f69f0f04533a934a759a0837e47175044
- `sequencer-code` says 'the Sequencer is a deployed 7,204-byte contract' (code 0x5505ba5f69f0f04533a934a759a0837e47175044, is contract, bytes 7204) → ok: contract, 7,204 bytes
- `sequencer-nonce` says 'the Sequencer has never sent a transaction of its own' (nonce 0x5505ba5f69f0f04533a934a759a0837e47175044, is 1) → ok: 1
- `squeeze-open` says 'the trade toll reaches the pot through a squeeze() that anyone may call' (source 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, file cwc/remix/cwc/Sequencer.sol, line 194, has Anyone may call.) → ok: cwc/remix/cwc/Sequencer.sol lines 194-194 (Sourcify): /// @notice Send absorbed ether to the World's pot and burn absorbed CWC. Anyone may call.
- `squeeze-funds` says "squeeze() sends the absorbed trade ether to the World's pot" (source 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, file cwc/remix/cwc/Sequencer.sol, line 204, has IWorldPort(WORLD).fund{value: e}();) → ok: cwc/remix/cwc/Sequencer.sol lines 204-204 (Sourcify): IWorldPort(WORLD).fund{value: e}();
- `fund-open` says 'the pot can also be filled by anyone who calls fund()' (source 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, file cwc/remix/cwc/World.sol, line 483, has function fund() external payable {) → ok: cwc/remix/cwc/World.sol lines 483-483 (Sourcify): function fund() external payable {
- `genesis` says "the world's clock started on 2026-09-28" (call 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, fn GENESIS()(uint256), is 1790553600) → ok: 1790553600
- `epoch` says '71 daily epochs had passed at the block' (call 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, fn currentEpoch()(uint256), is 71) → ok: 71
- `owners` says 'two addresses had registered as owners' (call 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, fn owners()(uint256), is 2) → ok: 2
- `no-proxy` says 'the EIP-1967 implementation slot is empty' (storage 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, slot 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc, is 0) → ok: 0x0000000000000000000000000000000000000000000000000000000000000000
- `no-proxy-admin` says 'the EIP-1967 admin slot is empty' (storage 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, slot 0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103, is 0) → ok: 0x0000000000000000000000000000000000000000000000000000000000000000
- `no-beacon-slot` says 'the beacon slot is empty (the BEACON immutable is not a proxy)' (storage 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, slot 0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50, is 0) → ok: 0x0000000000000000000000000000000000000000000000000000000000000000
- `no-eip1822` says 'the EIP-1822 proxiable slot is empty' (storage 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, slot 0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7, is 0) → ok: 0x0000000000000000000000000000000000000000000000000000000000000000
- `no-zos` says 'the ZeppelinOS implementation slot is empty' (storage 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, slot 0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3, is 0) → ok: 0x0000000000000000000000000000000000000000000000000000000000000000
- `no-zos-admin` says 'the ZeppelinOS admin slot is empty' (storage 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, slot 0x10d6a54a4754c8869d6886b5f5d7fbfa5b4522237ea5c60d11bc4e7a1ff9390b, is 0) → ok: 0x0000000000000000000000000000000000000000000000000000000000000000
- `no-owner` says 'the World has no owner function' (selector 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, fn owner(), absent true) → ok: 0x8da5cb5b absent
- `no-admin` says 'the World has no admin function' (selector 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, fn admin(), absent true) → ok: 0xf851a440 absent
- `no-upgrade` says 'the World has no upgrade function' (selector 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, fn upgradeTo(address), absent true) → ok: 0x3659cfe6 absent
- `no-upgrade-call` says 'the World has no upgrading proxy entry point' (selector 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, fn upgradeToAndCall(address,bytes), absent true) → ok: 0x4f1ef286 absent
- `no-transfer-owner` says 'the World has no ownership function to hand control to another party' (selector 0xc2feacac4a72a37f83c6164d33e32c2267e62e29, fn transferOwnership(address), absent true) → ok: 0xf2fde38b absent

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 11,019 bytes
- contract.proxy_of: ok: empty
- contract.upgradeable: ok: no
- contract.admin: ok: empty
- contract.name: ok: world
- contract.code: ok: file verified, verified on Sourcify

## Other findings filed for this contract
- none

## Cited transactions
- none
