# beaconproxy-a04bf2e4-signer-upgrade-only
Status candidate · pattern PQ-17 · category migration-notice · severity HIGH (not judged) · study None
Contract 0xa04bf2e4d47cefe079f8bc79ebe075b07dba188a (BeaconProxy) · code verified · proxy of 0xbf34b99aa2e64594edc8ba6a44449c41a8514ca9 · upgradeable yes · admin 0x2baa242d67dc66cbea67016ea5de86936f5c854d · block 26690000

## Claims (← the checks behind each)
- **title**: Holders' ETH rewards lock if the one rewards key takes real code ← no check
- **what**: This token pays a holder's ETH rewards only on a voucher signed by one key written into its code. If that key's account takes real code, every claim fails, and holders can't make the key vouch. No other function pays rewards. Only the beacon's owner can prevent the loss, by installing new code. ← signer-cmp, claim-revert, pay-caller, signer-eoa, beacon-upgrade-owner, eth-exits
- **evidence-1**: The [contract's code](https://etherscan.io/address/0xca21fdc7d2cce82bc2534e861bb26bd57463ce40#code) compares the voucher's signer with one fixed address and reverts with "Invalid signer" otherwise. ← signer-cmp, claim-revert
- **evidence-2**: This [token](https://etherscan.io/address/0xa04bf2e4d47cefe079f8bc79ebe075b07dba188a) runs that code through a beacon whose owner can switch it; its sale is open and 0.0109 ETH of rewards is unclaimed. ← sell-open, rewards-total, rewards-claimed, clone-target, beacon-imm, beacon-impl, beacon-upgrade-owner
- **justification**: If the key takes real code, holders' ETH rewards lock; only the beacon's live owner can install code with another key. ← signer-cmp, signer-eoa, beacon-upgrade-owner, beacon-upgrade-other, actor
- **action**: Upgrade the beacon to code with a replaceable rewards signer before the rewards key's account takes real code. ← signer-cmp, beacon-imm, beacon-impl, beacon-upgrade-owner, beacon-owner-nonce, actor
- **notes**: Same code as the card emn-c2bc2bb5-signer-upgrade-only (check `same-code`); its reading of the code applies unchanged to this copy, which has its own state. The code sends ETH in four places: a claim, a sale, the refund of a purchase, and the launch of the trading pool; only claimRewards adds to the claimed rewards (slot 0x17). Values at the block that differ from that card's: sale-balance 1091691306077874425; eth-balance 1102608219138653164; rewards-total 0x0000000000000000000000000000000000000000000000000026c8dfe50812f3; rewards-claimed 0x0000000000000000000000000000000000000000000000000000000000000000; beacon-owner-nonce 44; token-name Trump. Amended text: those who lose can't make the signer vouch, and no function called directly replaces it: unfixed third-party (patterns.md PQ-17). Rated HIGH (#6011): the ETH rewards are the holders', only the voucher pays them, and only the beacon owner's upgrade can bring in another key. Rated like emn-c2bc2bb5, which runs the same code. ← send-all, sell-pays-caller, sale-balance, eth-balance, signer-nonce, beacon-owner, token-name, actor, same-code, eth-exits
- **proxy_of**: proxy_of 0xbf34b99aa2e64594edc8ba6a44449c41a8514ca9 ← clone-target, beacon-imm, beacon-impl
- **upgradeable**: upgradeable yes ← clone-target, beacon-imm, beacon-impl, beacon-upgrade-owner, beacon-upgrade-other
- **whose**: whose None ← pay-caller, sell-pays-caller, sale-balance, eth-balance

## Checks, re-run on the node at the block
- `signer-cmp` says "claimRewards puts the caller and the constant 0xd23430aa on the stack, recovers the voucher's signer and compares the two for equality" (bytecode 0xca21fdc7d2cce82bc2534e861bb26bd57463ce40, has 3373d23430aa3546c245c03ec1d3a2ab5d80cd98607e6112fd8287878787612ee9565b73ffffffffffffffffffffffffffffffffffffffff1614) → ok: present in 23,055 bytes
- `claim-revert` says "a valid signature by another key is refused with 'Invalid signer'" (call 0xa04bf2e4d47cefe079f8bc79ebe075b07dba188a, fn claimRewards(uint256,uint8,bytes32,bytes32)(), args [1, 27, '0x47fd89a9fc2d6119131d7ad57adc16d3890931e989ca9ef3d4dec3128d55726f', '0x2cac51c6a1880798d7590e90c18a1544080dd42b24baf43b61a9ac18448c2ee1'], from 0x000000000000000000000000000000000000dead, reverts_with Invalid signer) → ok: reverted (eth_call: {'message': 'execution reverted: Invalid signer', 'data': '0x08c379a0000000000000000000000000000000000000000000000000000000000000002000000000000000000)
- `pay-caller` says 'after the claim is recorded, claimRewards sends the amount to the caller through the sendValue routine' (bytecode 0xca21fdc7d2cce82bc2534e861bb26bd57463ce40, has 61154873ffffffffffffffffffffffffffffffffffffffff831682612fc456) → ok: present in 23,055 bytes
- `send-all` says 'the sendValue routine forwards all remaining gas with the ETH' (bytecode 0xca21fdc7d2cce82bc2534e861bb26bd57463ce40, has 5f8273ffffffffffffffffffffffffffffffffffffffff16826040515f6040518083038185875af1) → ok: present in 23,055 bytes
- `sell-pays-caller` says 'sell sends the sale proceeds to the caller through the same sendValue routine' (bytecode 0xca21fdc7d2cce82bc2534e861bb26bd57463ce40, has 611f733383612fc456) → ok: present in 23,055 bytes
- `sell-open` says "sell gets past the 'Public sale ended' check, so the sale is open" (call 0xa04bf2e4d47cefe079f8bc79ebe075b07dba188a, fn sell(uint256)(), args [1], from 0x000000000000000000000000000000000000dead, reverts_with Sell amount exceeds owned amount) → ok: reverted (eth_call: {'code': 3, 'message': 'execution reverted: Sell amount exceeds owned amount', 'data': '0x08c379a00000000000000000000000000000000000000000000000000000)
- `sale-balance` says 'the sale holds 1.091691 ETH' (call 0xa04bf2e4d47cefe079f8bc79ebe075b07dba188a, fn saleBalance()(uint256), is 1091691306077874425) → ok: 1091691306077874425
- `eth-balance` says 'the token holds 1.102608 ETH: the sale balance plus the unclaimed rewards' (call 0xca11bde05977b3631167028862be2a173976ca11, fn getEthBalance(address)(uint256), args ['0xa04bf2e4d47cefe079f8bc79ebe075b07dba188a'], is 1102608219138653164) → ok: 1102608219138653164
- `rewards-total` says 'total rewards 10,916,913,060,778,739 wei' (storage 0xa04bf2e4d47cefe079f8bc79ebe075b07dba188a, slot 0x16, is 0x0000000000000000000000000000000000000000000000000026c8dfe50812f3) → ok: 0x0000000000000000000000000000000000000000000000000026c8dfe50812f3
- `rewards-claimed` says 'no rewards claimed yet, so 10,916,913,060,778,739 wei remain' (storage 0xa04bf2e4d47cefe079f8bc79ebe075b07dba188a, slot 0x17, is 0x0000000000000000000000000000000000000000000000000000000000000000) → ok: 0x0000000000000000000000000000000000000000000000000000000000000000
- `signer-eoa` says "the rewards key's account has no code at the block" (code 0xd23430aa3546c245c03ec1d3a2ab5d80cd98607e, is empty) → ok: empty, 0 bytes
- `signer-nonce` says 'the rewards key has never sent a transaction' (nonce 0xd23430aa3546c245c03ec1d3a2ab5d80cd98607e, is 0) → ok: 0
- `clone-target` says 'the address delegates every call to 0xbf34b99a' (bytecode 0xa04bf2e4d47cefe079f8bc79ebe075b07dba188a, has 73bf34b99aa2e64594edc8ba6a44449c41a8514ca95af4) → ok: present in 45 bytes
- `beacon-imm` says '0xbf34b99a asks the beacon 0x66a70cb0 for its implementation and delegates to it' (bytecode 0xbf34b99aa2e64594edc8ba6a44449c41a8514ca9, has 7f00000000000000000000000066a70cb01de32048833a14eb65079564699f342c) → ok: present in 321 bytes
- `beacon-impl` says 'the beacon points at the code read here' (call 0x66a70cb01de32048833a14eb65079564699f342c, fn implementation()(address), is 0xca21fdc7d2cce82bc2534e861bb26bd57463ce40) → ok: 0xca21fdc7d2cce82bc2534e861bb26bd57463ce40
- `beacon-owner` says "the beacon's owner" (call 0x66a70cb01de32048833a14eb65079564699f342c, fn owner()(address), is 0xcf967a708ffa3e0b4d285f29e1ba8852f7ed8382) → ok: 0xcf967a708ffa3e0b4d285f29e1ba8852f7ed8382
- `beacon-upgrade-owner` says "upgradeTo succeeds when the beacon's owner calls it" (call 0x66a70cb01de32048833a14eb65079564699f342c, data 0x3659cfe6000000000000000000000000ca21fdc7d2cce82bc2534e861bb26bd57463ce40, from 0xcf967a708ffa3e0b4d285f29e1ba8852f7ed8382, is 0x) → ok: 0x
- `beacon-upgrade-other` says 'upgradeTo reverts with OwnableUnauthorizedAccount for anyone else' (call 0x66a70cb01de32048833a14eb65079564699f342c, data 0x3659cfe6000000000000000000000000ca21fdc7d2cce82bc2534e861bb26bd57463ce40, from 0x000000000000000000000000000000000000dead, reverts_with 0x118cdaa7) → ok: reverted (eth_call: {'code': 3, 'message': 'execution reverted', 'data': '0x118cdaa7000000000000000000000000000000000000000000000000000000000000dead'})
- `beacon-owner-nonce` says "the beacon's owner is a live account that has sent transactions" (nonce 0xcf967a708ffa3e0b4d285f29e1ba8852f7ed8382, min 44, is 44) → ok: 44
- `token-name` says 'the token calls itself Trump' (call 0xa04bf2e4d47cefe079f8bc79ebe075b07dba188a, fn name()(string), is Trump) → ok: Trump
- `actor` says "the beacon's owner is a key with an EIP-7702 delegation, so it still sends transactions itself" (code 0xcf967a708ffa3e0b4d285f29e1ba8852f7ed8382, is delegation, target 0x63c0c19a282a1b52b07dd5a65b58948a07dae32b) → ok: delegation, 23 bytes, delegated to 0x63c0c19a282a1b52b07dd5a65b58948a07dae32b
- `same-code` says "this token and emn-c2bc2bb5's token 0xc2bc2bb5 have the same code hash: clones of the same proxy, so of the same beacon and code" (call 0x00000000000000000000000000000000000a77ac, data 0x00000000, override {'0x00000000000000000000000000000000000a77ac': {'code': '0x73a04bf2e4d47cefe079f8bc79ebe075b07dba188a3f73c2bc2bb5e29bca493a21d63e9cf66cd400961e8f3f145f5260205ff3'}}, is 0x0000000000000000000000000000000000000000000000000000000000000001) → ok: 0x0000000000000000000000000000000000000000000000000000000000000001
- `eth-exits` says 'every place where the code sends ETH: only claimRewards pays rewards and counts them as claimed' (ref https://github.com/ethereum/pq-chain-analysis/blob/c5acde115344706b69efe3688769076aef01f2d6/rewards-exits/README.md) → skip: a written record, not re-run

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 45 bytes
- contract.proxy_of: ok: 0xbf34b99aa2e64594edc8ba6a44449c41a8514ca9
- contract.upgradeable: ok: file yes, tool empty; backed by check clone-target, beacon-imm, beacon-impl, beacon-upgrade-owner, beacon-upgrade-other
- contract.admin: ok: 0x2baa242d67dc66cbea67016ea5de86936f5c854d
- contract.name: ok: beaconproxy
- contract.code: ok: file verified, verified on Routescan
- amount in check eth-balance says: ok: 1.102608 ETH: check eth-balance reads 1.10 (1102608219138653164 at 18 decimals)

## Other findings filed for this contract
- none

## Cited transactions
- none
