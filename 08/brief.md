# contract-5bf75ada-drand-round
Status candidate · pattern PQ-6 · category classical-exposure · severity CRITICAL (not judged) · study None
Contract 0x5bf75ada6a2b9a73d12342b08cf128913a76f3a9 (no name) · code verified · proxy of none · upgradeable None · admin 0x9f91f1a97c628814d3490f2e22036c3c1a90c3fc · block 26731353

## Claims (← the checks behind each)
- **title**: UGPWinners raffles pick winners from drand rounds a key holder foresees ← no check
- **what**: This account runs UGPWinners NFT raffles through an EIP-7702 delegation. A raffle's winners follow from the drand signature of a round fixed when sales close, checked with BLS12-381. Whoever recovers drand's key knows that signature while tickets are still on sale, and can buy the winning tickets. ← delegation, draw-verifies, draw-seed, prizes-delivered, drand-verifier
- **evidence-1**: The [verified UGPWinners source](https://etherscan.io/address/0x59ad410823197b040ac5b3532d42b54337097185#code) draws winners from a round's drand signature, checked by a verifier fixed in its code. ← draw-verifies, draw-seed, drand-verifier
- **evidence-2**: The [account](https://etherscan.io/address/0x5bf75ada6a2b9a73d12342b08cf128913a76f3a9) delegates to that code and checks rounds with [DrandQuicknet](https://etherscan.io/address/0xf7f785d0f234d79c83bded8d624f6cd326182194#code). ← delegation
- **justification**: A drand key holder buys the winning tickets; an open raffle's check is fixed in code and its buyers can't leave. ← draw-seed, prizes-delivered, drand-immutable, refund-only-failed, fails-only, pause-new-only
- **action**: Open raffles on a contract whose draw nobody can foresee; this one's drand verifier is fixed in its code. ← drand-immutable
- **notes**: draw(id, signature) (UGPWinners.sol 494-520) requires the raffle closed, verifies the signature for round _roundOf (the round at its end plus DRAW_DELAY, line 600) with DRAND, then seeds _pick with keccak256 of the signature, chain, address and id, and delivers each prize NFT to a winning ticket's buyer; the creator gets the ticket money less the fee. BLS signatures are unique: a drand key holder cannot choose a round, but it knows the round's signature in advance, so it can compute the winning tickets for each sold count and buy them before sales close. DRAND is immutable, and the owner's powers (source 45-48) do not touch draws: a pause stops new raffles only (844-845). A buyer can't leave an open raffle: a refund needs a failed one (533-535), and it fails only when too few tickets sold or no draw came for seven days (522-526). The key holder can bring the draw. So an open raffle has no fix: CRITICAL, as the census ruled on #6268. That new raffles can start elsewhere, and that none is open now, doesn't change the rating. No raffle or auction is open at the block, and the account holds no ETH. ← round-after-close, no-raffles-yet, refund-only-failed, fails-only, pause-new-only

## Checks, re-run on the node at the block
- `delegation` says 'the account runs UGPWinners through an EIP-7702 delegation' (code 0x5bf75ada6a2b9a73d12342b08cf128913a76f3a9, is delegation, target 0x59ad410823197b040ac5b3532d42b54337097185) → ok: delegation, 23 bytes, delegated to 0x59ad410823197b040ac5b3532d42b54337097185
- `draw-verifies` says 'a raffle is drawn with the drand signature of its round, checked by the verifier' (source 0x59ad410823197b040ac5b3532d42b54337097185, file UGPWinners.sol, line 498, has if (!DRAND.verify(round, signature)) revert BadSignature();) → ok: contracts/UGPWinners.sol lines 498-498 (Sourcify): if (!DRAND.verify(round, signature)) revert BadSignature();
- `draw-seed` says 'the winning tickets follow from that signature alone, given the raffle and the tickets sold' (source 0x59ad410823197b040ac5b3532d42b54337097185, file UGPWinners.sol, line 507, has uint256[] memory tickets = _pick(keccak256(abi.encode(signature, block.chainid, address(this), id)), sold, k);) → ok: contracts/UGPWinners.sol lines 507-507 (Sourcify): uint256[] memory tickets = _pick(keccak256(abi.encode(signature, block.chainid, address(this), id)), sold, k);
- `prizes-delivered` says 'each prize NFT goes to the buyer of a winning ticket' (source 0x59ad410823197b040ac5b3532d42b54337097185, file UGPWinners.sol, line 514, has for (uint256 i = 0; i < n; i++) _deliver(items[i], i < k ? who[i] : creator);) → ok: contracts/UGPWinners.sol lines 514-514 (Sourcify): for (uint256 i = 0; i < n; i++) _deliver(items[i], i < k ? who[i] : creator);
- `round-after-close` says "the deciding round is fixed by the raffle's end, so it is known while tickets are on sale" (source 0x59ad410823197b040ac5b3532d42b54337097185, file UGPWinners.sol, line 600, has return r.round != 0 ? r.round : _roundAt(r.end) + DRAW_DELAY;) → ok: contracts/UGPWinners.sol lines 600-600 (Sourcify): return r.round != 0 ? r.round : _roundAt(r.end) + DRAW_DELAY;
- `drand-immutable` says 'the round verifier is fixed in the code' (source 0x59ad410823197b040ac5b3532d42b54337097185, file UGPWinners.sol, line 168, has IDrandQuicknet public immutable DRAND;) → ok: contracts/UGPWinners.sol lines 168-168 (Sourcify): IDrandQuicknet public immutable DRAND;
- `drand-verifier` says "the account checks rounds with DrandQuicknet at 0xf7f7…2194, a BLS12-381 check against drand's fixed key" (call 0x5bf75ada6a2b9a73d12342b08cf128913a76f3a9, fn DRAND()(address), is 0xf7f785d0f234d79c83bded8d624f6cd326182194) → ok: 0xf7f785d0f234d79c83bded8d624f6cd326182194
- `no-raffles-yet` says 'no raffle has been opened at the block' (call 0x5bf75ada6a2b9a73d12342b08cf128913a76f3a9, fn raffleCount()(uint256), is 0) → ok: 0
- `refund-only-failed` says 'a buyer gets a refund only once the raffle has failed' (source 0x59ad410823197b040ac5b3532d42b54337097185, file UGPWinners.sol, lines [533, 535], has if (r.status != FAILED) revert NotReady();) → ok: contracts/UGPWinners.sol lines 533-535 (Sourcify): function refund(uint256 id, address[] calldata wallets) external nonReentrant { Raffle storage r = _raffles[id]; if (r.s
- `fails-only` says 'a raffle fails only when too few tickets sold or nobody drew it for seven days' (source 0x59ad410823197b040ac5b3532d42b54337097185, file UGPWinners.sol, lines [522, 526], has Close a raffle that sold fewer tickets than its minimum, or was not drawn for 7 days.) → ok: contracts/UGPWinners.sol lines 522-526 (Sourcify): /// @notice Close a raffle that sold fewer tickets than its minimum, or was not drawn for 7 days. NFTs go back to the //
- `pause-new-only` says "the owner's pause doesn't stop a raffle that is open" (source 0x59ad410823197b040ac5b3532d42b54337097185, file UGPWinners.sol, lines [844, 845], has stop NEW listings and deposits. Running ones go on to their end.) → ok: contracts/UGPWinners.sol lines 844-845 (Sourcify): /// @notice stop NEW listings and deposits. Running ones go on to their end. function setPaused(bool p) external onlyOwn

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 23 bytes
- contract.proxy_of: ok: empty
- contract.upgradeable: ok: empty
- contract.admin: ok: 0x9f91f1a97c628814d3490f2e22036c3c1a90c3fc
- contract.name: ok: empty
- contract.code: ok: file verified, verified on Sourcify

## Other findings filed for this contract
- none

## Cited transactions
- none
