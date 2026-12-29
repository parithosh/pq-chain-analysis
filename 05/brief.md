# btxescrow-516198f6-fixed-signer
Status candidate · pattern PQ-17 · category migration-notice · severity CRITICAL (not judged) · study ecrecover-caller-census
Contract 0x516198f6e6c839fe22a1d02ad1a0f7691b7139f5 (BtxEscrow) · code verified · proxy of none · upgradeable no · admin 0xcba65fa9a74488c057dac33e9bbbc1cbbe33f0e5 · block 26438999

## Claims (← the checks behind each)
- **title**: BTX escrow stops paying sellers if its fixed oracle keys take real code ← no check
- **what**: This escrow pays sellers from buyers' USDC when two of three oracle keys fixed at deployment sign; a fixed funding key signs each deposit. A key whose account takes real code stops counting and cannot be replaced. Buyers and sellers submit these signatures, so they cannot make that key vouch. ← recover, quorum, threshold, oracles-set, fa-imm, fund-check, buyer-funds, release-pay, release-open
- **evidence-1**: [release](https://etherscan.io/address/0x516198f6e6c839fe22a1d02ad1a0f7691b7139f5#code) pays the seller after two signatures recover to oracle keys set in the constructor; it holds 0 USDC at the block. ← quorum, oracles-set, release-pay, usdc-bal
- **evidence-2**: [cooperativeRefund](https://etherscan.io/address/0x516198f6e6c839fe22a1d02ad1a0f7691b7139f5#code) refunds a pending deal with the seller's signature; selfRefund returns any unpaid deal, pending or not, once its refund time passes. ← selfrefund, coop, conflicted
- **justification**: Nothing breaks until an oracle or funding key takes real code; no function can replace those keys. ← oracles-set, fa-imm, fa-code
- **action**: Keep the oracle and funding keys as plain accounts, or deploy a new escrow with new keys and settle open deals before they move to code. ← recover, quorum, oracles-set, fa-imm
- **notes**: _recoverUnprefixed (lines 565-579) calls ecrecover. _requireOracleQuorum (547-558) recovers each signature over an EIP-191 digest and requires isOracle and strictly increasing signers, at least oracleThreshold (2, line 125). isOracle is written only in the constructor (126-129) from three addresses; no function writes it later. fundingAuthorizer is immutable (line 80) and checked in fund, fundWithAuthorization, fundBuyOrder, fundBuyOrderWithAuthorization (165, 195, 229, 259) and claimBuyOrderFor (295). release, releaseBuyOrder, registerPending and refundConflicted(BuyOrder) rely on the oracle quorum and have no caller gate on release (329-350). If an oracle key takes real code and fewer than two remain, sellers cannot be paid; a deal marked pending leaves escrow through cooperativeRefund with the seller's signature (371-377), or through the buyer's own selfRefund once its refund time passes (355), so buyers get their USDC back and only sellers lose. If the funding key takes real code, no new deal can be funded; claimBuyOrder (283-289) still lets a registered seller claim directly. The contract is not upgradeable, and admin can only pause (132-136). ← fa-call, fa-nonce, oracle1, oracle1-code, oracle2, oracle2-code, oracle3, oracle3-code
- **whose**: whose None ← buyer-funds

## Checks, re-run on the node at the block
- `recover` says 'the signer is recovered with ecrecover only' (source 0x516198f6e6c839fe22a1d02ad1a0f7691b7139f5, file contracts/BtxEscrow.sol, line 578, has signer = ecrecover(digest, v, r, s);) → ok: contracts/BtxEscrow.sol lines 578-578 (Sourcify): signer = ecrecover(digest, v, r, s);
- `quorum` says 'every recovered signer must be an oracle, and at least the threshold must sign' (source 0x516198f6e6c839fe22a1d02ad1a0f7691b7139f5, file contracts/BtxEscrow.sol, lines [551, 557], has if (!isOracle[signer] || signer <= previous) revert InvalidAttestation();) → ok: contracts/BtxEscrow.sol lines 551-557 (Sourcify): for (uint256 i; i < signatures.length; ++i) { address signer = _recover(digest, signatures[i]); if (!isOracle[signer] ||
- `threshold` says 'two oracle signatures are needed' (call 0x516198f6e6c839fe22a1d02ad1a0f7691b7139f5, fn oracleThreshold()(uint8), is 2) → ok: 2
- `oracles-set` says 'the constructor sets three oracle keys; nothing else writes isOracle' (source 0x516198f6e6c839fe22a1d02ad1a0f7691b7139f5, file contracts/BtxEscrow.sol, lines [109, 129], has isOracle[oracles_[i]] = true;) → ok: contracts/BtxEscrow.sol lines 109-129 (Sourcify): constructor(address usdc_, address admin_, address fundingAuthorizer_, address[3] memory oracles_) { if (usdc_ == addres
- `fa-imm` says 'the funding key is immutable' (source 0x516198f6e6c839fe22a1d02ad1a0f7691b7139f5, file contracts/BtxEscrow.sol, line 80, has address public immutable fundingAuthorizer;) → ok: contracts/BtxEscrow.sol lines 80-80 (Sourcify): address public immutable fundingAuthorizer;
- `fa-call` says 'the funding key at the block' (call 0x516198f6e6c839fe22a1d02ad1a0f7691b7139f5, fn fundingAuthorizer()(address), is 0x0ef8e3bcbaccee8b8b8ef898e9c51543c1eca1ab) → ok: 0x0ef8e3bcbaccee8b8b8ef898e9c51543c1eca1ab
- `fa-code` says "the funding key's account has no code at the block" (code 0x0ef8e3bcbaccee8b8b8ef898e9c51543c1eca1ab, is empty) → ok: empty, 0 bytes
- `fa-nonce` says 'the funding key has never sent a transaction' (nonce 0x0ef8e3bcbaccee8b8b8ef898e9c51543c1eca1ab, is 0) → ok: 0
- `fund-check` says "a deposit needs the funding key's signature" (source 0x516198f6e6c839fe22a1d02ad1a0f7691b7139f5, file contracts/BtxEscrow.sol, line 165, has != fundingAuthorizer) revert Unauthorized();) → ok: contracts/BtxEscrow.sol lines 165-165 (Sourcify): if (_recoverUnprefixed(_fundingDigest(dealId, terms, reservationId, authorizationValidUntil), authorization) != fundingA
- `buyer-funds` says 'the buyer, as caller, deposits its own USDC' (source 0x516198f6e6c839fe22a1d02ad1a0f7691b7139f5, file contracts/BtxEscrow.sol, lines [162, 175], has if (!usdc.transferFrom(msg.sender, address(this), terms.deposit)) revert TransferFailed();) → ok: contracts/BtxEscrow.sol lines 162-175 (Sourcify): if (paused || msg.sender != terms.buyer || deals[dealId].status != Status.None) revert InvalidState(); if (fundedDealByO
- `release-pay` says 'release pays the seller after the oracle quorum check' (source 0x516198f6e6c839fe22a1d02ad1a0f7691b7139f5, file contracts/BtxEscrow.sol, lines [341, 347], has if (!usdc.transfer(deal.seller, sellerAmount)) revert TransferFailed();) → ok: contracts/BtxEscrow.sol lines 341-347 (Sourcify): bytes32 digest = _attestationDigest(dealId, AttestationKind.Verified, btxTxid, deal.btxDestinationHash, amountBtxAtomic,
- `release-open` says 'release checks the deal state and the oracle signatures, not who sends it' (source 0x516198f6e6c839fe22a1d02ad1a0f7691b7139f5, file contracts/BtxEscrow.sol, lines [329, 342], has _requireOracleQuorum(digest, validUntil, signatures);) → ok: contracts/BtxEscrow.sol lines 329-342 (Sourcify): function release( bytes32 dealId, bytes32 btxTxid, uint128 amountBtxAtomic, uint64 confirmations, uint64 validUntil, byt
- `selfrefund` says 'when a buyer can call selfRefund' (source 0x516198f6e6c839fe22a1d02ad1a0f7691b7139f5, file contracts/BtxEscrow.sol, line 355, has if (deal.status != Status.Funded || block.timestamp < deal.refundAvailableAt) revert TooEarly();) → ok: contracts/BtxEscrow.sol lines 355-355 (Sourcify): if (deal.status != Status.Funded || block.timestamp < deal.refundAvailableAt) revert TooEarly();
- `coop` says "cooperativeRefund needs the seller's signature" (source 0x516198f6e6c839fe22a1d02ad1a0f7691b7139f5, file contracts/BtxEscrow.sol, line 375, has if (_recover(digest, sellerAuthorization) != deal.seller) revert Unauthorized();) → ok: contracts/BtxEscrow.sol lines 375-375 (Sourcify): if (_recover(digest, sellerAuthorization) != deal.seller) revert Unauthorized();
- `conflicted` says 'refundConflicted also needs the oracle quorum' (source 0x516198f6e6c839fe22a1d02ad1a0f7691b7139f5, file contracts/BtxEscrow.sol, lines [364, 367], has _requireOracleQuorum(digest, validUntil, signatures);) → ok: contracts/BtxEscrow.sol lines 364-367 (Sourcify): Deal storage deal = deals[dealId]; if (deal.status != Status.BtxPending && deal.status != Status.Disputed) revert Invali
- `usdc-bal` says 'the escrow holds no USDC at the block' (call 0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48, fn balanceOf(address)(uint256), args ['0x516198f6e6c839fe22a1d02ad1a0f7691b7139f5'], is 0) → ok: 0
- `oracle1` says '0x9777beeeab6260a28c990c8e721772c19f785b68 is one of the three oracle keys (from the constructor arguments)' (call 0x516198f6e6c839fe22a1d02ad1a0f7691b7139f5, fn isOracle(address)(bool), args ['0x9777beeeab6260a28c990c8e721772c19f785b68'], is true) → ok: True
- `oracle1-code` says 'that oracle key has no code at the block' (code 0x9777beeeab6260a28c990c8e721772c19f785b68, is empty) → ok: empty, 0 bytes
- `oracle2` says '0x75ee63aada999d1b2263b6edb414537ed63c067a is one of the three oracle keys (from the constructor arguments)' (call 0x516198f6e6c839fe22a1d02ad1a0f7691b7139f5, fn isOracle(address)(bool), args ['0x75ee63aada999d1b2263b6edb414537ed63c067a'], is true) → ok: True
- `oracle2-code` says 'that oracle key has no code at the block' (code 0x75ee63aada999d1b2263b6edb414537ed63c067a, is empty) → ok: empty, 0 bytes
- `oracle3` says '0xf8961e6fc51e5980234df2ea96d6917f8089ddc5 is one of the three oracle keys (from the constructor arguments)' (call 0x516198f6e6c839fe22a1d02ad1a0f7691b7139f5, fn isOracle(address)(bool), args ['0xf8961e6fc51e5980234df2ea96d6917f8089ddc5'], is true) → ok: True
- `oracle3-code` says 'that oracle key has no code at the block' (code 0xf8961e6fc51e5980234df2ea96d6917f8089ddc5, is empty) → ok: empty, 0 bytes

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 15,101 bytes
- contract.proxy_of: ok: empty
- contract.upgradeable: ok: no
- contract.admin: ok: 0xcba65fa9a74488c057dac33e9bbbc1cbbe33f0e5
- contract.name: ok: btxescrow
- contract.code: ok: file verified, verified on Sourcify
- amount in evidence-1: ok: 0 USDC: check usdc-bal reads 0.00000000 (0 at 6 decimals)

## Other findings filed for this contract
- none

## Cited transactions
- none
