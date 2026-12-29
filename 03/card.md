---
id: multisigpool-2fd7d4a4-fixed-signer
format: 2
title: Users' pool deposits lock once one fixed signer takes real code
status: candidate
severity: CRITICAL
justification: Users send the fixed signers' orders; only the signers' own accounts can vouch, and nothing replaces them.
category: migration-notice
pattern: PQ-17
study: eip-8151-impact
as_of: 2026-11-18
block: 26438999
contract:
  address: '0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22'
  name: MultiSigPool
  code: verified
  code_url: https://etherscan.io/address/0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22#code
  copies: 4
  family: 4e9190c9520518435d6b4f22817f2bcc
  upgradeable: 'no'
value:
  usd: 0
  whose: users
  basis: held
activity: {}
impact: funds-locked
unfixed: third-party
action: Pay out deposits before any signer's account takes real code, or move users to a pool whose signers can
  be replaced.
evidence_level: source
checks:
- id: s0
  call: '0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22'
  fn: signers(uint256)(address)
  args:
  - 0
  is: '0x015155d9f7bb601fbf25084c106531c759c05379'
  says: signer 0
  for:
  - action
- id: s1
  call: '0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22'
  fn: signers(uint256)(address)
  args:
  - 1
  is: '0x53203bdbd2f17d9ccc8dd5fd7d4124a7abd4277c'
  says: signer 1
  for:
  - action
- id: s2
  call: '0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22'
  fn: signers(uint256)(address)
  args:
  - 2
  is: '0xfa85bea9b0f2d9540040118beacbad7258f45d81'
  says: signer 2
  for:
  - action
- id: s3
  call: '0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22'
  fn: signers(uint256)(address)
  args:
  - 3
  reverts: true
  says: only three signers
  for:
  - what
- id: c0
  code: '0x015155d9f7bb601fbf25084c106531c759c05379'
  is: empty
  says: signer 0 has no code
  for:
  - notes
- id: c1
  code: '0x53203bdbd2f17d9ccc8dd5fd7d4124a7abd4277c'
  is: empty
  says: signer 1 has no code
  for:
  - notes
- id: c2
  code: '0xfa85bea9b0f2d9540040118beacbad7258f45d81'
  is: empty
  says: signer 2 has no code
  for:
  - notes
- id: three
  source: '0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22'
  file: contracts/core/MultiSigPool.sol
  line: 71
  has: require(allowedSigners.length == 3
  says: three signers set in the constructor
  for:
  - what
- id: fixed
  source: '0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22'
  file: contracts/core/MultiSigPool.sol
  line: 62
  has: Signers CANNOT be changed once they are set
  says: the signers have no setter
  for:
  - evidence-1
  - justification
  - what
- id: rec
  source: '0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22'
  file: contracts/core/MultiSigPool.sol
  line: 178
  has: address signer = ECDSA.recover(operationHash, signatures[index]);
  says: each withdrawal signature is recovered with ECDSA
  for:
  - action
  - evidence-1
  - justification
  - what
- id: two
  source: '0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22'
  file: contracts/core/MultiSigPool.sol
  lines:
  - 169
  - 171
  has: require(allSigners[0] != allSigners[1]
  says: how many signatures a withdrawal needs
  for:
  - action
  - what
- id: allowed
  source: '0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22'
  file: contracts/core/MultiSigPool.sol
  line: 180
  has: require(isAllowedSigner(signer), "not allowed signer");
  says: each recovered address must be a stored signer
  for:
  - evidence-1
  - justification
  - what
- id: keep
  source: '0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22'
  file: contracts/core/MultiSigPool.sol
  line: 110
  has: token.safeTransferFrom(msg.sender, address(this), amount);
  says: a user's USDC deposit is kept in the pool
  for:
  - what
  - whose
  - justification
- id: open
  source: '0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22'
  file: contracts/core/MultiSigPool.sol
  lines: [161, 168]
  has: ') public nonReentrant {'
  says: withdrawETH has no caller check, so a user sends the signed order in its own transaction
  for:
  - justification
  - what
- id: eth
  call: '0xca11bde05977b3631167028862be2a173976ca11'
  fn: getEthBalance(address)(uint256)
  args:
  - '0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22'
  is: '0'
  says: no ETH held
  for:
  - what
- id: usdc
  call: '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48'
  fn: balanceOf(address)(uint256)
  args:
  - '0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22'
  is: '0'
  says: no USDC held
  for:
  - what
sources:
- study: eip-8151-impact
  who: Claude (families read, judged from bytecode or placed by measured rules)
  date: 2026-11-19
  by: ai-assisted
  verdict: reported
  rating: HIGH
  pattern: PQ-17
reviews: []
related: []
---

## What happens

The pool keeps users' USDC and pays out on orders signed by all three fixed signers; any caller may send an order, so users send theirs. Once one signer's account takes real code, withdrawals fail: a warm signer does not help, and only the signers' own accounts can vouch. It holds no ETH or USDC.

## Evidence

- [withdrawETH](https://etherscan.io/address/0x2fd7d4a45f80b1d22d1ebb7b3b2961d131eb0a22#code) recovers each signature with ECDSA and requires a stored signer; the signers cannot be changed.

## Reviewer notes

### Mechanism

withdrawETH, withdrawErc20 and factTransferErc20 each require the three signatures (line 169, 214, 260), all from different signers, recover each with ECDSA.recover (line 178, 223, 269) and require the recovered address to be in the stored signers list (line 180, 225, 271). signers is set once in the constructor to exactly three distinct addresses (lines 71-76) and no function writes it; the contract has no owner, admin, upgrade or other exit. deposit() pulls USDC (or swaps another token to USDC through 1inch) into the pool itself and only emits an event (lines 107-146), so deposits stay here. OpenZeppelin ECDSA calls ecrecover with all gas, so nothing fails under the change with nobody migrating. At the block the three signers are accounts without code; the pool holds 0 ETH and 0 USDC.

### Checks

- Header facts: this address alone, at block 26,438,999; 5 addresses run this code.
- Ruled out: an ERC-1271 or code-size path for signers with code: the three withdrawal functions have none (lines 177-181, 222-226, 268-272).
- Ruled out: a direct path: no function moves funds without the three signatures; receive() only accepts ETH.
- Ruled out: a fixed gas amount: ECDSA.recover uses the ecrecover builtin with all gas (ECDSA.sol line 169).
- Ruled out: key state: signers(0..2) are accounts without code at the block; signers(3) reverts, so there are exactly three.
- Ruled out: other copies of this code (the row lists 5) are separate addresses with their own state and are not judged here.

### History

- 2026-11-19: reported by study eip-8151-impact.
- 2026-12-09: reviewed again and rewritten from checks that were re-run.
- 2026-12-18: #3445: kept with unfixed: third-party: users send orders signed by fixed signers, and only those signers' own accounts could vouch.
- 2026-12-25: INFORMATIONAL to CRITICAL by R3/R4 (the owner, 2026-12-25): others' funds lock, and nothing frees them.
