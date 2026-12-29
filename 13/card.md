---
id: virtualpaymentmanager-07bfa78d-signature-rechecked
format: 2
title: Virtual payments here stop paying once a signing device key moves to real code
status: candidate
severity: CRITICAL
justification: A payee loses a signed payment if the payer's or guardian's device key moves to real code first.
category: voided-by-migration
pattern: PQ-15
study: eip-8151-impact
as_of: 2026-11-18
block: 26438999
contract:
  address: '0x07bfa78d66d104fe9936201427400b0d78a2284c'
  name: VirtualPaymentManager
  code: verified
  code_url: https://etherscan.io/address/0x07bfa78d66d104fe9936201427400b0d78a2284c#code
  copies: 1
  upgradeable: 'no'
value:
  usd: 13956
  whose: users
  basis: held
activity:
  txs_90d: 0
impact: funds-loss
action: Tell payees to redeem signed payments before any payer or guardian device key moves its account to real
  code.
evidence_level: source
checks:
- id: process
  source: '0x07bfa78d66d104fe9936201427400b0d78a2284c'
  file: VirtualPaymentManager.sol
  lines:
  - 431
  - 438
  has: guardian.verifySignature(_messageHash, _guardianSignature, true)
  says: a redeem requires both the sender's and the guardian's signature over the payment
  for:
  - action
  - evidence-1
  - justification
  - what
- id: acct
  source: '0x07bfa78d66d104fe9936201427400b0d78a2284c'
  file: VirtualPaymentManager.sol
  lines:
  - 263
  - 268
  has: _result = AbstractAccount(_address).verifySignature(
  says: for an address with code, the signature is checked against that account's devices
  for:
  - action
  - evidence-2
  - justification
  - what
- id: acct-rec
  source: '0x07bfa78d66d104fe9936201427400b0d78a2284c'
  file: VirtualPaymentManager.sol
  lines:
  - 234
  - 242
  has: _result = isAnyDevice(_account, _recovered);
  says: the device is found by ECDSA recovery and looked up in the account's devices mapping
  for:
  - evidence-2
- id: payout
  source: '0x07bfa78d66d104fe9936201427400b0d78a2284c'
  file: VirtualPaymentManager.sol
  line: 389
  has: _transfer(_recipient, _token, _processedValue);
  says: withdrawPayment pays the recipient from the sender's deposit
  for:
  - what
- id: deposit
  source: '0x07bfa78d66d104fe9936201427400b0d78a2284c'
  file: VirtualPaymentManager.sol
  line: 327
  has: deposits[msg.sender][address(0)].value = deposits[msg.sender][address(0)].value.add(msg.value);
  says: ETH sent here is credited to the sender's own deposit
  for:
  - evidence-3
  - what
  - whose
- id: unlock
  source: '0x07bfa78d66d104fe9936201427400b0d78a2284c'
  file: VirtualPaymentManager.sol
  lines:
  - 395
  - 409
  has: deposits[msg.sender][_token].withdrawalUnlockedAt = now.add(depositWithdrawalLockPeriod);
  says: how a payer withdraws its deposit
  for:
  - justification
  - what
- id: lock
  call: '0x07bfa78d66d104fe9936201427400b0d78a2284c'
  fn: depositWithdrawalLockPeriod()(uint256)
  is: '2592000'
  says: the lock period a withdrawal waits
  for:
  - notes
- id: guardian-set
  source: '0x07bfa78d66d104fe9936201427400b0d78a2284c'
  file: VirtualPaymentManager.sol
  line: 314
  has: guardian = _guardian;
  says: the guardian is set in the constructor
  for:
  - justification
- id: guardian
  call: '0x07bfa78d66d104fe9936201427400b0d78a2284c'
  fn: guardian()(address)
  is: '0x99819fedbcf9986824bbe094df928887d1a443a6'
  says: the guardian at the block
  for:
  - notes
- id: guardian-code
  code: '0x99819fedbcf9986824bbe094df928887d1a443a6'
  is: contract
  says: the guardian is a contract account, so its devices' keys are recovered
  for:
  - notes
- id: bal
  call: '0xca11bde05977b3631167028862be2a173976ca11'
  fn: getEthBalance(address)(uint256)
  args:
  - '0x07bfa78d66d104fe9936201427400b0d78a2284c'
  is: '7733589295864071582'
  says: the contract holds 7.73 ETH
  for:
  - evidence-3
- id: eip-amended
  ref: https://github.com/ethereum/EIPs/blob/aa898f9d7fb96663cb153d90f97319749a0bffa0/EIPS/eip-8151.md
  says: the amended EIP-8151 lets only the signer's own code vouch, and a warm signer only lowers the price
  for:
  - what
sources:
- study: eip-8151-impact
  who: Claude (families read, judged from bytecode or placed by measured rules; active ones replayed on real transactions)
  date: 2026-11-19
  by: ai-assisted
  verdict: reported
  rating: CRITICAL
reviews: []
related: []
---

## What happens

Payers deposit funds here and sign payments off chain; a payee cashes one in later. For account senders and the guardian, it recovers a device key. Once that key has real code, the payment fails and the payer can withdraw. Only the key's own code could vouch, which the payee cannot make it do.

## Evidence

- [_processPayment](https://etherscan.io/address/0x07bfa78d66d104fe9936201427400b0d78a2284c#code) requires the sender's and the guardian's signatures when a payment is redeemed.
- [verifySignature](https://etherscan.io/address/0x07bfa78d66d104fe9936201427400b0d78a2284c#code) asks a contract account to list the device recovered with ECDSA; it has no ERC-1271 path.
- The [contract](https://etherscan.io/address/0x07bfa78d66d104fe9936201427400b0d78a2284c#code) holds 7.73 ETH of depositors' funds, and each payer can take its own out at once, without waiting.

## Reviewer notes

### Mechanism

depositPayment/withdrawPayment call _processPayment (lines 411-473). It hashes (this, sender, recipient, token, id, value) and requires sender.verifySignature(non-strict) and guardian.verifySignature(strict) (lines 431-438). AddressLibrary.verifySignature (257-273): if the address has code, AccountLibrary.verifySignature recovers the signature with ECDSA and asks the account's devices() mapping (234-242); otherwise it recovers and compares with the address. Under EIP-8151 a device key with real code recovers to zero, so _result stays false and the redeem reverts. The guardian (0x99819f…43a6) is a contract account, set only in the constructor (line 314). A payer can withdraw its deposit at any time (395-409), with no waiting period. A device key moving to real code voids the voucher outright, and the payer then takes the deposit back.

### Checks

- Header facts: this address alone, at block 26,438,999.
- Ruled out: ERC-1271: the code-size branch asks the account's devices() with an ECDSA-recovered key (lines 234-242), never isValidSignature, so a device with real code does not count.
- Ruled out: upgrade or setter: facts show no proxy and no upgrade path; guardian is written only in the constructor (line 314).
- Ruled out: Dormancy since block 9,271,239 and the guardian's full device list: both need event logs; the card says neither. It cites one guardian device read at the block, and states the mechanism and the ETH held.

### History

- 2026-11-19: reported by study eip-8151-impact.
- 2026-11-27: reviewed again and rewritten from checks that were re-run.
- 2026-12-18: re-read for the amended EIP-8151; neither the vouch nor a warm signer helps the party that relied on the signature.
