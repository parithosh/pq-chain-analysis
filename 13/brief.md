# virtualpaymentmanager-07bfa78d-signature-rechecked
Status candidate · pattern PQ-15 · category voided-by-migration · severity CRITICAL (not judged) · study eip-8151-impact
Contract 0x07bfa78d66d104fe9936201427400b0d78a2284c (VirtualPaymentManager) · code verified · proxy of none · upgradeable no · admin none · block 26438999

## Claims (← the checks behind each)
- **title**: Virtual payments here stop paying once a signing device key moves to real code ← no check
- **what**: Payers deposit funds here and sign payments off chain; a payee cashes one in later. For account senders and the guardian, it recovers a device key. Once that key has real code, the payment fails and the payer can withdraw. Only the key's own code could vouch, which the payee cannot make it do. ← process, acct, payout, deposit, unlock, eip-amended
- **evidence-1**: [_processPayment](https://etherscan.io/address/0x07bfa78d66d104fe9936201427400b0d78a2284c#code) requires the sender's and the guardian's signatures when a payment is redeemed. ← process
- **evidence-2**: [verifySignature](https://etherscan.io/address/0x07bfa78d66d104fe9936201427400b0d78a2284c#code) asks a contract account to list the device recovered with ECDSA; it has no ERC-1271 path. ← acct, acct-rec
- **evidence-3**: The [contract](https://etherscan.io/address/0x07bfa78d66d104fe9936201427400b0d78a2284c#code) holds 7.73 ETH of depositors' funds, and each payer can take its own out at once, without waiting. ← deposit, bal
- **justification**: A payee loses a signed payment if the payer's or guardian's device key moves to real code first. ← process, acct, unlock, guardian-set
- **action**: Tell payees to redeem signed payments before any payer or guardian device key moves its account to real code. ← process, acct
- **notes**: depositPayment/withdrawPayment call _processPayment (lines 411-473). It hashes (this, sender, recipient, token, id, value) and requires sender.verifySignature(non-strict) and guardian.verifySignature(strict) (lines 431-438). AddressLibrary.verifySignature (257-273): if the address has code, AccountLibrary.verifySignature recovers the signature with ECDSA and asks the account's devices() mapping (234-242); otherwise it recovers and compares with the address. Under EIP-8151 a device key with real code recovers to zero, so _result stays false and the redeem reverts. The guardian (0x99819f…43a6) is a contract account, set only in the constructor (line 314). A payer can withdraw its deposit at any time (395-409), with no waiting period. A device key moving to real code voids the voucher outright, and the payer then takes the deposit back. ← lock, guardian, guardian-code
- **whose**: whose None ← deposit

## Checks, re-run on the node at the block
- `process` says "a redeem requires both the sender's and the guardian's signature over the payment" (source 0x07bfa78d66d104fe9936201427400b0d78a2284c, file VirtualPaymentManager.sol, lines [431, 438], has guardian.verifySignature(_messageHash, _guardianSignature, true)) → ok: VirtualPaymentManager.sol lines 431-438 (Sourcify): require( _sender.verifySignature(_messageHash, _senderSignature, false), ERR_INVALID_SIGNATURE ); require( guardian.veri
- `acct` says "for an address with code, the signature is checked against that account's devices" (source 0x07bfa78d66d104fe9936201427400b0d78a2284c, file VirtualPaymentManager.sol, lines [263, 268], has _result = AbstractAccount(_address).verifySignature() → ok: VirtualPaymentManager.sol lines 263-268 (Sourcify): if (_address.isContract()) { _result = AbstractAccount(_address).verifySignature( _messageHash, _signature, _strict );
- `acct-rec` says "the device is found by ECDSA recovery and looked up in the account's devices mapping" (source 0x07bfa78d66d104fe9936201427400b0d78a2284c, file VirtualPaymentManager.sol, lines [234, 242], has _result = isAnyDevice(_account, _recovered);) → ok: VirtualPaymentManager.sol lines 234-242 (Sourcify): address _recovered = _messageHash.recover(_signature); if (_recovered != address(0)) { if (_strict) { _result = isAnyDev
- `payout` says "withdrawPayment pays the recipient from the sender's deposit" (source 0x07bfa78d66d104fe9936201427400b0d78a2284c, file VirtualPaymentManager.sol, line 389, has _transfer(_recipient, _token, _processedValue);) → ok: VirtualPaymentManager.sol lines 389-389 (Sourcify): _transfer(_recipient, _token, _processedValue);
- `deposit` says "ETH sent here is credited to the sender's own deposit" (source 0x07bfa78d66d104fe9936201427400b0d78a2284c, file VirtualPaymentManager.sol, line 327, has deposits[msg.sender][address(0)].value = deposits[msg.sender][address(0)].value.add(msg.value);) → ok: VirtualPaymentManager.sol lines 327-327 (Sourcify): deposits[msg.sender][address(0)].value = deposits[msg.sender][address(0)].value.add(msg.value);
- `unlock` says 'how a payer withdraws its deposit' (source 0x07bfa78d66d104fe9936201427400b0d78a2284c, file VirtualPaymentManager.sol, lines [395, 409], has deposits[msg.sender][_token].withdrawalUnlockedAt = now.add(depositWithdrawalLockPeriod);) → ok: VirtualPaymentManager.sol lines 395-409 (Sourcify): function withdrawDeposit(address _token) public { if ( deposits[msg.sender][_token].withdrawalUnlockedAt != 0 && deposit
- `lock` says 'the lock period a withdrawal waits' (call 0x07bfa78d66d104fe9936201427400b0d78a2284c, fn depositWithdrawalLockPeriod()(uint256), is 2592000) → ok: 2592000
- `guardian-set` says 'the guardian is set in the constructor' (source 0x07bfa78d66d104fe9936201427400b0d78a2284c, file VirtualPaymentManager.sol, line 314, has guardian = _guardian;) → ok: VirtualPaymentManager.sol lines 314-314 (Sourcify): guardian = _guardian;
- `guardian` says 'the guardian at the block' (call 0x07bfa78d66d104fe9936201427400b0d78a2284c, fn guardian()(address), is 0x99819fedbcf9986824bbe094df928887d1a443a6) → ok: 0x99819fedbcf9986824bbe094df928887d1a443a6
- `guardian-code` says "the guardian is a contract account, so its devices' keys are recovered" (code 0x99819fedbcf9986824bbe094df928887d1a443a6, is contract) → ok: contract, 1,563 bytes
- `bal` says 'the contract holds 7.73 ETH' (call 0xca11bde05977b3631167028862be2a173976ca11, fn getEthBalance(address)(uint256), args ['0x07bfa78d66d104fe9936201427400b0d78a2284c'], is 7733589295864071582) → ok: 7733589295864071582
- `eip-amended` says "the amended EIP-8151 lets only the signer's own code vouch, and a warm signer only lowers the price" (ref https://github.com/ethereum/EIPs/blob/aa898f9d7fb96663cb153d90f97319749a0bffa0/EIPS/eip-8151.md) → skip: a written record, not re-run

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 5,204 bytes
- contract.proxy_of: ok: empty
- contract.upgradeable: ok: no
- contract.admin: ok: empty
- contract.name: ok: virtualpaymentmanager
- contract.code: ok: file verified, verified on Sourcify
- amount in check bal says: ok: 7.73 ETH: check bal reads 7.73 (7733589295864071582 at 18 decimals)
- amount in evidence-3: ok: 7.73 ETH: check bal reads 7.73 (7733589295864071582 at 18 decimals)

## Other findings filed for this contract
- none

## Cited transactions
- none
