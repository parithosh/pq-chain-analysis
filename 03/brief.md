# opdeploybridge-5cdd25ef-signer-quorum
Status candidate · pattern PQ-5 · category quantum-exposure · severity MEDIUM (not judged) · study None
Contract 0x5cdd25efc258d56bf362713aa55c58265ee64372 (OpDeployBridge) · code verified · proxy of none · upgradeable no · admin 0x17ac50068b55383979e5fb8209642156957d0c97 · block 26724900

## Claims (← the checks behind each)
- **title**: Bitcoin bridge of OpDeploy coins mints on two forgeable guardian keys ← no check
- **what**: OpDeployBridge mints coins back on Ethereum when two of its three guardians sign, with ECDSA, that they returned from Bitcoin. A quantum attacker who derives two keys mints any number of coins, and holders who moved out find theirs diluted. Nobody has moved coins yet. ← recover, mint, mint-cap, threshold, guardians, unused, run
- **evidence-1**: [mintFromBitcoin](https://etherscan.io/address/0x5cdd25efc258d56bf362713aa55c58265ee64372#code) is open to any caller; it recovers each signature with ECDSA and needs two of the guardians. ← recover, mint, threshold
- **evidence-2**: [The coin](https://etherscan.io/address/0x5cdd25efc258d56bf362713aa55c58265ee64372#code) sets no cap on the mint. In a [fork run](https://github.com/ethereum/pq-chain-analysis/blob/d5a1ddcb033aec54044be87197793350dda56e07/new-bridges/README.md) two test guardians' signatures minted 1,000,000 coins to a stranger. ← mint-cap, run
- **evidence-3**: [The owner](https://etherscan.io/address/0x17ac50068b55383979e5fb8209642156957d0c97) sets the guardians. In the [fork run](https://github.com/ethereum/pq-chain-analysis/blob/d5a1ddcb033aec54044be87197793350dda56e07/new-bridges/README.md) a new owner contract added two fresh ones for one mint; forged mints were refused. ← setter, owner-now, run
- **justification**: Two forged keys mint any number of coins; the owner can hand control to a contract with another check. ← recover, mint-cap, threshold, setter, hand-over, run
- **action**: Hand ownership to a contract with a post-quantum check that sets fresh guardians for one mint at a time. ← setter, hand-over, run
- **notes**: mintFromBitcoin (OpDeployBridge.sol line 157) hashes the coin, recipient, amount and Bitcoin output as EIP-712 data, and _checkSignatures recovers each signer in ascending order and requires isGuardian (lines 196-197). confirmEtching admits a coin on the same signatures, once it has graduated on the launchpad. The coin puts no limit on a mint by the bridge (OpDeployCoin.sol line 79), so a forger dilutes every holder. Rated MEDIUM (exposure rubric, step 3; the one-time-signer route, the owner, 2026-12-26). A new contract with its own check can take over as owner. It removes every signer in use, and in one transaction it sets two fresh ones, makes one mint and removes them. It never calls the fresh keys' accounts, so swapping their delegated code gains nothing. The owner is a plain account, so it has to hand over before its key can be forged. Rated by design: no coin has graduated yet. ← recover, mint, mint-cap, guardians, owner-now, owner-plain, hand-over, unused, run
- **whose**: whose None ← mint-cap
- **project**: project opdeploy ← project-name

## Checks, re-run on the node at the block
- `recover` says "each signature is recovered with ECDSA and must be a guardian's" (source 0x5cdd25efc258d56bf362713aa55c58265ee64372, file OpDeployBridge.sol, lines [196, 197], has if (signer <= last || !isGuardian[signer]) revert InvalidSignatures();) → ok: src/OpDeployBridge.sol lines 196-197 (Sourcify): address signer = ECDSA.recoverCalldata(digest, signatures[i]); if (signer <= last || !isGuardian[signer]) revert Invalid
- `mint` says 'the mint is open to any caller' (source 0x5cdd25efc258d56bf362713aa55c58265ee64372, file OpDeployBridge.sol, line 157, has function mintFromBitcoin() → ok: src/OpDeployBridge.sol lines 157-157 (Sourcify): function mintFromBitcoin(
- `mint-cap` says "the coin's own mint function, which the bridge calls" (source 0x5cdd25efc258d56bf362713aa55c58265ee64372, file OpDeployCoin.sol, line 79, has if (amount > redeemedOut) revert ExceedsRedeemed();) → ok: src/OpDeployCoin.sol lines 79-79 (Sourcify): if (amount > redeemedOut) revert ExceedsRedeemed();
- `threshold` says 'two signatures are enough' (call 0x5cdd25efc258d56bf362713aa55c58265ee64372, fn threshold()(uint256), is 2) → ok: 2
- `guardians` says 'there are three guardians' (call 0x5cdd25efc258d56bf362713aa55c58265ee64372, fn guardianCount()(uint256), is 3) → ok: 3
- `setter` says 'only the owner adds and removes guardians' (source 0x5cdd25efc258d56bf362713aa55c58265ee64372, file OpDeployBridge.sol, line 204, has function setGuardian(address guardian, bool active) external onlyOwner {) → ok: src/OpDeployBridge.sol lines 204-204 (Sourcify): function setGuardian(address guardian, bool active) external onlyOwner {
- `owner-now` says 'the owner at the block' (call 0x5cdd25efc258d56bf362713aa55c58265ee64372, fn owner()(address), is 0x17ac50068b55383979e5fb8209642156957d0c97) → ok: 0x17ac50068b55383979e5fb8209642156957d0c97
- `owner-plain` says 'the owner is a plain account' (code 0x17ac50068b55383979e5fb8209642156957d0c97, is empty) → ok: empty, 0 bytes
- `hand-over` says 'the owner can hand ownership on' (call 0x5cdd25efc258d56bf362713aa55c58265ee64372, data 0xf2fde38b000000000000000000000000000000000000000000000000000000000000dead, from 0x17ac50068b55383979e5fb8209642156957d0c97, is 0x) → ok: 0x
- `project-name` says 'the source names the project' (source 0x5cdd25efc258d56bf362713aa55c58265ee64372, file OpDeployBridge.sol, line 17, has OpDeploy) → ok: src/OpDeployBridge.sol lines 17-17 (Sourcify): * OpDeploy
- `unused` says 'no holder has moved coins to Bitcoin yet' (call 0x5cdd25efc258d56bf362713aa55c58265ee64372, fn redemptionCount()(uint256), is 0) → ok: 0
- `run` says 'the record of the fork run: two forged guardian signatures mint coins, and a new owner contract ends that' (ref https://github.com/ethereum/pq-chain-analysis/blob/d5a1ddcb033aec54044be87197793350dda56e07/new-bridges/README.md) → skip: a written record, not re-run

## Header facts re-read on the node (a value the tool read differently is the author's claim)
- code at the block: ok: 8,781 bytes
- contract.proxy_of: ok: empty
- contract.upgradeable: ok: no
- contract.admin: ok: 0x17ac50068b55383979e5fb8209642156957d0c97
- contract.name: ok: opdeploybridge
- contract.code: ok: file verified, verified on Sourcify

## Other findings filed for this contract
- none

## Cited transactions
- none
