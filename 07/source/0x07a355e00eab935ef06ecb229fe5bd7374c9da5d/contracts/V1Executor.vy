# pragma version ~=0.4.3
"""
@title V1Executor (hardened, non-upgradable) - destination-chain payout for Octo intents
@notice Pays the recipient from destination liquidity against a threshold
        signature OCTO_EXEC_V1, strictly before the intent deadline.
        cancel() writes a permanent tombstone cancelled[payload_hash] under a
        threshold signature OCTO_CANCEL_DEST; once tombstoned, execute() can
        never succeed for that payload. The source chain refunds early only
        after this tombstone is finalised (fixes PoC 1).
        No owner, no admin, no upgrade path.
"""

interface IERC20:
    def balanceOf(a: address) -> uint256: view

interface IVerifier:
    def verify_action(tag: bytes32, payload_hash: bytes32, sigs: DynArray[Bytes[65], 16]) -> bool: nonpayable

MAX_SIGS: constant(uint256) = 16
TAG_EXEC: constant(bytes32) = keccak256("OCTO_EXEC_V1")
TAG_CANCEL_DEST: constant(bytes32) = keccak256("OCTO_CANCEL_DEST")

VERIFIER: public(immutable(IVerifier))

executed: public(HashMap[bytes32, bool])
cancelled: public(HashMap[bytes32, bool])
cancel_block: public(HashMap[bytes32, uint256])

event IntentExecuted:
    payload_hash: indexed(bytes32)
    token: indexed(address)
    recipient: indexed(address)
    amount: uint256
    deadline: uint256
    relay: address

event IntentCancelled:
    payload_hash: indexed(bytes32)
    deadline: uint256
    cancel_block: uint256


@deploy
def __init__(verifier: IVerifier):
    assert verifier.address != empty(address) and verifier.address.is_contract, "bad verifier"
    VERIFIER = verifier


@internal
def _safe_transfer(token: address, to: address, amount: uint256):
    assert token.is_contract, "token not contract"
    ok: bool = False
    ret: Bytes[32] = b""
    ok, ret = raw_call(
        token,
        abi_encode(to, amount, method_id=method_id("transfer(address,uint256)")),
        max_outsize=32,
        revert_on_failure=False,
    )
    assert ok, "token call failed"
    assert len(ret) == 0 or (len(ret) == 32 and convert(ret, uint256) != 0), "token returned false"


@view
@external
def execute_hash(payload_hash: bytes32, token: address, amount: uint256, recipient: address, deadline: uint256) -> bytes32:
    return keccak256(abi_encode(payload_hash, token, amount, recipient, deadline, chain.id, self))


@view
@external
def cancel_hash(payload_hash: bytes32, deadline: uint256) -> bytes32:
    return keccak256(abi_encode(payload_hash, deadline, chain.id, self))


@external
@nonreentrant
def execute(
    payload_hash: bytes32,
    token: address,
    amount: uint256,
    recipient: address,
    deadline: uint256,
    sigs: DynArray[Bytes[65], MAX_SIGS],
):
    assert payload_hash != empty(bytes32), "zero payload hash"
    assert recipient != empty(address), "zero recipient"
    assert amount > 0, "zero amount"
    assert block.timestamp < deadline, "deadline reached"
    assert not self.executed[payload_hash], "already executed"
    assert not self.cancelled[payload_hash], "cancelled on destination"
    ph: bytes32 = keccak256(abi_encode(payload_hash, token, amount, recipient, deadline, chain.id, self))
    assert extcall VERIFIER.verify_action(TAG_EXEC, ph, sigs), "bad exec sig"

    self.executed[payload_hash] = True
    before: uint256 = staticcall IERC20(token).balanceOf(recipient)
    self._safe_transfer(token, recipient, amount)
    assert staticcall IERC20(token).balanceOf(recipient) - before == amount, "inexact payout"
    log IntentExecuted(
        payload_hash=payload_hash, token=token, recipient=recipient, amount=amount, deadline=deadline, relay=msg.sender
    )


@external
def cancel(payload_hash: bytes32, deadline: uint256, sigs: DynArray[Bytes[65], MAX_SIGS]):
    assert payload_hash != empty(bytes32), "zero payload hash"
    assert not self.executed[payload_hash], "already executed"
    assert not self.cancelled[payload_hash], "already cancelled"
    ph: bytes32 = keccak256(abi_encode(payload_hash, deadline, chain.id, self))
    assert extcall VERIFIER.verify_action(TAG_CANCEL_DEST, ph, sigs), "bad cancel sig"
    self.cancelled[payload_hash] = True
    self.cancel_block[payload_hash] = block.number
    log IntentCancelled(payload_hash=payload_hash, deadline=deadline, cancel_block=block.number)
