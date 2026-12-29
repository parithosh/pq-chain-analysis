# pragma version ~=0.4.3
"""
@title V1Source (hardened, non-upgradable) - origin-chain escrow for Octo intents
@notice Locks the user's tokens for a cross-chain intent and returns a
        deterministic payload_hash. Escrow leaves only through one of three
        mutually exclusive paths, and a deposit can take only one of them:

        1. settle(nonce, solver, sigs)
           threshold-signed OCTO_SETTLE_V1 reimbursement to the solver that
           filled the intent on the destination chain.
        2. refund_cancelled(nonce, dest_cancel_block_hash, sigs)
           early refund ONLY against a threshold-signed OCTO_CANCEL_CONFIRMED
           that binds the payload hash, destination chain, destination
           executor and the block hash of the finalised destination
           tombstone (V1Executor.cancelled[ph] == True). A bare pre-expiry
           OCTO_CANCEL is not accepted anywhere in this contract.
        3. refund_expired(nonce)
           permissionless refund ONLY once
           block.timestamp >= deadline + FINALITY_BUFFER.

        V1Executor.execute requires block.timestamp < deadline, so the
        execution window [0, deadline) and the expiry-refund window
        [deadline + FINALITY_BUFFER, inf) never overlap (fixes PoC 1).

        Reward routing (bounded, immutable):
        - REWARD_WALLET (non-zero) and PROTOCOL_FEE_BPS (<= 100 = 1%) are
          fixed at deployment and can never change.
        - Only settle() charges the protocol fee:
            fee = amount * PROTOCOL_FEE_BPS / 10000  -> REWARD_WALLET
            solver_payout = amount - fee            -> solver
        - refund_expired() and refund_cancelled() never charge a fee, so the
          sender always gets 100% of the principal back.

        No owner, no admin, no upgrade path.
"""

interface IERC20:
    def balanceOf(a: address) -> uint256: view

interface IVerifier:
    def verify_action(tag: bytes32, payload_hash: bytes32, sigs: DynArray[Bytes[65], 16]) -> bool: nonpayable
    def epoch() -> uint256: view

struct Deposit:
    sender: address
    token: address
    amount: uint256
    recipient: address
    dest_chain_id: uint256
    dest_executor: address
    deadline: uint256
    payload_hash: bytes32
    status: uint8

STATUS_NONE: constant(uint8) = 0
STATUS_PENDING: constant(uint8) = 1
STATUS_SETTLED: constant(uint8) = 2
STATUS_REFUNDED: constant(uint8) = 3

MIN_FINALITY_BUFFER: constant(uint256) = 600
MAX_SIGS: constant(uint256) = 16
MAX_FEE_BPS: constant(uint256) = 100  # 1% hard cap

TAG_SETTLE: constant(bytes32) = keccak256("OCTO_SETTLE_V1")
TAG_CANCEL_CONFIRMED: constant(bytes32) = keccak256("OCTO_CANCEL_CONFIRMED")

VERIFIER: public(immutable(IVerifier))
FINALITY_BUFFER: public(immutable(uint256))
REWARD_WALLET: public(immutable(address))
PROTOCOL_FEE_BPS: public(immutable(uint256))

next_nonce: public(uint256)
deposits: public(HashMap[uint256, Deposit])

event IntentCreated:
    nonce: indexed(uint256)
    payload_hash: indexed(bytes32)
    sender: indexed(address)
    token: address
    amount: uint256
    recipient: address
    dest_chain_id: uint256
    dest_executor: address
    deadline: uint256

event Settled:
    nonce: indexed(uint256)
    payload_hash: indexed(bytes32)
    solver: indexed(address)
    amount: uint256
    fee: uint256
    solver_payout: uint256

event Refunded:
    nonce: indexed(uint256)
    payload_hash: indexed(bytes32)
    sender: indexed(address)
    amount: uint256
    cancelled_on_destination: bool


@deploy
def __init__(verifier: IVerifier, finality_buffer: uint256, reward_wallet: address, protocol_fee_bps: uint256):
    assert verifier.address != empty(address) and verifier.address.is_contract, "bad verifier"
    assert finality_buffer >= MIN_FINALITY_BUFFER, "FINALITY_BUFFER < 600"
    assert reward_wallet != empty(address), "zero reward wallet"
    assert protocol_fee_bps <= MAX_FEE_BPS, "PROTOCOL_FEE_BPS > 100"
    VERIFIER = verifier
    FINALITY_BUFFER = finality_buffer
    REWARD_WALLET = reward_wallet
    PROTOCOL_FEE_BPS = protocol_fee_bps


# ------------------------------------------------------- safe ERC20 ----

@internal
def _call_token(token: address, data: Bytes[132]):
    assert token.is_contract, "token not contract"
    ok: bool = False
    ret: Bytes[32] = b""
    ok, ret = raw_call(token, data, max_outsize=32, revert_on_failure=False)
    assert ok, "token call failed"
    assert len(ret) == 0 or (len(ret) == 32 and convert(ret, uint256) != 0), "token returned false"


@internal
def _safe_transfer(token: address, to: address, amount: uint256):
    self._call_token(token, abi_encode(to, amount, method_id=method_id("transfer(address,uint256)")))


@internal
def _pull_exact(token: address, src: address, amount: uint256) -> uint256:
    before: uint256 = staticcall IERC20(token).balanceOf(self)
    self._call_token(token, abi_encode(src, self, amount, method_id=method_id("transferFrom(address,address,uint256)")))
    after: uint256 = staticcall IERC20(token).balanceOf(self)
    assert after >= before, "negative delta"
    return after - before


@internal
def _push_exact(token: address, to: address, amount: uint256):
    before: uint256 = staticcall IERC20(token).balanceOf(to)
    self._safe_transfer(token, to, amount)
    after: uint256 = staticcall IERC20(token).balanceOf(to)
    assert after - before == amount, "inexact transfer out"


# ------------------------------------------------------------- views ----

@view
@external
def compute_payload_hash(
    nonce: uint256,
    sender: address,
    token: address,
    amount: uint256,
    recipient: address,
    dest_chain_id: uint256,
    dest_executor: address,
    deadline: uint256,
    salt: bytes32,
) -> bytes32:
    return keccak256(
        abi_encode(chain.id, self, nonce, sender, token, amount, recipient, dest_chain_id, dest_executor, deadline, salt)
    )


@view
@external
def payload_hash(nonce: uint256) -> bytes32:
    return self.deposits[nonce].payload_hash


@view
@external
def status(nonce: uint256) -> uint8:
    return self.deposits[nonce].status


@view
@external
def refund_available_at(nonce: uint256) -> uint256:
    return self.deposits[nonce].deadline + FINALITY_BUFFER


@view
@external
def quote_settle_fee(amount: uint256) -> uint256:
    return amount * PROTOCOL_FEE_BPS // 10000


@view
@external
def settle_hash(nonce: uint256, solver: address) -> bytes32:
    """Action payload hash that OCTO_SETTLE_V1 signers must sign."""
    return keccak256(abi_encode(nonce, self.deposits[nonce].payload_hash, solver))


@view
@external
def cancel_confirmed_hash(nonce: uint256, dest_cancel_block_hash: bytes32) -> bytes32:
    """Action payload hash that OCTO_CANCEL_CONFIRMED signers must sign."""
    d: Deposit = self.deposits[nonce]
    return keccak256(abi_encode(d.payload_hash, d.dest_chain_id, d.dest_executor, dest_cancel_block_hash))


# -------------------------------------------------------------- send ----

@external
@nonreentrant
def send(
    token: address,
    amount: uint256,
    recipient: address,
    dest_chain_id: uint256,
    dest_executor: address,
    deadline: uint256,
    salt: bytes32,
) -> bytes32:
    assert amount > 0, "zero amount"
    assert token != empty(address), "zero token"
    assert recipient != empty(address), "zero recipient"
    assert dest_executor != empty(address), "zero dest executor"
    assert dest_chain_id != 0, "zero dest chain"
    assert deadline > block.timestamp, "deadline not in future"

    received: uint256 = self._pull_exact(token, msg.sender, amount)
    assert received == amount, "fee-on-transfer not supported"

    n: uint256 = self.next_nonce
    self.next_nonce = n + 1
    ph: bytes32 = keccak256(
        abi_encode(chain.id, self, n, msg.sender, token, received, recipient, dest_chain_id, dest_executor, deadline, salt)
    )
    self.deposits[n] = Deposit(
        sender=msg.sender,
        token=token,
        amount=received,
        recipient=recipient,
        dest_chain_id=dest_chain_id,
        dest_executor=dest_executor,
        deadline=deadline,
        payload_hash=ph,
        status=STATUS_PENDING,
    )
    log IntentCreated(
        nonce=n,
        payload_hash=ph,
        sender=msg.sender,
        token=token,
        amount=received,
        recipient=recipient,
        dest_chain_id=dest_chain_id,
        dest_executor=dest_executor,
        deadline=deadline,
    )
    return ph


# ------------------------------------------------------------ settle ----

@external
@nonreentrant
def settle(nonce: uint256, solver: address, sigs: DynArray[Bytes[65], MAX_SIGS]):
    d: Deposit = self.deposits[nonce]
    assert d.status == STATUS_PENDING, "not pending"
    assert solver != empty(address), "zero solver"
    ph: bytes32 = keccak256(abi_encode(nonce, d.payload_hash, solver))
    assert extcall VERIFIER.verify_action(TAG_SETTLE, ph, sigs), "bad settle sig"
    self.deposits[nonce].status = STATUS_SETTLED
    fee: uint256 = d.amount * PROTOCOL_FEE_BPS // 10000
    payout: uint256 = d.amount - fee
    if fee > 0 and REWARD_WALLET != solver:
        self._push_exact(d.token, REWARD_WALLET, fee)
        self._push_exact(d.token, solver, payout)
    elif fee > 0:
        # solver is the reward wallet: single transfer of the full amount
        self._push_exact(d.token, solver, d.amount)
    else:
        self._push_exact(d.token, solver, payout)
    log Settled(
        nonce=nonce, payload_hash=d.payload_hash, solver=solver, amount=d.amount, fee=fee, solver_payout=payout
    )


# ----------------------------------------------------------- refunds ----

@external
@nonreentrant
def refund_cancelled(nonce: uint256, dest_cancel_block_hash: bytes32, sigs: DynArray[Bytes[65], MAX_SIGS]):
    d: Deposit = self.deposits[nonce]
    assert d.status == STATUS_PENDING, "not pending"
    assert dest_cancel_block_hash != empty(bytes32), "missing destination tombstone"
    ph: bytes32 = keccak256(abi_encode(d.payload_hash, d.dest_chain_id, d.dest_executor, dest_cancel_block_hash))
    assert extcall VERIFIER.verify_action(TAG_CANCEL_CONFIRMED, ph, sigs), "bad cancel-confirmed sig"
    self.deposits[nonce].status = STATUS_REFUNDED
    self._push_exact(d.token, d.sender, d.amount)
    log Refunded(nonce=nonce, payload_hash=d.payload_hash, sender=d.sender, amount=d.amount, cancelled_on_destination=True)


@external
@nonreentrant
def refund_expired(nonce: uint256):
    d: Deposit = self.deposits[nonce]
    assert d.status == STATUS_PENDING, "not pending"
    assert block.timestamp >= d.deadline + FINALITY_BUFFER, "finality buffer not elapsed"
    self.deposits[nonce].status = STATUS_REFUNDED
    self._push_exact(d.token, d.sender, d.amount)
    log Refunded(nonce=nonce, payload_hash=d.payload_hash, sender=d.sender, amount=d.amount, cancelled_on_destination=False)
