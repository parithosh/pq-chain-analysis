# pragma version ~=0.4.3
"""
@title ThresholdVerifier (hardened, non-upgradable)
@notice t-of-n secp256k1 ECDSA threshold verification for the Octo protocol.
        Every action digest is domain-separated by chain id, this verifier,
        the current epoch, an action tag and an action payload hash.

        Hardening over v0.0.4:
        - immutable MIN_THRESHOLD (>= 2) and MIN_SIGNERS (>= MIN_THRESHOLD)
          floors enforced at deploy, on the initial set and on every rotation
        - two-step, timelocked rotation: propose_rotation -> ROTATION_DELAY
          (>= 3600 s) -> execute_rotation, with cancel_rotation veto by the
          current signer set
        - strict ECDSA: v in {27, 28}, low-s only, non-zero r/s, strictly
          ascending recovered signer addresses (no duplicates), every signer
          active in the current set
        No owner, no admin, no upgrade path.
"""

MAX_SIGNERS: constant(uint256) = 16
SECP256K1_N: constant(uint256) = 115792089237316195423570985008687907852837564279074904382605163141518161494337
HALF_N: constant(uint256) = 57896044618658097711785492504343953926418782139537452191302581570759080747168
MIN_ROTATION_DELAY: constant(uint256) = 3600

TAG_ROTATE_PROPOSE: constant(bytes32) = keccak256("OCTO_ROTATE_PROPOSE")
TAG_ROTATE_CANCEL: constant(bytes32) = keccak256("OCTO_ROTATE_CANCEL")

MIN_THRESHOLD: public(immutable(uint256))
MIN_SIGNERS: public(immutable(uint256))
ROTATION_DELAY: public(immutable(uint256))

signers: public(DynArray[address, MAX_SIGNERS])
is_signer: public(HashMap[address, bool])
threshold: public(uint256)
epoch: public(uint256)
rotation_nonce: public(uint256)

pending_active: public(bool)
pending_signers: public(DynArray[address, MAX_SIGNERS])
pending_threshold: public(uint256)
pending_activate_at: public(uint256)
pending_nonce: public(uint256)

event RotationProposed:
    nonce: indexed(uint256)
    epoch: uint256
    new_signers: DynArray[address, MAX_SIGNERS]
    new_threshold: uint256
    activate_at: uint256

event RotationExecuted:
    nonce: indexed(uint256)
    epoch: uint256
    threshold: uint256
    signers: DynArray[address, MAX_SIGNERS]

event RotationCancelled:
    nonce: indexed(uint256)
    epoch: uint256


@deploy
def __init__(
    initial: DynArray[address, MAX_SIGNERS],
    t: uint256,
    min_threshold: uint256,
    min_signers: uint256,
    rotation_delay: uint256,
):
    assert min_threshold >= 2, "MIN_THRESHOLD < 2"
    assert min_signers >= min_threshold, "MIN_SIGNERS < MIN_THRESHOLD"
    assert rotation_delay >= MIN_ROTATION_DELAY, "ROTATION_DELAY < 3600"
    MIN_THRESHOLD = min_threshold
    MIN_SIGNERS = min_signers
    ROTATION_DELAY = rotation_delay
    self._validate_set(initial, t)
    self._install(initial, t)
    self.epoch = 0
    self.rotation_nonce = 0


@view
@internal
def _validate_set(s: DynArray[address, MAX_SIGNERS], t: uint256):
    assert t >= MIN_THRESHOLD, "below MIN_THRESHOLD"
    assert len(s) >= MIN_SIGNERS, "below MIN_SIGNERS"
    assert t <= len(s), "threshold > signers"
    last: uint256 = 0
    for a: address in s:
        assert a != empty(address), "zero signer"
        assert convert(a, uint256) > last, "signers not sorted/unique"
        last = convert(a, uint256)


@internal
def _install(s: DynArray[address, MAX_SIGNERS], t: uint256):
    for a: address in self.signers:
        self.is_signer[a] = False
    for a: address in s:
        self.is_signer[a] = True
    self.signers = s
    self.threshold = t


@view
@internal
def _digest(tag: bytes32, payload_hash: bytes32) -> bytes32:
    return keccak256(abi_encode(tag, chain.id, self, self.epoch, payload_hash))


@view
@internal
def _verify(digest: bytes32, sigs: DynArray[Bytes[65], MAX_SIGNERS]) -> bool:
    n: uint256 = len(sigs)
    if n < self.threshold or n > MAX_SIGNERS:
        return False
    last: uint256 = 0
    for i: uint256 in range(MAX_SIGNERS):
        if i >= n:
            break
        sig: Bytes[65] = sigs[i]
        if len(sig) != 65:
            return False
        r: uint256 = convert(slice(sig, 0, 32), uint256)
        s: uint256 = convert(slice(sig, 32, 32), uint256)
        v: uint256 = convert(slice(sig, 64, 1), uint256)
        if v != 27 and v != 28:
            return False
        if r == 0 or r >= SECP256K1_N:
            return False
        # reject zero s and high-s (malleable) signatures
        if s == 0 or s > HALF_N:
            return False
        a: address = ecrecover(digest, v, r, s)
        if a == empty(address) or not self.is_signer[a]:
            return False
        # strictly ascending signer addresses: rejects duplicates and unsorted sets
        if convert(a, uint256) <= last:
            return False
        last = convert(a, uint256)
    return True


# ---------------------------------------------------------------- views ----

@view
@external
def digest_of(tag: bytes32, payload_hash: bytes32) -> bytes32:
    """Domain-separated digest signers must sign for (tag, payload_hash)."""
    return self._digest(tag, payload_hash)


@view
@external
def rotation_proposal_hash(new_signers: DynArray[address, MAX_SIGNERS], new_threshold: uint256, nonce: uint256) -> bytes32:
    return keccak256(abi_encode(nonce, new_signers, new_threshold))


@view
@external
def rotation_cancel_hash(nonce: uint256) -> bytes32:
    return keccak256(abi_encode(nonce, self.pending_activate_at))


@view
@external
def check_action(tag: bytes32, payload_hash: bytes32, sigs: DynArray[Bytes[65], MAX_SIGNERS]) -> bool:
    return self._verify(self._digest(tag, payload_hash), sigs)


@view
@external
def signer_count() -> uint256:
    return len(self.signers)


@view
@external
def get_signers() -> DynArray[address, MAX_SIGNERS]:
    return self.signers


# ------------------------------------------------------- verification ----

@external
def verify_action(tag: bytes32, payload_hash: bytes32, sigs: DynArray[Bytes[65], MAX_SIGNERS]) -> bool:
    """Verify a threshold signature for a domain-separated action.

    Non-view on purpose only in the sense that callers may use it from
    state-changing flows; it performs no state changes itself.
    """
    return self._verify(self._digest(tag, payload_hash), sigs)


# ------------------------------------------------------------ rotation ----

@external
def propose_rotation(
    new_signers: DynArray[address, MAX_SIGNERS],
    new_threshold: uint256,
    nonce: uint256,
    sigs: DynArray[Bytes[65], MAX_SIGNERS],
):
    assert not self.pending_active, "rotation already pending"
    assert nonce == self.rotation_nonce, "bad rotation nonce"
    self._validate_set(new_signers, new_threshold)
    ph: bytes32 = keccak256(abi_encode(nonce, new_signers, new_threshold))
    assert self._verify(self._digest(TAG_ROTATE_PROPOSE, ph), sigs), "bad threshold sig"
    self.pending_active = True
    self.pending_signers = new_signers
    self.pending_threshold = new_threshold
    self.pending_activate_at = block.timestamp + ROTATION_DELAY
    self.pending_nonce = nonce
    log RotationProposed(
        nonce=nonce,
        epoch=self.epoch,
        new_signers=new_signers,
        new_threshold=new_threshold,
        activate_at=self.pending_activate_at,
    )


@external
def execute_rotation():
    assert self.pending_active, "no pending rotation"
    assert block.timestamp >= self.pending_activate_at, "rotation delay not elapsed"
    s: DynArray[address, MAX_SIGNERS] = self.pending_signers
    t: uint256 = self.pending_threshold
    n: uint256 = self.pending_nonce
    # re-check floors defensively (floors are immutable, so this can only hold)
    self._validate_set(s, t)
    self._install(s, t)
    self.epoch += 1
    self.rotation_nonce += 1
    self._clear_pending()
    log RotationExecuted(nonce=n, epoch=self.epoch, threshold=t, signers=s)


@external
def cancel_rotation(nonce: uint256, sigs: DynArray[Bytes[65], MAX_SIGNERS]):
    assert self.pending_active, "no pending rotation"
    assert nonce == self.pending_nonce, "bad rotation nonce"
    ph: bytes32 = keccak256(abi_encode(nonce, self.pending_activate_at))
    assert self._verify(self._digest(TAG_ROTATE_CANCEL, ph), sigs), "bad threshold sig"
    self.rotation_nonce += 1  # invalidate the cancelled proposal's signatures
    self._clear_pending()
    log RotationCancelled(nonce=nonce, epoch=self.epoch)


@internal
def _clear_pending():
    self.pending_active = False
    self.pending_signers = []
    self.pending_threshold = 0
    self.pending_activate_at = 0
    self.pending_nonce = 0
