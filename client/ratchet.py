"""The Double Ratchet: a new key for every message.

Follows the Signal specification (Perrin & Marlinspike, 2016), started from
our signed X25519 handshake instead of X3DH.

Two ratchets turn together:

  Symmetric ratchet   every message moves a chain forward one step
                          chain_key -> (next chain_key, message_key)
                      message keys are used once and deleted, so stealing the
                      current state does not decrypt EARLIER messages
                      (forward secrecy).

  DH ratchet          whenever the conversation changes direction, the new
                      sender includes a fresh X25519 public key; both sides mix
                      the new DH output into the root key and start new chains.
                      An attacker who stole the state loses access again after
                      the next round trip (post-compromise security).

    root key --KDF_RK(DH)--> root key --KDF_RK(DH)--> root key ...
                  |                         |
              chain key                 chain key
              |-> mk0 (msg 0)           |-> mk0
              |-> mk1 (msg 1)           ...

Starting state (from client/crypto_core.derive_session_keys):
  initiator  (smaller handshake public key): ratchets immediately with a new
             DH key, so its first message already carries fresh key material.
  responder  can send at once on `initial_chain`, and ratchets as soon as it
             sees the initiator's new key. Either side may speak first.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from client.crypto_core import (
    KEY_LEN,
    PROTOCOL_LABEL,
    PUBLIC_KEY_LEN,
    CryptoError,
    EphemeralKeyPair,
    SessionKeys,
)

MAX_SKIP = 200            # most message keys skipped within one chain
MAX_STORED_SKIPPED = 1000  # total stored skipped keys (oldest evicted)
MAX_COUNTER = 2**32 - 1


# --------------------------------------------------------------------------
# KDFs (Signal spec section 5.2)
# --------------------------------------------------------------------------
def kdf_rk(root_key: bytes, dh_out: bytes) -> tuple[bytes, bytes]:
    """Root KDF: mix a new DH output into the root key -> (root key, chain key)."""
    okm = HKDF(algorithm=hashes.SHA256(), length=2 * KEY_LEN, salt=root_key,
               info=PROTOCOL_LABEL + b"|ratchet root").derive(dh_out)
    return okm[:KEY_LEN], okm[KEY_LEN:]


def kdf_ck(chain_key: bytes) -> tuple[bytes, bytes]:
    """Chain KDF: one step -> (next chain key, message key)."""
    next_ck = hmac.new(chain_key, b"\x02", hashlib.sha256).digest()
    message_key = hmac.new(chain_key, b"\x01", hashlib.sha256).digest()
    return next_ck, message_key


def _expand_message_key(mk: bytes) -> tuple[bytes, bytes]:
    """Message key -> (AES-256 key, 96-bit nonce). Each mk is used exactly once."""
    okm = HKDF(algorithm=hashes.SHA256(), length=KEY_LEN + 12, salt=bytes(KEY_LEN),
               info=PROTOCOL_LABEL + b"|message key").derive(mk)
    return okm[:KEY_LEN], okm[KEY_LEN:]


# --------------------------------------------------------------------------
# Header
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class Header:
    dh: bytes  # sender's current ratchet public key
    pn: int    # number of messages in the sender's previous sending chain
    n: int     # this message's number in the current sending chain

    def encode(self) -> bytes:
        return self.dh + self.pn.to_bytes(4, "big") + self.n.to_bytes(4, "big")

    def validate(self) -> None:
        if not isinstance(self.dh, bytes) or len(self.dh) != PUBLIC_KEY_LEN:
            raise CryptoError("invalid ratchet key in header")
        for v in (self.pn, self.n):
            if type(v) is not int or not 0 <= v <= MAX_COUNTER:
                raise CryptoError("invalid counter in header")


# --------------------------------------------------------------------------
# State machine
# --------------------------------------------------------------------------
@dataclass
class _State:
    dhs: EphemeralKeyPair            # our current ratchet key pair
    dhr: bytes | None                # peer's current ratchet public key
    rk: bytes                        # root key
    cks: bytes | None                # sending chain key
    ckr: bytes | None                # receiving chain key
    ns: int = 0                      # messages sent in current sending chain
    nr: int = 0                      # messages received in current receiving chain
    pn: int = 0                      # length of our previous sending chain
    skipped: dict[tuple[bytes, int], bytes] = field(default_factory=dict)
    sent_total: int = 0
    received_total: int = 0
    dh_steps: int = 0

    def clone(self) -> "_State":
        st = copy.copy(self)
        st.skipped = dict(self.skipped)
        return st


class DoubleRatchet:
    def __init__(self, keys: SessionKeys, handshake_keypair: EphemeralKeyPair,
                 peer_handshake_public: bytes) -> None:
        self.keys = keys
        if keys.initiator:
            dhs = EphemeralKeyPair()
            rk, cks = kdf_rk(keys.root_key, dhs.exchange(peer_handshake_public))
            self._st = _State(dhs=dhs, dhr=peer_handshake_public, rk=rk,
                              cks=cks, ckr=keys.initial_chain, dh_steps=1)
        else:
            self._st = _State(dhs=handshake_keypair, dhr=peer_handshake_public,
                              rk=keys.root_key, cks=keys.initial_chain, ckr=None)

    # ------------------------------------------------------------ info
    @property
    def sent(self) -> int:
        return self._st.sent_total

    @property
    def received(self) -> int:
        return self._st.received_total

    @property
    def dh_steps(self) -> int:
        """How many times our sending chain has been replaced via a new DH key."""
        return self._st.dh_steps

    @property
    def ratchet_public(self) -> bytes:
        return self._st.dhs.public_bytes

    @property
    def send_index(self) -> int:
        """Number the next message will get in the current sending chain."""
        return self._st.ns

    @property
    def stored_skipped(self) -> int:
        return len(self._st.skipped)

    # ------------------------------------------------------------ crypto
    def _aad(self, header: Header) -> bytes:
        return PROTOCOL_LABEL + b"|msg|" + self.keys.transcript_hash + header.encode()

    def encrypt(self, plaintext: str) -> tuple[Header, bytes]:
        st = self._st
        if st.ns > MAX_COUNTER:
            raise CryptoError("sending chain exhausted")
        st.cks, mk = kdf_ck(st.cks)
        header = Header(st.dhs.public_bytes, st.pn, st.ns)
        st.ns += 1
        st.sent_total += 1
        key, nonce = _expand_message_key(mk)
        return header, AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), self._aad(header))

    def decrypt(self, header: Header, ciphertext: bytes) -> str:
        """Decrypt, updating state only if the message authenticates.

        A forged, tampered or replayed message raises CryptoError and leaves
        the ratchet exactly as it was.
        """
        header.validate()
        st = self._st.clone()
        mk = st.skipped.pop((header.dh, header.n), None)
        if mk is None:
            if header.dh != st.dhr:
                self._skip(st, header.pn)
                self._dh_ratchet(st, header)
            elif header.n < st.nr:
                raise CryptoError(f"replayed or duplicate message (#{header.n})")
            self._skip(st, header.n)
            if st.ckr is None:
                raise CryptoError("no receiving chain for this message")
            st.ckr, mk = kdf_ck(st.ckr)
            st.nr += 1
        key, nonce = _expand_message_key(mk)
        try:
            plaintext = AESGCM(key).decrypt(nonce, ciphertext, self._aad(header))
        except InvalidTag:
            raise CryptoError("message failed authentication (tampered, replayed or wrong key)") from None
        st.received_total += 1
        self._st = st  # commit
        return plaintext.decode("utf-8")

    @staticmethod
    def _skip(st: _State, until: int) -> None:
        """Store message keys for messages we have not received yet."""
        if st.ckr is None:
            return
        if until - st.nr > MAX_SKIP:
            raise CryptoError(f"too many skipped messages ({until - st.nr})")
        while st.nr < until:
            st.ckr, mk = kdf_ck(st.ckr)
            st.skipped[(st.dhr, st.nr)] = mk
            st.nr += 1
        while len(st.skipped) > MAX_STORED_SKIPPED:
            st.skipped.pop(next(iter(st.skipped)))  # evict oldest

    @staticmethod
    def _dh_ratchet(st: _State, header: Header) -> None:
        st.pn, st.ns, st.nr = st.ns, 0, 0
        st.dhr = header.dh
        st.rk, st.ckr = kdf_rk(st.rk, st.dhs.exchange(st.dhr))
        st.dhs = EphemeralKeyPair()
        st.rk, st.cks = kdf_rk(st.rk, st.dhs.exchange(st.dhr))
        st.dh_steps += 1
