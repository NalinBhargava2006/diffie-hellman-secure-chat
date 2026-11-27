"""Cryptographic building blocks for the secure chat (Phase 3).

    1. Key exchange   X25519 (elliptic-curve Diffie-Hellman), fresh keys
                      every session -> forward secrecy
    2. Key derivation HKDF-SHA256 turns the raw shared secret into two
                      independent 256-bit keys, one per direction
    3. Encryption     AES-256-GCM: confidentiality + integrity. The nonce is
                      a per-direction message counter, so it never repeats,
                      and the receiver rejects replayed / reordered counters.

Phase 3 handshake is NOT authenticated yet: an active man-in-the-middle can
swap the public keys. The safety code below lets users detect that by
comparing codes out-of-band; Phase 4 adds signatures to block it outright.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTOCOL_LABEL = b"dh-secure-chat v1"
PUBLIC_KEY_LEN = 32
KEY_LEN = 32           # AES-256
NONCE_LEN = 12         # standard GCM nonce
MAX_COUNTER = 2**64 - 1


class CryptoError(Exception):
    """Any failure that means a frame or handshake must be rejected."""


# --------------------------------------------------------------------------
# Key exchange
# --------------------------------------------------------------------------
class EphemeralKeyPair:
    """A one-session X25519 key pair. Discarded when the session ends."""

    def __init__(self) -> None:
        self._private = X25519PrivateKey.generate()
        self.public_bytes: bytes = self._private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    def exchange(self, peer_public: bytes) -> bytes:
        if not isinstance(peer_public, bytes) or len(peer_public) != PUBLIC_KEY_LEN:
            raise CryptoError("peer public key must be 32 bytes")
        if peer_public == self.public_bytes:
            raise CryptoError("peer public key equals our own (reflection attack)")
        try:
            shared = self._private.exchange(X25519PublicKey.from_public_bytes(peer_public))
        except ValueError as exc:  # raised for low-order points
            raise CryptoError(f"invalid peer public key: {exc}") from None
        if hmac.compare_digest(shared, bytes(32)):
            raise CryptoError("all-zero shared secret (low-order peer key)")
        return shared


# --------------------------------------------------------------------------
# Key derivation
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class SessionKeys:
    send_key: bytes
    recv_key: bytes
    transcript_hash: bytes  # binds the keys to both public keys

    @property
    def safety_code(self) -> str:
        """6 groups of 5 digits both users should see identically.

        If a man-in-the-middle swapped keys, each side derives a different
        transcript and therefore a different code.
        """
        n = int.from_bytes(self.transcript_hash[:15], "big")
        digits = str(n % 10**30).zfill(30)
        return " ".join(digits[i : i + 5] for i in range(0, 30, 5))


def transcript(pub_a: bytes, pub_b: bytes) -> bytes:
    """Order-independent hash of both public keys, identical on both sides."""
    low, high = sorted((pub_a, pub_b))
    return hashlib.sha256(PROTOCOL_LABEL + b"|transcript|" + low + high).digest()


def derive_session_keys(shared_secret: bytes, my_public: bytes, peer_public: bytes) -> SessionKeys:
    """HKDF the X25519 output into one key per direction.

    Each direction gets its own key so the two sides' counters (and so their
    GCM nonces) can never collide. The side with the lexicographically smaller
    public key sends with the first key - both sides agree on this without
    any extra negotiation.
    """
    th = transcript(my_public, peer_public)
    okm = HKDF(
        algorithm=hashes.SHA256(),
        length=2 * KEY_LEN,
        salt=th,
        info=PROTOCOL_LABEL + b"|session keys",
    ).derive(shared_secret)
    key_low, key_high = okm[:KEY_LEN], okm[KEY_LEN:]
    if my_public < peer_public:
        return SessionKeys(send_key=key_low, recv_key=key_high, transcript_hash=th)
    return SessionKeys(send_key=key_high, recv_key=key_low, transcript_hash=th)


# --------------------------------------------------------------------------
# Authenticated encryption
# --------------------------------------------------------------------------
def _nonce(counter: int) -> bytes:
    return bytes(4) + counter.to_bytes(8, "big")


def _aad(counter: int, transcript_hash: bytes) -> bytes:
    # Authenticated (not encrypted) data: ties each ciphertext to its counter
    # and to this specific session.
    return PROTOCOL_LABEL + b"|msg|" + transcript_hash + counter.to_bytes(8, "big")


@dataclass
class SecureChannel:
    """Encrypts outgoing and decrypts incoming messages for one session."""

    keys: SessionKeys
    send_counter: int = 0
    last_recv_counter: int = -1
    _send: AESGCM = field(init=False, repr=False)
    _recv: AESGCM = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._send = AESGCM(self.keys.send_key)
        self._recv = AESGCM(self.keys.recv_key)

    def encrypt(self, plaintext: str) -> tuple[int, bytes]:
        if self.send_counter > MAX_COUNTER:
            raise CryptoError("message counter exhausted; start a new session")
        n = self.send_counter
        self.send_counter += 1
        ct = self._send.encrypt(_nonce(n), plaintext.encode("utf-8"), _aad(n, self.keys.transcript_hash))
        return n, ct

    def decrypt(self, counter: int, ciphertext: bytes) -> str:
        if not isinstance(counter, int) or not 0 <= counter <= MAX_COUNTER:
            raise CryptoError("invalid message counter")
        if counter <= self.last_recv_counter:
            raise CryptoError(f"replayed or out-of-order message (counter {counter})")
        try:
            pt = self._recv.decrypt(_nonce(counter), ciphertext, _aad(counter, self.keys.transcript_hash))
        except InvalidTag:
            raise CryptoError("message failed authentication (tampered or wrong key)") from None
        self.last_recv_counter = counter
        return pt.decode("utf-8")
