"""Cryptographic building blocks for the secure chat.

    1. Key exchange   X25519 (elliptic-curve Diffie-Hellman), fresh keys
                      every session -> forward secrecy
    2. Key derivation HKDF-SHA256 turns the raw shared secret into the
                      Double Ratchet's root key and first chain key
    3. Messaging      client/ratchet.py: Double Ratchet, a new AES-256-GCM
                      key for every message and a new DH exchange every
                      time the conversation changes direction

The handshake is authenticated with Ed25519 signatures (client/identity.py);
the safety code below lets users additionally compare sessions out of band.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Domain-separation label for every hash/KDF/signature. Kept at "v1" on
# purpose: identity fingerprints are derived from it, and changing it would
# change every user's fingerprint. Protocol changes bump HANDSHAKE_VERSION.
PROTOCOL_LABEL = b"dh-secure-chat v1"
PUBLIC_KEY_LEN = 32
KEY_LEN = 32           # AES-256 / chain keys


class CryptoError(Exception):
    """Any failure that means a frame or handshake must be rejected."""


# --------------------------------------------------------------------------
# Key exchange
# --------------------------------------------------------------------------
class EphemeralKeyPair:
    """An X25519 key pair: one per handshake, and one per ratchet step."""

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
    """Output of the handshake, input to the Double Ratchet."""

    root_key: bytes          # first root key of the ratchet
    initial_chain: bytes     # responder's sending chain until it first ratchets
    transcript_hash: bytes   # binds everything to both handshake public keys
    initiator: bool          # True for the side with the smaller public key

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
    """HKDF the handshake's X25519 output into the ratchet's starting keys.

    Roles come from comparing the two public keys, so both sides agree on who
    is the initiator without any extra message.
    """
    th = transcript(my_public, peer_public)
    okm = HKDF(
        algorithm=hashes.SHA256(),
        length=2 * KEY_LEN,
        salt=th,
        info=PROTOCOL_LABEL + b"|session keys",
    ).derive(shared_secret)
    return SessionKeys(
        root_key=okm[:KEY_LEN],
        initial_chain=okm[KEY_LEN:],
        transcript_hash=th,
        initiator=my_public < peer_public,
    )
