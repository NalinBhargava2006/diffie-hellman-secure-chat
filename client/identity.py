"""Long-term identity keys and the trust store (Phase 4).

Each user has one Ed25519 signing key that stays the same across sessions.
During the handshake each side signs the session transcript with it, so a
man-in-the-middle who swaps the ephemeral X25519 keys cannot produce a valid
signature.

Signatures only help if you know *which* identity key belongs to "bob". The
trust store uses Trust On First Use (TOFU), like SSH: the first time you talk
to a name, its key fingerprint is shown and pinned; if that name ever shows up
with a different key, the session is refused. Compare fingerprints out of
band (in person, by phone) on first contact to close the remaining gap.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from client.crypto_core import PROTOCOL_LABEL, CryptoError

IDENTITY_KEY_LEN = 32
SIGNATURE_LEN = 64


def identity_fingerprint(public_key: bytes) -> str:
    """Human-comparable fingerprint of an identity key, e.g. 'A1B2 C3D4 ...'."""
    digest = hashlib.sha256(PROTOCOL_LABEL + b"|identity|" + public_key).hexdigest().upper()
    return " ".join(digest[i : i + 4] for i in range(0, 32, 4))


def auth_payload(signer: str, peer: str, signer_identity: bytes, transcript_hash: bytes) -> bytes:
    """The exact bytes each side signs.

    Includes both names (stops a signature being reused for another pair or
    reflected back to its signer), the signer's identity key, and the
    transcript hash, which covers both ephemeral keys of THIS session (stops
    replay from an old session and detects swapped keys).
    """
    return b"|".join([
        PROTOCOL_LABEL, b"auth",
        signer.encode(), peer.encode(),
        signer_identity, transcript_hash,
    ])


def verify_signature(public_key: bytes, signature: bytes, data: bytes) -> None:
    if len(public_key) != IDENTITY_KEY_LEN or len(signature) != SIGNATURE_LEN:
        raise CryptoError("malformed identity key or signature")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, data)
    except (InvalidSignature, ValueError):
        raise CryptoError("handshake signature is INVALID - possible man-in-the-middle") from None


class Identity:
    """A user's long-term Ed25519 key pair."""

    def __init__(self, private_key: Ed25519PrivateKey) -> None:
        self._private = private_key
        self.public_bytes: bytes = private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    @classmethod
    def generate(cls) -> "Identity":
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_private_bytes(cls, raw: bytes) -> "Identity":
        if len(raw) != IDENTITY_KEY_LEN:
            raise CryptoError("identity private key must be 32 bytes")
        return cls(Ed25519PrivateKey.from_private_bytes(raw))

    def private_bytes(self) -> bytes:
        """The raw 32-byte private key. Only for the encrypted keystore."""
        return self._private.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )

    @classmethod
    def load_or_create(cls, path: Path) -> "Identity":
        """Load the key from `path`, creating and saving a new one if missing.

        Stored as unencrypted PKCS#8 PEM, readable only by the owner where the
        OS supports it. (A production app would encrypt it with a passphrase.)
        """
        path = Path(path)
        if path.exists():
            key = serialization.load_pem_private_key(path.read_bytes(), password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise CryptoError(f"{path} is not an Ed25519 private key")
            return cls(key)
        identity = cls.generate()
        path.parent.mkdir(parents=True, exist_ok=True)
        pem = identity._private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
        return identity

    @property
    def fingerprint(self) -> str:
        return identity_fingerprint(self.public_bytes)

    def sign(self, data: bytes) -> bytes:
        return self._private.sign(data)


class IdentityMismatch(CryptoError):
    """A known name presented a different identity key than the pinned one."""


class TrustStore:
    """Maps peer names to pinned identity keys (TOFU), saved as JSON."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = Path(path) if path else None
        self._pins: dict[str, str] = {}
        if self.path and self.path.exists():
            self._pins = json.loads(self.path.read_text(encoding="utf-8"))

    def check(self, name: str, public_key: bytes) -> bool:
        """Return True if `name` is already pinned to this key, False if new.

        Raises IdentityMismatch if `name` is pinned to a different key.
        """
        pinned = self._pins.get(name)
        if pinned is None:
            return False
        if pinned != public_key.hex():
            raise IdentityMismatch(
                f"{name}'s identity key has CHANGED! Expected "
                f"{identity_fingerprint(bytes.fromhex(pinned))}, got "
                f"{identity_fingerprint(public_key)}. This could be a man-in-the-middle "
                f"attack. Session refused. If {name} really got a new key, verify it "
                f"with them and use /forget {name}."
            )
        return True

    def pin(self, name: str, public_key: bytes) -> None:
        self._pins[name] = public_key.hex()
        self._save()

    def forget(self, name: str) -> bool:
        removed = self._pins.pop(name, None) is not None
        self._save()
        return removed

    def fingerprint_of(self, name: str) -> str | None:
        pinned = self._pins.get(name)
        return identity_fingerprint(bytes.fromhex(pinned)) if pinned else None

    def _save(self) -> None:
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(self._pins, indent=2, sort_keys=True), encoding="utf-8")
