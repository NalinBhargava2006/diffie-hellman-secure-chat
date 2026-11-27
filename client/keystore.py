"""Passphrase-protected storage for identity keys.

An identity key on disk is only as safe as the file it lives in. This module
encrypts it with a key derived from a passphrase:

    salt   = 16 random bytes
    kek    = scrypt(passphrase, salt, N=2^15, r=8, p=1)     ~32 MB, ~0.1 s
    file   = AES-256-GCM(kek, nonce, private_key, aad = header)

scrypt is deliberately slow and memory-hungry, so an attacker who steals the
file has to spend that cost on every passphrase they guess. The header (KDF
parameters, salt, public key) is authenticated as GCM associated data, so it
cannot be tampered with to weaken the KDF.

Files per user, in ~/.dhchat/<name>/:
    identity.key   passphrase-protected (this module)
    identity.pem   legacy, unprotected (Phase 4 format, still supported)
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import secrets
from pathlib import Path
from typing import Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from client.crypto_core import CryptoError
from client.identity import Identity

KEY_FILE = "identity.key"
LEGACY_FILE = "identity.pem"
FORMAT = "dhchat-identity"
VERSION = 1

SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
MAX_SCRYPT_N = 2**20   # refuse absurd values from a tampered/hostile file
MAX_ATTEMPTS = 3


class WrongPassphrase(CryptoError):
    pass


class Cancelled(CryptoError):
    """The user dismissed the passphrase prompt."""


# A prompt callback: ask(purpose, error) -> passphrase, or None to cancel.
#   purpose "unlock": the key is protected, ask for its passphrase
#   purpose "create": a new key is being made; "" means "no passphrase"
AskPassphrase = Callable[[str, "str | None"], "str | None"]


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: object) -> bytes:
    if not isinstance(s, str):
        raise CryptoError("corrupt key file")
    try:
        return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        raise CryptoError("corrupt key file") from None


def _derive(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(passphrase.encode("utf-8"))


def _aad(header: dict) -> bytes:
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode()


def _write_private(path: Path, data: bytes) -> None:
    """Write atomically, owner-only where the OS supports it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def save_encrypted(identity: Identity, path: Path, passphrase: str, n: int = SCRYPT_N) -> None:
    if not passphrase:
        raise ValueError("passphrase must not be empty")
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    header = {
        "format": FORMAT, "version": VERSION,
        "kdf": "scrypt", "n": n, "r": SCRYPT_R, "p": SCRYPT_P,
        "salt": _b64e(salt),
        "public": _b64e(identity.public_bytes),
    }
    kek = _derive(passphrase, salt, n, SCRYPT_R, SCRYPT_P)
    ct = AESGCM(kek).encrypt(nonce, identity.private_bytes(), _aad(header))
    doc = {**header, "cipher": "aes-256-gcm", "nonce": _b64e(nonce), "ct": _b64e(ct)}
    _write_private(Path(path), json.dumps(doc, indent=2).encode())


def load_encrypted(path: Path, passphrase: str) -> Identity:
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise CryptoError(f"cannot read key file: {exc}") from None
    if not isinstance(doc, dict) or doc.get("format") != FORMAT or doc.get("version") != VERSION:
        raise CryptoError("not a dhchat identity key file (or unsupported version)")
    if doc.get("kdf") != "scrypt" or doc.get("cipher") != "aes-256-gcm":
        raise CryptoError("unsupported key file algorithms")
    n, r, p = doc.get("n"), doc.get("r"), doc.get("p")
    if not (isinstance(n, int) and 2 <= n <= MAX_SCRYPT_N and n & (n - 1) == 0
            and isinstance(r, int) and isinstance(p, int) and 1 <= r <= 32 and 1 <= p <= 16):
        raise CryptoError("invalid KDF parameters in key file")

    header = {k: doc[k] for k in ("format", "version", "kdf", "n", "r", "p", "salt", "public")}
    kek = _derive(passphrase, _b64d(doc["salt"]), n, r, p)
    try:
        raw = AESGCM(kek).decrypt(_b64d(doc.get("nonce")), _b64d(doc.get("ct")), _aad(header))
    except InvalidTag:
        raise WrongPassphrase("wrong passphrase (or the key file was modified)") from None
    identity = Identity.from_private_bytes(raw)
    if identity.public_bytes != _b64d(doc["public"]):
        raise CryptoError("key file is inconsistent: public key does not match")
    return identity


def is_protected(home: Path) -> bool:
    return (Path(home) / KEY_FILE).exists()


def open_identity(home: Path, ask: AskPassphrase | None) -> Identity:
    """Load (or create) the identity in `home`, prompting through `ask`.

    With ask=None nothing is prompted: an existing unprotected key is used or
    a new unprotected one is created, and a protected key raises an error.
    """
    home = Path(home)
    key_path, legacy = home / KEY_FILE, home / LEGACY_FILE

    if key_path.exists():
        if ask is None:
            raise CryptoError(f"{key_path} is passphrase-protected; run interactively to unlock it")
        error = None
        for _ in range(MAX_ATTEMPTS):
            passphrase = ask("unlock", error)
            if passphrase is None:
                raise Cancelled("unlock cancelled")
            try:
                return load_encrypted(key_path, passphrase)
            except WrongPassphrase as exc:
                error = str(exc)
        raise WrongPassphrase(f"wrong passphrase {MAX_ATTEMPTS} times, giving up")

    if legacy.exists() or ask is None:
        return Identity.load_or_create(legacy)

    passphrase = ask("create", None)
    if passphrase is None:
        raise Cancelled("key creation cancelled")
    if not passphrase:
        return Identity.load_or_create(legacy)  # user chose no protection
    identity = Identity.generate()
    save_encrypted(identity, key_path, passphrase)
    return identity


def protect(home: Path, new_passphrase: str, ask: AskPassphrase | None = None) -> Identity:
    """Encrypt an unprotected key, or change the passphrase of a protected one.

    The legacy .pem is deleted only after the encrypted copy has been written
    and successfully read back.
    """
    home = Path(home)
    key_path, legacy = home / KEY_FILE, home / LEGACY_FILE
    if key_path.exists():
        identity = open_identity(home, ask)
    elif legacy.exists():
        identity = Identity.load_or_create(legacy)
    else:
        raise CryptoError(f"no identity key in {home}")

    save_encrypted(identity, key_path, new_passphrase)
    if load_encrypted(key_path, new_passphrase).public_bytes != identity.public_bytes:
        raise CryptoError("verification of the new key file failed")
    if legacy.exists():
        legacy.unlink()
    return identity
