"""Manage identity keys.

    python -m client.keytool info    --name alice
    python -m client.keytool protect --name alice    # add or change a passphrase
"""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from client.cli import DEFAULT_KEYDIR, key_status, terminal_ask
from client.crypto_core import CryptoError
from client.keystore import KEY_FILE, LEGACY_FILE, open_identity, protect


def cmd_info(home: Path, keydir: Path, name: str) -> int:
    if not (home / KEY_FILE).exists() and not (home / LEGACY_FILE).exists():
        print(f"No identity key for '{name}' in {home}")
        return 1
    print(f"Key file:    {key_status(keydir, name)}")
    identity = open_identity(home, terminal_ask)
    print(f"Fingerprint: {identity.fingerprint}")
    return 0


def cmd_protect(home: Path, name: str) -> int:
    if (home / KEY_FILE).exists():
        print(f"Changing the passphrase of {name}'s identity key.")
    elif (home / LEGACY_FILE).exists():
        print(f"Encrypting {name}'s identity key with a passphrase.")
    else:
        print(f"No identity key for '{name}' in {home}")
        return 1
    while True:
        new = getpass.getpass("New passphrase: ")
        if not new:
            print("! passphrase must not be empty")
            continue
        if new == getpass.getpass("Repeat passphrase: "):
            break
        print("! passphrases do not match, try again")
    identity = protect(home, new, ask=terminal_ask)
    print(f"Done. {home / KEY_FILE} is now passphrase-protected.")
    print(f"Fingerprint unchanged: {identity.fingerprint}")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Manage DH chat identity keys")
    parser.add_argument("command", choices=["info", "protect"])
    parser.add_argument("--name", required=True)
    parser.add_argument("--keydir", type=Path, default=DEFAULT_KEYDIR)
    args = parser.parse_args()
    home = args.keydir / args.name
    try:
        code = cmd_info(home, args.keydir, args.name) if args.command == "info" else cmd_protect(home, args.name)
    except (CryptoError, KeyboardInterrupt, EOFError) as exc:
        print(f"! {exc or 'cancelled'}", file=sys.stderr)
        code = 1
    sys.exit(code)


if __name__ == "__main__":
    main()
