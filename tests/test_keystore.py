"""Passphrase-protected identity keys."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from client import keystore
from client.crypto_core import CryptoError
from client.identity import Identity
from client.keystore import (
    KEY_FILE,
    LEGACY_FILE,
    Cancelled,
    WrongPassphrase,
    load_encrypted,
    open_identity,
    protect,
    save_encrypted,
)

FAST_N = 2**10  # keep scrypt cheap in tests


class Prompt:
    """Scripted passphrase prompt; records what it was asked."""

    def __init__(self, *answers):
        self.answers, self.calls = list(answers), []

    def __call__(self, purpose, error):
        self.calls.append((purpose, error))
        return self.answers.pop(0)


class KeystoreTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name) / "alice"
        self.addCleanup(self._tmp.cleanup)
        patcher = mock.patch.object(keystore, "SCRYPT_N", FAST_N)
        patcher.start()
        self.addCleanup(patcher.stop)
        # save_encrypted's default argument was bound at import time
        self.save = lambda ident, path, pw: save_encrypted(ident, path, pw, n=FAST_N)


class TestEncryptedFile(KeystoreTestCase):
    def test_round_trip(self):
        ident, path = Identity.generate(), self.home / KEY_FILE
        self.save(ident, path, "correct horse")
        self.assertEqual(load_encrypted(path, "correct horse").public_bytes, ident.public_bytes)

    def test_private_key_not_stored_in_clear(self):
        ident, path = Identity.generate(), self.home / KEY_FILE
        self.save(ident, path, "pw")
        data = path.read_bytes()
        self.assertNotIn(ident.private_bytes(), data)
        self.assertNotIn(ident.private_bytes().hex().encode(), data)

    def test_wrong_passphrase(self):
        path = self.home / KEY_FILE
        self.save(Identity.generate(), path, "right")
        with self.assertRaises(WrongPassphrase):
            load_encrypted(path, "wrong")

    def test_same_passphrase_different_files(self):
        ident = Identity.generate()
        self.save(ident, self.home / "a.key", "pw")
        self.save(ident, self.home / "b.key", "pw")
        a = json.loads((self.home / "a.key").read_text())
        b = json.loads((self.home / "b.key").read_text())
        self.assertNotEqual(a["salt"], b["salt"])
        self.assertNotEqual(a["ct"], b["ct"])

    def _tamper(self, **changes):
        path = self.home / KEY_FILE
        self.save(Identity.generate(), path, "pw")
        doc = json.loads(path.read_text())
        doc.update(changes)
        path.write_text(json.dumps(doc))
        return path

    def test_weakened_kdf_detected(self):
        # Attacker lowers N to make guessing cheaper: the header is in the AAD.
        with self.assertRaises(WrongPassphrase):
            load_encrypted(self._tamper(n=2), "pw")

    def test_swapped_public_key_detected(self):
        fake = Identity.generate().public_bytes
        with self.assertRaises(CryptoError):
            load_encrypted(self._tamper(public=keystore._b64e(fake)), "pw")

    def test_absurd_kdf_parameters_rejected(self):
        for bad in ({"n": 2**30}, {"n": 1000}, {"r": 0}, {"n": "big"}):
            with self.subTest(bad=bad), self.assertRaisesRegex(CryptoError, "KDF parameters"):
                load_encrypted(self._tamper(**bad), "pw")

    def test_not_a_key_file(self):
        path = self.home / KEY_FILE
        path.parent.mkdir(parents=True)
        path.write_text('{"hello": 1}')
        with self.assertRaisesRegex(CryptoError, "not a dhchat"):
            load_encrypted(path, "pw")

    def test_empty_passphrase_refused(self):
        with self.assertRaises(ValueError):
            self.save(Identity.generate(), self.home / KEY_FILE, "")


class TestOpenIdentity(KeystoreTestCase):
    def test_create_protected(self):
        ident = open_identity(self.home, Prompt("secret"))
        self.assertTrue((self.home / KEY_FILE).exists())
        self.assertFalse((self.home / LEGACY_FILE).exists())
        prompt = Prompt("secret")
        self.assertEqual(open_identity(self.home, prompt).public_bytes, ident.public_bytes)
        self.assertEqual(prompt.calls, [("unlock", None)])

    def test_create_unprotected_when_empty(self):
        open_identity(self.home, Prompt(""))
        self.assertTrue((self.home / LEGACY_FILE).exists())
        self.assertFalse((self.home / KEY_FILE).exists())

    def test_retry_then_success(self):
        ident = open_identity(self.home, Prompt("secret"))
        prompt = Prompt("nope", "secret")
        self.assertEqual(open_identity(self.home, prompt).public_bytes, ident.public_bytes)
        self.assertEqual(prompt.calls[1][0], "unlock")
        self.assertIn("wrong passphrase", prompt.calls[1][1])

    def test_gives_up_after_three_attempts(self):
        open_identity(self.home, Prompt("secret"))
        with self.assertRaisesRegex(WrongPassphrase, "3 times"):
            open_identity(self.home, Prompt("a", "b", "c"))

    def test_cancel(self):
        with self.assertRaises(Cancelled):
            open_identity(self.home, Prompt(None))
        open_identity(self.home, Prompt("secret"))
        with self.assertRaises(Cancelled):
            open_identity(self.home, Prompt(None))

    def test_non_interactive(self):
        ident = open_identity(self.home, None)  # creates an unprotected key
        self.assertEqual(open_identity(self.home, None).public_bytes, ident.public_bytes)

    def test_non_interactive_cannot_unlock(self):
        open_identity(self.home, Prompt("secret"))
        with self.assertRaisesRegex(CryptoError, "passphrase-protected"):
            open_identity(self.home, None)


class TestProtect(KeystoreTestCase):
    def test_migrates_legacy_key(self):
        ident = open_identity(self.home, None)
        protect(self.home, "new pw")
        self.assertFalse((self.home / LEGACY_FILE).exists())
        unlocked = open_identity(self.home, Prompt("new pw"))
        self.assertEqual(unlocked.fingerprint, ident.fingerprint)  # same identity, pins still valid

    def test_change_passphrase(self):
        ident = open_identity(self.home, Prompt("old"))
        protect(self.home, "new", ask=Prompt("old"))
        with self.assertRaises(WrongPassphrase):
            load_encrypted(self.home / KEY_FILE, "old")
        self.assertEqual(load_encrypted(self.home / KEY_FILE, "new").fingerprint, ident.fingerprint)

    def test_nothing_to_protect(self):
        with self.assertRaisesRegex(CryptoError, "no identity key"):
            protect(self.home, "pw")


if __name__ == "__main__":
    unittest.main()
