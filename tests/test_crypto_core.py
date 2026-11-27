"""Tests for X25519 key exchange and the handshake key derivation."""

import unittest

from client.crypto_core import (
    CryptoError,
    EphemeralKeyPair,
    derive_session_keys,
)


def make_pair():
    a, b = EphemeralKeyPair(), EphemeralKeyPair()
    ka = derive_session_keys(a.exchange(b.public_bytes), a.public_bytes, b.public_bytes)
    kb = derive_session_keys(b.exchange(a.public_bytes), b.public_bytes, a.public_bytes)
    return ka, kb


class TestKeyExchange(unittest.TestCase):
    def test_shared_secret_matches(self):
        a, b = EphemeralKeyPair(), EphemeralKeyPair()
        self.assertEqual(a.exchange(b.public_bytes), b.exchange(a.public_bytes))

    def test_fresh_keys_every_session(self):
        self.assertNotEqual(EphemeralKeyPair().public_bytes, EphemeralKeyPair().public_bytes)

    def test_rejects_wrong_length(self):
        for bad in (b"", bytes(31), bytes(33), "not bytes"):
            with self.subTest(bad=bad), self.assertRaises(CryptoError):
                EphemeralKeyPair().exchange(bad)

    def test_rejects_low_order_points(self):
        # Points of small order on Curve25519 force a predictable shared secret.
        low_order = [
            bytes(32),                                  # 0
            (1).to_bytes(32, "little"),                 # 1
            bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        ]
        for point in low_order:
            with self.subTest(point=point.hex()), self.assertRaises(CryptoError):
                EphemeralKeyPair().exchange(point)

    def test_rejects_reflected_key(self):
        a = EphemeralKeyPair()
        with self.assertRaises(CryptoError):
            a.exchange(a.public_bytes)


class TestKeyDerivation(unittest.TestCase):
    def test_both_sides_derive_same_keys(self):
        ka, kb = make_pair()
        self.assertEqual(ka.root_key, kb.root_key)
        self.assertEqual(ka.initial_chain, kb.initial_chain)
        self.assertNotEqual(ka.root_key, ka.initial_chain)
        self.assertEqual(len(ka.root_key), 32)

    def test_exactly_one_initiator(self):
        ka, kb = make_pair()
        self.assertNotEqual(ka.initiator, kb.initiator)

    def test_safety_codes_match(self):
        ka, kb = make_pair()
        self.assertEqual(ka.safety_code, kb.safety_code)
        self.assertRegex(ka.safety_code, r"^\d{5}( \d{5}){5}$")

    def test_different_sessions_different_keys(self):
        k1, _ = make_pair()
        k2, _ = make_pair()
        self.assertNotEqual(k1.root_key, k2.root_key)
        self.assertNotEqual(k1.safety_code, k2.safety_code)


if __name__ == "__main__":
    unittest.main()
