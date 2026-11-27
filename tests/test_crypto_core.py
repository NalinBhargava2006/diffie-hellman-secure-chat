"""Tests for X25519 key exchange, HKDF key derivation and AES-GCM channel."""

import unittest

from client.crypto_core import (
    CryptoError,
    EphemeralKeyPair,
    SecureChannel,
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
    def test_directional_keys_mirror(self):
        ka, kb = make_pair()
        self.assertEqual(ka.send_key, kb.recv_key)
        self.assertEqual(ka.recv_key, kb.send_key)
        self.assertNotEqual(ka.send_key, ka.recv_key)
        self.assertEqual(len(ka.send_key), 32)

    def test_safety_codes_match(self):
        ka, kb = make_pair()
        self.assertEqual(ka.safety_code, kb.safety_code)
        self.assertRegex(ka.safety_code, r"^\d{5}( \d{5}){5}$")

    def test_different_sessions_different_keys(self):
        k1, _ = make_pair()
        k2, _ = make_pair()
        self.assertNotEqual(k1.send_key, k2.send_key)
        self.assertNotEqual(k1.safety_code, k2.safety_code)


class TestSecureChannel(unittest.TestCase):
    def setUp(self):
        ka, kb = make_pair()
        self.alice, self.bob = SecureChannel(ka), SecureChannel(kb)

    def test_round_trip_both_directions(self):
        n, ct = self.alice.encrypt("hello bob 👋")
        self.assertEqual(self.bob.decrypt(n, ct), "hello bob 👋")
        n, ct = self.bob.encrypt("hi alice")
        self.assertEqual(self.alice.decrypt(n, ct), "hi alice")

    def test_ciphertext_hides_plaintext(self):
        _, ct = self.alice.encrypt("attack at dawn")
        self.assertNotIn(b"attack", ct)
        self.assertEqual(len(ct), len("attack at dawn") + 16)  # + GCM tag

    def test_same_plaintext_encrypts_differently(self):
        _, c1 = self.alice.encrypt("same")
        _, c2 = self.alice.encrypt("same")
        self.assertNotEqual(c1, c2)

    def test_counters_increase(self):
        self.assertEqual([self.alice.encrypt("x")[0] for _ in range(3)], [0, 1, 2])

    def test_tampered_ciphertext_rejected(self):
        n, ct = self.alice.encrypt("pay 10 rupees")
        tampered = bytes([ct[0] ^ 0x01]) + ct[1:]
        with self.assertRaisesRegex(CryptoError, "authentication"):
            self.bob.decrypt(n, tampered)

    def test_tampered_counter_rejected(self):
        n, ct = self.alice.encrypt("msg")
        with self.assertRaises(CryptoError):
            self.bob.decrypt(n + 1, ct)

    def test_replay_rejected(self):
        n, ct = self.alice.encrypt("once")
        self.bob.decrypt(n, ct)
        with self.assertRaisesRegex(CryptoError, "replayed"):
            self.bob.decrypt(n, ct)

    def test_old_message_rejected_after_newer(self):
        m0 = self.alice.encrypt("first")
        m1 = self.alice.encrypt("second")
        self.bob.decrypt(*m1)
        with self.assertRaises(CryptoError):
            self.bob.decrypt(*m0)

    def test_own_messages_cannot_be_reflected_back(self):
        n, ct = self.alice.encrypt("to bob")
        with self.assertRaises(CryptoError):
            self.alice.decrypt(n, ct)  # attacker bounces Alice's message back to her

    def test_other_session_cannot_decrypt(self):
        _, kc = make_pair()
        eve = SecureChannel(kc)
        n, ct = self.alice.encrypt("private")
        with self.assertRaises(CryptoError):
            eve.decrypt(n, ct)

    def test_invalid_counter_values(self):
        _, ct = self.alice.encrypt("x")
        for bad in (-1, 2**64, "0", None):
            with self.subTest(bad=bad), self.assertRaises(CryptoError):
                self.bob.decrypt(bad, ct)


if __name__ == "__main__":
    unittest.main()
