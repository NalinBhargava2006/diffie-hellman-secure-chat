"""Double Ratchet: correctness, out-of-order delivery, tampering, and the two
security properties it exists for: forward secrecy and post-compromise
security."""

import copy
import random
import unittest
from dataclasses import replace

from client.crypto_core import CryptoError, EphemeralKeyPair, derive_session_keys
from client.ratchet import MAX_SKIP, DoubleRatchet, Header, kdf_ck


def make_pair():
    """Return (initiator, responder) ratchets that share a handshake."""
    a, b = EphemeralKeyPair(), EphemeralKeyPair()
    ka = derive_session_keys(a.exchange(b.public_bytes), a.public_bytes, b.public_bytes)
    kb = derive_session_keys(b.exchange(a.public_bytes), b.public_bytes, a.public_bytes)
    ra = DoubleRatchet(ka, a, b.public_bytes)
    rb = DoubleRatchet(kb, b, a.public_bytes)
    return (ra, rb) if ka.initiator else (rb, ra)


def steal(r: DoubleRatchet) -> DoubleRatchet:
    """An attacker's exact copy of a ratchet's current state."""
    c = copy.copy(r)
    c._st = r._st.clone()
    return c


class TestBasics(unittest.TestCase):
    def setUp(self):
        self.ini, self.resp = make_pair()

    def test_initiator_speaks_first(self):
        self.assertEqual(self.resp.decrypt(*self.ini.encrypt("hi")), "hi")
        self.assertEqual(self.ini.decrypt(*self.resp.encrypt("hello")), "hello")

    def test_responder_speaks_first(self):
        self.assertEqual(self.ini.decrypt(*self.resp.encrypt("me first")), "me first")
        self.assertEqual(self.resp.decrypt(*self.ini.encrypt("ok")), "ok")

    def test_unicode(self):
        self.assertEqual(self.resp.decrypt(*self.ini.encrypt("नमस्ते 👋")), "नमस्ते 👋")

    def test_long_random_conversation(self):
        rng = random.Random(7)
        for i in range(300):
            sender, receiver = (self.ini, self.resp) if rng.random() < 0.5 else (self.resp, self.ini)
            text = f"message {i}"
            self.assertEqual(receiver.decrypt(*sender.encrypt(text)), text)
        self.assertEqual(self.ini.sent + self.resp.sent, 300)
        self.assertEqual(self.ini.received + self.resp.received, 300)

    def test_every_message_uses_a_new_key(self):
        h0, c0 = self.ini.encrypt("same")
        h1, c1 = self.ini.encrypt("same")
        self.assertNotEqual(c0, c1)
        self.assertEqual((h0.n, h1.n), (0, 1))

    def test_dh_key_changes_when_direction_changes(self):
        h1, c1 = self.ini.encrypt("a")
        self.resp.decrypt(h1, c1)
        h2, c2 = self.resp.encrypt("b")
        self.ini.decrypt(h2, c2)
        h3, _ = self.ini.encrypt("c")
        self.assertNotEqual(h1.dh, h3.dh)          # initiator moved to a new key
        self.assertEqual(h3.pn, 1)                  # one message in its previous chain
        self.assertEqual(h3.n, 0)                   # new chain starts at 0
        self.assertEqual(self.ini.dh_steps, 2)

    def test_same_direction_keeps_dh_key(self):
        h0, _ = self.ini.encrypt("a")
        h1, _ = self.ini.encrypt("b")
        self.assertEqual(h0.dh, h1.dh)

    def test_other_session_cannot_decrypt(self):
        eve, _ = make_pair()
        with self.assertRaises(CryptoError):
            eve.decrypt(*self.ini.encrypt("private"))

    def test_ciphertext_hides_plaintext(self):
        _, ct = self.ini.encrypt("attack at dawn")
        self.assertNotIn(b"attack", ct)
        self.assertEqual(len(ct), len("attack at dawn") + 16)  # + GCM tag

    def test_chain_kdf_is_one_way_and_distinct(self):
        ck = bytes(32)
        ck1, mk0 = kdf_ck(ck)
        ck2, mk1 = kdf_ck(ck1)
        self.assertEqual(len({ck, ck1, ck2, mk0, mk1}), 5)


class TestOutOfOrder(unittest.TestCase):
    def setUp(self):
        self.ini, self.resp = make_pair()

    def test_reordered_within_chain(self):
        msgs = [self.ini.encrypt(f"m{i}") for i in range(4)]
        for i in (2, 0, 3, 1):
            self.assertEqual(self.resp.decrypt(*msgs[i]), f"m{i}")
        self.assertEqual(self.resp.stored_skipped, 0)

    def test_late_message_from_previous_chain(self):
        a0 = self.ini.encrypt("a0")
        a1 = self.ini.encrypt("a1")
        self.resp.decrypt(*a1)                         # a0 delayed
        self.ini.decrypt(*self.resp.encrypt("b0"))     # direction changes, ratchet turns
        self.resp.decrypt(*self.ini.encrypt("a2"))
        self.assertEqual(self.resp.decrypt(*a0), "a0")  # still decryptable from stored key

    def test_lost_messages_counted_by_pn(self):
        self.resp.decrypt(*self.ini.encrypt("x"))
        for i in range(3):
            self.ini.decrypt(*self.resp.encrypt(f"y{i}"))
        lost = [self.resp.encrypt(f"lost{i}") for i in range(2)]
        self.resp.decrypt(*self.ini.encrypt("turn"))
        self.ini.decrypt(*self.resp.encrypt("after"))  # pn tells ini 2 messages are missing
        self.assertEqual(self.ini.stored_skipped, 2)
        self.assertEqual([self.ini.decrypt(*m) for m in lost], ["lost0", "lost1"])

    def test_too_many_skipped(self):
        h, ct = self.ini.encrypt("x")
        with self.assertRaisesRegex(CryptoError, "too many skipped"):
            self.resp.decrypt(replace(h, n=MAX_SKIP + 5), ct)


class TestTamperingAndReplay(unittest.TestCase):
    """Every rejected message must leave the ratchet untouched."""

    def setUp(self):
        self.ini, self.resp = make_pair()

    def assert_still_works(self):
        self.assertEqual(self.resp.decrypt(*self.ini.encrypt("still ok")), "still ok")
        self.assertEqual(self.ini.decrypt(*self.resp.encrypt("me too")), "me too")

    def test_replay_rejected(self):
        msg = self.ini.encrypt("once")
        self.resp.decrypt(*msg)
        with self.assertRaisesRegex(CryptoError, "replayed"):
            self.resp.decrypt(*msg)
        self.assert_still_works()

    def test_replay_from_old_chain_rejected(self):
        old = self.ini.encrypt("old")
        self.resp.decrypt(*old)
        self.ini.decrypt(*self.resp.encrypt("turn"))
        self.resp.decrypt(*self.ini.encrypt("new chain"))
        with self.assertRaises(CryptoError):
            self.resp.decrypt(*old)
        self.assert_still_works()

    def test_tampered_ciphertext(self):
        h, ct = self.ini.encrypt("pay 10 rupees")
        with self.assertRaisesRegex(CryptoError, "authentication"):
            self.resp.decrypt(h, bytes([ct[0] ^ 1]) + ct[1:])
        self.assertEqual(self.resp.decrypt(h, ct), "pay 10 rupees")  # original still fine

    def test_tampered_header(self):
        h, ct = self.ini.encrypt("x")
        for bad in (replace(h, pn=h.pn + 1), replace(h, n=h.n + 1),
                    replace(h, dh=EphemeralKeyPair().public_bytes)):
            with self.subTest(bad=bad), self.assertRaises(CryptoError):
                self.resp.decrypt(bad, ct)
        self.assertEqual(self.resp.decrypt(h, ct), "x")

    def test_reflected_back_to_sender(self):
        msg = self.ini.encrypt("to responder")
        with self.assertRaises(CryptoError):
            self.ini.decrypt(*msg)
        self.assert_still_works()

    def test_invalid_header_values(self):
        _, ct = self.ini.encrypt("x")
        dh = EphemeralKeyPair().public_bytes
        for bad in (Header(b"short", 0, 0), Header(dh, -1, 0), Header(dh, 0, 2**32),
                    Header(dh, 0, True), Header(dh, "0", 0)):
            with self.subTest(bad=bad), self.assertRaises(CryptoError):
                self.resp.decrypt(bad, ct)
        self.assert_still_works()


class TestSecurityProperties(unittest.TestCase):
    def setUp(self):
        self.ini, self.resp = make_pair()

    def test_forward_secrecy(self):
        """Stealing the state NOW does not decrypt messages received EARLIER."""
        earlier = [self.ini.encrypt(f"secret {i}") for i in range(3)]
        for m in earlier:
            self.resp.decrypt(*m)
        attacker = steal(self.resp)
        for m in earlier:
            with self.assertRaises(CryptoError):
                attacker.decrypt(*m)  # message keys were deleted after use

    def test_post_compromise_security(self):
        """After a stolen state, one round trip with fresh DH keys locks the attacker out."""
        self.resp.decrypt(*self.ini.encrypt("hello"))
        attacker = steal(self.ini)  # attacker copies the initiator's full state

        # Until the initiator replies with a new DH key, the attacker can still read:
        m1 = self.resp.encrypt("still exposed")
        self.assertEqual(attacker.decrypt(*m1), "still exposed")
        self.ini.decrypt(*m1)

        # The initiator replies (fresh DH key the attacker doesn't know)...
        self.resp.decrypt(*self.ini.encrypt("new keys"))
        # ...and from now on the attacker is locked out.
        m3 = self.resp.encrypt("safe again")
        with self.assertRaises(CryptoError):
            attacker.decrypt(*m3)
        self.assertEqual(self.ini.decrypt(*m3), "safe again")


if __name__ == "__main__":
    unittest.main()
