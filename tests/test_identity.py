"""Phase 4: identity keys, trust store, and the signed handshake vs. MITM."""

import tempfile
import unittest
from pathlib import Path

from client.crypto_core import CryptoError
from client.identity import (
    Identity,
    IdentityMismatch,
    TrustStore,
    auth_payload,
    verify_signature,
)
from client.session import Session


# --------------------------------------------------------------------------
# Network simulation helpers
# --------------------------------------------------------------------------
def run_exchange(a: Session, b: Session, a_name="alice", b_name="bob"):
    """Relay frames between two sessions until both go quiet.

    `a` is already in the room, `b` joins. Returns events per side.
    """
    events = {a_name: [], b_name: []}
    queue = [(b_name, f) for f in b.on_joined([a_name]).out]
    queue += [(a_name, f) for f in a.handle({"type": "peer_joined", "name": b_name}).out]
    while queue:
        sender, frame = queue.pop(0)
        receiver, rname = (b, b_name) if sender == a_name else (a, a_name)
        res = receiver.handle({**frame, "from": sender})
        events[rname] += res.events
        queue += [(rname, f) for f in res.out]
    return events


def kinds(events):
    return [e.kind for e in events]


class Mallory:
    """An active attacker in the relay.

    It runs one handshake with Alice (pretending to be Bob) and one with Bob
    (pretending to be Alice), and forwards Bob's/Alice's real auth frames,
    or signs with its own identity key if `own_identity` is set.
    """

    def __init__(self, own_identity: bool):
        ident = Identity.generate() if own_identity else None
        self.as_bob = Session("bob", ident) if ident else Session("bob")
        self.as_alice = Session("alice", ident) if ident else Session("alice")
        self.forward_real_auth = not own_identity

    def attack(self, alice: Session, bob: Session):
        events = {"alice": [], "bob": []}
        # Alice <-> Mallory(as bob)
        q = [("alice", f) for f in alice.handle({"type": "peer_joined", "name": "bob"}).out]
        q += [("m_bob", f) for f in self.as_bob.on_joined(["alice"]).out]
        # Bob <-> Mallory(as alice)
        q += [("bob", f) for f in bob.on_joined(["alice"]).out]
        q += [("m_alice", f) for f in self.as_alice.handle({"type": "peer_joined", "name": "bob"}).out]
        real = {"hello": {}, "auth": {}}
        while q:
            src, frame = q.pop(0)
            if src in ("alice", "bob") and frame["type"] in real:
                real[frame["type"]][src] = frame
            if src in ("alice", "bob") and frame["type"] == "auth" and self.forward_real_auth:
                # Replay the victim's genuine signature to the other victim.
                target, label = (bob, "bob") if src == "alice" else (alice, "alice")
                res = target.handle({**frame, "from": src})
                events[label] += res.events
                q += [(label, f) for f in res.out]
                continue
            if src == "alice":
                res = self.as_bob.handle({**frame, "from": "alice"})
                q += [("m_bob", f) for f in res.out]
            elif src == "bob":
                res = self.as_alice.handle({**frame, "from": "bob"})
                q += [("m_alice", f) for f in res.out]
            else:
                target, label, peer = (alice, "alice", "bob") if src == "m_bob" else (bob, "bob", "alice")
                if frame["type"] == "hello" and self.forward_real_auth:
                    # Mallory can't sign as the real peer, so it copies the
                    # peer's real identity key into its own hello (and above,
                    # replays the peer's genuine signature).
                    if peer not in real["hello"]:
                        q.append((src, frame))  # wait until we've captured it
                        continue
                    if "id" in real["hello"][peer]:
                        frame = {**frame, "id": real["hello"][peer]["id"]}
                res = target.handle({**frame, "from": peer})
                events[label] += res.events
                q += [(label, f) for f in res.out]
        return events


# --------------------------------------------------------------------------
# Tests
# --------------------------------------------------------------------------
class TestIdentityKeys(unittest.TestCase):
    def test_sign_and_verify(self):
        ident = Identity.generate()
        verify_signature(ident.public_bytes, ident.sign(b"data"), b"data")

    def test_wrong_data_or_key_fails(self):
        ident, other = Identity.generate(), Identity.generate()
        sig = ident.sign(b"data")
        with self.assertRaises(CryptoError):
            verify_signature(ident.public_bytes, sig, b"DATA")
        with self.assertRaises(CryptoError):
            verify_signature(other.public_bytes, sig, b"data")

    def test_malformed_inputs(self):
        ident = Identity.generate()
        with self.assertRaises(CryptoError):
            verify_signature(ident.public_bytes[:31], bytes(64), b"x")
        with self.assertRaises(CryptoError):
            verify_signature(ident.public_bytes, bytes(63), b"x")

    def test_load_or_create_persists(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "alice" / "identity.pem"
            first = Identity.load_or_create(path)
            second = Identity.load_or_create(path)
            self.assertEqual(first.public_bytes, second.public_bytes)
            self.assertIn(b"PRIVATE KEY", path.read_bytes())

    def test_fingerprint_format(self):
        self.assertRegex(Identity.generate().fingerprint, r"^[0-9A-F]{4}( [0-9A-F]{4}){7}$")

    def test_auth_payload_binds_direction(self):
        ident = Identity.generate()
        th = bytes(32)
        self.assertNotEqual(
            auth_payload("alice", "bob", ident.public_bytes, th),
            auth_payload("bob", "alice", ident.public_bytes, th),
        )


class TestTrustStore(unittest.TestCase):
    def test_tofu_pin_then_match(self):
        store, key = TrustStore(), Identity.generate().public_bytes
        self.assertFalse(store.check("bob", key))
        store.pin("bob", key)
        self.assertTrue(store.check("bob", key))

    def test_changed_key_raises(self):
        store = TrustStore()
        store.pin("bob", Identity.generate().public_bytes)
        with self.assertRaisesRegex(IdentityMismatch, "CHANGED"):
            store.check("bob", Identity.generate().public_bytes)

    def test_persists_and_forget(self):
        with tempfile.TemporaryDirectory() as d:
            path, key = Path(d) / "known.json", Identity.generate().public_bytes
            TrustStore(path).pin("bob", key)
            reloaded = TrustStore(path)
            self.assertTrue(reloaded.check("bob", key))
            self.assertTrue(reloaded.forget("bob"))
            self.assertFalse(TrustStore(path).check("bob", key))


class TestSignedHandshake(unittest.TestCase):
    def setUp(self):
        self.id_alice, self.id_bob = Identity.generate(), Identity.generate()
        self.trust_alice, self.trust_bob = TrustStore(), TrustStore()

    def sessions(self):
        return (Session("alice", self.id_alice, self.trust_alice),
                Session("bob", self.id_bob, self.trust_bob))

    def test_first_contact_establishes_and_pins(self):
        alice, bob = self.sessions()
        ev = run_exchange(alice, bob)
        self.assertTrue(alice.established and bob.established)
        self.assertEqual(kinds(ev["alice"]), ["info", "trust", "secure"])
        self.assertIn("VERIFIED", ev["alice"][-1].text)
        self.assertEqual(alice.keys.safety_code, bob.keys.safety_code)
        self.assertEqual(alice.peer_fingerprint, self.id_bob.fingerprint)

    def test_second_contact_no_trust_prompt(self):
        run_exchange(*self.sessions())
        alice, bob = self.sessions()
        ev = run_exchange(alice, bob)
        self.assertEqual(kinds(ev["alice"]), ["info", "secure"])

    def test_messages_flow_after_verification(self):
        alice, bob = self.sessions()
        run_exchange(alice, bob)
        frame = alice.encrypt("verified hello")
        self.assertEqual(bob.handle({**frame, "from": "alice"}).events[0].text, "verified hello")

    def test_rejects_unauthenticated_peer(self):
        alice = Session("alice", self.id_alice, self.trust_alice)
        ev = run_exchange(alice, Session("bob"))  # bob in insecure mode
        self.assertFalse(alice.established)
        self.assertIn("did not send an identity key", ev["alice"][0].text)

    def test_imposter_with_new_key_rejected_after_pinning(self):
        run_exchange(*self.sessions())  # alice pins real bob
        alice = Session("alice", self.id_alice, self.trust_alice)
        fake_bob = Session("bob", Identity.generate(), TrustStore())
        ev = run_exchange(alice, fake_bob)
        self.assertFalse(alice.established)
        self.assertIn("CHANGED", ev["alice"][-1].text)

    def test_forged_signature_rejected(self):
        alice, bob = self.sessions()
        bob.on_joined(["alice"])
        hello_b = bob._begin("alice")
        res = alice.handle({"type": "peer_joined", "name": "bob"})
        alice.handle({**hello_b, "from": "bob"})
        ev = alice.handle({"type": "auth", "sig": "A" * 86 + "==", "from": "bob"}).events
        self.assertEqual(ev[0].kind, "error")
        self.assertFalse(alice.established)
        with self.assertRaises(Exception):
            alice.encrypt("must not send")
        self.assertTrue(res.out)  # sanity: alice did send her hello

    def test_message_before_verification_rejected(self):
        alice, bob = self.sessions()
        hello_b = bob.on_joined(["alice"]).out[0]
        alice.handle({"type": "peer_joined", "name": "bob"})
        alice.handle({**hello_b, "from": "bob"})  # keys derived, auth pending
        ev = alice.handle({"type": "msg", "n": 0, "ct": "AAAA", "from": "bob"}).events
        self.assertIn("before a verified session", ev[0].text)


class TestManInTheMiddle(unittest.TestCase):
    """The core demo: the same attack succeeds in Phase 3 and fails in Phase 4."""

    def test_mitm_succeeds_without_signatures(self):
        alice, bob = Session("alice"), Session("bob")
        mallory = Mallory(own_identity=False)
        mallory.attack(alice, bob)
        self.assertTrue(alice.established and bob.established)  # nobody notices...
        stolen = mallory.as_bob.handle({**alice.encrypt("my OTP is 4821"), "from": "alice"})
        self.assertEqual(stolen.events[0].text, "my OTP is 4821")  # ...and Mallory reads it

    def test_mitm_replaying_real_signatures_is_blocked(self):
        alice = Session("alice", Identity.generate())
        bob = Session("bob", Identity.generate())
        ev = Mallory(own_identity=False).attack(alice, bob)
        self.assertFalse(alice.established)
        self.assertFalse(bob.established)
        self.assertTrue(any("INVALID" in e.text for e in ev["alice"]))
        self.assertTrue(any("INVALID" in e.text for e in ev["bob"]))

    def test_mitm_with_own_key_blocked_once_pinned(self):
        id_a, id_b = Identity.generate(), Identity.generate()
        trust_a, trust_b = TrustStore(), TrustStore()
        run_exchange(Session("alice", id_a, trust_a), Session("bob", id_b, trust_b))  # honest first chat

        alice, bob = Session("alice", id_a, trust_a), Session("bob", id_b, trust_b)
        ev = Mallory(own_identity=True).attack(alice, bob)
        self.assertFalse(alice.established or bob.established)
        self.assertTrue(any("CHANGED" in e.text for e in ev["alice"]))
        self.assertTrue(any("CHANGED" in e.text for e in ev["bob"]))

    def test_tofu_limitation_first_contact(self):
        # Honest limitation of TOFU: if Mallory is there on the very FIRST
        # contact with her own key, it gets pinned. The users would only catch
        # it by comparing identity fingerprints out of band.
        id_a, id_b = Identity.generate(), Identity.generate()
        alice, bob = Session("alice", id_a), Session("bob", id_b)
        Mallory(own_identity=True).attack(alice, bob)
        self.assertTrue(alice.established)
        self.assertNotEqual(alice.peer_fingerprint, id_b.fingerprint)  # the tell-tale sign


if __name__ == "__main__":
    unittest.main()
