"""Tests for the handshake state machine, plus end-to-end over the real relay."""

import asyncio
import json
import logging
import unittest

from websockets.asyncio.client import connect

from client.cli import join_room
from client.session import HANDSHAKE_VERSION, NotReady, Session
from common import protocol as proto
from server.relay import start


def deliver(frames, sender):
    """Simulate the relay: add the server-asserted 'from' field."""
    return [{**f, "from": sender} for f in frames]


def handshake(alice: Session, bob: Session):
    """Alice is in the room; Bob joins. Returns all events produced."""
    events = []
    r_bob = bob.on_joined(["alice"])                       # Bob sends hello
    r_alice = alice.handle({"type": "peer_joined", "name": "bob"})  # Alice sends hello
    for f in deliver(r_bob.out, "bob"):
        events += alice.handle(f).events
    for f in deliver(r_alice.out, "alice"):
        events += bob.handle(f).events
    return events


class TestInsecureHandshake(unittest.TestCase):
    """Phase 3 behaviour: Session without an identity key (--insecure)."""

    def setUp(self):
        self.alice, self.bob = Session("alice"), Session("bob")

    def test_establishes_and_codes_match(self):
        events = handshake(self.alice, self.bob)
        self.assertTrue(self.alice.established and self.bob.established)
        self.assertEqual([e.kind for e in events], ["warning", "secure", "warning", "secure"])
        self.assertIn("INSECURE", events[0].text)
        self.assertEqual(self.alice.keys.safety_code, self.bob.keys.safety_code)

    def test_message_round_trip(self):
        handshake(self.alice, self.bob)
        frame = self.alice.encrypt("hello")
        self.assertEqual(set(frame), {"type", "h", "ct"})
        self.assertEqual(set(frame["h"]), {"dh", "pn", "n"})
        ev = self.bob.handle({**frame, "from": "alice"}).events[0]
        self.assertEqual((ev.kind, ev.text, ev.sender), ("message", "hello", "alice"))

    def test_cannot_send_before_handshake(self):
        with self.assertRaises(NotReady):
            self.alice.encrypt("too early")

    def test_hello_before_peer_joined_still_works(self):
        # If Bob's hello somehow arrives first, Alice answers with her own hello.
        r_bob = self.bob.on_joined(["alice"])
        r_alice = self.alice.handle(deliver(r_bob.out, "bob")[0])
        self.assertEqual(r_alice.out[0]["type"], "hello")
        self.bob.handle(deliver(r_alice.out, "alice")[0])
        self.assertTrue(self.alice.established and self.bob.established)

    def test_peer_left_discards_keys(self):
        handshake(self.alice, self.bob)
        self.alice.handle({"type": "peer_left", "name": "bob"})
        self.assertFalse(self.alice.established)
        with self.assertRaises(NotReady):
            self.alice.encrypt("gone")

    def test_reconnect_gives_new_keys(self):
        handshake(self.alice, self.bob)
        old_code = self.alice.keys.safety_code
        self.alice.handle({"type": "peer_left", "name": "bob"})
        self.bob = Session("bob")
        handshake(self.alice, self.bob)
        self.assertNotEqual(self.alice.keys.safety_code, old_code)

    def test_rejects_plaintext_chat(self):
        handshake(self.alice, self.bob)
        ev = self.alice.handle({"type": "chat", "body": "hi", "from": "bob"}).events[0]
        self.assertEqual(ev.kind, "warning")

    def test_rejects_second_hello(self):
        handshake(self.alice, self.bob)
        rogue = {"type": "hello", "v": HANDSHAKE_VERSION, "pub": "A" * 43 + "=", "from": "bob"}
        ev = self.alice.handle(rogue).events[0]
        self.assertEqual(ev.kind, "error")
        self.assertTrue(self.alice.established)  # existing session untouched

    def test_bad_frames_become_error_events(self):
        handshake(self.alice, self.bob)
        for bad in (
            {"type": "msg", "n": 0, "ct": "!!!notbase64", "from": "bob"},
            {"type": "msg", "n": 0, "ct": "AAAA", "from": "bob"},
            {"type": "msg", "ct": "AAAA", "from": "bob"},
        ):
            with self.subTest(bad=bad):
                self.assertEqual(self.alice.handle(bad).events[0].kind, "error")

    def test_mitm_is_detectable_by_safety_code(self):
        # Mallory sits in the middle and runs a separate handshake with each side.
        alice, bob = self.alice, self.bob
        m_to_alice, m_to_bob = Session("bob"), Session("alice")
        r_a = alice.handle({"type": "peer_joined", "name": "bob"})
        r_b = bob.on_joined(["alice"])
        r_ma = m_to_alice.on_joined(["alice"])
        r_mb = m_to_bob.on_joined(["bob"])
        alice.handle(deliver(r_ma.out, "bob")[0]); m_to_alice.handle(deliver(r_a.out, "alice")[0])
        bob.handle(deliver(r_mb.out, "alice")[0]); m_to_bob.handle(deliver(r_b.out, "bob")[0])

        # The attack "works" in Phase 3: Mallory can read Alice's message...
        frame = alice.encrypt("my password is hunter2")
        stolen = m_to_alice.handle({**frame, "from": "alice"}).events[0]
        self.assertEqual(stolen.text, "my password is hunter2")
        # ...but Alice and Bob see DIFFERENT safety codes, which exposes it.
        self.assertNotEqual(alice.keys.safety_code, bob.keys.safety_code)


class TestEndToEndOverRelay(unittest.IsolatedAsyncioTestCase):
    async def test_server_only_sees_ciphertext(self):
        server = await start("127.0.0.1", 0, verbose=True).__aenter__()
        url = f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        try:
            with self.assertLogs("relay", level=logging.INFO) as logs:
                async with connect(url) as wa, connect(url) as wb:
                    alice, bob = Session("alice"), Session("bob")
                    await join_room(wa, "e2e", "alice")
                    r = bob.on_joined(await join_room(wb, "e2e", "bob"))
                    for f in r.out:
                        await wb.send(proto.encode(f))

                    async def pump(ws, session):
                        msg = proto.decode(await asyncio.wait_for(ws.recv(), 2))
                        res = session.handle(msg)
                        for f in res.out:
                            await ws.send(proto.encode(f))
                        return res

                    await pump(wa, alice)  # peer_joined -> alice sends hello
                    await pump(wa, alice)  # bob's hello -> established
                    await pump(wb, bob)    # alice's hello -> established
                    self.assertEqual(alice.keys.safety_code, bob.keys.safety_code)

                    await wa.send(proto.encode(alice.encrypt("TOP SECRET plan")))
                    res = await pump(wb, bob)
                    self.assertEqual(res.events[0].text, "TOP SECRET plan")
        finally:
            server.close()
            await server.wait_closed()

        server_view = "\n".join(logs.output)
        self.assertIn('"type":"msg"', server_view)      # it did relay the message...
        self.assertNotIn("TOP SECRET", server_view)    # ...but never saw the plaintext


if __name__ == "__main__":
    unittest.main()
