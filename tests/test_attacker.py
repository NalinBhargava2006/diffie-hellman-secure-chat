"""Phase 5: the man-in-the-middle relay against real clients over WebSockets."""

import asyncio
import unittest

from websockets.asyncio.client import connect

from client.cli import join_room
from client.identity import Identity, TrustStore
from client.session import Session
from common import protocol as proto
from server.attacker import MitmRelay
from server.relay import Relay, start


class Client:
    """A real WebSocket client driving a Session in the background."""

    def __init__(self, session: Session):
        self.session = session
        self.events = []
        self._last_activity = 0.0

    async def open(self, url, room="demo"):
        self.ws = await connect(url)
        res = self.session.on_joined(await join_room(self.ws, room, self.session.name))
        await self._apply(res)
        self.task = asyncio.create_task(self._pump())

    async def _apply(self, res):
        for f in res.out:
            await self.ws.send(proto.encode(f))
        self.events += res.events
        self._last_activity = asyncio.get_running_loop().time()

    async def _pump(self):
        async for raw in self.ws:
            await self._apply(self.session.handle(proto.decode(raw)))

    async def send(self, text):
        await self.ws.send(proto.encode(self.session.encrypt(text)))

    async def close(self):
        self.task.cancel()
        await self.ws.close()

    def texts(self, kind):
        return [e.text for e in self.events if e.kind == kind]


async def settle(*clients, quiet=0.3):
    """Wait until no client has processed a frame for `quiet` seconds."""
    loop = asyncio.get_running_loop()
    while True:
        await asyncio.sleep(0.05)
        if all(loop.time() - c._last_activity > quiet for c in clients):
            return


class AttackTestCase(unittest.IsolatedAsyncioTestCase):
    async def run_chat(self, relay, alice: Session, bob: Session, message="secret plan"):
        server = await start("127.0.0.1", 0, relay=relay).__aenter__()
        url = f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        a, b = Client(alice), Client(bob)
        try:
            await a.open(url)
            await b.open(url)
            await settle(a, b)
            if alice.established:
                await a.send(message)
                await settle(a, b)
        finally:
            for c in (a, b):
                if hasattr(c, "ws"):
                    await c.close()
            server.close()
            await server.wait_closed()
        return a, b

    @staticmethod
    def signed(name, identity=None, trust=None):
        return Session(name, identity or Identity.generate(), trust if trust is not None else TrustStore())


class TestHonestRelay(AttackTestCase):
    async def test_signed_chat_works(self):
        a, b = await self.run_chat(Relay(), self.signed("alice"), self.signed("bob"))
        self.assertEqual(b.texts("message"), ["secret plan"])


class TestAttackOnInsecureClients(AttackTestCase):
    async def test_mallory_reads_and_forwards_everything(self):
        mallory = MitmRelay()
        a, b = await self.run_chat(mallory, Session("alice"), Session("bob"), "my PIN is 7391")
        # Both users think everything is fine and the message arrives...
        self.assertTrue(a.session.established and b.session.established)
        self.assertEqual(b.texts("message"), ["my PIN is 7391"])
        # ...but Mallory read it on the way.
        self.assertEqual(mallory.stolen, [("alice", "my PIN is 7391")])
        # The only clue: the safety codes differ.
        self.assertNotEqual(a.session.keys.safety_code, b.session.keys.safety_code)

    async def test_own_key_variant_also_works_on_insecure(self):
        mallory = MitmRelay(own_identity=True)
        # Insecure clients send no identity and ignore auth frames.
        a, b = await self.run_chat(mallory, Session("alice"), Session("bob"))
        self.assertTrue(a.session.established and b.session.established)
        self.assertEqual(mallory.stolen, [("alice", "secret plan")])


class TestAttackOnSignedClients(AttackTestCase):
    async def test_replayed_signatures_rejected(self):
        a, b = await self.run_chat(MitmRelay(), self.signed("alice"), self.signed("bob"))
        self.assertFalse(a.session.established or b.session.established)
        self.assertTrue(any("INVALID" in t for t in a.texts("error")))
        self.assertTrue(any("INVALID" in t for t in b.texts("error")))
        self.assertEqual(b.texts("message"), [])

    async def test_own_key_rejected_after_pinning(self):
        id_a, id_b = Identity.generate(), Identity.generate()
        trust_a, trust_b = TrustStore(), TrustStore()
        await self.run_chat(Relay(), self.signed("alice", id_a, trust_a), self.signed("bob", id_b, trust_b))

        a, b = await self.run_chat(MitmRelay(own_identity=True),
                                   self.signed("alice", id_a, trust_a), self.signed("bob", id_b, trust_b))
        self.assertFalse(a.session.established or b.session.established)
        self.assertTrue(any("CHANGED" in t for t in a.texts("error")))
        self.assertTrue(any("CHANGED" in t for t in b.texts("error")))

    async def test_own_key_on_first_contact_is_tofu_gap(self):
        id_b = Identity.generate()
        a, b = await self.run_chat(MitmRelay(own_identity=True),
                                   self.signed("alice"), self.signed("bob", id_b))
        # TOFU limitation: Alice pinned Mallory's key as "bob"...
        self.assertTrue(a.session.established)
        self.assertEqual(b.texts("message"), ["secret plan"])
        # ...which is only caught by comparing fingerprints out of band.
        self.assertNotEqual(a.session.peer_fingerprint, id_b.fingerprint)


if __name__ == "__main__":
    unittest.main()
