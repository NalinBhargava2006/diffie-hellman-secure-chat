"""Integration tests: real relay server + real WebSocket clients on localhost."""

import asyncio
import json
import unittest

from websockets.asyncio.client import connect

from client.cli import JoinRejected, join_room
from common import protocol as proto
from server.relay import start


class RelayTestCase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.server = await start("127.0.0.1", 0).__aenter__()
        port = self.server.sockets[0].getsockname()[1]
        self.url = f"ws://127.0.0.1:{port}"
        self.clients = []

    async def asyncTearDown(self):
        for ws in self.clients:
            await ws.close()
        self.server.close()
        await self.server.wait_closed()

    async def connect(self):
        ws = await connect(self.url)
        self.clients.append(ws)
        return ws

    async def recv(self, ws):
        return proto.decode(await asyncio.wait_for(ws.recv(), 2))

    async def pair(self, room="r1"):
        alice, bob = await self.connect(), await self.connect()
        self.assertEqual(await join_room(alice, room, "alice"), [])
        self.assertEqual(await join_room(bob, room, "bob"), ["alice"])
        self.assertEqual(await self.recv(alice), {"type": "peer_joined", "name": "bob"})
        return alice, bob


class TestRelay(RelayTestCase):
    async def test_messages_relayed_both_ways(self):
        alice, bob = await self.pair()
        await alice.send(proto.encode(proto.chat("hi bob")))
        self.assertEqual(await self.recv(bob), {"type": "chat", "body": "hi bob", "from": "alice"})
        await bob.send(proto.encode(proto.chat("hi alice")))
        self.assertEqual((await self.recv(alice))["body"], "hi alice")

    async def test_sender_does_not_receive_own_message(self):
        alice, bob = await self.pair()
        await alice.send(proto.encode(proto.chat("one")))
        await self.recv(bob)
        with self.assertRaises(asyncio.TimeoutError):
            await asyncio.wait_for(alice.recv(), 0.3)

    async def test_server_sets_from_field_and_blocks_spoofing(self):
        alice, bob = await self.pair()
        await alice.send(proto.encode({"type": "chat", "body": "x", "from": "bob"}))
        self.assertEqual((await self.recv(bob))["from"], "alice")

    async def test_unknown_types_forwarded_untouched(self):
        # Later phases send handshake/ciphertext frames the server doesn't understand.
        alice, bob = await self.pair()
        frame = {"type": "handshake", "pub": "abc123", "nested": {"k": [1, 2]}}
        await alice.send(proto.encode(frame))
        self.assertEqual(await self.recv(bob), {**frame, "from": "alice"})

    async def test_rooms_are_isolated(self):
        alice, bob = await self.pair("room-a")
        carol, dave = await self.connect(), await self.connect()
        await join_room(carol, "room-b", "carol")
        await join_room(dave, "room-b", "dave")
        await self.recv(carol)  # peer_joined dave
        await alice.send(proto.encode(proto.chat("secret")))
        await self.recv(bob)
        with self.assertRaises(asyncio.TimeoutError):
            await asyncio.wait_for(carol.recv(), 0.3)

    async def test_peer_left_notification(self):
        alice, bob = await self.pair()
        await bob.close()
        self.assertEqual(await self.recv(alice), {"type": "peer_left", "name": "bob"})

    async def test_room_can_be_reused_after_leaving(self):
        alice, bob = await self.pair()
        await bob.close()
        await self.recv(alice)
        bob2 = await self.connect()
        self.assertEqual(await join_room(bob2, "r1", "bob"), ["alice"])


class TestJoinRules(RelayTestCase):
    async def test_room_full(self):
        await self.pair()
        eve = await self.connect()
        with self.assertRaisesRegex(JoinRejected, "full"):
            await join_room(eve, "r1", "eve")

    async def test_duplicate_name(self):
        alice = await self.connect()
        await join_room(alice, "r1", "alice")
        imposter = await self.connect()
        with self.assertRaisesRegex(JoinRejected, "already"):
            await join_room(imposter, "r1", "alice")

    async def test_invalid_names(self):
        for room, name in [("r1", ""), ("r1", "a b"), ("bad room!", "ok"), ("r1", "x" * 33)]:
            with self.subTest(room=room, name=name):
                ws = await self.connect()
                with self.assertRaises(JoinRejected):
                    await join_room(ws, room, name)

    async def test_first_frame_must_be_join(self):
        ws = await self.connect()
        await ws.send(proto.encode(proto.chat("hello?")))
        self.assertEqual((await self.recv(ws))["type"], "error")

    async def test_failed_join_leaves_no_empty_room(self):
        ws = await self.connect()
        with self.assertRaises(JoinRejected):
            await join_room(ws, "r1", "bad name")
        # Room should not exist, so a valid pair can still use it normally.
        await self.pair("r1")


class TestBadFrames(RelayTestCase):
    async def test_invalid_json_returns_error_and_keeps_connection(self):
        alice, bob = await self.pair()
        await alice.send("not json{")
        self.assertEqual((await self.recv(alice))["type"], "error")
        await alice.send(proto.encode(proto.chat("still here")))
        self.assertEqual((await self.recv(bob))["body"], "still here")

    async def test_cannot_forge_server_events(self):
        alice, bob = await self.pair()
        await alice.send(json.dumps({"type": "peer_left", "name": "bob"}))
        self.assertEqual((await self.recv(alice))["type"], "error")
        with self.assertRaises(asyncio.TimeoutError):
            await asyncio.wait_for(bob.recv(), 0.3)


if __name__ == "__main__":
    unittest.main()
