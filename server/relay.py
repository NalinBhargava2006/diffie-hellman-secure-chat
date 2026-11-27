"""WebSocket relay server.

The relay groups clients into rooms of two and forwards every frame from one
member to the other. It is deliberately "dumb" and treated as untrusted: it
never needs to read message contents, so once Phase 3 adds encryption it only
ever sees ciphertext.

Run:  python -m server.relay [--host 127.0.0.1] [--port 8765] [--verbose]
"""

from __future__ import annotations

import argparse
import asyncio
import logging

from websockets.asyncio.server import ServerConnection, serve
from websockets.exceptions import ConnectionClosed

from common import protocol as proto

log = logging.getLogger("relay")

JOIN_TIMEOUT_S = 10


class Relay:
    def __init__(self, verbose: bool = False) -> None:
        # room name -> {member name -> connection}
        self.rooms: dict[str, dict[str, ServerConnection]] = {}
        self.verbose = verbose

    async def handler(self, ws: ServerConnection) -> None:
        try:
            room, name = await self._handle_join(ws)
        except (proto.ProtocolError, asyncio.TimeoutError) as exc:
            reason = str(exc) or "timed out waiting for join"
            await self._send(ws, proto.error(reason))
            await ws.close(code=1008, reason="join failed")
            return
        except ConnectionClosed:
            return

        try:
            await self._relay_loop(ws, room, name)
        except ConnectionClosed:
            pass
        finally:
            await self._leave(room, name)

    async def _handle_join(self, ws: ServerConnection) -> tuple[str, str]:
        msg = proto.decode(await asyncio.wait_for(ws.recv(), JOIN_TIMEOUT_S))
        if msg["type"] != "join":
            raise proto.ProtocolError("first frame must be 'join'")
        room = proto.validate_name(msg.get("room"), "room")
        name = proto.validate_name(msg.get("name"), "name")

        existing = self.rooms.get(room, {})
        if name in existing:
            raise proto.ProtocolError(f"name '{name}' is already in room '{room}'")
        if len(existing) >= proto.MAX_ROOM_SIZE:
            raise proto.ProtocolError(f"room '{room}' is full")

        peers = list(existing)
        members = self.rooms.setdefault(room, {})
        members[name] = ws
        log.info("%s joined room %s (%d/%d)", name, room, len(members), proto.MAX_ROOM_SIZE)
        await self._send(ws, {"type": "joined", "room": room, "peers": peers})
        await self._broadcast(room, name, {"type": "peer_joined", "name": name})
        if len(members) == proto.MAX_ROOM_SIZE:
            await self.on_room_ready(room)
        return room, name

    # ------------------------------------------------------------------ hooks
    # An honest relay just forwards. server/attacker.py overrides these.
    async def on_room_ready(self, room: str) -> None:
        """Called once both members are in the room."""

    async def on_leave(self, room: str, name: str) -> None:
        """Called when a member leaves, before peers are notified."""

    async def route(self, room: str, sender: str, msg: dict) -> None:
        """Deliver a client frame (already tagged with 'from')."""
        await self._broadcast(room, sender, msg)

    async def _relay_loop(self, ws: ServerConnection, room: str, name: str) -> None:
        async for raw in ws:
            try:
                msg = proto.decode(raw)
                if msg["type"] == "join" or msg["type"] in proto.SERVER_ONLY_TYPES:
                    raise proto.ProtocolError(f"type '{msg['type']}' not allowed here")
            except proto.ProtocolError as exc:
                await self._send(ws, proto.error(str(exc)))
                continue

            msg["from"] = name  # server-asserted sender; clients cannot spoof it
            if self.verbose:
                log.info("relay %s -> room %s: %s", name, room, raw)
            else:
                log.info("relay %s -> room %s: type=%s, %d bytes", name, room, msg["type"], len(raw))
            await self.route(room, name, msg)

    async def _leave(self, room: str, name: str) -> None:
        members = self.rooms.get(room, {})
        members.pop(name, None)
        if not members:
            self.rooms.pop(room, None)
        log.info("%s left room %s", name, room)
        await self.on_leave(room, name)
        await self._broadcast(room, name, {"type": "peer_left", "name": name})

    async def _broadcast(self, room: str, sender: str, msg: dict) -> None:
        for member, ws in list(self.rooms.get(room, {}).items()):
            if member != sender:
                await self._send(ws, msg)

    @staticmethod
    async def _send(ws: ServerConnection, msg: dict) -> None:
        try:
            await ws.send(proto.encode(msg))
        except ConnectionClosed:
            pass


def start(host: str, port: int, verbose: bool = False, relay: Relay | None = None):
    """Return the server context manager (used by `main` and the tests)."""
    relay = relay or Relay(verbose=verbose)
    return serve(relay.handler, host, port, max_size=proto.MAX_FRAME_BYTES)


async def main() -> None:
    parser = argparse.ArgumentParser(description="Secure-chat relay server")
    parser.add_argument("--host", default="127.0.0.1",
                        help="use 0.0.0.0 to accept clients from other machines")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--verbose", action="store_true",
                        help="log full frames (shows exactly what the server can see)")
    parser.add_argument("--attacker", action="store_true",
                        help="DEMO ONLY: act as a man-in-the-middle (Mallory) that swaps "
                             "keys and replays the real users' signatures")
    parser.add_argument("--attacker-key", action="store_true",
                        help="with --attacker: Mallory signs with her OWN identity key instead")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(message)s",
                        datefmt="%H:%M:%S")
    logging.getLogger("websockets").setLevel(logging.WARNING)

    relay = None
    if args.attacker or args.attacker_key:
        from server.attacker import MitmRelay
        relay = MitmRelay(verbose=args.verbose, own_identity=args.attacker_key)
        log.warning("!!! ATTACKER MODE: this relay is a man-in-the-middle (%s) !!!",
                    "own identity key" if args.attacker_key else "replaying real signatures")
    async with start(args.host, args.port, args.verbose, relay):
        log.info("listening on ws://%s:%d", args.host, args.port)
        await asyncio.Future()  # run forever


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
