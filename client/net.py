"""Background network client for the GUI.

Tkinter and asyncio each want to own the main loop, so the network side runs
asyncio in a daemon thread. The two sides only talk through queues:

    GUI thread  --send(text) / close()-->  NetClient (asyncio thread)
    GUI thread  <--ui_queue: Update ------  NetClient

All Session access happens on the network thread; the GUI only ever sees
immutable snapshots, so there is no shared mutable state between threads.
"""

from __future__ import annotations

import asyncio
import queue
import threading
from dataclasses import dataclass
from pathlib import Path

from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed

from client.cli import DEFAULT_KEYDIR, JoinRejected, join_room, make_session
from client.session import Event, NotReady, Result, Session
from common import protocol as proto


@dataclass(frozen=True)
class Snapshot:
    """Read-only view of the session state for display."""

    name: str
    connected: bool
    authenticated: bool
    peer: str | None
    established: bool
    safety_code: str | None
    my_fingerprint: str | None
    peer_fingerprint: str | None
    my_ephemeral: str | None
    sent: int
    received: int
    ratchet_steps: int = 0
    ratchet_public: str | None = None
    next_message_index: int = 0

    @classmethod
    def of(cls, s: Session, connected: bool) -> "Snapshot":
        sent, received = s.counters or (0, 0)
        return cls(
            name=s.name,
            connected=connected,
            authenticated=s.authenticated,
            peer=s.peer,
            established=s.established,
            safety_code=s.keys.safety_code if s.keys else None,
            my_fingerprint=s.identity.fingerprint if s.identity else None,
            peer_fingerprint=s.peer_fingerprint,
            my_ephemeral=s.my_public.hex() if s.my_public else None,
            sent=sent,
            received=received,
            ratchet_steps=s.ratchet.dh_steps if s.ratchet else 0,
            ratchet_public=s.ratchet.ratchet_public.hex() if s.ratchet else None,
            next_message_index=s.ratchet.send_index if s.ratchet else 0,
        )


@dataclass(frozen=True)
class Update:
    """One item for the GUI. kind: event | wire | state | closed"""

    kind: str
    event: Event | None = None
    direction: str | None = None      # "out" / "in" for wire updates
    frame: dict | None = None
    state: Snapshot | None = None
    reason: str | None = None


class NetClient:
    def __init__(self, url: str, room: str, name: str,
                 keydir: Path = DEFAULT_KEYDIR, insecure: bool = False,
                 session: Session | None = None) -> None:
        self.url, self.room, self.name = url, room, name
        self.keydir, self.insecure = keydir, insecure
        self._session = session  # tests can inject one
        self.ui_queue: "queue.Queue[Update]" = queue.Queue()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._outbox: asyncio.Queue | None = None
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True, name=f"net-{name}")

    # -------------------------------------------------------- GUI-side API
    def start(self) -> None:
        self._thread.start()

    def send(self, text: str) -> None:
        self._post_to_loop(text)

    def close(self) -> None:
        self._post_to_loop(None)

    def _post_to_loop(self, item) -> None:
        self._ready.wait(timeout=5)
        if self._loop and not self._loop.is_closed():
            try:
                self._loop.call_soon_threadsafe(self._outbox.put_nowait, item)
            except RuntimeError:
                pass  # loop already shut down

    # ---------------------------------------------------- network thread
    def _run(self) -> None:
        try:
            asyncio.run(self._main())
        except Exception as exc:  # never die silently
            self._ui(Update("closed", reason=f"internal error: {exc}"))

    def _ui(self, update: Update) -> None:
        self.ui_queue.put(update)

    def _state(self, s: Session, connected: bool = True) -> None:
        self._ui(Update("state", state=Snapshot.of(s, connected)))

    async def _main(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._outbox = asyncio.Queue()
        self._ready.set()
        try:
            session = self._session or make_session(self.name, self.keydir, self.insecure)
        except Exception as exc:
            self._ui(Update("closed", reason=f"could not load identity key: {exc}"))
            return
        self._state(session, connected=False)

        try:
            async with connect(self.url, max_size=proto.MAX_FRAME_BYTES, open_timeout=5) as ws:
                try:
                    peers = await join_room(ws, self.room, self.name)
                except JoinRejected as exc:
                    self._ui(Update("closed", reason=f"could not join: {exc}"))
                    return
                self._ui(Update("event", event=Event(
                    "info", f"joined room '{self.room}' as {self.name}"
                    + ("" if peers else ", waiting for a peer..."))))
                await self._apply(ws, session, session.on_joined(peers))

                recv = asyncio.create_task(self._receive(ws, session))
                send = asyncio.create_task(self._send(ws, session))
                done, pending = await asyncio.wait({recv, send}, return_when=asyncio.FIRST_COMPLETED)
                for t in pending:
                    t.cancel()
                reason = "disconnected from server" if recv in done else "you left the chat"
        except (OSError, asyncio.TimeoutError) as exc:
            reason = f"cannot reach server at {self.url}: {exc}"
        except ConnectionClosed:
            reason = "disconnected from server"
        self._state(session, connected=False)
        self._ui(Update("closed", reason=reason))

    async def _apply(self, ws, session: Session, res: Result) -> None:
        for frame in res.out:
            await ws.send(proto.encode(frame))
            self._ui(Update("wire", direction="out", frame=frame))
        for ev in res.events:
            self._ui(Update("event", event=ev))
        self._state(session)

    async def _receive(self, ws, session: Session) -> None:
        async for raw in ws:
            try:
                msg = proto.decode(raw)
            except proto.ProtocolError as exc:
                self._ui(Update("event", event=Event("error", f"bad frame from server: {exc}")))
                continue
            self._ui(Update("wire", direction="in", frame=msg))
            await self._apply(ws, session, session.handle(msg))

    async def _send(self, ws, session: Session) -> None:
        while (text := await self._outbox.get()) is not None:
            try:
                frame = session.encrypt(text)
            except NotReady as exc:
                self._ui(Update("event", event=Event("warning", f"not sent: {exc}")))
                continue
            await ws.send(proto.encode(frame))
            self._ui(Update("wire", direction="out", frame=frame))
            self._ui(Update("event", event=Event("message", text, sender=session.name)))
            self._state(session)
