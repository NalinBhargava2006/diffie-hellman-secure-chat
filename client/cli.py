"""Command-line chat client with authenticated end-to-end encryption.

Run (one terminal per user):
    python -m client.cli --name alice --room demo
    python -m client.cli --name bob   --room demo

Type a message and press Enter to send. Commands:
    /code          show the session safety code
    /id            show your and your peer's identity fingerprints
    /forget NAME   un-pin NAME's identity key (only after verifying a real key change)
    /quit          leave

--insecure turns off signed handshakes (Phase 3 behaviour), for the MITM demo.
"""

from __future__ import annotations

import argparse
import asyncio
import getpass
import sys
import threading
from pathlib import Path

from websockets.asyncio.client import ClientConnection, connect
from websockets.exceptions import ConnectionClosed

from client.crypto_core import CryptoError
from client.identity import TrustStore
from client.keystore import KEY_FILE, LEGACY_FILE, AskPassphrase, is_protected, open_identity
from client.session import Event, NotReady, Result, Session
from common import protocol as proto

DEFAULT_KEYDIR = Path.home() / ".dhchat"


class JoinRejected(Exception):
    pass


async def join_room(ws: ClientConnection, room: str, name: str) -> list[str]:
    """Send the join frame and wait for the server's answer. Returns peers."""
    await ws.send(proto.encode(proto.join(room, name)))
    reply = proto.decode(await ws.recv())
    if reply["type"] == "error":
        raise JoinRejected(reply.get("reason", "unknown error"))
    if reply["type"] != "joined":
        raise JoinRejected(f"unexpected reply: {reply['type']}")
    return reply.get("peers", [])


def format_event(ev: Event) -> str:
    if ev.kind == "message":
        return f"[{ev.sender}] {ev.text}"
    if ev.kind == "secure":
        return f"🔒 {ev.text}"
    if ev.kind == "trust":
        return f"🔑 {ev.text}"
    if ev.kind in ("warning", "error"):
        who = f" (from {ev.sender})" if ev.sender else ""
        return f"! {ev.text}{who}"
    return f"* {ev.text}"


async def apply(ws: ClientConnection, res: Result) -> None:
    for frame in res.out:
        await ws.send(proto.encode(frame))
    for ev in res.events:
        print(format_event(ev), flush=True)


def _start_stdin_reader(loop: asyncio.AbstractEventLoop, queue: asyncio.Queue) -> None:
    # A daemon thread, so a blocked input() never keeps the program alive.
    def reader() -> None:
        for line in sys.stdin:
            loop.call_soon_threadsafe(queue.put_nowait, line.rstrip("\r\n"))
        loop.call_soon_threadsafe(queue.put_nowait, None)  # EOF

    threading.Thread(target=reader, daemon=True).start()


async def receive_loop(ws: ClientConnection, session: Session) -> None:
    async for raw in ws:
        try:
            msg = proto.decode(raw)
        except proto.ProtocolError as exc:
            print(f"! bad frame from server: {exc}", flush=True)
            continue
        await apply(ws, session.handle(msg))


async def send_loop(ws: ClientConnection, session: Session) -> None:
    queue: asyncio.Queue[str | None] = asyncio.Queue()
    _start_stdin_reader(asyncio.get_running_loop(), queue)
    while (line := await queue.get()) is not None:
        cmd = line.strip()
        if cmd == "/quit":
            break
        if cmd == "/code":
            keys = session.keys
            print(f"Safety code: {keys.safety_code}" if keys else "! no secure session yet", flush=True)
            continue
        if cmd == "/id":
            if not session.identity:
                print("! insecure mode: no identity key", flush=True)
                continue
            print(f"Your identity fingerprint:  {session.identity.fingerprint}")
            if session.peer:
                fp = session.peer_fingerprint or session.trust.fingerprint_of(session.peer)
                print(f"{session.peer}'s fingerprint: {fp or 'unknown'}")
            sys.stdout.flush()
            continue
        if cmd.startswith("/forget "):
            target = cmd.split(maxsplit=1)[1]
            ok = session.trust.forget(target)
            print(f"Forgot {target}'s pinned key." if ok else f"! {target} was not pinned", flush=True)
            continue
        if cmd:
            try:
                await ws.send(proto.encode(session.encrypt(line)))
            except NotReady as exc:
                print(f"! not sent: {exc}", flush=True)


def make_session(name: str, keydir: Path, insecure: bool,
                 ask: AskPassphrase | None = None) -> Session:
    """Build a Session, loading the identity key (prompting via `ask` if given)."""
    if insecure:
        return Session(name)
    home = keydir / name  # separate keys per user name, so one machine can run alice + bob
    identity = open_identity(home, ask)
    return Session(name, identity, TrustStore(home / "known_peers.json"))


def key_status(keydir: Path, name: str) -> str:
    if is_protected(keydir / name):
        return f"{keydir / name / KEY_FILE} (passphrase-protected)"
    return (f"{keydir / name / LEGACY_FILE} (NOT passphrase-protected; "
            f"protect it with: python -m client.keytool protect --name {name})")


def terminal_ask(purpose: str, error: str | None) -> str | None:
    """Passphrase prompt for the terminal (input is not echoed)."""
    if error:
        print(f"! {error}")
    try:
        if purpose == "unlock":
            return getpass.getpass("Passphrase for your identity key: ")
        print("Creating your identity key. Choose a passphrase to protect it")
        print("(leave empty for no passphrase).")
        while True:
            first = getpass.getpass("New passphrase: ")
            if not first or first == getpass.getpass("Repeat passphrase: "):
                return first
            print("! passphrases do not match, try again")
    except (EOFError, KeyboardInterrupt):
        return None


async def run(url: str, room: str, name: str, keydir: Path = DEFAULT_KEYDIR,
              insecure: bool = False) -> int:
    try:
        session = make_session(name, keydir, insecure, ask=terminal_ask)
    except CryptoError as exc:
        print(f"Could not load identity key: {exc}", file=sys.stderr)
        return 1
    if session.identity:
        print(f"Identity key: {key_status(keydir, name)}")
        print(f"Your fingerprint: {session.identity.fingerprint}")
    else:
        print("! INSECURE MODE: handshakes are not signed")
    try:
        async with connect(url, max_size=proto.MAX_FRAME_BYTES) as ws:
            try:
                peers = await join_room(ws, room, name)
            except JoinRejected as exc:
                print(f"Could not join: {exc}", file=sys.stderr)
                return 1

            print(f"Joined room '{room}' as {name}.", "" if peers else "Waiting for a peer...")
            print("Type a message and press Enter. Commands: /code /id /forget NAME /quit\n", flush=True)
            await apply(ws, session.on_joined(peers))

            tasks = [
                asyncio.create_task(receive_loop(ws, session)),
                asyncio.create_task(send_loop(ws, session)),
            ]
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for t in pending:
                t.cancel()
            for t in done:
                if t.exception() and not isinstance(t.exception(), ConnectionClosed):
                    raise t.exception()
            if tasks[0] in done:
                print("Disconnected from server.")
    except OSError as exc:
        print(f"Cannot reach server at {url}: {exc}", file=sys.stderr)
        return 1
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Secure-chat CLI client")
    parser.add_argument("--name", required=True)
    parser.add_argument("--room", default="demo")
    parser.add_argument("--server", default="ws://127.0.0.1:8765")
    parser.add_argument("--keydir", type=Path, default=DEFAULT_KEYDIR,
                        help="where identity keys and pinned peers are stored")
    parser.add_argument("--insecure", action="store_true",
                        help="disable signed handshakes (demo of the MITM weakness)")
    args = parser.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # 🔒 on Windows consoles
    try:
        sys.exit(asyncio.run(run(args.server, args.room, args.name, args.keydir, args.insecure)))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
