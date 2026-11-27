"""Handshake + messaging state machine, independent of networking and UI.

The CLI (and later the Tkinter GUI) feed every frame from the server into
`Session.handle()` and get back frames to send plus events to display.

Authenticated handshake (Phase 4):

    Alice                                                      Bob
      |  -- hello{eph_A, id_A} ------------------------------>  |
      |  <------------------------------ hello{eph_B, id_B} --  |
      both: X25519(own eph, peer eph) -> HKDF -> session keys + transcript hash
      |  -- auth{Sign_idA(alice, bob, id_A, transcript)} ---->  |
      |  <---- auth{Sign_idB(bob, alice, id_B, transcript)} --  |
      both: verify signature, check id against trust store (TOFU)
      |  -- msg{h: {dh, pn, n}, ct} -------------------------->  |
      messages: Double Ratchet (client/ratchet.py), a new key per message

A man-in-the-middle who swaps the ephemeral keys makes the two transcripts
differ, so the real signatures no longer verify, and it cannot forge new
ones without the identity private keys.

`Session(name)` with no identity runs the old Phase 3 handshake (hello only,
no auth). That "insecure mode" exists so the Phase 5 attack demo can show the
difference.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field

from client.crypto_core import (
    CryptoError,
    EphemeralKeyPair,
    SessionKeys,
    derive_session_keys,
)
from client.ratchet import DoubleRatchet, Header
from client.identity import (
    IDENTITY_KEY_LEN,
    Identity,
    TrustStore,
    auth_payload,
    identity_fingerprint,
    verify_signature,
)

HANDSHAKE_VERSION = 3  # v3: messages use the Double Ratchet
CIPHER_SUITE = "X25519 + Double Ratchet (AES-256-GCM)"


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: object) -> bytes:
    if not isinstance(text, str):
        raise CryptoError("expected base64 string")
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise CryptoError("invalid base64") from None


@dataclass
class Event:
    # peer_joined | peer_left | info | trust | secure | message | warning | error
    kind: str
    text: str
    sender: str | None = None


@dataclass
class Result:
    out: list[dict] = field(default_factory=list)
    events: list[Event] = field(default_factory=list)


class NotReady(Exception):
    """Raised when trying to send before the secure session exists."""


class Session:
    def __init__(
        self,
        name: str,
        identity: Identity | None = None,
        trust: TrustStore | None = None,
    ) -> None:
        self.name = name
        self.identity = identity
        self.trust = trust if trust is not None else TrustStore()
        self.peer: str | None = None
        self.peer_identity: bytes | None = None
        self._keypair: EphemeralKeyPair | None = None
        self._pending: DoubleRatchet | None = None   # keys derived, peer not yet verified
        self._channel: DoubleRatchet | None = None   # verified and usable

    # ------------------------------------------------------------------ state
    @property
    def authenticated(self) -> bool:
        """True if this session requires signed handshakes."""
        return self.identity is not None

    @property
    def established(self) -> bool:
        return self._channel is not None

    @property
    def keys(self) -> SessionKeys | None:
        return self._channel.keys if self._channel else None

    @property
    def my_public(self) -> bytes | None:
        return self._keypair.public_bytes if self._keypair else None

    @property
    def counters(self) -> tuple[int, int] | None:
        """(messages sent, messages received) in the current session."""
        c = self._channel
        return (c.sent, c.received) if c else None

    @property
    def ratchet(self) -> DoubleRatchet | None:
        """The live Double Ratchet (read-only use: display and tests)."""
        return self._channel

    @property
    def peer_fingerprint(self) -> str | None:
        return identity_fingerprint(self.peer_identity) if self.peer_identity else None

    def _reset(self) -> None:
        # Dropping the references discards the session keys (forward secrecy).
        self.peer = self.peer_identity = None
        self._keypair = self._pending = self._channel = None

    def _begin(self, peer: str) -> dict:
        self._reset()
        self.peer = peer
        self._keypair = EphemeralKeyPair()
        hello = {"type": "hello", "v": HANDSHAKE_VERSION, "pub": b64e(self._keypair.public_bytes)}
        if self.identity:
            hello["id"] = b64e(self.identity.public_bytes)
        return hello

    # ------------------------------------------------------------------ input
    def on_joined(self, peers: list[str]) -> Result:
        """Call with the server's 'joined' reply."""
        res = Result()
        if peers:
            res.out.append(self._begin(peers[0]))
            res.events.append(Event("peer_joined", f"{peers[0]} is online, starting key exchange"))
        return res

    def handle(self, msg: dict) -> Result:
        """Process one frame from the server."""
        res = Result()
        t = msg.get("type")
        try:
            if t == "peer_joined":
                res.out.append(self._begin(msg["name"]))
                res.events.append(Event("peer_joined", f"{msg['name']} joined, starting key exchange"))
            elif t == "peer_left":
                self._reset()
                res.events.append(Event("peer_left", f"{msg['name']} left, session keys discarded"))
            elif t == "hello":
                self._on_hello(msg, res)
            elif t == "auth":
                self._on_auth(msg, res)
            elif t == "msg":
                self._on_msg(msg, res)
            elif t == "chat":
                res.events.append(Event("warning", "rejected an UNENCRYPTED message", msg.get("from")))
            elif t == "error":
                res.events.append(Event("error", f"server: {msg.get('reason')}"))
            else:
                res.events.append(Event("warning", f"ignored unknown frame type '{t}'"))
        except CryptoError as exc:
            res.events.append(Event("error", str(exc), msg.get("from")))
        return res

    def _on_hello(self, msg: dict, res: Result) -> None:
        sender = msg.get("from")
        if msg.get("v") != HANDSHAKE_VERSION:
            raise CryptoError(f"unsupported handshake version {msg.get('v')!r}")
        if self._channel is not None or self._pending is not None:
            raise CryptoError("unexpected second hello in this session")
        if self._keypair is None or self.peer != sender:
            # Hello arrived before we saw the peer: answer with our own hello.
            res.out.append(self._begin(sender))

        peer_public = b64d(msg.get("pub"))
        if self.authenticated:
            if "id" not in msg:
                self._reset()
                raise CryptoError(f"{sender} did not send an identity key; refusing unauthenticated session")
            peer_identity = b64d(msg["id"])
            if len(peer_identity) != IDENTITY_KEY_LEN:
                self._reset()
                raise CryptoError("malformed identity key")
            self.peer_identity = peer_identity

        shared = self._keypair.exchange(peer_public)
        keys = derive_session_keys(shared, self._keypair.public_bytes, peer_public)
        ratchet = DoubleRatchet(keys, self._keypair, peer_public)

        if not self.authenticated:
            self._channel = ratchet
            res.events.append(Event(
                "warning",
                "INSECURE MODE: handshake is not signed, a man-in-the-middle could read everything",
            ))
            res.events.append(Event(
                "secure",
                f"encrypted session with {sender} ({CIPHER_SUITE}, UNAUTHENTICATED). "
                f"Safety code: {keys.safety_code}",
            ))
            return

        self._pending = ratchet
        payload = auth_payload(self.name, sender, self.identity.public_bytes, keys.transcript_hash)
        res.out.append({"type": "auth", "sig": b64e(self.identity.sign(payload))})
        res.events.append(Event("info", f"key exchange done, verifying {sender}'s signature..."))

    def _on_auth(self, msg: dict, res: Result) -> None:
        sender = msg.get("from")
        if not self.authenticated:
            res.events.append(Event("warning", "ignored auth frame (insecure mode)", sender))
            return
        if self._pending is None or self.peer_identity is None or sender != self.peer:
            raise CryptoError("unexpected auth frame")
        try:
            payload = auth_payload(sender, self.name, self.peer_identity, self._pending.keys.transcript_hash)
            verify_signature(self.peer_identity, b64d(msg.get("sig")), payload)
            known = self.trust.check(sender, self.peer_identity)
        except CryptoError:
            self._reset()  # never fall back to an unverified session
            raise

        fp = identity_fingerprint(self.peer_identity)
        if not known:
            self.trust.pin(sender, self.peer_identity)
            res.events.append(Event(
                "trust",
                f"first contact with {sender}. Their identity fingerprint is {fp}. "
                f"It is now pinned; compare it with {sender} in person to be sure.",
            ))
        self._channel, self._pending = self._pending, None
        res.events.append(Event(
            "secure",
            f"secure session with {sender} established and VERIFIED "
            f"({CIPHER_SUITE} + Ed25519). Safety code: {self._channel.keys.safety_code}",
        ))

    def _on_msg(self, msg: dict, res: Result) -> None:
        if self._channel is None:
            raise CryptoError("encrypted message received before a verified session")
        h = msg.get("h")
        if not isinstance(h, dict):
            raise CryptoError("message has no ratchet header")
        header = Header(dh=b64d(h.get("dh")), pn=h.get("pn"), n=h.get("n"))
        text = self._channel.decrypt(header, b64d(msg.get("ct")))
        res.events.append(Event("message", text, msg.get("from")))

    # ----------------------------------------------------------------- output
    def encrypt(self, text: str) -> dict:
        if self._channel is None:
            raise NotReady("no secure session yet - waiting for a peer / key exchange")
        header, ct = self._channel.encrypt(text)
        return {"type": "msg", "h": {"dh": b64e(header.dh), "pn": header.pn, "n": header.n},
                "ct": b64e(ct)}
