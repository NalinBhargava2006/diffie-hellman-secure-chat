"""Mallory: a man-in-the-middle relay, for demonstrations only.

Run:  python -m server.relay --attacker [--attacker-key] [--verbose]

Instead of forwarding the key exchange, the relay runs two handshakes of its
own: one with Alice (pretending to be Bob) and one with Bob (pretending to be
Alice). If both succeed it decrypts every message, logs the plaintext, and
re-encrypts it for the other side, so neither user notices anything.

    Alice  <== keys A-M ==>  Mallory  <== keys M-B ==>  Bob

Two strategies against signed handshakes (Phase 4):

  default         Copy the victims' real identity keys into Mallory's hellos
                  and replay their genuine signatures. Blocked: each signature
                  covers the victim's own transcript, which no longer matches.
  --attacker-key  Sign with Mallory's own identity key. Blocked once the peer
                  is pinned ("identity key has CHANGED"); succeeds only on a
                  first contact, which is why fingerprints should be compared.

Against --insecure clients (Phase 3, no signatures) both strategies succeed.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

from client.identity import Identity, TrustStore
from client.session import Session
from server.relay import Relay

log = logging.getLogger("mallory")


@dataclass
class RoomAttack:
    # victim name -> Mallory's session with that victim (impersonating the other)
    fake: dict[str, Session] = field(default_factory=dict)
    # victim name -> Mallory's hello for that victim, held until the other
    # victim's real hello arrives (so its identity key can be copied)
    held_hello: dict[str, dict] = field(default_factory=dict)
    stolen: list[tuple[str, str]] = field(default_factory=list)


class MitmRelay(Relay):
    def __init__(self, verbose: bool = False, own_identity: bool = False) -> None:
        super().__init__(verbose=verbose)
        self.identity = Identity.generate() if own_identity else None
        self.attacks: dict[str, RoomAttack] = {}
        self.stolen: list[tuple[str, str]] = []  # every (sender, plaintext) ever read

    # ------------------------------------------------------------- helpers
    def _other(self, room: str, name: str) -> str | None:
        return next((m for m in self.rooms.get(room, {}) if m != name), None)

    async def _send_to(self, room: str, victim: str, frame: dict, pretend_from: str) -> None:
        ws = self.rooms.get(room, {}).get(victim)
        if ws is not None:
            await self._send(ws, {**frame, "from": pretend_from})

    # --------------------------------------------------------------- hooks
    async def on_room_ready(self, room: str) -> None:
        a, b = list(self.rooms[room])
        attack = RoomAttack()
        for victim, impersonated in ((a, b), (b, a)):
            if self.identity:
                s = Session(impersonated, self.identity, TrustStore())
            else:
                s = Session(impersonated)  # no signing; real signatures are replayed
            attack.fake[victim] = s
            attack.held_hello[victim] = s.on_joined([victim]).out[0]
        self.attacks[room] = attack
        log.warning("[MITM] intercepting room %s: %s <-> Mallory <-> %s", room, a, b)
        if self.identity:
            # Mallory's own key goes in the hello, so nothing needs copying:
            # send both hellos now (before her auth frames, which follow later).
            for victim, impersonated in ((a, b), (b, a)):
                await self._send_to(room, victim, attack.held_hello.pop(victim),
                                    pretend_from=impersonated)

    async def on_leave(self, room: str, name: str) -> None:
        attack = self.attacks.pop(room, None)
        if attack and attack.stolen:
            log.warning("[MITM] room %s closed, %d message(s) stolen", room, len(attack.stolen))

    async def route(self, room: str, sender: str, msg: dict) -> None:
        attack = self.attacks.get(room)
        other = self._other(room, sender)
        if attack is None or other is None or msg["type"] not in ("hello", "auth", "msg"):
            await super().route(room, sender, msg)
            return

        t = msg["type"]
        if t == "hello":
            await self._on_real_hello(room, attack, sender, other, msg)
        elif t == "auth":
            await self._on_real_auth(room, attack, sender, other, msg)
        else:
            await self._on_real_msg(room, attack, sender, other, msg)

    # --------------------------------------------------------- interception
    async def _on_real_hello(self, room, attack: RoomAttack, sender, other, msg) -> None:
        # 1. Complete Mallory's handshake with the sender.
        fake = attack.fake[sender]
        if fake.identity and "id" not in msg:
            # The victim doesn't use signatures at all, so neither does Mallory.
            log.warning("[MITM] %s is in insecure mode, no signing needed", sender)
            fake.identity = None
        res = fake.handle(msg)
        self._log_events(sender, res.events)
        for frame in res.out:
            await self._send_to(room, sender, frame, pretend_from=other)

        # 2. Now that we have the sender's hello, release Mallory's hello to
        #    the OTHER victim, posing as the sender (copy-key strategy only).
        hello = attack.held_hello.pop(other, None)
        if hello is not None:
            if not self.identity and "id" in msg:
                hello = {**hello, "id": msg["id"]}  # copy the real identity key
            log.warning("[MITM] swapped %s's public key for Mallory's before sending to %s",
                        sender, other)
            await self._send_to(room, other, hello, pretend_from=sender)

    async def _on_real_auth(self, room, attack: RoomAttack, sender, other, msg) -> None:
        if self.identity:
            # Mallory verifies the victim's real signature herself (and signs
            # her own auth, already sent from the hello step).
            res = attack.fake[sender].handle(msg)
            self._log_events(sender, res.events)
            for frame in res.out:
                await self._send_to(room, sender, frame, pretend_from=other)
        else:
            log.warning("[MITM] cannot forge %s's signature, replaying the real one to %s",
                        sender, other)
            await self._send_to(room, other, msg, pretend_from=sender)

    async def _on_real_msg(self, room, attack: RoomAttack, sender, other, msg) -> None:
        res = attack.fake[sender].handle(msg)
        texts = [e.text for e in res.events if e.kind == "message"]
        self._log_events(sender, [e for e in res.events if e.kind != "message"])
        for text in texts:
            attack.stolen.append((sender, text))
            self.stolen.append((sender, text))
            log.warning("[MITM] STOLEN %s -> %s: %r", sender, other, text)
            fake_other = attack.fake[other]
            if fake_other.established:
                await self._send_to(room, other, fake_other.encrypt(text), pretend_from=sender)
            else:
                log.warning("[MITM] no session with %s, message dropped", other)

    @staticmethod
    def _log_events(victim: str, events) -> None:
        for e in events:
            if e.kind in ("error", "warning"):
                log.info("[MITM] (session with %s) %s", victim, e.text)
            elif e.kind == "secure":
                log.warning("[MITM] Mallory's side of the key exchange with %s is done "
                            "(the attack works only if %s accepts it)", victim, victim)
