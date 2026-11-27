"""Wire format shared by the relay server and the clients.

Every frame is one JSON object with a "type" field.

Client -> server
    {"type": "join", "room": str, "name": str}     first frame, exactly once
    {"type": "chat", "body": str}                  Phase 2: plaintext body
    any other type                                 forwarded as-is (later phases
                                                   add handshake / ciphertext)

Server -> client
    {"type": "joined", "room": str, "peers": [str]}
    {"type": "peer_joined", "name": str}
    {"type": "peer_left", "name": str}
    {"type": "error", "reason": str}
    forwarded frames, with "from": <sender name> added by the server

The server never needs to understand forwarded frames. That is the point:
once encryption is added in Phase 3, it only ever relays ciphertext.
"""

from __future__ import annotations

import json
import re
from typing import Any

MAX_FRAME_BYTES = 64 * 1024
MAX_ROOM_SIZE = 2  # 1:1 chat - Diffie-Hellman is between exactly two parties

NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")

# Types the server generates itself; clients may not send these.
SERVER_ONLY_TYPES = {"joined", "peer_joined", "peer_left", "error"}


class ProtocolError(ValueError):
    pass


def encode(msg: dict[str, Any]) -> str:
    return json.dumps(msg, separators=(",", ":"))


def decode(raw: str | bytes) -> dict[str, Any]:
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="strict")
    try:
        msg = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ProtocolError(f"invalid JSON: {exc.msg}") from None
    if not isinstance(msg, dict) or not isinstance(msg.get("type"), str):
        raise ProtocolError("frame must be an object with a string 'type'")
    return msg


def validate_name(value: Any, field: str) -> str:
    if not isinstance(value, str) or not NAME_RE.match(value):
        raise ProtocolError(f"{field} must be 1-32 chars of letters, digits, _ or -")
    return value


# Convenience constructors
def join(room: str, name: str) -> dict[str, Any]:
    return {"type": "join", "room": room, "name": name}


def chat(body: str) -> dict[str, Any]:
    return {"type": "chat", "body": body}


def error(reason: str) -> dict[str, Any]:
    return {"type": "error", "reason": reason}
