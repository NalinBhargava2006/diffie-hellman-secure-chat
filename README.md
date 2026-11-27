# Diffie-Hellman Secure Chat

[![tests](https://github.com/NalinBhargava2006/diffie-hellman-secure-chat/actions/workflows/tests.yml/badge.svg)](https://github.com/NalinBhargava2006/diffie-hellman-secure-chat/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.13-blue)

An end-to-end encrypted chat application built around the Diffie-Hellman key exchange, with a live man-in-the-middle attack and the defence that stops it.

- **Elliptic-curve Diffie-Hellman (X25519)** with fresh keys every session (forward secrecy)
- **HKDF-SHA256** to derive one **AES-256-GCM** key per direction
- **Ed25519-signed handshake** and **trust-on-first-use** identity pinning, which block man-in-the-middle attacks
- **Passphrase-protected identity keys** (scrypt + AES-256-GCM)
- **Untrusted relay server:** it only ever sees public keys, signatures and ciphertext
- **Attacker mode:** the relay can become "Mallory" to demonstrate the attack live
- **Learn mode:** classic `g^a mod p` Diffie-Hellman implemented from scratch and visualised step by step
- **Tkinter GUI**, command-line client, and **115 automated tests** run by CI on Windows and Linux

![Demo: verified chat, Mallory blocked, then succeeding against insecure mode](docs/demo.gif)

---

## Quick start

Requires Python 3.11+.

**One click (Windows):** double-click **`start.bat`**. On the first run it creates `.venv` and installs the dependencies. Every run opens the relay server window plus Alice's and Bob's chat windows, already connected.

```powershell
.\start.bat              # normal: relay + Alice + Bob
.\start.bat attack       # Mallory relay (replays the real signatures)
.\start.bat attack-key   # Mallory relay (signs with her own key)
```

**Manual setup (any OS):**

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Then open three terminals in the project folder:

```powershell
# 1. relay server
.\.venv\Scripts\python.exe -m server.relay --verbose

# 2. Alice
.\.venv\Scripts\python.exe -m client.gui --name alice --connect

# 3. Bob
.\.venv\Scripts\python.exe -m client.gui --name bob --connect
```

Both windows turn green: **🔒 Verified end-to-end encryption**. Prefer a terminal? Use `python -m client.cli --name alice` instead (commands: `/code`, `/id`, `/forget NAME`, `/quit`).

To chat between two computers, start the server with `--host 0.0.0.0` and give the clients `--server ws://<server-ip>:8765`.

### Identity keys and passphrases

The first time a name connects, the app creates its long-term identity key in `~/.dhchat/<name>/` and asks for a passphrase to encrypt it. Leave the passphrase empty to skip protection. From then on, a protected key asks for its passphrase on every start.

```powershell
.\.venv\Scripts\python.exe -m client.keytool info    --name alice   # fingerprint + protection status
.\.venv\Scripts\python.exe -m client.keytool protect --name alice   # add or change a passphrase
```

`protect` keeps the same key, so peers who pinned you are unaffected. It deletes the old unprotected file only after the encrypted copy has been written and read back successfully.

---

## Live demo: the man-in-the-middle attack

The core of the project: the **same attack** succeeds against unauthenticated Diffie-Hellman and fails against the signed handshake.

| # | Server | Clients | What happens |
|---|---|---|---|
| 1 | `--attacker` | tick **Insecure mode** | ❌ Attack **succeeds**. Messages arrive normally, but Mallory's log prints every one. The only clue: the two safety codes differ. |
| 2 | *(normal)* | normal | First contact: Alice and Bob pin each other's identity keys. |
| 3 | `--attacker` | normal | ✅ **Blocked:** *"handshake signature is INVALID"*. Mallory replayed the real signatures, but they cover a different transcript. |
| 4 | `--attacker-key` | normal | ✅ **Blocked:** *"bob's identity key has CHANGED!"*. Mallory signed with her own key. |

Start the attacker with `.\start.bat attack` (or `python -m server.relay --attacker`; use `attack-key` / `--attacker-key` for scenario 4). Mallory's log during scenario 1:

```
[mallory] [MITM] swapped bob's public key for Mallory's before sending to alice
[mallory] [MITM] swapped alice's public key for Mallory's before sending to bob
[mallory] [MITM] STOLEN alice -> bob: 'my bank PIN is 7391'
```

| Insecure mode: attack succeeds | Signed handshake: attack blocked |
|---|---|
| ![Insecure](docs/screenshots/06_mitm_insecure_stolen.png) | ![Blocked](docs/screenshots/05_mitm_blocked.png) |

---

## Architecture

![Architecture](docs/architecture.svg)

The relay is deliberately "dumb" and treated as **untrusted**: it groups clients into rooms of two and forwards frames it does not understand. All cryptography happens in the clients.

### Handshake

```mermaid
sequenceDiagram
    participant A as Alice
    participant R as Relay (untrusted)
    participant B as Bob
    A->>R: join(room, "alice")
    B->>R: join(room, "bob")
    R-->>A: peer_joined(bob)
    R-->>B: joined(peers=[alice])
    A->>B: hello { X25519 eph_A, Ed25519 id_A }
    B->>A: hello { X25519 eph_B, Ed25519 id_B }
    Note over A,B: shared = X25519(eph, peer_eph)<br/>transcript = SHA-256(sorted(eph_A, eph_B))<br/>keys = HKDF-SHA256(shared, salt = transcript)
    A->>B: auth { Sign_idA("alice"|"bob"|id_A|transcript) }
    B->>A: auth { Sign_idB("bob"|"alice"|id_B|transcript) }
    Note over A,B: verify signature, check id against trust store (TOFU)
    A->>B: msg { n, AES-256-GCM(k_A→B, nonce = n, aad = transcript|n) }
```

### Cryptographic design

| Step | Purpose | Algorithm | Where |
|---|---|---|---|
| Key exchange | Agree on a shared secret over an open channel | X25519 (ECDH, RFC 7748), new keys per session | `client/crypto_core.py` |
| Key derivation | Turn the raw secret into independent keys | HKDF-SHA256 (RFC 5869), salted with the transcript hash | `client/crypto_core.py` |
| Encryption | Confidentiality **and** integrity | AES-256-GCM (NIST SP 800-38D), one key per direction | `client/crypto_core.py` |
| Nonces / replay | Never reuse a nonce, reject replays | 64-bit message counter as nonce; receiver requires it to increase | `SecureChannel` |
| Authentication | Stop man-in-the-middle | Ed25519 (RFC 8032) signature over names + identity key + transcript | `client/identity.py` |
| Trust | Know which key belongs to "bob" | Trust on first use (like SSH) + fingerprints for out-of-band checks | `TrustStore` |
| Key storage | Protect the identity key on disk | scrypt (N=2^15, r=8, p=1) → AES-256-GCM; KDF parameters authenticated as AAD | `client/keystore.py` |
| Learn mode | Show the math | Finite-field DH, RFC 3526 2048-bit MODP group, from scratch | `client/dh_classic.py` |

**Input validation.** The code rejects low-order X25519 points and all-zero shared secrets, finite-field public keys outside `[2, p-2]` or outside the prime-order subgroup, a peer reflecting your own key back, tampered ciphertext, replayed or reordered counters, unsigned peers in authenticated mode, and messages that arrive before verification.

---

## Learn mode: Diffie-Hellman visualizer

The **DH visualizer** tab runs textbook Diffie-Hellman (`A = g^a mod p`) and lays out what Alice knows, what travels in public (what Eve sees), and what Bob knows. **"Eve: brute-force"** tries to recover Alice's secret from the public values:

| Toy group (p = 23): broken in microseconds | 2048-bit group: hopeless |
|---|---|
| ![Toy](docs/screenshots/03_dh_visualizer_toy.png) | ![2048](docs/screenshots/04_dh_visualizer_2048.png) |

The **Wire view** tab shows every frame exactly as the server sees it, so you can confirm that only ciphertext crosses the network:

![Wire view](docs/screenshots/02_wire_view.png)

To capture real packets in Wireshark: install it with Npcap (with loopback support), capture on the *Adapter for loopback traffic*, filter `tcp.port == 8765`, and send a message. The payloads are the same JSON frames shown in the Wire view.

---

## Security analysis

**Threat model.** The network and the relay server are fully controlled by the attacker. They can read, drop, reorder, replay and modify every frame.

**What is protected**

- **Confidentiality.** Messages are readable only by the two endpoints (AES-256-GCM).
- **Integrity.** Any modified frame fails the GCM tag and is rejected.
- **Authentication.** The signed handshake binds each session to both identity keys and both ephemeral keys.
- **Forward secrecy.** Ephemeral X25519 keys are discarded after each session, so a stolen identity key cannot decrypt past chats.
- **Replay protection.** Counters must strictly increase, and the transcript in the AAD ties each message to its session.

**Known limitations** (by design, or out of scope)

- **TOFU first contact.** If Mallory is present on the *very first* chat between two users, her key gets pinned. Comparing identity fingerprints in person closes this gap; [tests/test_identity.py](tests/test_identity.py) demonstrates it.
- **Metadata is visible.** The server sees names, room names, timing and message sizes.
- **Passphrase protection is optional.** Users who skip it get an unencrypted key file, which is owner-only (mode 0600) on Linux/macOS; on Windows it relies on your user profile's folder permissions. A weak passphrase can still be guessed offline, although scrypt makes every guess expensive.
- **No ratcheting.** Keys change per session, not per message (unlike the Signal protocol's Double Ratchet).
- **1:1 only and online only.** There are no group chats and no offline message delivery.

---

## Project structure

```
client/
  dh_classic.py      from-scratch finite-field DH (learn mode)
  crypto_core.py     X25519, HKDF, AES-GCM, SecureChannel
  identity.py        Ed25519 identity keys, TOFU trust store
  keystore.py        passphrase-protected key files (scrypt + AES-GCM)
  keytool.py         CLI: show key info, add/change passphrase
  session.py         handshake + messaging state machine (no I/O)
  net.py             asyncio network thread for the GUI
  gui.py             Tkinter window
  dh_visualizer.py   learn-mode panel
  cli.py             terminal client
server/
  relay.py           untrusted WebSocket relay
  attacker.py        Mallory: man-in-the-middle relay (demo only)
common/protocol.py   JSON wire format shared by server and clients
tests/               115 tests: unit, protocol, real network, real GUI
tools/capture_screenshots.py   regenerates docs/screenshots/
tools/record_demo_gif.py       regenerates docs/demo.gif (needs requirements-dev.txt)
.github/workflows/tests.yml    CI: Windows + Linux, Python 3.11 and 3.13
start.bat            one-click launcher (Windows)
docs/                architecture diagram, screenshots
```

## Tests

```powershell
.\.venv\Scripts\python.exe -m unittest -v
```

| File | Covers |
|---|---|
| `test_dh_classic.py` | Safe-prime check of the RFC 3526 group, textbook example, key validation |
| `test_crypto_core.py` | X25519, HKDF, AES-GCM, tampering, replay, low-order points |
| `test_relay.py` | Rooms, routing, sender spoofing, malformed frames (real server) |
| `test_session.py` | Handshake state machine; proves the server sees only ciphertext |
| `test_identity.py` | Signatures, trust store, simulated MITM attacks |
| `test_keystore.py` | Encrypted key files, wrong passphrase, tampered KDF parameters, migration |
| `test_attacker.py` | Mallory relay vs. real clients over WebSockets |
| `test_gui.py` | Real Tk windows: verified chat, attack banner, visualizer |

## References

- RFC 7748: Elliptic Curves for Security (X25519)
- RFC 8032: Edwards-Curve Digital Signature Algorithm (Ed25519)
- RFC 5869: HMAC-based Key Derivation Function (HKDF)
- RFC 3526: More MODP Diffie-Hellman groups for IKE
- NIST SP 800-38D: Galois/Counter Mode (GCM)
- W. Diffie and M. Hellman, "New Directions in Cryptography", IEEE Trans. Inf. Theory, 1976
