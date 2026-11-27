"""Tkinter GUI for the Diffie-Hellman secure chat (Phase 6).

Run:
    python -m client.gui                          # fill in name/room, press Connect
    python -m client.gui --name alice --connect   # connect straight away

Layout
    [ connection bar                                            ]
    [ security banner (grey / amber / blue / green / orange / red) ]
    [ chat transcript          | tabs: Session | Wire view | DH visualizer ]
    [ message entry  [Send]    |                                           ]
"""

from __future__ import annotations

import argparse
import json
import queue
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, simpledialog, ttk
from tkinter.scrolledtext import ScrolledText

from client.cli import DEFAULT_KEYDIR, make_session
from client.crypto_core import CryptoError
from client.keystore import is_protected
from client.dh_visualizer import DHVisualizer
from client.net import NetClient, Snapshot, Update
from client.session import Event

POLL_MS = 50
FONT = ("Segoe UI", 10)
MONO = ("Consolas", 9)

BANNERS = {
    "offline":  ("#e0e0e0", "#333333", "Not connected"),
    "waiting":  ("#fff3c4", "#6b5200", "Connected. Waiting for a peer to join the room..."),
    "handshake": ("#dbe8ff", "#0b3d91", "Key exchange in progress..."),
    "verified": ("#d4f5dd", "#0d5c27", "🔒 Verified end-to-end encryption with {peer}"),
    "insecure": ("#ffe0b2", "#8a4b00", "⚠ Encrypted with {peer} but NOT authenticated: "
                                       "a man-in-the-middle could read everything"),
    "attack":   ("#ffd6d6", "#9b0000", "⛔ Possible man-in-the-middle attack detected. "
                                       "Session refused, nothing was sent."),
}

ATTACK_MARKERS = ("INVALID", "CHANGED", "did not send an identity key")


def short_frame(frame: dict, width: int = 28) -> str:
    """Compact JSON with long values (keys, ciphertext) truncated."""
    def cut(v):
        if isinstance(v, dict):  # e.g. the ratchet header {"dh": ..., "pn": .., "n": ..}
            return {k: cut(x) for k, x in v.items()}
        if isinstance(v, str) and len(v) > width:
            return v[:width] + "…"
        return v
    return json.dumps({k: cut(v) for k, v in frame.items()}, ensure_ascii=False)


class ChatApp(ttk.Frame):
    def __init__(self, root: tk.Tk, name: str = "", room: str = "demo",
                 server: str = "ws://127.0.0.1:8765", keydir: Path = DEFAULT_KEYDIR,
                 insecure: bool = False, ask_passphrase=None) -> None:
        super().__init__(root)
        self.root = root
        self.keydir = keydir
        # Tests and scripts can inject a non-interactive prompt.
        self.ask_passphrase = ask_passphrase or self._ask_passphrase
        self.net: NetClient | None = None
        self.snapshot: Snapshot | None = None
        self.attack_detected = False

        self.name_var = tk.StringVar(value=name)
        self.room_var = tk.StringVar(value=room)
        self.server_var = tk.StringVar(value=server)
        self.insecure_var = tk.BooleanVar(value=insecure)

        self._style()
        self._build()
        self.pack(fill="both", expand=True)
        self._set_banner("offline")
        self._refresh_controls()
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        self._poll_job = self.after(POLL_MS, self._poll)

    def destroy(self) -> None:
        self.after_cancel(self._poll_job)
        super().destroy()

    # ================================================================ layout
    def _style(self) -> None:
        style = ttk.Style(self.root)
        if "vista" in style.theme_names():
            style.theme_use("vista")
        style.configure("Header.TLabel", font=("Segoe UI", 9, "bold"))

    def _build(self) -> None:
        bar = ttk.Frame(self, padding=(8, 8, 8, 4))
        bar.pack(fill="x")
        for label, var, width in (("Name", self.name_var, 12), ("Room", self.room_var, 12),
                                  ("Server", self.server_var, 24)):
            ttk.Label(bar, text=label).pack(side="left")
            entry = ttk.Entry(bar, textvariable=var, width=width)
            entry.pack(side="left", padx=(3, 10))
            setattr(self, f"{label.lower()}_entry", entry)
        self.insecure_check = ttk.Checkbutton(bar, text="Insecure mode (no signatures)",
                                              variable=self.insecure_var)
        self.insecure_check.pack(side="left")
        self.connect_btn = ttk.Button(bar, text="Connect", command=self.toggle_connection)
        self.connect_btn.pack(side="right")

        self.banner = tk.Label(self, font=("Segoe UI", 10, "bold"), anchor="w", padx=10, pady=6)
        self.banner.pack(fill="x", padx=8)

        panes = ttk.PanedWindow(self, orient="horizontal")
        panes.pack(fill="both", expand=True, padx=8, pady=8)

        # ---- left: chat
        left = ttk.Frame(panes)
        self.chat = ScrolledText(left, wrap="word", font=FONT, state="disabled", width=50, height=24)
        self.chat.pack(fill="both", expand=True)
        for tag, opts in {
            "me": {"foreground": "#0b3d91", "font": ("Segoe UI", 10, "bold")},
            "peer": {"foreground": "#0d5c27", "font": ("Segoe UI", 10, "bold")},
            "info": {"foreground": "#666666", "font": ("Segoe UI", 9, "italic")},
            "secure": {"foreground": "#0d5c27", "font": ("Segoe UI", 9, "bold")},
            "trust": {"foreground": "#5b2a86", "font": ("Segoe UI", 9)},
            "warning": {"foreground": "#8a4b00", "font": ("Segoe UI", 9, "bold")},
            "error": {"foreground": "#9b0000", "font": ("Segoe UI", 9, "bold")},
        }.items():
            self.chat.tag_configure(tag, **opts)

        entry_row = ttk.Frame(left)
        entry_row.pack(fill="x", pady=(6, 0))
        self.msg_var = tk.StringVar()
        self.msg_entry = ttk.Entry(entry_row, textvariable=self.msg_var, font=FONT)
        self.msg_entry.pack(side="left", fill="x", expand=True)
        self.msg_entry.bind("<Return>", lambda _e: self.send_message())
        self.send_btn = ttk.Button(entry_row, text="Send", command=self.send_message)
        self.send_btn.pack(side="left", padx=(6, 0))
        panes.add(left, weight=1)

        # ---- right: tabs
        tabs = ttk.Notebook(panes)
        tabs.add(self._build_session_tab(tabs), text="Session")
        self.wire = ScrolledText(tabs, wrap="char", font=MONO, state="disabled", width=60)
        self.wire.tag_configure("out", foreground="#0b3d91")
        self.wire.tag_configure("in", foreground="#0d5c27")
        tabs.add(self.wire, text="Wire view (what the server sees)")
        self.visualizer = DHVisualizer(tabs)
        tabs.add(self.visualizer, text="DH visualizer")
        panes.add(tabs, weight=1)

    def _build_session_tab(self, parent) -> ttk.Frame:
        tab = ttk.Frame(parent, padding=10)
        tab.columnconfigure(1, weight=1)
        self.info_vars: dict[str, tk.StringVar] = {}
        rows = [
            ("mode", "Mode"),
            ("peer", "Peer"),
            ("algorithms", "Algorithms"),
            ("my_fp", "Your identity fingerprint"),
            ("peer_fp", "Peer identity fingerprint"),
            ("safety", "Session safety code"),
            ("counters", "Messages sent / received"),
            ("eph", "Your handshake X25519 key"),
            ("ratchet", "Double Ratchet"),
            ("ratchet_key", "Your current ratchet key"),
        ]
        for i, (key, label) in enumerate(rows):
            ttk.Label(tab, text=label, style="Header.TLabel").grid(row=i, column=0, sticky="nw", pady=3)
            var = tk.StringVar(value="-")
            ttk.Label(tab, textvariable=var, font=MONO, wraplength=360, justify="left").grid(
                row=i, column=1, sticky="w", padx=(10, 0), pady=3)
            self.info_vars[key] = var
        ttk.Label(
            tab, wraplength=480, justify="left", foreground="#555555",
            text="Compare the fingerprints and the safety code with your peer over another "
                 "channel (in person or by phone). If they match, nobody is in the middle. "
                 "A new safety code is generated for every session (forward secrecy).",
        ).grid(row=len(rows), column=0, columnspan=2, sticky="w", pady=(14, 0))
        return tab

    # ============================================================== actions
    def toggle_connection(self) -> None:
        if self.net:
            self.net.close()
            return
        name, room = self.name_var.get().strip(), self.room_var.get().strip()
        if not name or not room:
            self._append("Enter a name and a room first.", "warning")
            return
        self._clear(self.chat)
        self._clear(self.wire)
        self.attack_detected = False
        session = None
        if not self.insecure_var.get():
            # Load the identity key here, on the UI thread, so a passphrase
            # dialog can be shown. The network thread then gets a ready Session.
            try:
                session = make_session(name, self.keydir, False, ask=self.ask_passphrase)
            except CryptoError as exc:
                self._append(f"Could not load identity key: {exc}", "error")
                return
            # No file path here: it would leak the OS username into screenshots.
            protected = is_protected(self.keydir / name)
            self._append("Identity key loaded (passphrase-protected)" if protected else
                         f"Identity key loaded (NOT passphrase-protected; run "
                         f"python -m client.keytool protect --name {name})", "info")
        self.net = NetClient(self.server_var.get().strip(), room, name,
                             keydir=self.keydir, insecure=self.insecure_var.get(),
                             session=session)
        self.net.start()
        self.root.title(f"DH Secure Chat: {name}")
        self._set_banner("waiting")
        self._refresh_controls()

    def _ask_passphrase(self, purpose: str, error: str | None) -> str | None:
        """Passphrase dialog used by keystore.open_identity()."""
        name = self.name_var.get().strip()
        if purpose == "unlock":
            prompt = f"Passphrase for {name}'s identity key:"
            if error:
                prompt = f"{error}\n\n{prompt}"
            return simpledialog.askstring("Unlock identity key", prompt, show="•", parent=self.root)

        while True:
            first = simpledialog.askstring(
                "Protect your identity key",
                f"Creating a new identity key for {name}.\n\n"
                "Choose a passphrase to encrypt it on disk\n(leave empty for no passphrase):",
                show="•", parent=self.root)
            if not first:
                return first  # None = cancelled, "" = no protection
            second = simpledialog.askstring("Protect your identity key", "Repeat the passphrase:",
                                            show="•", parent=self.root)
            if second is None:
                return None
            if first == second:
                return first
            messagebox.showwarning("Passphrases differ", "The passphrases did not match. Try again.",
                                   parent=self.root)

    def send_message(self) -> None:
        text = self.msg_var.get().strip()
        if text and self.net and self.snapshot and self.snapshot.established:
            self.net.send(text)
            self.msg_var.set("")

    def on_close(self) -> None:
        if self.net:
            self.net.close()
        self.root.after(150, self.root.destroy)

    # ============================================================ updates
    def _poll(self) -> None:
        net = self.net
        # Stop as soon as this connection closes (or a new one replaces it).
        while net is not None and self.net is net:
            try:
                self._handle(net.ui_queue.get_nowait())
            except queue.Empty:
                break
        self._poll_job = self.after(POLL_MS, self._poll)

    def _handle(self, u: Update) -> None:
        if u.kind == "event":
            self._on_event(u.event)
        elif u.kind == "wire":
            arrow = "→ sent" if u.direction == "out" else "← recv"
            self._append_to(self.wire, f"{arrow}  {short_frame(u.frame)}\n", u.direction)
        elif u.kind == "state":
            self.snapshot = u.state
            self._render_state()
        elif u.kind == "closed":
            self._append(f"Disconnected: {u.reason}", "error" if "cannot" in u.reason or "could not" in u.reason else "info")
            self.net = None
            self.snapshot = None
            self._set_banner("offline")
            self._refresh_controls()

    def _on_event(self, ev: Event) -> None:
        if ev.kind == "message":
            mine = self.snapshot is not None and ev.sender == self.snapshot.name
            self._append_message(ev.sender or "?", ev.text, "me" if mine else "peer")
            return
        if ev.kind == "error" and any(m in ev.text for m in ATTACK_MARKERS):
            self.attack_detected = True
        if ev.kind == "secure":
            self.attack_detected = False
        prefix = {"secure": "🔒 ", "trust": "🔑 ", "warning": "⚠ ", "error": "⛔ "}.get(ev.kind, "")
        tag = ev.kind if ev.kind in ("secure", "trust", "warning", "error") else "info"
        self._append(prefix + ev.text, tag)

    def _render_state(self) -> None:
        s = self.snapshot
        v = self.info_vars
        v["mode"].set("Authenticated (signed handshake)" if s.authenticated
                      else "INSECURE: unsigned handshake")
        v["peer"].set(s.peer or "-")
        v["algorithms"].set("X25519 + Double Ratchet (HKDF/HMAC-SHA256, AES-256-GCM)"
                            + (" + Ed25519 signatures" if s.authenticated else ""))
        v["my_fp"].set(s.my_fingerprint or "- (insecure mode)")
        v["peer_fp"].set(s.peer_fingerprint or "-")
        v["safety"].set(s.safety_code or "-")
        v["counters"].set(f"{s.sent} / {s.received}" if s.established else "-")
        v["eph"].set(s.my_ephemeral or "-")
        if s.established:
            v["ratchet"].set(f"{s.ratchet_steps} DH ratchet step(s); next message uses key "
                             f"#{s.next_message_index} of the current chain. Every message "
                             f"gets a new key; every reply brings a new DH key.")
            v["ratchet_key"].set(s.ratchet_public or "-")
        else:
            v["ratchet"].set("-")
            v["ratchet_key"].set("-")

        if self.attack_detected:
            self._set_banner("attack")
        elif s.established:
            self._set_banner("verified" if s.authenticated else "insecure", peer=s.peer)
        elif s.peer:
            self._set_banner("handshake")
        elif s.connected:
            self._set_banner("waiting")
        self._refresh_controls()

    # ============================================================ helpers
    def _set_banner(self, state: str, **fmt) -> None:
        bg, fg, text = BANNERS[state]
        self.banner.configure(background=bg, foreground=fg, text=text.format(**fmt))
        self.banner_state = state

    def _refresh_controls(self) -> None:
        connected = self.net is not None
        for w in (self.name_entry, self.room_entry, self.server_entry, self.insecure_check):
            w.state(["disabled"] if connected else ["!disabled"])
        self.connect_btn.configure(text="Disconnect" if connected else "Connect")
        ready = connected and self.snapshot is not None and self.snapshot.established
        self.send_btn.state(["!disabled"] if ready else ["disabled"])
        self.msg_entry.state(["!disabled"] if ready else ["disabled"])

    def _append_message(self, sender: str, text: str, tag: str) -> None:
        self.chat.configure(state="normal")
        self.chat.insert("end", f"{sender}: ", tag)
        self.chat.insert("end", f"{text}\n")
        self.chat.configure(state="disabled")
        self.chat.see("end")

    def _append(self, text: str, tag: str) -> None:
        self._append_to(self.chat, text + "\n", tag)

    @staticmethod
    def _append_to(widget: ScrolledText, text: str, tag: str) -> None:
        widget.configure(state="normal")
        widget.insert("end", text, tag)
        widget.configure(state="disabled")
        widget.see("end")

    @staticmethod
    def _clear(widget: ScrolledText) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.configure(state="disabled")

    def transcript(self) -> str:
        return self.chat.get("1.0", "end")


def main() -> None:
    parser = argparse.ArgumentParser(description="DH secure chat (GUI)")
    parser.add_argument("--name", default="")
    parser.add_argument("--room", default="demo")
    parser.add_argument("--server", default="ws://127.0.0.1:8765")
    parser.add_argument("--keydir", type=Path, default=DEFAULT_KEYDIR)
    parser.add_argument("--insecure", action="store_true")
    parser.add_argument("--connect", action="store_true", help="connect immediately")
    parser.add_argument("--geometry", default="1250x720",
                        help="Tk window size/position, e.g. 1100x680+40+40")
    args = parser.parse_args()

    try:  # crisp text on high-DPI Windows screens
        from ctypes import windll
        windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass

    root = tk.Tk()
    root.title("DH Secure Chat")
    root.geometry(args.geometry)
    root.minsize(900, 560)
    app = ChatApp(root, args.name, args.room, args.server, args.keydir, args.insecure)
    if args.connect and args.name:
        app.after(100, app.toggle_connection)
    root.mainloop()


if __name__ == "__main__":
    main()
