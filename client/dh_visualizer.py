"""'Learn mode' panel: classic Diffie-Hellman, step by step.

Uses the from-scratch implementation in dh_classic.py and lays out what
Alice knows, what travels over the public channel (what Eve sees), and what
Bob knows. The 'Eve: brute-force' button tries to recover Alice's secret from
the public values. Instant for the toy group, hopeless for 2048 bits.
"""

from __future__ import annotations

import math
import time
import tkinter as tk
from tkinter import ttk

from client.dh_classic import RFC3526_2048, TOY_GROUP, DHGroup, DHParty, fingerprint

MONO = ("Consolas", 9)
BRUTE_FORCE_BUDGET_S = 2.0


def years_exponent(bits: int, tries_per_second: float) -> int:
    """log10 of the years needed to try 2^bits exponents at the given rate."""
    seconds_per_year = 365.25 * 24 * 3600
    return round(bits * math.log10(2) - math.log10(tries_per_second) - math.log10(seconds_per_year))


def fmt(n: int, group: DHGroup) -> str:
    if group.bits <= 64:
        return str(n)
    return f"{n:x}  ({n.bit_length()} bits)"


class DHVisualizer(ttk.Frame):
    def __init__(self, master: tk.Misc) -> None:
        super().__init__(master, padding=8)
        self.group_var = tk.StringVar(value="toy")
        self.alice: DHParty | None = None
        self.bob: DHParty | None = None
        self._brute_job: str | None = None
        self._build()
        self.new_exchange()

    # ------------------------------------------------------------------ UI
    def _build(self) -> None:
        top = ttk.Frame(self)
        top.pack(fill="x")
        ttk.Label(top, text="Group:").pack(side="left")
        for value, label in (("toy", "Toy  (p = 23, g = 5)"), ("rfc", "RFC 3526  2048-bit")):
            ttk.Radiobutton(top, text=label, value=value, variable=self.group_var,
                            command=self.new_exchange).pack(side="left", padx=4)
        ttk.Button(top, text="New exchange", command=self.new_exchange).pack(side="right")
        self.brute_btn = ttk.Button(top, text="Eve: brute-force Alice's secret",
                                    command=self.brute_force)
        self.brute_btn.pack(side="right", padx=4)

        cols = ttk.Frame(self)
        cols.pack(fill="both", expand=True, pady=(8, 0))
        cols.columnconfigure((0, 1, 2), weight=1, uniform="col")
        cols.rowconfigure(0, weight=1)
        self.boxes = {}
        for i, (key, title) in enumerate((
            ("alice", "Alice (private)"),
            ("public", "Public channel: what Eve sees"),
            ("bob", "Bob (private)"),
        )):
            frame = ttk.LabelFrame(cols, text=title, padding=4)
            frame.grid(row=0, column=i, sticky="nsew", padx=3)
            text = tk.Text(frame, wrap="char", font=MONO, height=14, width=30,
                           relief="flat", background=self._bg(key))
            text.pack(fill="both", expand=True)
            text.tag_configure("label", font=(MONO[0], MONO[1], "bold"))
            text.tag_configure("secret", foreground="#b00020")
            text.tag_configure("ok", foreground="#1b7f3a", font=(MONO[0], MONO[1], "bold"))
            self.boxes[key] = text

        self.result = ttk.Label(self, font=("Segoe UI", 10, "bold"))
        self.result.pack(fill="x", pady=(8, 0))
        self.eve = ttk.Label(self, justify="left")
        self.eve.pack(fill="x", pady=(4, 0))
        # Wrap to the panel's real width, whatever size the window is.
        self.eve.bind("<Configure>", lambda e: self.eve.configure(wraplength=max(200, e.width - 10)))

    @staticmethod
    def _bg(key: str) -> str:
        return {"alice": "#eef4ff", "public": "#fff6e5", "bob": "#eefaf0"}[key]

    def _write(self, key: str, rows: list[tuple[str, str, str]]) -> None:
        box = self.boxes[key]
        box.configure(state="normal")
        box.delete("1.0", "end")
        for label, value, tag in rows:
            box.insert("end", f"{label}\n", "label")
            box.insert("end", f"{value}\n\n", tag)
        box.configure(state="disabled")

    @property
    def group(self) -> DHGroup:
        return TOY_GROUP if self.group_var.get() == "toy" else RFC3526_2048

    # --------------------------------------------------------------- logic
    def new_exchange(self) -> None:
        self._cancel_brute_force()
        g = self.group
        self.alice, self.bob = DHParty("Alice", g), DHParty("Bob", g)
        s_a = self.alice.receive(self.bob.public_key)
        s_b = self.bob.receive(self.alice.public_key)
        a, b, A, B = self.alice.private_key, self.bob.private_key, self.alice.public_key, self.bob.public_key
        toy = g.bits <= 64

        self._write("public", [
            ("prime p", fmt(g.p, g), ""),
            ("generator g", str(g.g), ""),
            ("A = g^a mod p   (Alice -> Bob)", fmt(A, g), ""),
            ("B = g^b mod p   (Bob -> Alice)", fmt(B, g), ""),
            ("Eve does NOT see", "a, b or the shared secret s", "secret"),
        ])
        self._write("alice", [
            ("secret a (random)", fmt(a, g), "secret"),
            ("public A = g^a mod p", f"{g.g}^{a} mod {g.p} = {A}" if toy else fmt(A, g), ""),
            ("receives B, computes s = B^a mod p", f"{B}^{a} mod {g.p} = {s_a}" if toy else fmt(s_a, g), "secret"),
            ("key fingerprint", fingerprint(g, s_a), "ok"),
        ])
        self._write("bob", [
            ("secret b (random)", fmt(b, g), "secret"),
            ("public B = g^b mod p", f"{g.g}^{b} mod {g.p} = {B}" if toy else fmt(B, g), ""),
            ("receives A, computes s = A^b mod p", f"{A}^{b} mod {g.p} = {s_b}" if toy else fmt(s_b, g), "secret"),
            ("key fingerprint", fingerprint(g, s_b), "ok"),
        ])
        same = "✓ both computed the SAME secret" if s_a == s_b else "✗ secrets differ (bug!)"
        self.result.configure(text=f"{same}:  (g^b)^a = (g^a)^b = g^(ab) mod p", foreground="#1b7f3a")
        self.eve.configure(text="Eve knows p, g, A and B. To get s she must find a from A = g^a mod p "
                                "(the discrete logarithm problem).")
        self.brute_btn.state(["!disabled"])

    def brute_force(self) -> None:
        """Try exponents x = 1, 2, 3, ... until g^x mod p == A, in small UI-friendly chunks."""
        self._cancel_brute_force()
        g, target = self.group, self.alice.public_key
        state = {"x": 1, "value": g.g % g.p, "start": time.perf_counter()}
        self.brute_btn.state(["disabled"])

        def step() -> None:
            deadline = time.perf_counter() + 0.03  # keep the UI responsive
            while time.perf_counter() < deadline:
                if state["value"] == target:
                    x = state["x"]
                    s = pow(self.bob.public_key, x, g.p)
                    elapsed = time.perf_counter() - state["start"]
                    self.eve.configure(
                        foreground="#b00020",
                        text=f"Eve found a = {x} after {x} tries ({elapsed * 1000:.1f} ms) and computed "
                             f"s = B^a mod p = {s}. Matches the real secret: {s == self.alice.shared_secret}. "
                             f"A toy group is NOT secure.")
                    self._brute_job = None
                    self.brute_btn.state(["!disabled"])
                    return
                state["x"] += 1
                state["value"] = (state["value"] * g.g) % g.p
            elapsed = time.perf_counter() - state["start"]
            if elapsed > BRUTE_FORCE_BUDGET_S:
                tried = state["x"]
                rate = tried / elapsed
                self.eve.configure(
                    foreground="#1b7f3a",
                    text=f"Eve gave up: tried {tried:,} exponents in {elapsed:.1f} s ({rate:,.0f}/s). "
                         f"There are about 2^{g.q.bit_length()} possibilities, so this would take "
                         f"~10^{years_exponent(g.q.bit_length(), rate)} years at this speed. The 2048-bit group is safe from brute force.")
                self._brute_job = None
                self.brute_btn.state(["!disabled"])
                return
            self.eve.configure(foreground="", text=f"Eve is trying exponents... {state['x']:,} so far")
            self._brute_job = self.after(1, step)

        step()

    def _cancel_brute_force(self) -> None:
        if self._brute_job:
            self.after_cancel(self._brute_job)
            self._brute_job = None
