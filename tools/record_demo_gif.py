"""Record docs/demo.gif: the whole story in ~30 seconds (Windows only).

    pip install -r requirements-dev.txt
    python tools/record_demo_gif.py

Opens Alice's and Bob's windows side by side, scripts the conversation, grabs
frames of both windows, adds a caption bar and writes an optimised GIF.
Don't touch the mouse/keyboard while it runs: the windows must stay on top.
"""

from __future__ import annotations

import sys
import tempfile
import tkinter as tk
from ctypes import windll
from pathlib import Path

from PIL import Image, ImageChops, ImageDraw, ImageFont, ImageGrab

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from client.gui import ChatApp  # noqa: E402
from server.attacker import MitmRelay  # noqa: E402
from server.relay import Relay  # noqa: E402
from tests.test_gui import ServerThread  # noqa: E402

OUT = ROOT / "docs" / "demo.gif"
WIN_W, WIN_H, GAP = 800, 570, 10
FRAME_MS = 250
OUTPUT_WIDTH = 1280
CAPTION_H = 54
HOLD_LAST_MS = 3500


class Recorder:
    def __init__(self, root: tk.Tk, apps: list[ChatApp]) -> None:
        self.root, self.apps = root, apps
        self.caption = ""
        self.frames: list[tuple[Image.Image, str]] = []
        self.recording = True

    def grab(self) -> Image.Image:
        """Capture each window on its own and place them side by side on a
        neutral background, so nothing from the desktop behind can leak in."""
        shots = []
        for a in self.apps:
            x, y = a.winfo_rootx(), a.winfo_rooty()
            shots.append(ImageGrab.grab((x, y, x + a.winfo_width(), y + a.winfo_height())))
        canvas = Image.new("RGB", (sum(s.width for s in shots) + GAP * (len(shots) - 1),
                                   max(s.height for s in shots)), "#1f2430")
        x = 0
        for s in shots:
            canvas.paste(s, (x, 0))
            x += s.width + GAP
        return canvas

    def tick(self) -> None:
        if not self.recording:
            return
        self.root.update_idletasks()
        self.frames.append((self.grab(), self.caption))
        self.root.after(FRAME_MS, self.tick)


def font(size: int, bold: bool = False) -> ImageFont.ImageFont:
    for name in (("segoeuib.ttf" if bold else "segoeui.ttf"), "arial.ttf"):
        try:
            return ImageFont.truetype(name, size)
        except OSError:
            continue
    return ImageFont.load_default()


def compose(frame: Image.Image, caption: str) -> Image.Image:
    scale = OUTPUT_WIDTH / frame.width
    body = frame.resize((OUTPUT_WIDTH, round(frame.height * scale)), Image.LANCZOS)
    canvas = Image.new("RGB", (OUTPUT_WIDTH, body.height + CAPTION_H), "#1f2430")
    canvas.paste(body, (0, CAPTION_H))
    ImageDraw.Draw(canvas).text((16, CAPTION_H // 2), caption, fill="#ffffff",
                                font=font(20, bold=True), anchor="lm")
    return canvas


def write_gif(frames: list[tuple[Image.Image, str]]) -> None:
    images, durations = [], []
    for img, caption in frames:
        composed = compose(img, caption)
        if images and not ImageChops.difference(composed, images[-1]).getbbox():
            durations[-1] += FRAME_MS  # identical to the previous frame: just hold it longer
            continue
        images.append(composed)
        durations.append(FRAME_MS)
    durations[-1] += HOLD_LAST_MS
    palette = [im.quantize(colors=128, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
               for im in images]
    OUT.parent.mkdir(parents=True, exist_ok=True)
    palette[0].save(OUT, save_all=True, append_images=palette[1:], duration=durations,
                    loop=0, optimize=True, disposal=1)
    print(f"saved {OUT.relative_to(ROOT)}: {len(images)} frames, "
          f"{sum(durations) / 1000:.1f} s, {OUT.stat().st_size / 1e6:.2f} MB")


def main() -> None:
    windll.shcore.SetProcessDpiAwareness(1)
    mallory = MitmRelay()
    with ServerThread(Relay()) as honest_url, ServerThread(mallory) as attacker_url, \
            tempfile.TemporaryDirectory() as keydir:
        root = tk.Tk()
        root.geometry(f"{WIN_W}x{WIN_H}+20+40")
        bob_win = tk.Toplevel(root)
        bob_win.geometry(f"{WIN_W}x{WIN_H}+{20 + WIN_W + GAP}+40")
        no_pw = lambda purpose, error: ""  # noqa: E731
        alice = ChatApp(root, "alice", "demo", honest_url, Path(keydir), ask_passphrase=no_pw)
        bob = ChatApp(bob_win, "bob", "demo", honest_url, Path(keydir), ask_passphrase=no_pw)
        for w in (root, bob_win):
            w.attributes("-topmost", True)
        rec = Recorder(root, [alice, bob])

        def caption(text):
            return lambda: setattr(rec, "caption", text)

        def say(app, text):
            def act():
                app.msg_var.set(text)
                app.send_message()
            return act

        def both(method):
            return lambda: (method(alice), method(bob))

        def reconnect_to(url, insecure):
            def act():
                for app in (alice, bob):
                    app.server_var.set(url)
                    app.insecure_var.set(insecure)
                alice.toggle_connection()
                root.after(600, bob.toggle_connection)
            return act

        def disconnect():
            for app in (alice, bob):
                if app.net:
                    app.toggle_connection()

        def show_stolen():
            stolen = ", ".join(f"'{t}'" for _, t in mallory.stolen) or "nothing"
            rec.caption = f"5  Insecure mode: Mallory silently read {stolen}"

        steps = [
            (0, caption("1  Alice and Bob connect: X25519 key exchange + Ed25519-signed handshake")),
            (100, rec.tick),
            (300, alice.toggle_connection),
            (700, bob.toggle_connection),
            (2600, caption("2  Double Ratchet: every message gets a new key, every reply a new DH key")),
            (300, say(alice, "Hi Bob! Is this channel secure?")),
            (1300, say(bob, "Yes, verified. Our safety codes match.")),
            (1300, lambda: alice.visualizer.master.select(1)),   # Alice: Wire view
            (2500, caption("3  Mallory takes over the relay and swaps the keys...")),
            (200, disconnect),
            (1200, reconnect_to(attacker_url, insecure=False)),
            (2200, caption("4  ...but the signed handshake exposes her: session refused")),
            (3500, caption("5  Without signatures (insecure mode) the same attack succeeds...")),
            (200, disconnect),
            (1000, reconnect_to(attacker_url, insecure=True)),
            (2200, say(alice, "My bank PIN is 7391")),
            (1500, show_stolen),
            (3000, lambda: setattr(rec, "recording", False)),
            (300, disconnect),
            (600, root.destroy),
        ]
        t = 0
        for delay, action in steps:
            t += delay
            root.after(t, action)
        root.mainloop()

    write_gif(rec.frames)


if __name__ == "__main__":
    main()
