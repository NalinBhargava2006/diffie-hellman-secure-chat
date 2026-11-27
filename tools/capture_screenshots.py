"""Regenerate the README / report screenshots in docs/screenshots/ (Windows only).

    python tools/capture_screenshots.py            # all scenarios
    python tools/capture_screenshots.py attack     # one scenario

Each scenario starts an in-process relay, opens Alice's window (Bob's stays
hidden), scripts the conversation, and captures only the app window.
Don't touch the mouse/keyboard while it runs: the window must stay on top.
"""

from __future__ import annotations

import gc
import subprocess
import sys
import tempfile
import tkinter as tk
from ctypes import windll
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from client.gui import ChatApp  # noqa: E402
from server.attacker import MitmRelay  # noqa: E402
from server.relay import Relay  # noqa: E402
from tests.test_gui import ServerThread  # noqa: E402

OUT = ROOT / "docs" / "screenshots"
TAB_SESSION, TAB_WIRE, TAB_VIZ = 0, 1, 2

_PS_CAPTURE = r"""
Add-Type -AssemblyName System.Drawing
Add-Type 'using System.Runtime.InteropServices; public class D {{ [DllImport("user32.dll")] public static extern bool SetProcessDPIAware(); }}'
[D]::SetProcessDPIAware() | Out-Null
$b = New-Object System.Drawing.Bitmap {w}, {h}
$g = [System.Drawing.Graphics]::FromImage($b)
$g.CopyFromScreen({x}, {y}, 0, 0, $b.Size)
$b.Save('{path}', [System.Drawing.Imaging.ImageFormat]::Png)
"""


def capture(widget: tk.Misc, name: str) -> None:
    widget.update()
    x, y = widget.winfo_rootx(), widget.winfo_rooty()
    w, h = widget.winfo_width(), widget.winfo_height()
    path = OUT / f"{name}.png"
    script = _PS_CAPTURE.format(x=x, y=y, w=w, h=h, path=str(path).replace("'", "''"))
    subprocess.run(["powershell", "-NoProfile", "-Command", script], check=True)
    print(f"  saved {path.relative_to(ROOT)} ({w}x{h})")


def run(relay, insecure: bool, steps) -> None:
    """steps: list of (delay_ms, callable(alice, bob, root))."""
    with ServerThread(relay) as url, tempfile.TemporaryDirectory() as keydir:
        root = tk.Tk()
        root.geometry("1250x700+30+30")
        root.attributes("-topmost", True)
        no_passphrase = lambda purpose, error: ""  # noqa: E731
        alice = ChatApp(root, "alice", "demo", url, Path(keydir), insecure, no_passphrase)
        bob_win = tk.Toplevel(root)
        bob_win.withdraw()
        bob = ChatApp(bob_win, "bob", "demo", url, Path(keydir), insecure, no_passphrase)
        if insecure:
            alice.insecure_var.set(True)
            bob.insecure_var.set(True)

        t = 0
        for delay, action in [(300, lambda a, b, r: a.toggle_connection()),
                              (700, lambda a, b, r: b.toggle_connection()),
                              *steps,
                              (500, lambda a, b, r: r.destroy())]:
            t += delay
            root.after(t, lambda act=action: act(alice, bob, root))
        root.mainloop()
    gc.collect()


def say(app: ChatApp, text: str) -> None:
    app.msg_var.set(text)
    app.send_message()


def tab(app: ChatApp, index: int) -> None:
    app.visualizer.master.select(index)


def scenario_secure() -> None:
    def viz_2048(a, b, r):
        a.visualizer.group_var.set("rfc")
        a.visualizer.new_exchange()
        a.visualizer.brute_force()

    run(Relay(), False, [
        (2000, lambda a, b, r: say(b, "Hi Alice! Is this channel secure?")),
        (700, lambda a, b, r: say(a, "Yes, verified. Our safety codes match.")),
        (700, lambda a, b, r: say(b, "Great, sending the project report now.")),
        (1200, lambda a, b, r: capture(r, "01_verified_chat")),
        (300, lambda a, b, r: tab(a, TAB_WIRE)),
        (500, lambda a, b, r: capture(r, "02_wire_view")),
        (300, lambda a, b, r: (tab(a, TAB_VIZ), a.visualizer.brute_force())),
        (800, lambda a, b, r: capture(r, "03_dh_visualizer_toy")),
        (100, viz_2048),
        (4500, lambda a, b, r: capture(r, "04_dh_visualizer_2048")),
    ])


def scenario_attack() -> None:
    run(MitmRelay(), False, [
        (2500, lambda a, b, r: capture(r, "05_mitm_blocked")),
    ])


def scenario_insecure() -> None:
    run(MitmRelay(), True, [
        (2000, lambda a, b, r: say(a, "My bank PIN is 7391")),
        (700, lambda a, b, r: say(b, "Got it, thanks!")),
        (1200, lambda a, b, r: capture(r, "06_mitm_insecure_stolen")),
    ])


SCENARIOS = {"secure": scenario_secure, "attack": scenario_attack, "insecure": scenario_insecure}


def main() -> None:
    windll.shcore.SetProcessDpiAwareness(1)
    OUT.mkdir(parents=True, exist_ok=True)
    for name in sys.argv[1:] or SCENARIOS:
        print(f"scenario: {name}")
        SCENARIOS[name]()


if __name__ == "__main__":
    main()
