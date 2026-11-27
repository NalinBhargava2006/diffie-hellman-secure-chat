"""Phase 6: GUI tests. Real Tk windows, real relay server, real network.

Skipped automatically if no display is available.
"""

import asyncio
import gc
import tempfile
import threading
import time
import tkinter as tk
import unittest
from pathlib import Path

from client.dh_visualizer import DHVisualizer, years_exponent
from client.gui import ChatApp, short_frame
from server.attacker import MitmRelay
from server.relay import Relay, start

try:
    _probe = tk.Tk()
    _probe.destroy()
    HAS_DISPLAY = True
except tk.TclError:
    HAS_DISPLAY = False


class ServerThread:
    """Runs a relay on its own asyncio loop in a background thread."""

    def __init__(self, relay: Relay):
        self.relay = relay
        self.ready = threading.Event()
        self.thread = threading.Thread(target=lambda: asyncio.run(self._main()), daemon=True)

    async def _main(self):
        self.stop = asyncio.Event()
        async with start("127.0.0.1", 0, relay=self.relay) as server:
            self.port = server.sockets[0].getsockname()[1]
            self.loop = asyncio.get_running_loop()
            self.ready.set()
            await self.stop.wait()

    def __enter__(self):
        self.thread.start()
        self.ready.wait(5)
        return f"ws://127.0.0.1:{self.port}"

    def __exit__(self, *exc):
        self.loop.call_soon_threadsafe(self.stop.set)
        self.thread.join(5)


@unittest.skipUnless(HAS_DISPLAY, "no display available")
class GuiTestCase(unittest.TestCase):
    def setUp(self):
        self.root = tk.Tk()
        self.root.withdraw()
        self.tmp = tempfile.TemporaryDirectory()
        self.keydir = Path(self.tmp.name)
        self.apps = []

    def tearDown(self):
        for app in self.apps:
            if app.net:
                app.net.close()
        self.pump(0.3)
        self.root.destroy()
        # Collect the dead Tk objects HERE, on the main thread. Otherwise the
        # garbage collector may run their __del__ on a network thread, where
        # Tkinter blocks ~1 s before failing and stalls the next test.
        self.apps.clear()
        gc.collect()
        self.tmp.cleanup()

    def app(self, name, url, insecure=False, ask=lambda purpose, error: ""):
        # Default prompt answers "" = no passphrase, so no dialog blocks the test.
        win = tk.Toplevel(self.root)
        app = ChatApp(win, name, "gui-test", url, self.keydir, insecure, ask_passphrase=ask)
        self.apps.append(app)
        return app

    def pump(self, seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            self.root.update()
            time.sleep(0.01)

    def wait_for(self, condition, timeout=15.0, what="condition"):  # generous for slow CI runners
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            self.root.update()
            if condition():
                return
            time.sleep(0.01)
        self.fail(f"timed out waiting for {what}")

    def connect_pair(self, url, insecure=False):
        alice, bob = self.app("alice", url, insecure), self.app("bob", url, insecure)
        alice.toggle_connection()
        self.wait_for(lambda: alice.snapshot and alice.snapshot.connected, what="alice connected")
        bob.toggle_connection()
        return alice, bob


class TestChatWindows(GuiTestCase):
    def test_verified_chat_end_to_end(self):
        with ServerThread(Relay()) as url:
            alice, bob = self.connect_pair(url)
            self.wait_for(lambda: alice.banner_state == bob.banner_state == "verified", what="verified")
            self.assertIn("Verified", alice.banner.cget("text"))
            self.assertEqual(alice.info_vars["safety"].get(), bob.info_vars["safety"].get())
            self.assertEqual(alice.info_vars["peer_fp"].get(), bob.info_vars["my_fp"].get())

            alice.msg_var.set("TOP SECRET meeting at 5")
            alice.send_message()
            self.wait_for(lambda: "TOP SECRET meeting at 5" in bob.transcript(), what="bob receives")
            self.assertIn("alice: TOP SECRET meeting at 5", bob.transcript())
            # Alice's own copy shows up on her window's next poll, which can be
            # a moment after Bob's, so wait rather than assert immediately.
            self.wait_for(lambda: "alice: TOP SECRET meeting at 5" in alice.transcript(),
                          what="alice sees her own message")
            self.assertEqual(alice.msg_var.get(), "")

            wire = alice.wire.get("1.0", "end")
            self.assertIn('"type": "msg"', wire)
            self.assertNotIn("TOP SECRET", wire)  # the wire view shows only ciphertext
            self.wait_for(lambda: bob.info_vars["counters"].get() == "0 / 1", what="counters")

    def test_send_disabled_until_secure(self):
        with ServerThread(Relay()) as url:
            alice = self.app("alice", url)
            alice.toggle_connection()
            self.wait_for(lambda: alice.banner_state == "waiting", what="waiting")
            self.assertIn("disabled", alice.send_btn.state())

    def test_peer_leaving_resets_banner(self):
        with ServerThread(Relay()) as url:
            alice, bob = self.connect_pair(url)
            self.wait_for(lambda: alice.banner_state == "verified", what="verified")
            bob.toggle_connection()  # disconnect
            self.wait_for(lambda: alice.banner_state == "waiting", what="alice back to waiting")
            self.wait_for(lambda: bob.banner_state == "offline", what="bob offline")

    def test_protected_key_unlock_and_wrong_passphrase(self):
        with ServerThread(Relay()) as url:
            # First connect creates a protected key...
            app = self.app("alice", url, ask=lambda purpose, error: "hunter2")
            app.toggle_connection()
            self.wait_for(lambda: app.banner_state == "waiting", what="connected")
            self.assertIn("passphrase-protected", app.transcript())
            app.toggle_connection()
            self.wait_for(lambda: app.net is None, what="disconnected")

            # ...which can't be opened with the wrong passphrase.
            wrong = self.app("alice", url, ask=lambda purpose, error: "wrong")
            wrong.toggle_connection()
            self.assertIsNone(wrong.net)
            self.assertIn("wrong passphrase 3 times", wrong.transcript())

    def test_unreachable_server(self):
        app = self.app("alice", "ws://127.0.0.1:1")
        app.toggle_connection()
        self.wait_for(lambda: app.net is None, what="connection failure")
        self.assertIn("cannot reach server", app.transcript())
        self.assertEqual(app.banner_state, "offline")


class TestAttackInGui(GuiTestCase):
    def test_signed_clients_show_attack_banner(self):
        with ServerThread(MitmRelay()) as url:
            alice, bob = self.connect_pair(url)
            self.wait_for(lambda: alice.banner_state == bob.banner_state == "attack", what="attack banner")
            self.assertIn("INVALID", alice.transcript())
            self.assertIn("disabled", alice.send_btn.state())

    def test_insecure_clients_show_warning_banner(self):
        mallory = MitmRelay()
        with ServerThread(mallory) as url:
            alice, bob = self.connect_pair(url, insecure=True)
            self.wait_for(lambda: alice.banner_state == bob.banner_state == "insecure", what="insecure")
            alice.msg_var.set("hello?")
            alice.send_message()
            self.wait_for(lambda: "hello?" in bob.transcript(), what="delivery")
            self.assertEqual(mallory.stolen, [("alice", "hello?")])
            self.assertNotEqual(alice.info_vars["safety"].get(), bob.info_vars["safety"].get())


@unittest.skipUnless(HAS_DISPLAY, "no display available")
class TestVisualizer(unittest.TestCase):
    def setUp(self):
        self.root = tk.Tk()
        self.root.withdraw()
        self.viz = DHVisualizer(self.root)

    def tearDown(self):
        self.root.destroy()
        del self.viz
        gc.collect()

    def test_toy_exchange_matches(self):
        self.assertIn("SAME", self.viz.result.cget("text"))
        self.assertIn("mod 23", self.viz.boxes["alice"].get("1.0", "end"))

    def test_eve_breaks_toy_group(self):
        self.viz.brute_force()
        end = time.monotonic() + 3
        while self.viz._brute_job and time.monotonic() < end:
            self.root.update()
        self.assertIn("Eve found a =", self.viz.eve.cget("text"))
        self.assertIn("Matches the real secret: True", self.viz.eve.cget("text"))

    def test_rfc_group_shows_2048_bits(self):
        self.viz.group_var.set("rfc")
        self.viz.new_exchange()
        self.assertIn("2048 bits", self.viz.boxes["public"].get("1.0", "end"))
        self.assertIn("SAME", self.viz.result.cget("text"))


class TestHelpers(unittest.TestCase):
    def test_short_frame_truncates(self):
        out = short_frame({"type": "msg", "ct": "x" * 100}, width=10)
        self.assertIn('"xxxxxxxxxx…"', out)

    def test_years_exponent(self):
        # 2^64 tries at 1e6/s ~ 5.8e5 years
        self.assertEqual(years_exponent(64, 1e6), 6)


if __name__ == "__main__":
    unittest.main()
