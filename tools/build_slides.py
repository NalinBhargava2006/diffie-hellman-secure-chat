"""Build the 5-slide PBA presentation: presentation/<SAP ID>_<NAME>_PBA4.pptx

    python tools/build_slides.py

Follows the PBA instructions: title, problem and concept (one diagram),
design (flow + libraries), output (screenshots), conclusion. Speaker notes on
every slide double as the script for the 5-minute video.
"""

from __future__ import annotations

from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt

ROOT = Path(__file__).resolve().parent.parent
SHOTS = ROOT / "docs" / "screenshots"
NAME = "NALIN BHARGAVA"
SAP_ID = "590018008"
BATCH = "17"
REPO_URL = "https://github.com/NalinBhargava2006/diffie-hellman-secure-chat"
OUT = ROOT / "presentation" / f"{SAP_ID}_{NAME.replace(' ', '_')}_PBA4.pptx"

# Palette: night navy dominates, green = verified/secure, red = attacker.
INK = RGBColor(0x0E, 0x1A, 0x2B)
PANEL = RGBColor(0x18, 0x2A, 0x42)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
PAGE = RGBColor(0xF5, 0xF7, 0xFA)
CARD = RGBColor(0xFF, 0xFF, 0xFF)
LINE = RGBColor(0xD5, 0xDC, 0xE5)
TEXT = RGBColor(0x1B, 0x26, 0x33)
MUTED = RGBColor(0x5B, 0x6B, 0x7D)
SOFT = RGBColor(0xB8, 0xC4, 0xD4)
GREEN = RGBColor(0x0F, 0x9D, 0x6E)
GREEN_TINT = RGBColor(0xE3, 0xF5, 0xEE)
RED = RGBColor(0xD6, 0x3B, 0x40)
RED_TINT = RGBColor(0xFB, 0xE9, 0xE9)
BLUE = RGBColor(0x2D, 0x6C, 0xDF)
BLUE_TINT = RGBColor(0xE6, 0xEE, 0xFB)

HEAD = "Cambria"
BODY = "Calibri"


# ----------------------------------------------------------------- helpers
def text(slide, x, y, w, h, runs, size=16, color=TEXT, bold=False, font=BODY,
         align=PP_ALIGN.LEFT, anchor=MSO_ANCHOR.TOP, italic=False):
    """Add a text box. `runs` is a string, or a list of paragraphs where each
    paragraph is a string or a list of (text, {overrides}) runs."""
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    tf.vertical_anchor = anchor
    paras = runs if isinstance(runs, list) else [runs]
    for i, para in enumerate(paras):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        for t, opts in ([(para, {})] if isinstance(para, str) else para):
            r = p.add_run()
            r.text = t
            f = r.font
            f.name = opts.get("font", font)
            f.size = Pt(opts.get("size", size))
            f.bold = opts.get("bold", bold)
            f.italic = opts.get("italic", italic)
            f.color.rgb = opts.get("color", color)
        if "space" in (para[0][1] if isinstance(para, list) and para else {}):
            p.space_after = Pt(para[0][1]["space"])
    return box


def bullets(slide, x, y, w, h, items, size=16, color=TEXT, gap=8):
    """Real bulleted paragraphs (bullet character set in XML)."""
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    for i, item in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_after = Pt(gap)
        pPr = p._p.get_or_add_pPr()
        pPr.set("marL", str(Inches(0.22)))
        pPr.set("indent", str(-Inches(0.22)))
        bu = pPr.makeelement("{http://schemas.openxmlformats.org/drawingml/2006/main}buChar", {"char": "•"})
        pPr.append(bu)
        for t, opts in ([(item, {})] if isinstance(item, str) else item):
            r = p.add_run()
            r.text = t
            r.font.name = BODY
            r.font.size = Pt(size)
            r.font.bold = opts.get("bold", False)
            r.font.color.rgb = opts.get("color", color)
    return box


def shape(slide, kind, x, y, w, h, fill=None, line=None, radius=0.12, line_w=1.0, dash=False):
    s = slide.shapes.add_shape(kind, Inches(x), Inches(y), Inches(w), Inches(h))
    s.shadow.inherit = False
    if kind == MSO_SHAPE.ROUNDED_RECTANGLE:
        s.adjustments[0] = radius
    if fill is None:
        s.fill.background()
    else:
        s.fill.solid()
        s.fill.fore_color.rgb = fill
    if line is None:
        s.line.fill.background()
    else:
        s.line.color.rgb = line
        s.line.width = Pt(line_w)
        if dash:
            from pptx.enum.dml import MSO_LINE
            s.line.dash_style = MSO_LINE.DASH
    s.text_frame.text = ""
    return s


def card(slide, x, y, w, h, fill=CARD, line=LINE, **kw):
    return shape(slide, MSO_SHAPE.ROUNDED_RECTANGLE, x, y, w, h, fill=fill, line=line, **kw)


def picture(slide, path, x, y, w, border=LINE):
    pic = slide.shapes.add_picture(str(path), Inches(x), Inches(y), width=Inches(w))
    pic.line.color.rgb = border
    pic.line.width = Pt(1)
    return pic


def background(slide, color):
    fill = slide.background.fill
    fill.solid()
    fill.fore_color.rgb = color


def title(slide, words, color=TEXT):
    text(slide, 0.6, 0.42, 12.1, 0.8, words, size=32, bold=True, font=HEAD, color=color)


def notes(slide, script):
    slide.notes_slide.notes_text_frame.text = script


def numbered_dot(slide, x, y, n, fill):
    d = shape(slide, MSO_SHAPE.OVAL, x, y, 0.42, 0.42, fill=fill)
    tf = d.text_frame
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.CENTER
    r = p.add_run()
    r.text = str(n)
    r.font.size, r.font.bold, r.font.name, r.font.color.rgb = Pt(14), True, BODY, WHITE
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    return d


# ----------------------------------------------------------------- slides
def slide_title(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    background(s, INK)
    text(s, 0.7, 0.8, 6.0, 0.4, "PBA 4  ·  CRYPTOGRAPHY MINI PROJECT", size=14, bold=True, color=GREEN)
    text(s, 0.7, 1.3, 6.0, 1.7, "Diffie-Hellman Secure Chat", size=44, bold=True, font=HEAD, color=WHITE)
    text(s, 0.7, 3.05, 5.6, 0.9,
         "An end-to-end encrypted chat app that detects and blocks a man-in-the-middle",
         size=18, color=SOFT)

    rows = [("Name", NAME), ("SAP ID", SAP_ID), ("Batch", BATCH),
            ("AI tool used", "Claude (Anthropic), through Claude Code")]
    y = 4.15
    for label, value in rows:
        text(s, 0.7, y, 1.6, 0.4, label, size=14, color=SOFT)
        text(s, 2.3, y, 4.2, 0.4, value, size=16, bold=True, color=WHITE)
        y += 0.5
    text(s, 0.7, 6.55, 6.0, 0.35,
         "Python · Tkinter · X25519 · Ed25519 · AES-256-GCM · Double Ratchet",
         size=12, color=SOFT)

    picture(s, SHOTS / "01_verified_chat.png", 6.95, 1.6, 5.85, border=PANEL)
    text(s, 6.95, 5.0, 5.85, 0.4, "Alice and Bob in a verified session: matching safety codes",
         size=12, italic=True, color=SOFT)

    notes(s, (
        f"Hello, my name is Nalin Bhargava, SAP ID {SAP_ID}, batch {BATCH}. My project is PBA 4, a Diffie-Hellman "
        "secure chat. It is a working chat application in Python with a Tkinter window. Two people "
        "agree on a secret key over a server they do not trust, the app proves who is on the other "
        "end, and it shows live how a man-in-the-middle attack is caught. I used Claude, an AI tool "
        "by Anthropic, through Claude Code to help design, write and debug the code, and I will "
        "explain how it helped at the end."
    ))


def slide_concept(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    background(s, PAGE)
    title(s, "Problem and concept: a shared key over a hostile network")

    # --- left: scenario + algorithm steps
    text(s, 0.6, 1.4, 4.9, 0.4, "The scenario", size=20, bold=True, font=HEAD)
    bullets(s, 0.6, 1.9, 4.9, 1.9, [
        "Alice and Bob chat through a relay server they do not trust",
        [("Eve", {"bold": True}), (" reads every message on the network", {})],
        [("Mallory", {"bold": True, "color": RED}), (" can change messages and swap keys", {})],
        "They never met, so they share no password",
    ], size=15, gap=5)
    text(s, 0.6, 3.85, 4.9, 0.4, "How Diffie-Hellman works", size=20, bold=True, font=HEAD)
    steps = [
        "Both agree on a public prime p and generator g",
        "Each picks a private number and sends only g^secret mod p",
        "Each raises the other's value to its own secret",
        "Both get the same key s = g^ab mod p; Eve would need to solve the discrete logarithm",
    ]
    y = 4.35
    for i, step in enumerate(steps, 1):
        numbered_dot(s, 0.6, y, i, BLUE)
        text(s, 1.15, y + 0.04, 4.35, 0.6, step, size=14)
        y += 0.6 if i < 4 else 0

    # --- right: the one diagram (toy numbers from the app's learn mode)
    dx = 5.95
    card(s, dx, 1.4, 6.8, 5.15, fill=CARD, line=LINE, radius=0.04)
    text(s, dx + 0.3, 1.55, 6.2, 0.35, "Worked example from the app's learn mode:  p = 23,  g = 5",
         size=14, bold=True, color=MUTED)

    # Alice and Bob columns
    for cx, name, secret, pub, calc, tint, col in (
        (dx + 0.3, "Alice", "secret a = 6", "A = 5^6 mod 23 = 8", "s = 19^6 mod 23 = 2", BLUE_TINT, BLUE),
        (dx + 4.5, "Bob", "secret b = 15", "B = 5^15 mod 23 = 19", "s = 8^15 mod 23 = 2", BLUE_TINT, BLUE),
    ):
        card(s, cx, 2.05, 2.0, 2.0, fill=tint, line=col)
        text(s, cx, 2.15, 2.0, 0.4, name, size=18, bold=True, font=HEAD, align=PP_ALIGN.CENTER)
        text(s, cx + 0.1, 2.6, 1.8, 0.35, secret, size=13, color=MUTED, align=PP_ALIGN.CENTER)
        text(s, cx + 0.1, 3.0, 1.8, 0.35, "(kept private)", size=11, italic=True, color=MUTED,
             align=PP_ALIGN.CENTER)
        text(s, cx + 0.1, 3.45, 1.8, 0.4, pub, size=13, bold=True, align=PP_ALIGN.CENTER)
        card(s, cx, 4.55, 2.0, 0.75, fill=GREEN_TINT, line=GREEN)
        text(s, cx, 4.55, 2.0, 0.75, calc, size=13, bold=True, color=GREEN, align=PP_ALIGN.CENTER,
             anchor=MSO_ANCHOR.MIDDLE)

    # public channel arrows
    a1 = shape(s, MSO_SHAPE.RIGHT_ARROW, dx + 2.4, 2.55, 2.0, 0.32, fill=SOFT)
    text(s, dx + 2.4, 2.2, 2.0, 0.3, "sends A = 8", size=12, color=MUTED, align=PP_ALIGN.CENTER)
    a2 = shape(s, MSO_SHAPE.LEFT_ARROW, dx + 2.4, 3.35, 2.0, 0.32, fill=SOFT)
    text(s, dx + 2.4, 3.7, 2.0, 0.3, "sends B = 19", size=12, color=MUTED, align=PP_ALIGN.CENTER)
    _ = (a1, a2)

    # Eve
    card(s, dx + 2.45, 4.4, 1.9, 1.05, fill=RED_TINT, line=RED, dash=True)
    text(s, dx + 2.5, 4.5, 1.8, 0.3, "Eve sees p, g, A, B", size=13, bold=True, color=RED,
         align=PP_ALIGN.CENTER)
    text(s, dx + 2.5, 4.85, 1.8, 0.5, "but cannot compute s", size=12, color=TEXT,
         align=PP_ALIGN.CENTER)

    text(s, dx + 0.3, 5.6, 6.2, 1.2, [
        [("Same key on both sides, never sent over the network. ", {"bold": True}),
         ("The real app uses X25519 (elliptic-curve DH) and signs the exchange with Ed25519, "
          "so Mallory cannot swap keys unnoticed.", {})],
    ], size=13, color=TEXT)

    notes(s, (
        "The problem: Alice and Bob want to chat privately, but every message goes through a server "
        "they don't trust. Eve can read everything, and Mallory can even change messages. They have "
        "never met, so they have no shared password. Diffie-Hellman solves this. Both sides agree on "
        "a public prime p and generator g. Here, with the toy numbers from my app, p is 23 and g is 5. "
        "Alice picks a secret 6 and sends 5 to the 6 mod 23, which is 8. Bob picks 15 and sends 19. "
        "Each side raises the other's value to its own secret and both get 2. The key itself never "
        "travels on the network. Eve sees 23, 5, 8 and 19, but to get the key she must solve the "
        "discrete logarithm problem, which is impossible for real 2048-bit numbers. Diffie-Hellman "
        "alone does not stop Mallory, who can swap the keys, so my app also signs the exchange."
    ))


def slide_design(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    background(s, PAGE)
    title(s, "Design: a signed handshake, then one key per message")

    # --- program flow (6 steps)
    steps = [
        ("Join room", "connect to the relay over WebSocket", BLUE),
        ("Hello", "exchange fresh X25519 public keys", BLUE),
        ("Derive keys", "HKDF-SHA256 gives root and chain keys", BLUE),
        ("Sign", "Ed25519 signature over the transcript", BLUE),
        ("Verify", "check signature + trust store (TOFU)", GREEN),
        ("Chat", "Double Ratchet + AES-256-GCM", GREEN),
    ]
    text(s, 0.6, 1.35, 6.0, 0.4, "Program flow", size=20, bold=True, font=HEAD)
    bw, gap, x0, y0 = 1.85, 0.2, 0.6, 1.85
    for i, (name, desc, col) in enumerate(steps):
        x = x0 + i * (bw + gap)
        card(s, x, y0, bw, 1.45, fill=CARD, line=col, line_w=1.25)
        numbered_dot(s, x + 0.12, y0 + 0.12, i + 1, col)
        text(s, x + 0.62, y0 + 0.15, bw - 0.7, 0.4, name, size=16, bold=True)
        text(s, x + 0.15, y0 + 0.65, bw - 0.3, 0.75, desc, size=13, color=MUTED)
        if i < len(steps) - 1:
            shape(s, MSO_SHAPE.RIGHT_ARROW, x + bw + 0.02, y0 + 0.62, gap - 0.04, 0.2, fill=SOFT)
    text(s, 0.6, 3.4, 12.1, 0.4,
         "Any failed check throws the keys away. Mallory's swapped keys change the transcript, "
         "so the real signature no longer verifies.", size=13, italic=True, color=MUTED)

    # --- block diagram (left)
    text(s, 0.6, 3.95, 6.0, 0.4, "Block diagram", size=20, bold=True, font=HEAD)
    bx, by = 0.6, 4.45
    card(s, bx, by, 2.6, 2.5, fill=BLUE_TINT, line=BLUE, radius=0.06)
    text(s, bx, by + 0.08, 2.6, 0.35, "Each client", size=14, bold=True, color=BLUE, align=PP_ALIGN.CENTER)
    layers = ["gui.py  (Tkinter window)", "net.py  (asyncio thread)", "session.py  (handshake)",
              "ratchet.py  ·  identity.py"]
    for i, layer in enumerate(layers):
        card(s, bx + 0.15, by + 0.5 + i * 0.48, 2.3, 0.38, fill=CARD, line=LINE, radius=0.2)
        text(s, bx + 0.15, by + 0.5 + i * 0.48, 2.3, 0.38, layer, size=12, align=PP_ALIGN.CENTER,
             anchor=MSO_ANCHOR.MIDDLE)
    shape(s, MSO_SHAPE.LEFT_RIGHT_ARROW, bx + 2.68, by + 0.95, 0.75, 0.28, fill=SOFT)
    card(s, bx + 3.5, by + 0.55, 2.3, 1.1, fill=CARD, line=MUTED, radius=0.08)
    text(s, bx + 3.5, by + 0.62, 2.3, 0.35, "Relay server", size=14, bold=True, align=PP_ALIGN.CENTER)
    text(s, bx + 3.6, by + 0.98, 2.1, 0.6, "untrusted: sees only keys and ciphertext", size=12,
         color=MUTED, align=PP_ALIGN.CENTER)
    card(s, bx + 3.5, by + 1.85, 2.3, 0.65, fill=RED_TINT, line=RED, dash=True, radius=0.1)
    text(s, bx + 3.5, by + 1.85, 2.3, 0.65, "Mallory: attacker relay for the demo", size=12,
         color=RED, bold=True, align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)

    # --- language and libraries (right)
    lx = 7.05
    text(s, lx, 3.95, 5.7, 0.4, "Language and libraries", size=20, bold=True, font=HEAD)
    rows = [
        ("Python 3.11+", "language"),
        ("Tkinter", "GUI: chat, session details, DH visualizer"),
        ("cryptography", "X25519, Ed25519, HKDF, AES-GCM, scrypt"),
        ("websockets + asyncio", "relay server and client networking"),
        ("unittest + GitHub Actions", "127 tests on Windows and Ubuntu"),
    ]
    tbl = s.shapes.add_table(len(rows), 2, Inches(lx), Inches(4.45), Inches(5.7), Inches(2.5)).table
    tbl.columns[0].width = Inches(2.35)
    tbl.columns[1].width = Inches(3.35)
    tbl.first_row = False
    for r, (lib, use) in enumerate(rows):
        tbl.rows[r].height = Inches(0.5)
        for c, val in enumerate((lib, use)):
            cell = tbl.cell(r, c)
            cell.fill.solid()
            cell.fill.fore_color.rgb = CARD if r % 2 == 0 else PAGE
            cell.margin_left = Inches(0.12)
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            p = cell.text_frame.paragraphs[0]
            run = p.add_run()
            run.text = val
            run.font.name, run.font.size = BODY, Pt(14)
            run.font.bold = c == 0
            run.font.color.rgb = TEXT if c == 0 else MUTED

    notes(s, (
        "Here is the design. The program flow has six steps. Both clients join a room on the relay "
        "server. They send hello messages with fresh X25519 public keys. Both compute the shared "
        "secret and run it through HKDF to get the starting keys and a transcript hash. Then each "
        "side signs the transcript with its long-term Ed25519 key, and the other side verifies the "
        "signature and checks the key against its trust store. Only then can they chat, and every "
        "message is encrypted with AES-256-GCM using a Double Ratchet, which gives each message its "
        "own key. If Mallory swaps keys, the transcript changes and the signature fails. "
        "On the left is the block diagram: each client has a Tkinter GUI, a network thread, the "
        "handshake state machine, and the crypto modules. The relay only forwards frames. "
        "I wrote it in Python with Tkinter. For the cryptography I used the cryptography library, "
        "which is the standard audited Python library and has X25519 and Ed25519 built in. "
        "Networking uses websockets with asyncio, and 127 unit tests run automatically on GitHub."
    ))


def slide_output(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    background(s, PAGE)
    title(s, "Output: every task shown running")
    shots = [
        ("01_verified_chat.png", "1. Verified chat: safety codes match"),
        ("02_wire_view.png", "2. Wire view: relay sees only ciphertext"),
        ("03_dh_visualizer_toy.png", "3. Learn mode: Eve breaks p = 23"),
        ("04_dh_visualizer_2048.png", "4. 2048-bit group: brute force fails"),
        ("05_mitm_blocked.png", "5. Mallory blocked by signatures"),
        ("06_mitm_insecure_stolen.png", "6. Insecure mode: Mallory reads the PIN"),
    ]
    w, gx, gy = 3.85, 0.27, 0.22
    h = w * 700 / 1250
    for i, (f, cap) in enumerate(shots):
        col, row = i % 3, i // 3
        x = 0.6 + col * (w + gx)
        y = 1.3 + row * (h + 0.45 + gy)
        bad = i == 5
        picture(s, SHOTS / f, x, y, w, border=RED if bad else LINE)
        text(s, x, y + h + 0.08, w, 0.35, cap, size=14, bold=True, color=RED if bad else TEXT)

    notes(s, (
        "These screenshots show each task working, and I will now show them live. "
        "One: Alice and Bob connect, the banner turns green and both see the same safety code. "
        "Two: the Wire view shows the raw frames: the relay only sees public keys, signatures and "
        "ciphertext, and every reply carries a new ratchet key. "
        "Three: learn mode runs textbook Diffie-Hellman with p equal to 23, and Eve breaks it instantly. "
        "Four: with the 2048-bit group Eve gives up after two seconds; the app estimates a full search "
        "would take a number of years with hundreds of digits. "
        "Five: I start Mallory's attacker relay. Because the handshake is signed, the session is "
        "refused with a red warning. "
        "Six: with signatures turned off in insecure mode, the same attack works and Mallory reads "
        "the bank PIN, which proves the signatures are what protect the chat."
    ))


def slide_conclusion(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    background(s, INK)
    text(s, 0.6, 0.42, 12.1, 0.8, "Conclusion", size=36, bold=True, font=HEAD, color=WHITE)
    link = text(s, 5.2, 0.6, 7.5, 0.45, [[("Source code:  ", {"color": SOFT}),
                                          (REPO_URL, {"color": GREEN, "bold": True})]],
                size=16, align=PP_ALIGN.RIGHT)
    # Link the whole box (a run-level link would be drawn in the theme's dark blue).
    link.click_action.hyperlink.address = REPO_URL

    stats = [("127", "automated tests pass"), ("4 / 4", "CI jobs green: Windows + Ubuntu"),
             ("0", "messages stolen once signed")]
    for i, (big, small) in enumerate(stats):
        x = 0.6 + i * 4.15
        text(s, x, 1.3, 3.9, 0.9, big, size=54, bold=True, font=HEAD, color=GREEN)
        text(s, x, 2.2, 3.9, 0.4, small, size=15, color=SOFT)

    cols = [
        ("Results", [
            "Working chat: relay never sees a key or plaintext",
            "Man-in-the-middle detected and refused",
            "Forward secrecy and post-compromise security proven by tests",
        ]),
        ("What I learned", [
            "DH alone only stops a passive eavesdropper",
            "Signatures are what stop an active attacker",
            "Public keys must be validated before use",
            "A ratchet limits the damage of a stolen key",
        ]),
        ("How the AI tool helped", [
            "Claude helped plan the 7 build phases and the protocol",
            "Drafted code and tests that I reviewed and ran",
            "Debugged a Tkinter threading crash and a flaky test",
            "I can explain every line of the final code",
        ]),
    ]
    for i, (head, items) in enumerate(cols):
        x = 0.6 + i * 4.15
        card(s, x, 2.95, 3.9, 3.95, fill=PANEL, line=None, radius=0.05)
        text(s, x + 0.3, 3.15, 3.3, 0.45, head, size=20, bold=True, font=HEAD, color=WHITE)
        bullets(s, x + 0.3, 3.75, 3.35, 3.05, items, size=15, color=SOFT, gap=8)

    notes(s, (
        "To conclude: the project works end to end. All 127 tests pass on Windows and Ubuntu, "
        "the relay never sees a key or a message, the man-in-the-middle is detected and refused, "
        "and tests prove forward secrecy and post-compromise security. "
        "The biggest thing I learned is that Diffie-Hellman alone only protects against someone "
        "listening. Against someone who can change messages you need authentication, here Ed25519 "
        "signatures. I also learned why public keys must be validated and how a ratchet limits the "
        "damage if a key is stolen. "
        "I used Claude through Claude Code as my AI tool. It helped me plan the project in phases, "
        "design the protocol, write code and tests, and debug problems like a Tkinter crash when the "
        "network thread touched the window. I reviewed and ran everything myself and I can explain "
        "every line. The full source code is on GitHub at the link on this slide. Thank you."
    ))


def main() -> None:
    prs = Presentation()
    prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)
    prs.core_properties.title = "Diffie-Hellman Secure Chat (PBA 4)"
    slide_title(prs)
    slide_concept(prs)
    slide_design(prs)
    slide_output(prs)
    slide_conclusion(prs)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    prs.save(OUT)
    print(f"saved {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
