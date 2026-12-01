"""Build presentation/Video_Narration_Script.docx: the word-for-word script
for the 5-minute PBA video, with what to do on screen at each moment.

Run:  python tools/build_narration.py
"""
from pathlib import Path

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "presentation" / "Video_Narration_Script.docx"

GREY = RGBColor(0x5A, 0x63, 0x70)
GREEN = RGBColor(0x0F, 0x9D, 0x6E)

# (heading, time, [("do", text) | ("say", text)])
PARTS = [
    ("Part 1 - Slide 1: Title", "0:00 - 0:25", [
        ("do", "Start the screen recorder. Start the slideshow (F5) on slide 1."),
        ("say", "Hello, I'm Nalin Bhargava, SAP ID 590018008, batch 17. My PBA 4 project is a "
                "Diffie-Hellman secure chat in Python with a Tkinter window. Two people agree on "
                "a secret key through a server they don't trust, the app proves who is on the "
                "other end, and it catches a man-in-the-middle attack live. My AI tool was "
                "Claude, by Anthropic, used through Claude Code."),
    ]),
    ("Part 2 - Slide 2: Problem and concept", "0:25 - 1:15", [
        ("do", "Next slide. Point at the diagram with the mouse as you go through the numbers."),
        ("say", "Alice and Bob want to chat privately, but every message passes through a "
                "server they don't trust. Eve can read it, and Mallory can change it. They share "
                "no password."),
        ("say", "Diffie-Hellman fixes this. Both agree on a public prime p, here 23, and a "
                "generator g, here 5. Alice picks the secret 6 and sends 5 to the power 6 mod 23, "
                "which is 8. Bob picks 15 and sends 19. Each raises the other's number to their "
                "own secret, and both get 2. The key never crosses the network."),
        ("say", "Eve sees 23, 5, 8 and 19, but finding the key means solving a discrete "
                "logarithm, which is infeasible for 2048-bit numbers. Mallory could still swap "
                "the keys, so my app also signs the exchange."),
    ]),
    ("Part 3 - Slide 3: Design", "1:15 - 1:55", [
        ("do", "Next slide. Follow the six flow boxes with the mouse."),
        ("say", "The flow has six steps. Both clients join a room on the relay and send fresh "
                "X25519 public keys. Each computes the shared secret and derives keys with HKDF, "
                "plus a hash of the exchange. Each side signs that hash with its Ed25519 identity "
                "key, and the other verifies it. Only then can they chat. Messages use "
                "AES-256-GCM with a Double Ratchet, so every message gets its own key."),
        ("do", "Point at the block diagram, then the libraries table."),
        ("say", "Each client has a Tkinter window, a network thread, the handshake logic and "
                "crypto modules; the relay only forwards messages. I used Python, Tkinter, the "
                "cryptography library, websockets with asyncio, and 127 unit tests."),
    ]),
    ("Part 4 - Live demo", "1:55 - 4:05", [
        ("do", "Press Esc to leave the slideshow. In a terminal in the project folder run:  "
               ".\\start.bat   Two chat windows open and connect."),
        ("say", "Now the live demo, with Alice and Bob."),
        ("do", "Point at the green banner, then open the Session tab in both windows and point "
               "at the safety codes. Type \"Hi Bob\" in Alice's window, then reply from Bob."),
        ("say", "They agreed on a key and verified each other's signatures. The safety codes "
                "match, so nobody is in the middle."),
        ("do", "Open the Wire view tab."),
        ("say", "This is all the relay sees: public keys, a signature and ciphertext."),
        ("do", "Open the DH visualizer tab. Choose the toy group (p = 23), click New exchange, "
               "then \"Eve: brute-force Alice's secret\"."),
        ("say", "With small numbers, Eve finds the secret instantly."),
        ("do", "Switch to the 2048-bit group and click the brute-force button again."),
        ("say", "With 2048 bits, she gives up."),
        ("do", "Close both chat windows and the server window. Run:  .\\start.bat attack"),
        ("say", "Now the server is Mallory. She swaps the keys, but the signatures don't "
                "match, so the session is refused."),
        ("do", "Point at the red banner. Click Disconnect in both windows, tick "
               "\"Insecure mode (no signatures)\" in both, connect again, and send "
               "\"My bank PIN is 7391\" from Alice."),
        ("say", "Without signatures, the same attack works."),
        ("do", "Show Mallory's terminal window with the STOLEN line."),
        ("say", "Mallory reads the PIN. So the signatures are what protect the chat."),
    ]),
    ("Part 5 - Slide 4: Output (summary)", "4:05 - 4:15", [
        ("do", "Go back to the slideshow on slide 4 for a few seconds."),
        ("say", "This slide summarises the six results I just showed."),
    ]),
    ("Part 6 - Slide 5: Conclusion", "4:15 - 4:50", [
        ("do", "Next slide."),
        ("say", "In conclusion, the project works end to end: all 127 tests pass, the relay "
                "never sees a key or a message, and the man-in-the-middle is caught."),
        ("say", "I learned that Diffie-Hellman alone only stops eavesdroppers. Against an "
                "active attacker you also need authentication, here Ed25519 signatures."),
        ("say", "Claude, through Claude Code, helped me plan the phases, design the protocol, "
                "write code and tests, and debug problems such as a Tkinter threading crash. I "
                "reviewed and ran everything myself, and I can explain every line. The full source "
                "code is on GitHub at the link on this slide. Thank you."),
        ("do", "Stop the recording."),
    ]),
]


def main() -> None:
    doc = Document()
    sec = doc.sections[0]
    sec.page_width, sec.page_height = Cm(21), Cm(29.7)
    for side in ("left_margin", "right_margin", "top_margin", "bottom_margin"):
        setattr(sec, side, Cm(2))
    normal = doc.styles["Normal"]
    normal.font.name, normal.font.size = "Calibri", Pt(14)

    t = doc.add_heading("Video narration script - Diffie-Hellman Secure Chat (PBA 4)", 0)
    t.alignment = WD_ALIGN_PARAGRAPH.CENTER
    info = doc.add_paragraph("Nalin Bhargava  |  SAP ID 590018008  |  Batch 17  |  Target length: 5 minutes")
    info.alignment = WD_ALIGN_PARAGRAPH.CENTER
    key = doc.add_paragraph()
    r = key.add_run("Normal text = say it out loud.   ")
    r = key.add_run("[Grey, in brackets] = do this on screen, don't read it.")
    r.italic, r.font.color.rgb = True, GREY
    doc.add_paragraph("Speak slowly and clearly. If you stumble, pause and repeat the sentence; "
                      "cut the mistake out when editing.").runs[0].font.size = Pt(11)

    for heading, time, lines in PARTS:
        h = doc.add_heading(level=1)
        h.add_run(heading + "   ")
        tr = h.add_run(time)
        tr.font.color.rgb = GREEN
        for kind, text in lines:
            p = doc.add_paragraph()
            p.paragraph_format.space_after = Pt(8)
            if kind == "do":
                run = p.add_run(f"[{text}]")
                run.italic, run.font.size, run.font.color.rgb = True, Pt(12), GREY
            else:
                p.paragraph_format.line_spacing = 1.25
                p.add_run(text)

    OUT.parent.mkdir(exist_ok=True)
    doc.save(OUT)
    words = sum(len(t.split()) for _, _, ls in PARTS for k, t in ls if k == "say")
    print(f"wrote {OUT.relative_to(ROOT)}  ({words} spoken words, about {words / 150:.1f} min at 150 wpm)")


if __name__ == "__main__":
    main()
