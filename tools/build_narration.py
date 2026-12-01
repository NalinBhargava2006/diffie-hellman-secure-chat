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
    ("Part 1 - Slide 1: Title", "0:00 - 0:30", [
        ("do", "Start the screen recorder. Start the slideshow (F5) on slide 1."),
        ("say", "Hello, my name is Nalin Bhargava, SAP ID 590018008, batch 17. "
                "My project is PBA 4, a Diffie-Hellman secure chat. It is a working chat "
                "application in Python with a Tkinter window. Two people agree on a secret key "
                "over a server they do not trust, the app proves who is on the other end, and it "
                "shows live how a man-in-the-middle attack is caught. I used Claude, an AI tool by "
                "Anthropic, through Claude Code to help design, write and debug the code, and I "
                "will explain how it helped at the end."),
    ]),
    ("Part 2 - Slide 2: Problem and concept", "0:30 - 1:30", [
        ("do", "Next slide. Point at the diagram with the mouse as you go through the numbers."),
        ("say", "The problem: Alice and Bob want to chat privately, but every message goes "
                "through a server they don't trust. Eve can read everything, and Mallory can even "
                "change messages. They have never met, so they have no shared password."),
        ("say", "Diffie-Hellman solves this. Both sides agree on a public prime p and a "
                "generator g. Here, with the toy numbers from my app, p is 23 and g is 5. Alice "
                "picks a secret, 6, and sends 5 to the power 6 mod 23, which is 8. Bob picks 15 "
                "and sends 19. Each side raises the other's value to its own secret, and both get "
                "2. The key itself never travels on the network."),
        ("say", "Eve sees 23, 5, 8 and 19, but to get the key she must solve the discrete "
                "logarithm problem, which is impossible in practice for real 2048-bit numbers. "
                "Diffie-Hellman alone does not stop Mallory, who can swap the keys, so my app "
                "also signs the exchange."),
    ]),
    ("Part 3 - Slide 3: Design", "1:30 - 2:20", [
        ("do", "Next slide. Follow the six flow boxes with the mouse."),
        ("say", "Here is the design. The program flow has six steps. Both clients join a room "
                "on the relay server and send hello messages with fresh X25519 public keys. Each "
                "side computes the shared secret and runs it through HKDF to get the starting "
                "keys and a hash of the whole exchange. Then each side signs that hash with its "
                "long-term Ed25519 key, and the other side verifies the signature. Only then can "
                "they chat."),
        ("say", "Every message is encrypted with AES-256-GCM using a Double Ratchet, so each "
                "message has its own key. If Mallory swaps a key, the hash changes and the "
                "signature check fails."),
        ("do", "Point at the block diagram, then the libraries table."),
        ("say", "The block diagram shows the parts: a Tkinter window, a network thread, the "
                "handshake logic and the crypto modules. The relay only forwards messages. I "
                "used Python with Tkinter, the cryptography library, websockets with asyncio, "
                "and 127 unit tests that run automatically on GitHub."),
    ]),
    ("Part 4 - Live demo", "2:20 - 4:15", [
        ("do", "Press Esc to leave the slideshow. In a terminal in the project folder run:  "
               ".\\start.bat   Two chat windows open and connect."),
        ("say", "Now the live demo. I start the relay server and two clients, Alice and Bob."),
        ("do", "Point at the green banner, then open the Session tab in both windows and point "
               "at the safety codes. Type \"Hi Bob\" in Alice's window, then reply from Bob."),
        ("say", "They agreed on a key with X25519 and verified each other's Ed25519 "
                "signatures. The safety codes match, so nobody is in the middle."),
        ("do", "Open the Wire view tab."),
        ("say", "This is everything the relay sees: public keys, a signature and ciphertext. "
                "Each reply carries a new ratchet key, so every message has its own key."),
        ("do", "Open the DH visualizer tab. Choose the toy group (p = 23), click New exchange, "
               "then \"Eve: brute-force Alice's secret\"."),
        ("say", "With small numbers, Eve finds the secret instantly."),
        ("do", "Switch to the 2048-bit group and click the brute-force button again."),
        ("say", "With 2048 bits she gives up. The discrete log is impossible in practice."),
        ("do", "Close both chat windows and the server window. Run:  .\\start.bat attack"),
        ("say", "Now the server is Mallory, the attacker. She swaps the keys, but the "
                "signatures cover the whole exchange, so the session is refused."),
        ("do", "Point at the red banner. Click Disconnect in both windows, tick "
               "\"Insecure mode (no signatures)\" in both, connect again, and send "
               "\"My bank PIN is 7391\" from Alice."),
        ("say", "Without signatures, the same attack works."),
        ("do", "Show Mallory's terminal window with the STOLEN line."),
        ("say", "Mallory reads everything, including the PIN. The only clue is that the safety "
                "codes now differ. This proves the signatures are what protect the chat."),
    ]),
    ("Part 5 - Slide 4: Output (summary)", "4:15 - 4:25", [
        ("do", "Go back to the slideshow on slide 4 for a few seconds."),
        ("say", "This slide sums up the six tasks I just showed: the verified chat, the wire "
                "view, learn mode with small and large numbers, the blocked attack, and the "
                "attack without signatures."),
    ]),
    ("Part 6 - Slide 5: Conclusion", "4:25 - 5:00", [
        ("do", "Next slide."),
        ("say", "To conclude: the project works end to end. All 127 tests pass on Windows and "
                "Ubuntu, the relay never sees a key or a message, and the man-in-the-middle "
                "attack is detected and refused."),
        ("say", "The biggest thing I learned is that Diffie-Hellman alone only protects against "
                "someone listening. Against someone who can change messages, you need "
                "authentication, here Ed25519 signatures. I also learned how a ratchet limits "
                "the damage if a key is stolen."),
        ("say", "I used Claude through Claude Code as my AI tool. It helped me plan the project "
                "in phases, design the protocol, write code and tests, and debug problems like a "
                "Tkinter crash when the network thread touched the window. I reviewed and ran "
                "everything myself, and I can explain every line. Thank you."),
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
