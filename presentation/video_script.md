# Video script: Diffie-Hellman Secure Chat (PBA 4), 5 minutes

The full spoken text for each slide is in that slide's **speaker notes** in
`590018008_NALIN_BHARGAVA_PBA4.pptx`. This page gives the timing and the live-demo steps.
The written report is `Project_Report_PBA4.docx` in this folder.
**The word-for-word script to read while recording is `Video_Narration_Script.docx`.**

## Before recording

1. Close other windows; set the screen to 1920 × 1080 if you can.
2. Open a terminal in the project folder and run `.\start.bat` once to check
   that the relay and both windows start, then close them.
3. Have the PPT open in slideshow mode and a screen recorder ready that
   captures the **whole screen**: Snipping Tool (**Win + Shift + R**, turn the
   microphone on) or OBS Studio. Not Xbox Game Bar: it records only one app
   window, so switching to the chat windows would be lost.

## Timing

| Time | What is on screen | What you say |
| --- | --- | --- |
| 0:00 – 0:30 | Slide 1: Title | Speaker notes, slide 1 |
| 0:30 – 1:30 | Slide 2: Problem and concept | Speaker notes, slide 2 (walk through the p = 23 example) |
| 1:30 – 2:20 | Slide 3: Design | Speaker notes, slide 3 (follow the six flow boxes with the mouse) |
| 2:20 – 4:15 | **Live demo** (steps below), then slide 4 for a few seconds as the summary | Explain each step as you do it |
| 4:15 – 5:00 | Slide 5: Conclusion | Speaker notes, slide 5 |

## Live demo (about 2 minutes)

1. **Verified chat (25 s).** Run `.\start.bat`. Click **Connect** in Alice's
   window, then in Bob's. Point at the green banner and the matching safety
   code in both Session tabs. Send "Hi Bob" and a reply.
   *Say:* "They agreed on a key with X25519 and verified each other's
   Ed25519 signatures. The safety codes match, so nobody is in the middle."
2. **What the server sees (15 s).** Open the **Wire view** tab.
   *Say:* "This is everything the relay sees: public keys, a signature and
   ciphertext. Each reply carries a new ratchet key, so every message has its
   own key."
3. **Learn mode (25 s).** Open the **DH visualizer** tab. Choose the toy group
   (p = 23), click **New exchange**, then **Eve: brute-force Alice's secret**: Eve
   finds it at once. Switch to the 2048-bit group and brute-force again: she
   gives up.
   *Say:* "With small numbers the discrete log is easy; with 2048 bits it is
   impossible in practice."
4. **Attack blocked (25 s).** Close everything. Run `.\start.bat attack` and
   connect both windows.
   *Say:* "Now the server is Mallory. She swaps the keys, but the signatures
   cover the transcript, so the session is refused." Point at the red banner.
5. **Attack without signatures (30 s).** Disconnect both, tick **Insecure
   mode (no signatures)** in both windows, connect again, and send "My bank PIN is 7391".
   Show Mallory's terminal printing `STOLEN ... 'My bank PIN is 7391'`.
   *Say:* "Without signatures the same attack works and Mallory reads
   everything. The only clue is that the safety codes now differ."

## Upload checklist

- [ ] Upload the PPT, the video, and the source code (a zip of the GitHub repository) to LMS
