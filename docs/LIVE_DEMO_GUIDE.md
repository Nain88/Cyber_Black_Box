# University demo • English and Roman Urdu

**Before presenting** start Docker Desktop and sign in to the Kali guest. Open Start-Cyber-Black-Box.cmd. Wait for both collectors in Check-Project-Health.cmd. Rehearse once before the audience arrives. Network capture runs for up to 125 minutes or until its disk budget is reached.

**Pehle** Docker Desktop aur Kali VM chalao. Kali mein login karo. Start-Cyber-Black-Box.cmd khol kar health check mein dono collectors ka heartbeat dekho.

| Minutes | English | Roman Urdu |
|---|---|---|
| 0–10 | Open http://127.0.0.1:8765 and show Overview and Collectors. Identify each real source. | Overview aur Collectors mein Windows aur Kali ka naam aur aakhri heartbeat dikhao. |
| 10–25 | In PowerShell in the project folder, run the marker below. Filter Live monitor by FIM. Explain that the hash describes a file change. | Neeche wali command se sirf demo file banao. Live monitor mein FIM chuno. Hash se file ki tabdeeli dikhao. |
| 25–40 | In Kali, write the journal marker below. Check the Linux journal source, collector, receipt and original bytes. | Kali mein marker likho. Linux journal mein naya record aur us ka asal waqt dikhao. |
| 40–55 | Compare occurrence, collection and receipt times in Evidence explorer. Explain UTC+05:00 versus original UTC. | Event kab hua, kab collect hua aur server ko kab mila, teenon waqt samjhao. |
| 55–75 | Use a synthetic case for Timeline, alerts and analyst review. Explain supporting evidence and uncertainty. | Demo case mein timeline aur alert ka saboot dikhao. Har alert hamla sabit nahi karta. |
| 75–90 | Show the offline training report and distinguish the reviewed baseline required for live deployment. | Training report mein 169 flagged windows dikhao. Yeh confirmed attacks ya accuracy ka number nahi hai. |
| 90–105 | Show the signed synthetic case ZIP, Word, PDF, JSON and the local verification result. | ZIP, Word aur PDF dikhao. Samjhao ke signature aur hash kaise check huay. |
| 105–120 | Show the separate Docker browser tab if setup is complete. Review Integrity, Chain of custody and outstanding limitations. | Docker ki alag tab aur alag database samjhao. Integrity aur custody dikha kar baqi limitations batao. |

PowerShell marker from the project root

    Set-Content -Path (Join-Path .watch ("demo-" + [guid]::NewGuid() + ".txt")) -Value "University FIM demo"

Kali terminal marker

    logger -t cbb-demo "University journal marker $(date -u +%FT%TZ)"

Use Run-Safe-Demo.cmd for disposable synthetic records. A local dialog displays the temporary login. Closing the demo server ends that session. If the VM or internet is unavailable, present only the verified local case and label recorded material as historical.

Agar VM ya internet band ho, local demo aur pehle se verified report dikhao. Purane records ko live activity mat kaho. Presentation ke baad Stop-Cyber-Black-Box.cmd chalao.
