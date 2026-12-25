# Demo script (60–90 seconds)

Record screen + voice. No cuts needed; the scan is instant.

**0:00–0:10 — Hook.** "Agent breaches keep following the same pattern. Not one evil server — one session that could read private data, ingest untrusted content, and send data out. That's the lethal trifecta. I built the 30-second check."

**0:10–0:30 — The typical setup.** Click sample **"Typical dev setup"** (filesystem + fetch + GitHub). Score lands: **26/F, lethal trifecta complete**, all three legs lit red. "This is the config half of us are running. Filesystem pointed at home, fetch for arbitrary URLs, GitHub with a token. One prompt injection in a web page or issue, and the agent can read your files and post them out."

**0:30–0:50 — Evidence + fixes.** Scroll findings: home-directory scope (".env and .ssh live there"), unpinned `npx -y` installs ("your approved tool list can change under you"). "Every finding shows the exact line and the fix."

**0:50–1:05 — The fix.** Click **"Safe config"**: scoped directory, pinned version, read-only. **100/A.** "Same job, one leg broken, scopes narrowed. That's the whole game: break one leg."

**1:05–1:20 — Public scan + CTA.** Show leaderboard: "I scanned 15 documented public configs. Individually A/B, average 90.9. Combined, 51/D. Link below — paste yours. Configs are never stored. Tell me your score."

End card: repo/live URL + handle placeholder.
