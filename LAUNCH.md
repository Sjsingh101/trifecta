# Launch kit

Repo/Pages URLs below are planned; confirm both resolve after publish. Fill in `[HANDLE]` before posting. Numbers from `VERIFICATION.md`. Re-run `python3 scripts/scan_public.py` on posting day. If numbers moved, fix the posts.

## Schedule

| When | What | Where |
| --- | --- | --- |
| Day 0, Tue/Wed evening IST | Launch thread, demo video if ready | X |
| Day 0, US morning | Show HN, stay in comments a few hours | Hacker News |
| Day 0, evening IST | LinkedIn post (LINKEDIN.md) | LinkedIn |
| Day 1 | Unpinned installs | X |
| Day 2 | Home directory | X |
| Day 3 | Read-only label | X |
| Days 4-7 | Helpful replies, scan public configs on request. Five a day max. No mass DMs. | X |
| Day 7 | Results post, only if there is something real to say | X + LinkedIn |

Fix false positives fast and in public. Do not scan or name private targets. Critical finding in someone else's public server: maintainer privately first.

---

## X thread

**1/** I scanned 15 documented public MCP example configs. Individually they averaged 91.5/100.

Filesystem (project-scoped) + fetch + GitHub in one session: 51/100, grade D.

**2/** That combination is Simon Willison's lethal trifecta. Private data access. Untrusted content. A way to send data out.

MCP makes it easy to assemble one server at a time. No single README warns you about the session you built.

**3/** 15 of the 15 configs install with unpinned `npx -y` or `uvx`. The tool list can change after you approve it.

Filesystem pointed at the home directory: 67/C. Home is where `.env` and `.ssh` live.

**4/** I built Trifecta to check this. Paste an MCP config or SKILL.md. Score, trifecta legs, findings with the exact config line behind each one.

Static analysis only. Nothing stored, no server contacted. Runs in the browser, as a GitHub Action in CI, and from a GitHub issue.

https://sjsingh101.github.io/trifecta/

Code is MIT: https://github.com/sjsingh101/trifecta

If it flags something wrong, tell me. I will fix it.

## Single post version

I scanned 15 documented MCP example configs. Individually they averaged 91.5/100.

Filesystem + fetch + GitHub in one session scored 51/100. Simon Willison's lethal trifecta, assembled one reasonable server at a time.

I built a scanner for this. Paste your config, get the score and the findings. Nothing stored. https://sjsingh101.github.io/trifecta/

## Follow-ups

**Day 1:** 15 of the 15 documented MCP configs I scanned install with unpinned `npx -y` / `uvx`. No version.

I approved a tool list. I did not approve next week's version.

Pin your installs. Data: https://github.com/sjsingh101/trifecta/blob/main/LEADERBOARD.md

**Official scan:** I scanned all 1,364 official MCP servers listed on mcpservers.org. 1,009 documented an extractable config; 355 did not. Average 93.0/100, median 92 after false-positive verification. 686 of 1,009 (68.0%) show no visible authentication in the config text; sampled verification n=66: 93.9% OAuth or intentionally public read-only (95% CI 85.4-97.6%). 190 (18.8%) unpinned installs.

Many use OAuth on first connect, so no visible auth does not mean an endpoint is open. The point is narrower: the documented config does not show the auth model. Data: https://github.com/sjsingh101/trifecta/blob/main/LEADERBOARD.md

**Day 2:** Filesystem MCP server pointed at your home directory scores 67/C in Trifecta.

Home is where `.env`, `.ssh`, and your browser profile live. Scope it to one project folder. https://sjsingh101.github.io/trifecta/

**Day 3:** A config can say "read-only" and still expose write, send, and delete tools.

The label is not enforcement. Check the actual tool list. Trifecta flags this specifically.

## LinkedIn post

Day 0 post in LINKEDIN.md. One canonical text, do not vary it.

## Show HN

**Title:** Show HN: Trifecta – paste your MCP config, get its lethal-trifecta score

**First comment:**

I scanned 15 documented public MCP example configs. Individually they averaged 91.5/100. Filesystem (project-scoped) + fetch + GitHub in one session scored 51/100, grade D.

That combination is Simon Willison's lethal trifecta: private data access, untrusted content, and external communication in one session. MCP makes it easy to assemble one server at a time.

Trifecta is a static scanner. Paste an MCP config, SKILL.md, or tool list. It returns a score, which trifecta legs are present, and findings quoting the exact config line that triggered them. It also checks shell tools, filesystem scope, unauthenticated remote endpoints, plaintext secrets, unpinned npx/uvx installs, read-only labels that expose mutating tools, and instruction-like text in tool descriptions.

It never contacts or probes the servers in your config. Pasted configs are analysed in memory, not stored or logged. Core is stdlib-only Python, MIT licensed. It also ships as a GitHub Action, so teams can fail CI when a config completes the trifecta or drops below a score threshold.

15 of the 15 configs use unpinned installs. Filesystem at the home directory scores 67/C. Methodology, sources, and limitations are in the repo. Static analysis cannot prove a setup is safe.

False positives are the most useful feedback.

Try it: https://sjsingh101.github.io/trifecta/ Repo: https://github.com/sjsingh101/trifecta

## Reply templates

Starting points only. Rewrite in his words before sending.

**Public config flagged:** "Ran your public config through Trifecta. One thing worth a look: [finding, with the line]. Full report: [link]."

**Someone pastes a config:** "That is [X]/100. Break the [leg] leg first. [One concrete fix] should do it. Nothing you pasted is stored."

**False positive:** "You are right, that is a false positive. [Reason]. Fixing it today, adding your case (redacted) to the tests."

**Sandboxing/egress controls:** "Then you are ahead of most people. Trifecta sees config text only, not runtime controls. If your controls break a leg, that is the right architecture."

**Hiring, only if they raise it:** "AI developer. Security founding team background, production LLM evaluation now. Open to the right remote role."

## Don't post

- Scores or names for private companies' configs.
- Critical findings about a public server before telling the maintainer privately.
- Audited, certified, guaranteed safe. Static analysis. Say so.
- Engagement bait, mass DMs, automated replies.
- Anything he could not defend on a founder call.

## Outreach angle

Teams with a public MCP config in their repo get the ready workflow snippet from the README, config path filled in for their repo. That is the DM: a working CI gate, not a pitch. Gmail-check and tracker-check first; exact text needs Simranjeet's approval.
