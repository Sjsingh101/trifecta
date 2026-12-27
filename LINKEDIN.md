# LinkedIn launch pack - Trifecta

Numbers from `VERIFICATION.md`. Re-run before posting: `python3 -m unittest discover -s tests -v && python3 scripts/scan_public.py` Repo/Pages URLs below are planned; confirm both resolve after publish, before posting. Don't post until Instinct's double-check agrees with Muse's verification.

Verified: full official servers scan from mcpservers.org/official — 1,364 listed (1,359 at scan start; the directory grew during the scan), all 46 listing pages and all 1,364 detail pages extracted, 1,009 documented configs scanned (511 first `mcpServers` JSON, 493 remote URL, 5 documented), 355 with no extractable config. Re-scored 2026-12-27 after verifying all non-A/two-leg configs, categorising unpinned, and sampling no-auth (n=66) against vendor docs: average 93.0/100, median 92, grades 994 A / 12 B / 3 C / 0 D / 0 F. 686/1,009 (68.0%) no visible auth in config text (sampled verification: 93.9% OAuth or intentionally public read-only, 95% CI 85.4-97.6%; documentation finding, not open endpoints), 190 (18.8%) unpinned, 0 trifecta-complete on config text alone. Original worst Cloudinary 2/F and TechFabric 47/F were scanner false positives (stacked no-auth, OAuth invisible); see OUTREACH.md. Do not post old numbers. Also: 15 documented individual configs, average 91.5/100, 15 of 15 unpinned, filesystem at home 67/C, filesystem (project-scoped) + fetch + GitHub 51/D. 62/62 tests pass. Do not conflate 26/F (filesystem at home) with 51/D (filesystem project-scoped). Say all 1,364 listings were checked and 1,009 documented configs scanned — not that 1,364 configs were scanned.

---

## 1. Day 0 post

Attach the 51/D report-card image. Links in the first comment.

> I scanned all 1,364 official MCP servers listed on mcpservers.org. 1,009 documented an extractable config. The other 355 did not, so there was no config to scan.
>
> Average score: 93.0/100. Median: 92.
>
> 686 of 1,009 configs (68%) show no visible authentication in the config text. I manually checked a stratified sample of 66 against vendor docs: 94% use OAuth on first connect, or are intentionally public and read-only. The endpoints are mostly fine. The config you are about to paste does not show that.
>
> That is a documentation problem with a one-line fix: state the auth model next to the config. 190 configs (19%) also use unpinned installs, so the tool list can change after you approve it.
>
> My first scoring pass flagged Cloudinary at 2/100. That was my bug: six OAuth endpoints, counted six times. Fixed, with regression tests. Checking your own worst results before tagging anyone matters.
>
> I built Trifecta to check this before connecting anything. Paste an MCP config or SKILL.md. Score, trifecta legs, findings with the exact config line. Static analysis only, nothing stored. Browser, GitHub Action, or GitHub issue.
>
> Link in comments. If it flags something wrong, tell me and I will fix it.
>
> #MCP #AIAgents #LLMSecurity

First comment, immediately:

> Try it: https://sjsingh101.github.io/trifecta/
> Code (MIT): https://github.com/sjsingh101/trifecta
> Official servers scan and leaderboard, with sources: https://github.com/sjsingh101/trifecta/blob/main/LEADERBOARD.md
> Directory scanned: https://mcpservers.org/official
> Threat model: Simon Willison, https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/
>
> Caveat: all 1,364 listings checked; 1,009 documented configs scanned, 355 had no extractable config. Static analysis of config text. No visible auth in a config does not mean an endpoint is unauthenticated — many use OAuth on first connect. A clean score means no known bad pattern was found. It is not an audit. Limitations are in the README.

---

## 2. Article (Day 2-4, only if the post gets traction)

Title: **Filesystem + fetch + GitHub scored 51/100. Each was fine alone.**

I scanned 15 documented public MCP example configs, the minimal examples projects publish in their own docs. Individually they averaged 91.5/100, mostly A and B grades. GitHub's own documented config scored 92 (unpinned Docker image).

Then I combined three common servers in one session. Filesystem scoped to a project, fetch, GitHub. Score: 51/100, grade D.

That is Simon Willison's lethal trifecta. One session with access to private data, exposure to untrusted content, and a way to communicate externally. If a fetched page contains instructions, the agent already has the tools to read a private file and send it out. I assembled that combination myself, one reasonable server at a time. No individual README warns you about it, because the risk is in the session, not the server.

So I built Trifecta. It is a static scanner. Paste an MCP config or a SKILL.md and it returns a score out of 100, which trifecta legs are present, and findings that quote the exact config line that triggered them. A score without evidence is an opinion.

It also checks shell tools, filesystem scope, write and delete tools, unauthenticated or plain-HTTP remote endpoints, plaintext secrets, unpinned installs, wildcard permissions, read-only labels that still expose mutating tools, and instruction-like text in tool descriptions.

Two design decisions. It never contacts or probes the servers in your config, and pasted configs are not stored server-side. And it is static analysis only. It cannot see your sandbox, egress rules, or client permission prompts. A clean score is not a certificate.

Three findings from the scan are worth acting on.

15 of the 15 configs install with unpinned `npx -y` or `uvx`. In normal software we pin dependencies and review upgrades. Here I approved a tool list once, and the package underneath can change whenever it ships. Pin the version.

Filesystem pointed at the home directory scored 67/C. The examples make this easy to copy-paste. Home contains `.env` files, `.ssh` keys, and browser profiles. Scope filesystem to one project folder. It takes ten seconds.

The combined session is the real problem. 51/D with filesystem project-scoped. The UI sample with filesystem at home plus fetch plus GitHub scores 26/F. A safe sample scores 100/A, a deliberately lethal one 0/F, a risky SKILL.md 34/F.

I also scanned the official servers listed on mcpservers.org: all 1,364 listings checked, 1,009 documented configs scanned (355 had no extractable config), average 93.0/100, median 92 after re-scoring. 686 of 1,009 (68.0%) show no visible authentication in the config text. I verified all non-A configs and a stratified sample of 66 no-auth configs against vendor docs: 94% of the sample use OAuth on first connect or are intentionally public read-only, so the finding is documentation, not open endpoints. 190 (18.8%) use unpinned installs, and 0 configs complete all three trifecta legs on config text alone. The original worst scores, Cloudinary 2/F and TechFabric 47/F, were my scanner's false positives. Fixed with regression tests; verification table in OUTREACH.md.

Verification caught bugs in my own scanner before release, including a case where a password in a config could appear in a finding's evidence. Fixed, with a regression test. 62/62 tests pass. The verification record is in the repo, and the leaderboard numbers reproduce with one command.

It also runs as a GitHub Action. Add it to CI with a minimum score and a config that completes the trifecta fails the build.

What I do now before connecting a server: check which trifecta legs the full session has, scope filesystem to one project, pin installs, reference secrets from the environment, and read the tool list behind any read-only label.

Try it: https://sjsingh101.github.io/trifecta/ Code: https://github.com/sjsingh101/trifecta

False positives are the most useful feedback. Report one and I will fix it in public, with a test.

Threat model credit: Simon Willison, https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/

---

## 3. Follow-up posts

### Day 1, unpinned installs

> 15 of the 15 documented MCP configs I scanned install with
> unpinned `npx -y` or `uvx`. No version number.
>
> I approved a tool list. I did not approve whatever that
> package ships next week.
>
> Pin your installs. Data: https://github.com/sjsingh101/trifecta
>
> #MCP #AIAgents

### Day 2, home directory

> Filesystem MCP server pointed at your home directory scores
> 67/C in Trifecta.
>
> The server is not badly written. Home is where `.env`, `.ssh`,
> and your browser profile live.
>
> Scope it to one project folder. https://sjsingh101.github.io/trifecta/
>
> #MCP #LLMSecurity

### Day 4, bugs in my own scanner

> Independent verification found bugs in Trifecta before release.
>
> Worst one: a password passed as a config argument could appear
> verbatim in a finding's evidence. A security scanner printing
> your secret back at you. Fixed, regression test added.
>
> Also a path traversal bug in the samples API, and my headline
> numbers were misstated. Honest version: 15 documented
> individual configs averaging 91.5, plus a home-directory
> variant (67/C) and a combined setup (51/D). Corrected
> everywhere, verification record in the repo.
>
> 62/62 tests pass. If it flags something wrong on your config,
> tell me. That is more useful than praise.
>
> https://github.com/sjsingh101/trifecta
>
> #MCP #BuildInPublic

---

## 4. Profile changes before posting

Headline: AI Developer | Agents, LLM evaluation and security | Python, FastAPI

Featured, in order: Trifecta repo, the article once live, github.com/sjsingh101, resume PDF (no notice period on it), ClinicalNLP paper if there is a public link.

About first line: "AI developer. Agents, LLM evaluation, security, e-commerce search. Founding team twice."

Then two short paragraphs maximum. Adeptmind, then Anakin and Sudoviz, then MIDAS/ClinicalNLP and NSUT. Adeptmind numbers (QA coverage 8% to 100%, ~300 QPS, under 350ms P95) only if confirmed safe to state publicly. No availability or compensation line. Adeptmind present-tense, Senior Software Engineer. Pin skills: Python, LLM Evaluation, FastAPI, Django, AI Agents. AWS/Kubernetes only if defensible in an interview.

---

## 5. Posting checklist

Before Day 0:

- [ ] Instinct double-check agrees, repo public, both links resolve
- [ ] Verification commands re-run that day, numbers still match
- [ ] Profile changes live
- [ ] 51/D report-card image attached. Alt text: "Trifecta report card. Filesystem plus fetch plus GitHub scores 51 out of 100, grade D, lethal trifecta complete."

Timing: Tuesday to Thursday, 8:30-10:30pm IST. Article two to four days later. Not twice in one day. Skip weekends for Day 0.

First two hours:

- [ ] First comment with links, immediately
- [ ] Reply to substantive comments specifically
- [ ] False positives: reproduce, fix, reply with what changed
- [ ] Sandboxing/egress comments: agree, scanner sees config text only
- [ ] Hiring talk to DMs. Availability/comp never in public replies
- [ ] No mass DMs, automated replies, or engagement pods

Tagging: nobody in the main post. Willison credited by name and link, not tagged cold. Follow-ups: only people who engaged.

Claims rules:

- Never audited, certified, or guaranteed safe. Static analysis only.
- No breach stories or OAuth statistics. Cut in verification, stay out.
- No scores for private companies' configs. Critical findings in a public server go to the maintainer privately first.
- Do not mix up 26/F (filesystem at home) and 51/D (project-scoped).
- No job search, availability, or compensation in public posts.
- Broad AI developer framing. No voice/Hinglish identity.
- If he could not defend a sentence on a founder call, cut it.

After launch week: results post only if there is something real to report. Log good conversations in the tracker. Gmail-check anyone before following up.

Outreach angle: teams with a public MCP config in their repo can be sent the ready workflow snippet from the README, with their config path filled in. Useful first, no pitch. Gmail-check and tracker-check before any contact; exact text needs approval.
