# LinkedIn launch pack - Trifecta

Numbers from `VERIFICATION.md`. Re-run before posting: `python3 -m unittest discover -s tests -v && python3 scripts/scan_public.py` Repo/Pages URLs below are planned; confirm both resolve after publish, before posting. Don't post until Instinct's double-check agrees with Muse's verification.

Verified: 15 documented individual configs, average 90.9/100. 14 of 15 unpinned (`npx -y` / `uvx`). Filesystem at home: 67/C. Filesystem (project-scoped) + fetch + GitHub: 51/D, trifecta complete. UI samples: safe 100/A, typical (filesystem at home + fetch + GitHub) 26/F, lethal 0/F, risky SKILL.md 34/F. 38/38 tests pass. Do not conflate 26/F (filesystem at home) with 51/D (filesystem project-scoped).

---

## 1. Day 0 post

Attach the 51/D report-card image. Links in the first comment.

> I scanned 15 documented public MCP example configs.
> Individually they averaged 90.9/100.
>
> Then I combined three common ones in one session: filesystem
> (project-scoped), fetch, GitHub. Score: 51/100, grade D.
>
> That combination is Simon Willison's lethal trifecta. Private
> data access. Untrusted content. A way to send data out. MCP
> makes it easy to assemble one server at a time, and no single
> server's README warns you about the session you built.
>
> Two other findings. 14 of the 15 configs install with
> unpinned `npx -y` or `uvx`, so the tool list can change after
> you approve it. Filesystem pointed at the home directory
> scored 67/C. Home is where `.env` and `.ssh` live.
>
> I built Trifecta to check this before connecting anything.
> Paste an MCP config or SKILL.md. You get a score, the
> trifecta legs present, and each finding with the exact config
> line behind it. Static analysis only. Nothing stored, no
> server contacted. It runs in the browser, as a GitHub
> Action in CI, and from a GitHub issue.
>
> Link in comments. If it flags something wrong, tell me and I
> will fix it.
>
> #MCP #AIAgents #LLMSecurity

First comment, immediately:

> Try it: https://sjsingh101.github.io/trifecta/
> Code (MIT): https://github.com/sjsingh101/trifecta
> The 15 configs, with sources: https://github.com/sjsingh101/trifecta/blob/main/LEADERBOARD.md
> Threat model: Simon Willison,
> https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/
>
> Caveat: static analysis of config text. A clean score means no
> known bad pattern was found. It is not an audit. Limitations
> are in the README.

---

## 2. Article (Day 2-4, only if the post gets traction)

Title: **Filesystem + fetch + GitHub scored 51/100. Each was fine alone.**

I scanned 15 documented public MCP example configs, the minimal examples projects publish in their own docs. Individually they averaged 90.9/100, mostly A and B grades. GitHub's own documented config scored 100.

Then I combined three common servers in one session. Filesystem scoped to a project, fetch, GitHub. Score: 51/100, grade D.

That is Simon Willison's lethal trifecta. One session with access to private data, exposure to untrusted content, and a way to communicate externally. If a fetched page contains instructions, the agent already has the tools to read a private file and send it out. I assembled that combination myself, one reasonable server at a time. No individual README warns you about it, because the risk is in the session, not the server.

So I built Trifecta. It is a static scanner. Paste an MCP config or a SKILL.md and it returns a score out of 100, which trifecta legs are present, and findings that quote the exact config line that triggered them. A score without evidence is an opinion.

It also checks shell tools, filesystem scope, write and delete tools, unauthenticated or plain-HTTP remote endpoints, plaintext secrets, unpinned installs, wildcard permissions, read-only labels that still expose mutating tools, and instruction-like text in tool descriptions.

Two design decisions. It never contacts or probes the servers in your config, and pasted configs are not stored server-side. And it is static analysis only. It cannot see your sandbox, egress rules, or client permission prompts. A clean score is not a certificate.

Three findings from the scan are worth acting on.

14 of the 15 configs install with unpinned `npx -y` or `uvx`. In normal software we pin dependencies and review upgrades. Here I approved a tool list once, and the package underneath can change whenever it ships. Pin the version.

Filesystem pointed at the home directory scored 67/C. The examples make this easy to copy-paste. Home contains `.env` files, `.ssh` keys, and browser profiles. Scope filesystem to one project folder. It takes ten seconds.

The combined session is the real problem. 51/D with filesystem project-scoped. The UI sample with filesystem at home plus fetch plus GitHub scores 26/F. A safe sample scores 100/A, a deliberately lethal one 0/F, a risky SKILL.md 34/F.

I also sampled official servers listed on mcpservers.org: 34 documented configs scanned out of 1,359 listed, average 80.0/100. 26 of 34 show no visible authentication in the config text. Many use OAuth on first connect, so that does not mean the endpoints are open. It means the documented config does not show the auth model, and from the config alone you cannot tell.

Verification caught bugs in my own scanner before release, including a case where a password in a config could appear in a finding's evidence. Fixed, with a regression test. 38/38 tests pass. The verification record is in the repo, and the leaderboard numbers reproduce with one command.

It also runs as a GitHub Action. Add it to CI with a minimum score and a config that completes the trifecta fails the build.

What I do now before connecting a server: check which trifecta legs the full session has, scope filesystem to one project, pin installs, reference secrets from the environment, and read the tool list behind any read-only label.

Try it: https://sjsingh101.github.io/trifecta/ Code: https://github.com/sjsingh101/trifecta

False positives are the most useful feedback. Report one and I will fix it in public, with a test.

Threat model credit: Simon Willison, https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/

---

## 3. Follow-up posts

### Day 1, unpinned installs

> 14 of the 15 documented MCP configs I scanned install with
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
> individual configs averaging 90.9, plus a home-directory
> variant (67/C) and a combined setup (51/D). Corrected
> everywhere, verification record in the repo.
>
> 38/38 tests pass. If it flags something wrong on your config,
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
