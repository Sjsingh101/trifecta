# Trifecta

Static scanner for MCP configs and `SKILL.md` files. Paste a config, get a score out of 100, which lethal-trifecta legs are present (private data, untrusted content, external communication; Simon Willison's framing), and findings quoting the exact config line behind each one.

Nothing is stored server-side. No server in your config is contacted. The UI keeps score, date, and a fingerprint in browser localStorage, nothing else.

**Live: https://sjsingh101.github.io/trifecta/** (GitHub Pages, scanner runs entirely in your browser; pasted configs never leave the page). **Repo: https://github.com/sjsingh101/trifecta**

![Trifecta report card](docs/report-card.svg)

## Why I built it

I had filesystem, fetch, and GitHub in one session. Then I checked what that combination can do. I ran the scanner on 15 documented public MCP example configs, plus a home-directory variant and a combined-session composite, 17 rows total. Sources in the [leaderboard](LEADERBOARD.md). Numbers reproduce with one command.

- 15 individual configs averaged **91.5/100**. (All 17 rows including variant and composite: 87.6.)
- **15 of 15** install with unpinned `npx -y` or `uvx`. The tool list can change after you approve it.
- Filesystem at the **home directory**: **67/C**. Home is where `.env` and `.ssh` live.
- Filesystem (project-scoped) + fetch + GitHub: **51/D**, trifecta complete. Each server scored A/B alone.
- All official servers on mcpservers.org: 1,364 listings checked, 1,009 documented configs scanned (355 had no extractable config), average **93.0/100**, median 92. 686 of 1,009 (68.0%) show no visible authentication in the config text. Sampled verification (n=66, 93.9%, 95% CI 85.4-97.6%) found most use OAuth on first connect or are intentionally public read-only, so that number means the config does not show the auth model, not that the endpoint is open. 190 (18.8%) use unpinned installs; 0 complete all three trifecta legs on config text alone. See the [leaderboard](LEADERBOARD.md).

The risk is in the session, not the individual server. No single README warns you about the combination you built.

## Quickstart

Zero-install (Python 3.10+, standard library only):

```bash
git clone https://github.com/sjsingh101/trifecta
cd trifecta
python3 -m app.server
# open http://127.0.0.1:8000
```

FastAPI version:

```bash
pip install -r requirements.txt
uvicorn app.main:app --port 8000
```

Docker:

```bash
docker compose up --build
```

Scan from the command line / API:

```bash
curl -s localhost:8000/api/scan -H 'Content-Type: application/json' \
  -d '{"text": "{\"mcpServers\":{\"fetch\":{\"command\":\"uvx\",\"args\":[\"mcp-server-fetch\"]}}}"}'
```

## GitHub Action

Add it to CI so a bad MCP config fails the build, not production:

```yaml
name: MCP config scan
on: [push, pull_request]
jobs:
  trifecta:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: sjsingh101/trifecta@v1.0.0
        with:
          config-path: .mcp.json
          min-score: "80"
          fail-on-trifecta: "true"
```

Inputs: `config-path` (empty auto-discovers `.mcp.json`, `mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`, `SKILL.md`), `min-score` (default 80), `fail-on-grade`, `fail-on-trifecta` (default true), `format` (text/json/markdown/sarif). Outputs: `score`, `grade`, `trifecta-complete`. Findings appear as PR annotations and in the job summary. Same check locally:

```bash
python3 -m app.cli scan .mcp.json --min-score 80 --fail-on-trifecta
# exit 0 pass, 1 threshold failed, 2 no config found
```

## Scan via GitHub issue

No install: open an issue titled `[scan] my config` on this repo (use the "Scan my config" template) with your config in a code block. A workflow (`.github/workflows/scan-request.yml`) scans it and comments the report with a `trifecta-pass` / `trifecta-fail` label, plus `trifecta-complete` when all three legs are present. Comment `/trifecta` with an updated config to re-scan. Redact secrets first: issues are public. The report redacts secret-shaped values, but do not rely on that.

The workflow treats issue text as untrusted: it reaches the scanner via environment variables, never shell interpolation; only the first code block is read (32 KB cap); nothing in the config is executed or contacted; permissions are `contents: read` + `issues: write`. For pull requests, use the Action above in your own CI. This repo deliberately does not use `pull_request_target` or check out untrusted code to scan fork PRs.

## What it checks

| Check | Why it matters |
| --- | --- |
| **Lethal-trifecta legs** (private data / untrusted content / exfiltration) | All three in one session = prompt injection becomes data theft |
| Shell / code execution tools | Injection + shell = host compromise |
| Filesystem scope (home/root mounts) | Home scope exposes `.env`, `.ssh`, browser profiles |
| Write / delete / mutate tools | Destructive actions need approval gates and undo |
| Remote endpoints without auth, plain HTTP | Unauthenticated remote endpoints are a recurring MCP deployment mistake |
| Plaintext secrets in config (redacted in reports) | Inline secrets end up in dotfile repos and backups |
| Unpinned `npx -y` / `uvx` installs | Tool lists drift after approval; supply-chain risk |
| Wildcard / admin / skip-permissions scope | Replace with explicit tool allowlists |
| "Read-only" that mutates | The label isn't enforcement. Check the actual tool list |
| Injection surface in tool text / SKILL.md | Concealment instructions, hidden comments, zero-width unicode, send-data-to-URL patterns |
| Privileged containers, host mounts | A compromised tool should not equal host compromise |

Every finding shows the config line that triggered it, with secrets redacted, and what to change. Reports export as JSON or as a report card (SVG/PNG) if you want to share one.

## How it works

```text
paste config / SKILL.md / tool list
        │
        ▼
┌──────────────────┐   static analysis only: no server is
│  app/scanner.py  │   contacted, executed, or probed;
│  (stdlib, pure)  │   pasted text lives in memory only
└────────┬─────────┘
         ▼
score · grade · trifecta legs · findings (evidence + fix)
```

- `app/scanner.py`: the analysis engine, dependency-free and unit-tested
- `docs/`: GitHub Pages site. `docs/scanner.js` is a client-side port of the engine; parity tests (`tests/test_js_parity.py`) check score, grade, legs, and findings against Python on every sample and leaderboard config. Deployed by `.github/workflows/pages.yml`.
- `scripts/scan_issue.py`: issue/comment scan extraction and comment rendering, with secret redaction and markdown-injection defences
- `app/cli.py`: CLI used by the GitHub Action (`action.yml`), same engine
- `app/main.py`: FastAPI backend · `app/server.py`: stdlib fallback server, same API
- `static/index.html`: single-page UI, no build step
- `samples/`: safe / typical / lethal configs and skills, one-click in the UI
- `scripts/scan_public.py`: reproduces the public leaderboard deterministically

## Limitations (read this before trusting a score)

- **Static analysis only.** Trifecta reads config text. It does not run servers or inspect their code. A clean score means no known bad pattern showed up. It does not mean anyone audited your setup.
- Keyword/signal based: unusual tool names can produce false positives or miss renamed capabilities. Evidence is shown for every finding so you can judge.
- It cannot see your client's permission prompts, sandboxing, or network egress controls. Those may mitigate a finding, or their absence may make it worse.
- Scores are a rough guide for builders. They are not a compliance certification.

## Responsible use

Scan configs you own or that are public. If you find a critical issue in someone else's public server, disclose privately to the maintainer first. See [SECURITY.md](SECURITY.md).

## Author

**Simranjeet Singh**, AI developer. Founding team at Sudoviz (application security posture management) and Anakin (YC S21). Now LLM evaluation and e-commerce search at Adeptmind.

- GitHub: [github.com/sjsingh101](https://github.com/sjsingh101)
- LinkedIn: [linkedin.com/in/sjsingh101](https://linkedin.com/in/sjsingh101)
- Contact: open a GitHub issue on this repo (redact secrets first: see SECURITY.md)

Threat model credit: Simon Willison's [lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/) framing.

## License

MIT: see [LICENSE](LICENSE).
