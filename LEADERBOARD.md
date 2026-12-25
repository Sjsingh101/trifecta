# Public MCP config scan — leaderboard

Scanned 2026-12-25 · 15 documented individual example configs (average 90.9/100; 14 of 15 use unpinned auto-install npx -y / uvx) plus a home-directory variant and a combined-session composite — 17 rows total, average across all rows 87.2/100 · 1 row(s) complete the lethal trifecta.

**Headline:** individual documented servers mostly score A/B. The risk is combinatorial —
the typical combined dev setup (filesystem + fetch + GitHub in one session) completes the
lethal trifecta even though each server alone looks fine. That is the session-level property
Simon Willison's framing predicts, and it is what Trifecta checks.

| Config (documented example) | Score | Grade | Trifecta | Top observation | Source |
|---|---:|---|---|---|---|
| Typical combined dev setup (fs+fetch+github) | 51 | D | ⚠ complete | Lethal trifecta complete in one session | [composite of documented examples above](https://github.com/modelcontextprotocol/servers) |
| Filesystem (home dir, common mistake) | 67 | C | — | Over-broad filesystem scope | [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem) |
| Fetch | 84 | B | — | Unpinned package auto-install (uvx, no version) | [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers/tree/main/src/fetch) |
| Brave Search | 84 | B | — | Unpinned package auto-install (npx -y, no version) | [modelcontextprotocol/servers (archived)](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/brave-search) |
| Slack (archived reference) | 84 | B | — | Unpinned package auto-install (npx -y, no version) | [modelcontextprotocol/servers-archived](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/slack) |
| Filesystem (scoped project dir) | 92 | A | — | Unpinned package auto-install (npx -y, no version) | [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem) |
| Git | 92 | A | — | Unpinned package auto-install (uvx, no version) | [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers/tree/main/src/git) |
| Memory | 92 | A | — | Unpinned package auto-install (npx -y, no version) | [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers/tree/main/src/memory) |
| Puppeteer | 92 | A | — | Unpinned package auto-install (npx -y, no version) | [modelcontextprotocol/servers (archived)](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/puppeteer) |
| Sequential Thinking | 92 | A | — | Unpinned package auto-install (npx -y, no version) | [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers/tree/main/src/sequentialthinking) |
| GitLab (archived reference) | 92 | A | — | Unpinned package auto-install (npx -y, no version) | [modelcontextprotocol/servers-archived](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/gitlab) |
| PostgreSQL (archived reference) | 92 | A | — | Unpinned package auto-install (npx -y, no version) | [modelcontextprotocol/servers-archived](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/postgres) |
| SQLite (archived reference) | 92 | A | — | Unpinned package auto-install (uvx, no version) | [modelcontextprotocol/servers-archived](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/sqlite) |
| Google Drive (archived reference) | 92 | A | — | Unpinned package auto-install (npx -y, no version) | [modelcontextprotocol/servers-archived](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/gdrive) |
| Sentry (archived reference) | 92 | A | — | Unpinned package auto-install (uvx, no version) | [modelcontextprotocol/servers-archived](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/sentry) |
| EverArt (archived reference) | 92 | A | — | Unpinned package auto-install (npx -y, no version) | [modelcontextprotocol/servers-archived](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/everart) |
| GitHub (official) | 100 | A | — | none | [github/github-mcp-server](https://github.com/github/github-mcp-server) |

## Methodology & ethics
- Inputs are minimal documented example configs as published in project READMEs (sources linked), plus two clearly-labelled derived rows: a home-directory filesystem variant and a combined-session composite.
- Static analysis only: no server was contacted, probed, or executed.
- Findings are config-pattern observations with remediation, not vulnerability claims.
- Maintainers: if a row misrepresents your documented example, open an issue and it will be corrected.
- Reproduce: `python3 scripts/scan_public.py` (deterministic, stdlib only).
