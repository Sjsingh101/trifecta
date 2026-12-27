# Public MCP config scan — leaderboard

Scanned 2026-12-27 · 15 documented individual example configs (average 91.5/100; 15 of 15 use unpinned auto-install npx -y / uvx) plus a home-directory variant and a combined-session composite — 17 rows total, average across all rows 87.6/100 · 1 row(s) complete the lethal trifecta.

**Headline:** individual documented servers mostly score A/B. The risk is combinatorial —
the typical combined dev setup (filesystem + fetch + GitHub in one session) completes the
lethal trifecta even though each server alone looks fine. That is the session-level property
Simon Willison's framing predicts, and it is what Trifecta checks.

| Config (documented example) | Score | Grade | Trifecta | Top observation | Source |
|---|---:|---|---|---|---|
| Typical combined dev setup (fs+fetch+github) | 51 | D | ⚠ complete | Lethal trifecta complete in one session | [composite of documented examples above](https://github.com/modelcontextprotocol/servers) |
| Filesystem (home dir, common mistake) | 67 | C | — | Over-broad filesystem scope | [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem) |
| Fetch | 84 | B | — | Unpinned package auto-install (uvx, no version) | [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers/tree/main/src/fetch) |
| Filesystem (scoped project dir) | 92 | A | — | Unpinned package auto-install (npx, no version) | [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem) |
| Git | 92 | A | — | Unpinned package auto-install (uvx, no version) | [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers/tree/main/src/git) |
| Memory | 92 | A | — | Unpinned package auto-install (npx, no version) | [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers/tree/main/src/memory) |
| Puppeteer | 92 | A | — | Unpinned package auto-install (npx, no version) | [modelcontextprotocol/servers (archived)](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/puppeteer) |
| Sequential Thinking | 92 | A | — | Unpinned package auto-install (npx, no version) | [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers/tree/main/src/sequentialthinking) |
| Brave Search | 92 | A | — | Unpinned package auto-install (npx, no version) | [modelcontextprotocol/servers (archived)](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/brave-search) |
| GitHub (official) | 92 | A | — | Unpinned package auto-install (docker run, no version) | [github/github-mcp-server](https://github.com/github/github-mcp-server) |
| GitLab (archived reference) | 92 | A | — | Unpinned package auto-install (npx, no version) | [modelcontextprotocol/servers-archived](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/gitlab) |
| PostgreSQL (archived reference) | 92 | A | — | Unpinned package auto-install (npx, no version) | [modelcontextprotocol/servers-archived](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/postgres) |
| SQLite (archived reference) | 92 | A | — | Unpinned package auto-install (uvx, no version) | [modelcontextprotocol/servers-archived](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/sqlite) |
| Slack (archived reference) | 92 | A | — | Unpinned package auto-install (npx, no version) | [modelcontextprotocol/servers-archived](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/slack) |
| Google Drive (archived reference) | 92 | A | — | Unpinned package auto-install (npx, no version) | [modelcontextprotocol/servers-archived](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/gdrive) |
| Sentry (archived reference) | 92 | A | — | Unpinned package auto-install (uvx, no version) | [modelcontextprotocol/servers-archived](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/sentry) |
| EverArt (archived reference) | 92 | A | — | Unpinned package auto-install (npx, no version) | [modelcontextprotocol/servers-archived](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/everart) |

<!-- official-scan:start -->

## Official servers scan (mcpservers.org)

Scanned 2026-12-26 IST, re-scored 2026-12-27 after false-positive
verification (see OUTREACH.md). [mcpservers.org/official](https://mcpservers.org/official)
listed 1,359 official servers when the scan started and 1,364 by
the time it finished. All 46 listing pages and all 1,364 detail
pages were extracted. **1,009 documented an extractable config**
and were scanned; **355 had no extractable config**.

Results: average **93.0/100**, median 92. Grades: 994 A, 12 B, 3 C,
0 D, 0 F.

- **686 of 1,009 (68.0%)** show no visible authentication in the
  config text. A stratified random sample of 66 plus all 11 sub-92 scorers
  was manually checked against vendor docs: 93.9% of the sample
  (Wilson 95% CI 85.4-97.6%) use OAuth discovery on first connect
  or are intentionally public read-only; 6.1% need an API key the
  listing omits; none were unclear. This is sampled verification,
  not manual verification of all 1,009. The finding is documentation: the config does
  not show the auth model, so a user pasting it cannot tell.
- **190 of 1,009 (18.8%)** install with unpinned auto-install
  runners (`npx -y`, `uvx`, Docker, equivalents).
- **0 of 1,009** complete all three lethal-trifecta legs on config
  text alone; 0 have two legs under distinct-evidence keyword rules.
  A remote endpoint alone is transport, not an exfiltration leg.
  Legs are keyword observations from config text, not capability
  audits: a bare URL cannot show what tools a server exposes.
- Lowest scores after full verification: Terminal MCP 75/C
  (intentional shell capability), AppleScript BB 77/C
  (`--allow-all` + unpinned deno package), IBM Instana 77/C
  (plain-HTTP example + unpinned mcp-remote bridge).

Method: documented install config per detail page, static analysis
only, no server contacted or probed. Data in `data/official-scan/`,
reproduce with `python3 scripts/scan_official.py`, per-server
results in `data/official_leaderboard.json`. Limitations: config
text only; OAuth and server-side controls are invisible; keyword
leg detection is heuristic. Do not read this as a ranking of
vendors' security. Maintainers: if a row misrepresents your
documented example, open an issue and it will be corrected.

<!-- official-scan:end -->

## Methodology & ethics
- Inputs are minimal documented example configs as published in project READMEs (sources linked), plus two clearly-labelled derived rows: a home-directory filesystem variant and a combined-session composite.
- Static analysis only: no server was contacted, probed, or executed.
- Findings are config-pattern observations with remediation, not vulnerability claims.
- Maintainers: if a row misrepresents your documented example, open an issue and it will be corrected.
- Reproduce: `python3 scripts/scan_public.py` (deterministic, stdlib only).
