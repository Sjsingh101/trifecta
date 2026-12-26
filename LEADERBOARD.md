# Public MCP config scan — leaderboard

Scanned 2026-12-26 · 15 documented individual example configs (average 90.9/100; 14 of 15 use unpinned auto-install npx -y / uvx) plus a home-directory variant and a combined-session composite — 17 rows total, average across all rows 87.2/100 · 1 row(s) complete the lethal trifecta.

**Headline:** individual documented servers mostly score A/B. The risk is combinatorial —
the typical combined dev setup (filesystem + fetch + GitHub in one session) completes the
lethal trifecta even though each server alone looks fine. That is the session-level property
Simon Willison's framing predicts, and it is what Trifecta checks.

| Config (documented example) | Score | Grade | Trifecta | Top observation | Source |
|---|---:|---|---|---|---|
| Typical combined dev setup (fs+fetch+github) | 51 | D | ⚠ complete | Lethal trifecta complete in one session | [composite of documented examples above](https://github.com/modelcontextprotocol/servers) |
| Filesystem (home dir, common mistake) | 67 | C | — | Over-broad filesystem scope | [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem) |
| Fetch | 84 | B | — | Unpinned package auto-install (uvx, no version) | [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers/tree/main/src/fetch) |
| Brave Search | 84 | B | — | Unpinned package auto-install (npx, no version) | [modelcontextprotocol/servers (archived)](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/brave-search) |
| Slack (archived reference) | 84 | B | — | Unpinned package auto-install (npx, no version) | [modelcontextprotocol/servers-archived](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/slack) |
| Filesystem (scoped project dir) | 92 | A | — | Unpinned package auto-install (npx, no version) | [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem) |
| Git | 92 | A | — | Unpinned package auto-install (uvx, no version) | [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers/tree/main/src/git) |
| Memory | 92 | A | — | Unpinned package auto-install (npx, no version) | [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers/tree/main/src/memory) |
| Puppeteer | 92 | A | — | Unpinned package auto-install (npx, no version) | [modelcontextprotocol/servers (archived)](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/puppeteer) |
| Sequential Thinking | 92 | A | — | Unpinned package auto-install (npx, no version) | [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers/tree/main/src/sequentialthinking) |
| GitLab (archived reference) | 92 | A | — | Unpinned package auto-install (npx, no version) | [modelcontextprotocol/servers-archived](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/gitlab) |
| PostgreSQL (archived reference) | 92 | A | — | Unpinned package auto-install (npx, no version) | [modelcontextprotocol/servers-archived](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/postgres) |
| SQLite (archived reference) | 92 | A | — | Unpinned package auto-install (uvx, no version) | [modelcontextprotocol/servers-archived](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/sqlite) |
| Google Drive (archived reference) | 92 | A | — | Unpinned package auto-install (npx, no version) | [modelcontextprotocol/servers-archived](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/gdrive) |
| Sentry (archived reference) | 92 | A | — | Unpinned package auto-install (uvx, no version) | [modelcontextprotocol/servers-archived](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/sentry) |
| EverArt (archived reference) | 92 | A | — | Unpinned package auto-install (npx, no version) | [modelcontextprotocol/servers-archived](https://github.com/modelcontextprotocol/servers-archived/tree/main/src/everart) |
| GitHub (official) | 100 | A | — | none | [github/github-mcp-server](https://github.com/github/github-mcp-server) |

<!-- official-sample:start -->

## Official servers sample (mcpservers.org)

Scanned 2026-12-26 IST. [mcpservers.org/official](https://mcpservers.org/official) listed 1,359 official servers. This is a partial sample, not a scan of all 1,359: 7 listing pages spread across the directory (pages 1, 8, 15, 22, 29, 36, 43; 210 listings) were sampled. 44 detail pages were attempted; 43 returned in full and one was truncated partway (Field Ascend). Nine of the complete pages documented no extractable install config. The remaining 166 sampled listings were never fetched because the site rate-limited the crawl (HTTP 429). Those 34 configs are what was scanned.

Results for the 34 scanned configs: average **80.0/100**, median 77. Grades: 6 A, 1 B, 27 C. **26 of 34** documented configs show no visible authentication in the config text. **28 of 34** have two lethal-trifecta legs present. 1 of 34 completes all three legs on config text alone. 3 of 34 install with unpinned `npx -y` / `uvx`.

Read the auth number carefully: most of these are remote endpoints, and many use OAuth on first connect. A bare URL in a config does not prove the endpoint is unauthenticated. It proves the documented config does not show the auth model. That is the finding: from the config alone, you cannot tell.

Lowest scores:

| Server | Score | Grade | Top observation | Source |
| --- | ---: | --- | --- | --- |
| Packy Tracking MCP | 75 | C | Lethal trifecta complete in one session | [mcpservers.org](https://mcpservers.org/servers/packy-tracking/packy-tracking-mcp) |
| 10ML Perfume Finder | 77 | C | Remote MCP endpoint with no visible authentication | [mcpservers.org](https://mcpservers.org/servers/mcp-10ml-com-mcp) |
| 1Stay Hotel Booking | 77 | C | Remote MCP endpoint with no visible authentication | [mcpservers.org](https://mcpservers.org/servers/stayker-com/1stay-mcp) |
| 21st.dev Magic | 77 | C | Remote MCP endpoint with no visible authentication | [mcpservers.org](https://mcpservers.org/servers/21st-dev/magic-mcp) |
| 2Chat MCP | 77 | C | Remote MCP endpoint with no visible authentication | [mcpservers.org](https://mcpservers.org/servers/2chat-mcp) |
| Carta | 77 | C | Remote MCP endpoint with no visible authentication | [mcpservers.org](https://mcpservers.org/servers/carta-mcp) |
| Cash App | 77 | C | Remote MCP endpoint with no visible authentication | [mcpservers.org](https://mcpservers.org/servers/cash-app-mcp) |
| Casus MCP | 77 | C | Remote MCP endpoint with no visible authentication | [mcpservers.org](https://mcpservers.org/servers/casus-mcp) |
| Fibery | 77 | C | Remote MCP endpoint with no visible authentication | [mcpservers.org](https://mcpservers.org/servers/Fibery-inc/fibery-mcp-server) |
| Figma | 77 | C | Remote MCP endpoint with no visible authentication | [mcpservers.org](https://mcpservers.org/servers/figma-mcp) |

Highest scores:

| Server | Score | Grade | Top observation | Source |
| --- | ---: | --- | --- | --- |
| 1Password MCP | 100 | A | none | [mcpservers.org](https://mcpservers.org/servers/1password-mcp) |
| urlDNA | 92 | A | Inline secret in env var x-api-key | [mcpservers.org](https://mcpservers.org/servers/urldna/mcp) |
| Signal Lab | 92 | A | Unpinned package auto-install (npx -y, no version) | [mcpservers.org](https://mcpservers.org/servers/signal-lab-mcp) |
| PageProofer | 92 | A | Two trifecta legs present — one tool away from exfiltration risk | [mcpservers.org](https://mcpservers.org/servers/pageproofer-mcp) |
| LeadFuze MCP Server | 92 | A | Two trifecta legs present — one tool away from exfiltration risk | [mcpservers.org](https://mcpservers.org/servers/leadfuze/mcp-server) |

Method: documented install config extracted from each detail page (first `mcpServers` JSON block, or the documented remote URL / install command). Static analysis only; no server was contacted, probed, or executed. Extraction data in `data/official-scan/`, reproduce with `python3 scripts/scan_official.py`. Full per-server results in `data/official_leaderboard.json`.

Limitations: small, biased sample (first entries of each sampled listing page, stopped by rate limiting); config text only, so OAuth and server-side controls are invisible; keyword-based leg detection can misfire on names. Do not read this as a ranking of these vendors' security.

<!-- official-sample:end -->

## Methodology & ethics
- Inputs are minimal documented example configs as published in project READMEs (sources linked), plus two clearly-labelled derived rows: a home-directory filesystem variant and a combined-session composite.
- Static analysis only: no server was contacted, probed, or executed.
- Findings are config-pattern observations with remediation, not vulnerability claims.
- Maintainers: if a row misrepresents your documented example, open an issue and it will be corrected.
- Reproduce: `python3 scripts/scan_public.py` (deterministic, stdlib only).
