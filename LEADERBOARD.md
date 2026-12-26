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

<!-- official-scan:start -->

## Official servers scan (mcpservers.org)

Scanned 2026-12-26 IST. [mcpservers.org/official](https://mcpservers.org/official) listed 1,359 official servers when the scan started and 1,364 by the time it finished; the directory grew during the scan. All 46 listing pages were covered and all 1,364 detail pages were extracted, sequentially, backing off on HTTP 429 responses rather than retrying into the rate limit.

Of the 1,364 listings, **1,009 documented an extractable config** and were scanned: 511 from the first documented `mcpServers` JSON block on the detail page, 493 from a documented remote URL where no such JSON block was present, and 5 from another documented config. The remaining **355 listings had no extractable config** on their detail page and were not config-scanned. So: every listing was checked, and every documented config found was scanned.

Results for the 1,009 scanned configs: average **80.4/100**, median 77. Grades: 218 A, 56 B, 714 C, 19 D, 2 F.

- **689 of 1,009 (68.3%)** show no visible authentication in the config text. (697 no-auth findings in total; a few configs document several servers, so findings outnumber configs.)
- **734 of 1,009 (72.7%)** have two lethal-trifecta legs present.
- **38 of 1,009 (3.8%)** complete all three legs on config text alone.
- **180 of 1,009 (17.8%)** install with unpinned `npx -y` / `uvx` or an equivalent auto-install runner.
- **37 configs scored 100/A**, including 1Password MCP.

Read the auth number carefully: most of these are remote endpoints, and many use OAuth on first connect. A bare URL in a config does not prove the endpoint is unauthenticated. It proves the documented config does not show the auth model. That is the finding: from the config alone, you cannot tell.

Lowest scores:

| Server | Score | Grade | Top observation | Source |
| --- | ---: | --- | --- | --- |
| Cloudinary | 2 | F | Remote MCP endpoint with no visible authentication (repeated across the several servers in its documented multi-server config) | [mcpservers.org](https://mcpservers.org/servers/cloudinary/mcp-servers) |
| TechFabric | 47 | F | Remote MCP endpoint with no visible authentication (repeated across its documented config) | [mcpservers.org](https://mcpservers.org/servers/techfabric-mcp) |
| AWS Bedrock KB Retrieval | 59 | D | Shell / code execution capability | [mcpservers.org](https://mcpservers.org/servers/awslabs/bedrock-kb-retrieval-mcp-server) |
| BoardWise | 60 | D | Lethal trifecta complete in one session | [mcpservers.org](https://mcpservers.org/servers/boardwise-mcp) |
| DB Wizard | 60 | D | Lethal trifecta complete in one session | [mcpservers.org](https://mcpservers.org/servers/mcp-db-wizard) |
| DINO-X | 60 | D | Lethal trifecta complete in one session | [mcpservers.org](https://mcpservers.org/servers/IDEA-Research/DINO-X-MCP) |
| Google Cloud BigQuery | 60 | D | Lethal trifecta complete in one session | [mcpservers.org](https://mcpservers.org/servers/bigquery-mcp) |
| Learning Commons Knowledge Graph | 60 | D | Lethal trifecta complete in one session | [mcpservers.org](https://mcpservers.org/servers/learning-commons-knowledge-graph-mcp) |
| MyMemoryBank | 60 | D | Lethal trifecta complete in one session | [mcpservers.org](https://mcpservers.org/servers/mymemorybank-mcp) |
| Straddle | 60 | D | Lethal trifecta complete in one session | [mcpservers.org](https://mcpservers.org/servers/straddle-mcp) |

Highest scores: 37 configs scored 100/A with no findings, including [1Password MCP](https://mcpservers.org/servers/1password-mcp), Box, Dovetail, Railway MCP, Sentry MCP, SonarQube, and Terraform MCP Server. The full list is in `data/official_leaderboard.json`.

Method: documented install config extracted from each detail page — the first `mcpServers` JSON block where present, otherwise the documented remote URL, otherwise another documented config. Static analysis only; no server was contacted, probed, or executed. Extraction data in `data/official-scan/` (`full-page-01.json` to `full-page-46.json`), reproduce the scores with `python3 scripts/scan_official.py`. Full per-server results in `data/official_leaderboard.json`.

Limitations: config text only, so OAuth and other server-side controls are invisible and a bare remote URL is flagged as "no visible authentication", not "unauthenticated"; keyword-based leg detection can misfire on names; a multi-server documented config is scored as one session, so repeated findings across its servers stack. Do not read this as a ranking of these vendors' security.

<!-- official-scan:end -->

## Methodology & ethics
- Inputs are minimal documented example configs as published in project READMEs (sources linked), plus two clearly-labelled derived rows: a home-directory filesystem variant and a combined-session composite.
- Static analysis only: no server was contacted, probed, or executed.
- Findings are config-pattern observations with remediation, not vulnerability claims.
- Maintainers: if a row misrepresents your documented example, open an issue and it will be corrected.
- Reproduce: `python3 scripts/scan_public.py` (deterministic, stdlib only).
