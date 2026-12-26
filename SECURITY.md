# Security & responsible use

Trifecta is a static config scanner. It never executes, connects to, or probes the servers and skills it analyses, and pasted configs are analysed in memory — not stored, not logged.

**Use it on configs you own or that are public.** If Trifecta surfaces a critical issue in someone else's public MCP server or skill, disclose it to the maintainer privately first and give them time to fix it before posting publicly. Findings are config observations, not proof of exploitability.

Found a bug in Trifecta itself (e.g. a false negative that matters, or a way pasted input could be mishandled)? Open a GitHub issue with a redacted repro — never include real secrets.
