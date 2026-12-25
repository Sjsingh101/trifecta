# Build notes — standards applied

Studied before building (Dec 2026 sources):
- Dev-tool launch playbooks: README is the landing page; one-line value prop, demo/visual in first scroll, one-command install, quickstart under a minute with real output, honest limitations stated before anyone asks, plain Show HN title ("Show HN: X – concrete capability", 40–80 chars, no superlatives), try-without-signup, author present in comments first hours.
  Sources: https://doomers.ai/guides/devtool-launch-playbook · https://toastlaunch.com/where-to-launch/developer-tools · https://dev.to/alexcloudstar/open-source-as-a-growth-engine-how-developers-are-using-github-to-build-profitable-businesses-in-2k82
- README archetypes (hero+demo+install; the CTA is the input box for web tools): https://github.com/xmpuspus/cloudwright/blob/HEAD/docs/audits/07-readme-distribution.md
- Threat model: Simon Willison's lethal trifecta (private data + untrusted content + external communication), session-level property in MCP setups; markdown-image egress; tool descriptions as untrusted input.
- Public config corpus: modelcontextprotocol/servers (+ archived reference servers) and github/github-mcp-server documented examples.

Applied: hero = the question founders ask; paste box is the CTA; samples one-click (no signup, no install to try); real scan numbers in README, not adjectives; limitations section above the fold of trust; report card designed as the shareable screenshot; launch thread leads with a finding, not a feature list; every public claim evidence-linked and reproducible with one command.
