---
name: Scan my config
about: Paste an MCP config or SKILL.md in a code block. A workflow scans it and comments the report.
title: "[scan] my config"
labels: []
---

Replace the example below with your MCP config or SKILL.md, inside the code block. Redact secrets first: this issue is public. The report redacts secret-shaped values too, but do not rely on that.

Static analysis only. Nothing in your config is executed or contacted.

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/path/to/project"]
    }
  }
}
```
