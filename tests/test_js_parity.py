"""JS (docs/scanner.js) vs Python (app/scanner.py) parity.

Skips if node is unavailable. Compares score, grade, trifecta,
legs present, and (finding id, severity, server) multiset on the
samples, every leaderboard config, and the combined 51/D composite.
Evidence strings may differ in JSON spacing; scores must not.
"""
import json
import shutil
import subprocess
import unittest
from collections import Counter
from pathlib import Path

from app.scanner import scan

ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node")

RUNNER = """
const fs = require("fs");
const { scan } = require(process.argv[1]);
const inputs = JSON.parse(fs.readFileSync(0, "utf8"));
const out = inputs.map((t) => {
  try { const r = scan(t); return { score: r.score, grade: r.grade,
    trifecta: r.trifecta_complete,
    legs: Object.keys(r.legs).filter((k) => r.legs[k].present).sort(),
    findings: r.findings.map((f) => [f.id, f.severity, f.server]) }; }
  catch (e) { return { error: String(e.message || e) }; }
});
process.stdout.write(JSON.stringify(out));
"""


def cases():
    out = {}
    for p in sorted((ROOT / "samples").iterdir()):
        out[p.name] = p.read_text(encoding="utf-8")
    for row in json.loads((ROOT / "data/public_configs.json").read_text()):
        out["leaderboard:" + row["name"]] = json.dumps(row["config"])
    out["secret-config"] = json.dumps({"mcpServers": {"mail": {
        "command": "npx", "args": ["-y", "gmail-mcp"],
        "env": {"API_KEY": "sk-testtesttesttesttest1234",
                "PASSWORD": "hunter2hunter2"}}}})
    out["remote-http-token-url"] = json.dumps({"mcpServers": {"web": {
        "url": "http://mcp.example.com/sse?token=abc123secret"}}})
    out["readonly-mutates"] = json.dumps({"mcpServers": {"db": {
        "command": "uvx", "args": ["db-mcp@1.0", "--read-only",
                                   "tools: read_table, delete_row, update_row"]}}})
    out["npm-typo-runner"] = json.dumps({"mcpServers": {
        "filesystem": {"command": "npm", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/home/user/project"]},
        "fetch": {"command": "uvx", "args": ["mcp-server-fetch"]},
        "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"],
                   "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"}}}})
    out["npm-exec-unpinned"] = json.dumps({"mcpServers": {"x": {
        "command": "npm", "args": ["exec", "--yes", "--", "@scope/pkg"]}}})
    out["pinned-npx"] = json.dumps({"mcpServers": {"x": {
        "command": "npx", "args": ["-y", "pkg@1.2.3"]}}})
    out["dlx-bunx-pipx"] = json.dumps({"mcpServers": {
        "a": {"command": "pnpm", "args": ["dlx", "pkg"]},
        "b": {"command": "bunx", "args": ["pkg"]},
        "c": {"command": "pipx", "args": ["run", "pkg"]}}})
    return out


@unittest.skipUnless(NODE, "node not available")
class TestJsParity(unittest.TestCase):
    def test_parity(self):
        cs = cases()
        names = list(cs)
        proc = subprocess.run(
            [NODE, "-e", RUNNER, str(ROOT / "docs/scanner.js")],
            input=json.dumps([cs[n] for n in names]),
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        js_results = json.loads(proc.stdout)
        for name, js in zip(names, js_results):
            with self.subTest(case=name):
                py = scan(cs[name])
                self.assertNotIn("error", js)
                self.assertEqual(js["score"], py.score)
                self.assertEqual(js["grade"], py.grade)
                self.assertEqual(js["trifecta"], py.trifecta_complete)
                self.assertEqual(js["legs"],
                                 sorted(k for k, v in py.legs.items() if v.present))
                self.assertEqual(
                    Counter(map(tuple, js["findings"])),
                    Counter((f.id, f.severity, f.server) for f in py.findings))

    def test_headline_scores(self):
        expected = {"safe.json": 100, "risky.json": 26, "lethal.json": 0,
                    "risky-skill.md": 34, "safe-skill.md": 100,
                    "leaderboard:Typical combined dev setup (fs+fetch+github)": 51}
        cs = cases()
        for name, score in expected.items():
            self.assertEqual(scan(cs[name]).score, score, name)


if __name__ == "__main__":
    unittest.main()
