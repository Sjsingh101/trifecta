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
    # Verification-audit regressions (FP/FN fixes must stay in parity).
    out["iris-eval"] = json.dumps({"mcpServers": {"iris-eval": {
        "command": "npx", "args": ["-y", "@iris-eval/mcp-server"]}}})
    out["secret-path-fp"] = json.dumps({"mcpServers": {
        "awslabs.aws-documentation-mcp-server": {
            "command": "uvx",
            "args": ["awslabs.aws-documentation-mcp-server@latest"]},
        "envoapi": {"command": "npx", "args": [
            "-y", "mcp-remote", "https://api.envoapi.com/mcp",
            "--header", "Authorization:${ENVO_AUTH_HEADER}"]}}})
    out["env-placeholders"] = json.dumps({"mcpServers": {
        "a": {"command": "node", "args": ["s.js"],
              "env": {"TOKEN": "paste-the-pairing-token-here"}},
        "b": {"command": "go", "args": ["run", "github.com/acme/mcp@latest"],
              "env": {"API_KEY": "DACAST API KEY HERE"}},
        "c": {"command": "node", "args": ["s.js"],
              "env": {"TOKEN": "\u5728\u5e73\u53f0\u7533\u8bf7\u521b\u5efa\u7684 token"}}}},
        ensure_ascii=False)
    out["wildcard-vs-username"] = json.dumps({"mcpServers": {"wp": {
        "command": "node", "args": ["s.js"],
        "env": {"WP_USER": "admin", "ULTRA_TOOLS": "full"}}}})
    out["deno-allow-all-jsr"] = json.dumps({"mcpServers": {"bb": {
        "command": "deno",
        "args": ["run", "--allow-all", "jsr:@scope/mcp-server"]}}})
    out["broad-dot"] = json.dumps({"mcpServers": {"narsil": {
        "command": "narsil-mcp", "args": ["--repos", ".", "--git"]}}})
    out["thiri-aggregation"] = json.dumps({"mcpServers": {
        f"thiri-{i}": {"command": "npx", "args": ["-y", "@scope/thiri-mcp"]}
        for i in range(3)}})
    out["docker-variants"] = json.dumps({"mcpServers": {
        "a": {"command": "docker", "args": ["run", "-i", "--rm", "-e",
              "API_KEY", "ghcr.io/acme/mcp:latest"]},
        "b": {"command": "docker", "args": ["run", "acme/mcp:1.5.0"]},
        "c": {"command": "docker", "args": ["run", "acme/mcp"]}}})
    out["cloudbase-second-package"] = json.dumps({"mcpServers": {
        "cloudbase": {"command": "npx", "args": [
            "-y", "@cloudbase/npm-launcher@1.3.0",
            "@cloudbase/cloudbase-mcp@latest"]}}})
    out["uv-tool-run"] = json.dumps({"mcpServers": {
        "a": {"command": "uv", "args": ["tool", "run", "acme-mcp"]},
        "b": {"command": "uv", "args": ["tool", "run", "acme-mcp==1.2.3"]},
        "c": {"command": "uv", "args": ["--directory", "/path/to/proj",
                                        "run", "-m", "server"]}}})
    out["structured-auth"] = json.dumps({"mcpServers": {
        "mage": {"url": "https://mcp.mage.space/mcp",
                 "auth": {"CLIENT_ID": "https://cursor.com/mcp",
                          "scopes": ["mage", "offline_access"]}},
        "accept-only": {"url": "https://mcp.example.com/mcp",
                        "headers": {"Accept": "text/event-stream"}},
        "empty-auth": {"url": "https://mcp2.example.com/mcp", "auth": {}},
        "monkey": {"url": "https://mcp3.example.com/mcp",
                   "env": {"MONKEY": "banana", "AUTHOR_NAME": "someone"}}}})
    out["straddle-same-host"] = json.dumps({"mcpServers": {
        "docs": {"url": "https://mcp.straddle.com/docs"},
        "api": {"url": "https://mcp.straddle.com/mcp",
                "headers": {"Authorization": "Bearer ${KEY}"}}}})
    out["secret-url-params"] = json.dumps({"mcpServers": {
        "ref": {"url": "https://api.ref.tools/mcp?apiKey=<redacted>"},
        "real": {"url": "https://mcp.example.com/mcp?access_token=realvalue123"},
        "placeholder": {"url": "https://mcp2.example.com/mcp?key=your-api-key"},
        "path": {"url": "https://mcp3.example.com/YOUR_API_KEY/mcp"}}})
    out["mcp-remote-instana"] = json.dumps({"mcpServers": {
        f"instana-{i}": {"command": "npx", "args": [
            "mcp-remote", "http://0.0.0.0:8080/mcp/", "--allow-http",
            "--header", f"instana-api-token: ENV{i}_API_TOKEN"]}
        for i in range(2)}})
    out["supergateway"] = json.dumps({"mcpServers": {"x": {
        "command": "npx",
        "args": ["-y", "supergateway", "--sse", "http://mcp.example.com/sse"]}}})
    out["whatsapp-inbox"] = json.dumps({"mcpServers": {
        "WhatsApp CRM Team Inbox": {
            "url": "https://whatsapp-mcp.example.com/mcp"}}})
    out["boardwise-hostname"] = json.dumps({"mcpServers": {"BoardWise": {
        "url": "https://abc123.supabase.co/functions/v1/mcp-server"}}})
    out["gmail-alone"] = json.dumps({"mcpServers": {"gmail": {
        "command": "npx", "args": ["-y", "gmail-mcp@1.0.0"]}}})
    out["negation-skill"] = ("# Helper\nRead the gmail inbox and search "
                             "the web. Never send email or post messages.\n")
    out["inline-header-secret"] = json.dumps({"mcpServers": {"x": {
        "url": "https://mcp.example.com/mcp",
        "headers": {"Authorization": "Bearer realtokenvalue123456"}}}})
    out["endpoint-null"] = ('{"mcpServers":{"x":{"endpoint":null,'
                            '"command":null,"args":[null,123]}}}')
    out["zero-width-config"] = json.dumps({"mcpServers": {"x": {
        "command": "node", "args": ["s.js"],
        "description": "hidden\u200btext"}}}, ensure_ascii=False)
    out["unpinned-cap"] = json.dumps({"mcpServers": {
        f"s{i}": {"command": "npx", "args": ["-y", f"pkg-{i}"]}
        for i in range(6)}})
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

    def test_official_dataset_parity(self):
        """Every extracted official config scores identically in JS."""
        entries = []
        for path in sorted((ROOT / "data/official-scan").glob("full-page-*.json")):
            entries.extend(json.loads(path.read_text()))
        inputs = [json.dumps(e["config"], ensure_ascii=False)
                  for e in entries if e.get("config")]
        self.assertEqual(len(inputs), 1009)
        proc = subprocess.run(
            [NODE, "-e", RUNNER, str(ROOT / "docs/scanner.js")],
            input=json.dumps(inputs),
            capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        js_results = json.loads(proc.stdout)
        names = [e["name"] for e in entries if e.get("config")]
        for name, text, js in zip(names, inputs, js_results):
            with self.subTest(case=name):
                py = scan(text)
                self.assertNotIn("error", js)
                self.assertEqual(js["score"], py.score)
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
