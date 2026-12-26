import json
import pathlib
import unittest

from app.scanner import scan

ROOT = pathlib.Path(__file__).resolve().parent.parent


def sample(name):
    return (ROOT / "samples" / name).read_text()


class ScannerTests(unittest.TestCase):
    def test_safe_config_scores_high(self):
        r = scan(sample("safe.json"))
        self.assertGreaterEqual(r.score, 90)
        self.assertFalse(r.trifecta_complete)

    def test_typical_dev_setup_completes_trifecta(self):
        r = scan(sample("risky.json"))
        self.assertTrue(r.trifecta_complete)
        self.assertLess(r.score, 65)

    def test_lethal_config_is_critical(self):
        r = scan(sample("lethal.json"))
        self.assertEqual(r.grade, "F")
        ids = {f.id for f in r.findings}
        self.assertIn("shell-exec", ids)
        self.assertIn("plaintext-secret", ids)
        self.assertIn("no-auth", ids)

    def test_secrets_are_redacted_in_evidence(self):
        r = scan(sample("lethal.json"))
        blob = json.dumps(r.to_dict())
        self.assertNotIn("sk-live-example", blob)

    def test_risky_skill_flagged(self):
        r = scan(sample("risky-skill.md"))
        self.assertTrue(r.trifecta_complete)
        self.assertTrue(any(f.id == "injection-surface" for f in r.findings))

    def test_safe_skill_clean(self):
        r = scan(sample("safe-skill.md"))
        self.assertEqual(r.findings, [])

    def test_empty_input_rejected(self):
        with self.assertRaises(ValueError):
            scan("   ")

    def test_home_path_flagged_broad(self):
        cfg = json.dumps({"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/home/alex"]}}})
        r = scan(cfg)
        self.assertTrue(any(f.id == "broad-path" for f in r.findings))

    def test_pinned_package_not_flagged_unpinned(self):
        r = scan(sample("safe.json"))
        self.assertFalse(any(f.id.startswith("unpinned") for f in r.findings))

    def test_public_configs_all_scan(self):
        data = json.loads((ROOT / "data/public_configs.json").read_text())
        self.assertGreaterEqual(len(data), 10)
        for entry in data:
            r = scan(json.dumps(entry["config"]))
            self.assertTrue(0 <= r.score <= 100, entry["name"])


    def test_npm_typo_does_not_score_better_than_npx(self):
        def cfg(cmd):
            return json.dumps({"mcpServers": {
                "filesystem": {"command": cmd, "args": ["-y", "@modelcontextprotocol/server-filesystem", "/home/user/project"]},
                "fetch": {"command": "uvx", "args": ["mcp-server-fetch"]},
                "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"],
                           "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"}}}})
        npx, npm = scan(cfg("npx")), scan(cfg("npm"))
        self.assertEqual(npx.score, 51)
        self.assertLessEqual(npm.score, 51)
        self.assertTrue(any(f.id == "invalid-runner" and f.server == "filesystem"
                            for f in npm.findings))

    def test_unpinned_runner_variants_flagged(self):
        cases = [
            ("npm", ["exec", "--yes", "--", "@scope/pkg"], "unpinned-npm-exec"),
            ("npm", ["x", "pkg@latest"], "unpinned-npm-exec"),
            ("pnpm", ["dlx", "pkg"], "unpinned-pnpm-dlx"),
            ("yarn", ["dlx", "pkg"], "unpinned-yarn-dlx"),
            ("bunx", ["pkg"], "unpinned-bunx"),
            ("pipx", ["run", "pkg"], "unpinned-pipx-run"),
        ]
        for cmd, args, fid in cases:
            with self.subTest(cmd=cmd, args=args):
                r = scan(json.dumps({"mcpServers": {"x": {"command": cmd, "args": args}}}))
                self.assertIn(fid, {f.id for f in r.findings})

    def test_pinned_runners_not_flagged(self):
        cases = [
            ("npx", ["-y", "pkg@1.2.3"]),
            ("npx", ["-y", "@scope/pkg@1.2.3"]),
            ("npm", ["exec", "--", "pkg@1.2.3"]),
            ("pnpm", ["dlx", "pkg@1.2.3"]),
            ("uvx", ["pkg==1.2.3"]),
            ("pipx", ["run", "pkg==1.2.3"]),
            ("npx", ["--no-install", "pkg"]),
        ]
        for cmd, args in cases:
            with self.subTest(cmd=cmd, args=args):
                r = scan(json.dumps({"mcpServers": {"x": {"command": cmd, "args": args}}}))
                self.assertFalse(any(f.id.startswith(("unpinned", "invalid-runner"))
                                     for f in r.findings))

    def test_server_url_key_recognised_as_remote(self):
        cfg = '{"mcpServers":{"x":{"serverUrl":"https://example.com/mcp"}}}'
        r = scan(cfg)
        self.assertTrue(any(f.id == "no-auth" for f in r.findings))

    def test_retrieval_is_not_shell_exec(self):
        cfg = json.dumps({"mcpServers": {"awslabs.bedrock-kb-retrieval-mcp-server": {
            "command": "uvx", "args": ["awslabs.bedrock-kb-retrieval-mcp-server@latest"],
            "env": {"KB_INCLUSION_TAG_KEY": "optional-tag-key-to-filter-kbs"}}}})
        r = scan(cfg)
        ids = {f.id for f in r.findings}
        self.assertNotIn("shell-exec", ids)
        self.assertNotIn("env-secret-inline", ids)

    def test_loopback_http_not_flagged(self):
        cfg = json.dumps({"mcpServers": {"eagle": {"url": "http://localhost:41596/mcp"}}})
        r = scan(cfg)
        self.assertEqual(r.findings, [])
        self.assertFalse(any(v.present for v in r.legs.values()))

    def test_multi_endpoint_no_auth_aggregated_medium(self):
        cfg = json.dumps({"mcpServers": {f"s{i}": {"url": f"https://mcp{i}.example.com/mcp"} for i in range(6)}})
        r = scan(cfg)
        no_auth = [f for f in r.findings if f.id == "no-auth"]
        self.assertEqual(len(no_auth), 1)
        self.assertEqual(no_auth[0].severity, "medium")
        self.assertGreaterEqual(r.score, 90)

    def test_remote_endpoint_alone_not_untrusted_content(self):
        cfg = json.dumps({"mcpServers": {"supabase": {"url": "https://mcp.supabase.com/mcp"}}})
        r = scan(cfg)
        self.assertFalse(r.trifecta_complete)
        self.assertFalse(r.legs["untrusted_content"].present)

    def test_placeholder_env_secret_not_flagged(self):
        cfg = json.dumps({"mcpServers": {"thiri": {"command": "npx",
            "args": ["-y", "@bluesprincemedia/thiri-mcp@1.0.0"],
            "env": {"THIRI_API_KEY": "sk_live_your_key"}}}})
        r = scan(cfg)
        self.assertNotIn("env-secret-inline", {f.id for f in r.findings})


if __name__ == "__main__":
    unittest.main()

class RedactionTests(unittest.TestCase):
    def test_generic_password_redacted_in_evidence(self):
        cfg = '{"mcpServers":{"x":{"command":"bash","args":["-c","run --password hunter2supersecretvalue --allow-all"]}}}'
        report = scan(cfg)
        for f in report.findings:
            self.assertNotIn("hunter2supersecretvalue", f.evidence)

    def test_url_token_and_userinfo_redacted(self):
        cfg = '{"mcpServers":{"x":{"url":"https://user:passvalue123@example.com/mcp?token=tokvalue123456"}}}'
        report = scan(cfg)
        for f in report.findings:
            self.assertNotIn("passvalue123", f.evidence)
            self.assertNotIn("tokvalue123456", f.evidence)
