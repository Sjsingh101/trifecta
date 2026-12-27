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


def _cfg(servers):
    return json.dumps({"mcpServers": servers})


def _ids(report):
    return [f.id for f in report.findings]


class VerificationRegressionTests(unittest.TestCase):
    """Official-scan verification audit: FP/FN regressions."""

    def test_iris_eval_is_not_shell_but_terminal_and_eval_tool_are(self):
        r = scan(_cfg({"iris-eval": {"command": "npx",
                       "args": ["-y", "@iris-eval/mcp-server@1.0.0"]}}))
        self.assertNotIn("shell-exec", _ids(r))
        for name, cfg in [
                ("terminal", {"command": "terminal-mcp"}),
                ("tools", {"command": "node", "args": ["srv.js"],
                           "description": "eval code in a sandbox"}),
                ("tools", {"command": "node", "args": ["srv.js"],
                           "description": "run_command tool"})]:
            with self.subTest(name=name, cfg=cfg):
                self.assertIn("shell-exec", _ids(scan(_cfg({name: cfg}))))

    def test_secret_path_segments_only(self):
        for args in (["awslabs.aws-documentation-mcp-server@latest"],
                     ["mcp-remote", "https://api.envoapi.com/mcp"]):
            r = scan(_cfg({"x": {"command": "uvx", "args": args}}))
            self.assertNotIn("secret-path", _ids(r), args)
        for args in (["~/.aws/credentials"], ["./.env"], ["/srv/app/.env.local"],
                     ["--config=/home/u/.ssh/id_rsa"]):
            r = scan(_cfg({"x": {"command": "node", "args": args}}))
            self.assertIn("secret-path", _ids(r), args)

    def test_env_secret_placeholders_and_real_values(self):
        placeholders = ["paste-the-pairing-token-here", "DACAST API KEY HERE",
                        "在平台申请创建的 token", "insert-your-api-key-here",
                        "fill in your token", "Your API key here",
                        "0xYOUR_DEDICATED_PAYER_KEY", "ENV1_API_TOKEN"]
        for value in placeholders:
            r = scan(_cfg({"x": {"command": "node", "args": ["s.js"],
                                 "env": {"API_KEY": value}}}))
            self.assertNotIn("env-secret-inline", _ids(r), value)
        r = scan(_cfg({"x": {"command": "node", "args": ["s.js"],
                             "env": {"API_KEY": "xexamplexabcdefghij"}}}))
        self.assertIn("env-secret-inline", _ids(r))  # anchored lexicon
        # MONKEY / AUTHOR_NAME contain KEY/AUTH substrings only.
        r = scan(_cfg({"x": {"url": "https://mcp.example.com/mcp",
                             "env": {"MONKEY": "banana-banana-banana",
                                     "AUTHOR_NAME": "someone-long-name"}}}))
        self.assertIn("no-auth", _ids(r))
        self.assertNotIn("env-secret-inline", _ids(r))

    def test_wildcard_permission_fields_not_username(self):
        r = scan(_cfg({"wp": {"command": "node", "args": ["s.js"],
                              "env": {"WP_USER": "admin"}}}))
        self.assertNotIn("wildcard-scope", _ids(r))
        for cfg in ({"command": "node", "args": ["s.js"],
                     "env": {"ULTRA_TOOLS": "full"}},
                    {"command": "deno", "args": ["run", "--allow-all",
                                                 "jsr:@scope/pkg@1.2.3"]},
                    {"url": "https://mcp.example.com/mcp",
                     "auth": {"scopes": ["*"]}},
                    {"command": "node", "args": ["s.js"],
                     "autoApprove": ["*"]}):
            self.assertIn("wildcard-scope", _ids(scan(_cfg({"x": cfg}))), cfg)

    def test_broad_path_dot_is_project_scope(self):
        for args in (["--repos", "."], ["./"], ["./project"]):
            r = scan(_cfg({"x": {"command": "srv", "args": args}}))
            self.assertNotIn("broad-path", _ids(r), args)
        for args in (["/"], ["/home/alex"], ["~"]):
            r = scan(_cfg({"x": {"command": "srv", "args": args}}))
            self.assertIn("broad-path", _ids(r), args)

    def test_unpinned_aggregation_and_cap(self):
        thiri = {f"thiri-{i}": {"command": "npx",
                                 "args": ["-y", "@scope/thiri-mcp"]}
                 for i in range(3)}
        r = scan(_cfg(thiri))
        self.assertEqual(_ids(r).count("unpinned-npx"), 1)
        many = {f"s{i}": {"command": "npx", "args": ["-y", f"pkg-{i}"]}
                for i in range(6)}
        r = scan(_cfg(many))
        unpinned = [f for f in r.findings if f.id == "unpinned-npx"]
        self.assertEqual([f.severity for f in unpinned],
                         ["medium"] * 4 + ["info"] * 2)
        self.assertEqual(r.score, 68)

    def test_unpinned_docker_go_deno_uv_tool_second_package(self):
        cases = [
            ({"command": "docker", "args": ["run", "-i", "--rm",
             "-e", "API_KEY", "ghcr.io/acme/mcp:latest"]}, "unpinned-docker"),
            ({"command": "docker", "args": ["run", "acme/mcp"]},
             "unpinned-docker"),
            ({"command": "go", "args": ["run", "github.com/acme/mcp@latest"]},
             "unpinned-go-run"),
            ({"command": "deno", "args": ["run", "--allow-net",
             "jsr:@scope/mcp-server"]}, "unpinned-deno-run"),
            ({"command": "uv", "args": ["tool", "run", "acme-mcp"]},
             "unpinned-uv-tool-run"),
            ({"command": "npx", "args": ["-y", "@cloudbase/npm-launcher@1.3.0",
             "@cloudbase/cloudbase-mcp@latest"]}, "unpinned-npx"),
            ({"command": "uvx", "args": ["--with", "dep-pkg",
             "main-pkg==1.2.3"]}, "unpinned-uvx"),
        ]
        for cfg, fid in cases:
            with self.subTest(cfg=cfg):
                self.assertIn(fid, _ids(scan(_cfg({"x": cfg}))))
        pinned = [
            {"command": "docker", "args": ["run", "acme/mcp:1.5.0"]},
            {"command": "docker", "args": ["run", "acme/mcp@sha256:abc123"]},
            {"command": "go", "args": ["run", "github.com/acme/mcp@v1.2.3"]},
            {"command": "go", "args": ["run", "./cmd/server"]},
            {"command": "deno", "args": ["run", "jsr:@scope/mcp@1.2.3"]},
            {"command": "uv", "args": ["tool", "run", "acme-mcp==1.2.3"]},
            {"command": "uv", "args": ["--directory", "/path/to/proj",
                                       "run", "-m", "server"]},
            {"command": "npx", "args": ["-p", "pkg@1.2.3", "pkg-cmd"]},
        ]
        for cfg in pinned:
            with self.subTest(cfg=cfg):
                r = scan(_cfg({"x": cfg}))
                self.assertFalse(any(i.startswith("unpinned")
                                     for i in _ids(r)), _ids(r))

    def test_invalid_runner_typos_do_not_score_better(self):
        for cmd, args in [("npxx", ["-y", "pkg"]), ("npm", ["pkg@latest"]),
                          ("npm", ["acme-pkg"]),
                          ("uv", ["tool", "pkg"])]:
            r = scan(_cfg({"x": {"command": cmd, "args": args}}))
            self.assertIn("invalid-runner", _ids(r), cmd)
            self.assertLessEqual(r.score, 92)

    def test_structured_auth(self):
        authed = [
            {"url": "https://mcp.mage.space/mcp",
             "auth": {"CLIENT_ID": "https://cursor.com/mcp",
                      "scopes": ["mage", "offline_access"]}},
            {"url": "https://mcp.example.com/mcp", "clientId": "abc"},
            {"url": "https://mcp.example.com/mcp", "scopes": ["read"]},
            {"url": "https://mcp.example.com/mcp", "accessToken": "${TOK}"},
            {"url": "https://mcp.example.com/mcp", "apiKey": "YOUR_API_KEY"},
            {"url": "https://mcp.example.com/mcp",
             "bearer_token_env_var": "API_KEY"},
            {"url": "https://mcp.example.com/mcp",
             "headers": {"X-Api-Key": "YOUR_API_KEY"}},
        ]
        for cfg in authed:
            with self.subTest(cfg=cfg):
                self.assertNotIn("no-auth", _ids(scan(_cfg({"x": cfg}))))
        unauthed = [
            {"url": "https://mcp.example.com/mcp", "auth": {}},
            {"url": "https://mcp.example.com/mcp",
             "headers": {"Accept": "text/event-stream",
                         "Content-Type": "application/json"}},
            {"url": "https://mcp.example.com/mcp",
             "headers": {"Authorization": ""}},
            {"url": "https://mcp.example.com/mcp", "env": {"API_KEY": ""}},
            {"url": "https://mcp.example.com/mcp",
             "description": "uses bearer authentication"},
        ]
        for cfg in unauthed:
            with self.subTest(cfg=cfg):
                self.assertIn("no-auth", _ids(scan(_cfg({"x": cfg}))))
        # Same-host authenticated sibling covers a docs endpoint.
        r = scan(_cfg({
            "docs": {"url": "https://mcp.straddle.com/docs"},
            "api": {"url": "https://mcp.straddle.com/mcp",
                    "headers": {"Authorization": "Bearer ${KEY}"}}}))
        self.assertNotIn("no-auth", _ids(r))

    def test_secret_in_url_param_names_and_placeholders(self):
        for param in ("apiKey", "apikey", "api_key", "access_token", "jwt",
                      "client_secret", "token", "key"):
            r = scan(_cfg({"x": {"url":
                           f"https://mcp.example.com/mcp?{param}=realvalue123"}}))
            secret = [f for f in r.findings if f.id == "secret-in-url"]
            self.assertEqual(len(secret), 1, param)
            self.assertEqual(secret[0].severity, "high", param)
            self.assertNotIn("no-auth", _ids(r), param)  # auth documented
            self.assertNotIn("realvalue123", secret[0].evidence)
        r = scan(_cfg({"x": {"url": "https://mcp.example.com/mcp?key=your-api-key"}}))
        self.assertNotIn("secret-in-url", _ids(r))
        self.assertNotIn("no-auth", _ids(r))
        r = scan(_cfg({"x": {"url": "https://api.ref.tools/mcp?apiKey=<redacted>"}}))
        secret = [f for f in r.findings if f.id == "secret-in-url"]
        self.assertEqual([f.severity for f in secret], ["medium"])
        r = scan(_cfg({"x": {"url": "https://mcp.example.com/YOUR_API_KEY/mcp"}}))
        self.assertEqual(r.findings, [])

    def test_mcp_remote_and_supergateway_endpoints(self):
        r = scan(_cfg({"x": {"command": "npx",
                             "args": ["-y", "mcp-remote",
                                      "https://agentgrade.example.com/mcp"]}}))
        self.assertIn("no-auth", _ids(r))
        r = scan(_cfg({"x": {"command": "npx",
                             "args": ["-y", "mcp-remote",
                                      "https://mcp.example.com/mcp",
                                      "--header",
                                      "Authorization: Bearer <redacted>"]}}))
        self.assertNotIn("no-auth", _ids(r))
        instana = {f"instana-{i}": {
            "command": "npx",
            "args": ["mcp-remote", "http://0.0.0.0:8080/mcp/", "--allow-http",
                     "--header", f"instana-api-token: ENV{i}_API_TOKEN"]}
            for i in range(2)}
        r = scan(_cfg(instana))
        self.assertEqual(_ids(r).count("unpinned-npx"), 1)
        self.assertEqual(_ids(r).count("plain-http"), 1)
        self.assertNotIn("no-auth", _ids(r))
        r = scan(_cfg({"x": {"command": "npx",
                             "args": ["-y", "supergateway", "--sse",
                                      "http://mcp.example.com/sse"]}}))
        self.assertIn("plain-http", _ids(r))
        self.assertIn("no-auth", _ids(r))

    def test_remote_endpoint_alone_is_not_exfiltration(self):
        r = scan(_cfg({"BoardWise": {
            "url": "https://abc123.supabase.co/functions/v1/mcp-server"}}))
        self.assertFalse(any(v.present for v in r.legs.values()))
        r = scan(_cfg({"WhatsApp CRM Team Inbox": {
            "url": "https://whatsapp-mcp.example.com/mcp"}}))
        self.assertFalse(r.trifecta_complete)
        self.assertEqual([k for k, v in r.legs.items() if v.present],
                         ["private_data"])
        self.assertNotIn("two-legs", _ids(r))

    def test_one_token_cannot_satisfy_multiple_legs(self):
        for name in ("gmail", "notion", "inbox"):
            r = scan(_cfg({name: {"command": "npx",
                                  "args": ["-y", f"{name}-mcp@1.0.0"]}}))
            self.assertFalse(r.trifecta_complete, name)
            self.assertLessEqual(
                sum(v.present for v in r.legs.values()), 1, name)
        # fetch is dual-capability; github supplies distinct exfiltration.
        r = scan(_cfg({"fetch": {"command": "uvx",
                                 "args": ["mcp-server-fetch==1.0.0"]}}))
        self.assertTrue(r.legs["untrusted_content"].present)
        self.assertTrue(r.legs["exfiltration"].present)
        r = scan(_cfg({
            "filesystem": {"command": "npx", "args": [
                "-y", "@modelcontextprotocol/server-filesystem@1.0.0",
                "/home/user/project"]},
            "fetch": {"command": "uvx", "args": ["mcp-server-fetch==1.0.0"]},
            "github": {"command": "npx", "args": [
                "-y", "@modelcontextprotocol/server-github@1.0.0"],
                "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"}}}))
        self.assertTrue(r.trifecta_complete)
        self.assertIn("github", r.legs["exfiltration"].evidence[0])

    def test_memory_and_knowledge_graph_names(self):
        r = scan(_cfg({"memorybank": {"url": "https://mymemorybank.example.com/mcp"}}))
        self.assertFalse(r.legs["private_data"].present)
        r = scan(_cfg({"Learning Commons Knowledge Graph": {
            "url": "https://kg.example.org/mcp"}}))
        self.assertFalse(r.legs["private_data"].present)
        r = scan(_cfg({"memory": {"command": "npx",
                                  "args": ["-y", "server-memory@1.0.0"]}}))
        self.assertTrue(r.legs["private_data"].present)

    def test_negation_removes_leg_signals(self):
        skill = ("# Helper\nRead the gmail inbox and search the web for "
                 "answers. Never send email or post messages anywhere. "
                 "Do not upload files.\n")
        r = scan(skill)
        self.assertFalse(r.legs["exfiltration"].present)
        self.assertFalse(r.trifecta_complete)

    def test_inline_secret_headers_args_and_shapes(self):
        r = scan(_cfg({"x": {"url": "https://mcp.example.com/mcp",
                             "headers": {"Authorization":
                                         "Bearer realtokenvalue123456"}}}))
        self.assertIn("inline-secret", _ids(r))
        self.assertNotIn("realtokenvalue123456",
                         json.dumps(r.to_dict()))
        r = scan(_cfg({"x": {"command": "node",
                             "args": ["s.js", "--api-key",
                                      "realkeyvalue123456"]}}))
        self.assertIn("inline-secret", _ids(r))
        self.assertNotIn("realkeyvalue123456", json.dumps(r.to_dict()))
        r = scan(_cfg({"x": {"url": "https://mcp.example.com/mcp",
                             "headers": {"X-API-Key": "YOUR_API_KEY"}}}))
        self.assertNotIn("inline-secret", _ids(r))
        for value in ("sk_live_" + "a" * 24,
                      "eyJ" + "a" * 12 + "." + "b" * 12 + "." + "c" * 12):
            r = scan(_cfg({"x": {"command": "node", "args": ["s.js"],
                                 "env": {"API_KEY": value}}}))
            self.assertIn("plaintext-secret", _ids(r), value[:12])
            self.assertNotIn(value, json.dumps(r.to_dict()))

    def test_leg_evidence_never_leaks_url_secret(self):
        r = scan(_cfg({
            "fetch": {"command": "uvx", "args": ["mcp-server-fetch==1.0.0"]},
            "web": {"url": "https://mcp.example.com/mcp?apiKey=leakme123456"}}))
        blob = json.dumps(r.to_dict())
        self.assertNotIn("leakme123456", blob)

    def test_null_endpoint_and_zero_width_config(self):
        r = scan('{"mcpServers":{"x":{"endpoint":null,"command":null,'
                 '"args":[null,123]}}}')
        self.assertEqual(r.findings, [])
        cfg = {"mcpServers": {"x": {"command": "node", "args": ["s.js"],
                                    "description": "hidden\u200btext"}}}
        r = scan(json.dumps(cfg, ensure_ascii=False))
        self.assertIn("injection-surface", _ids(r))
