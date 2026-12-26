"use strict";
/* Trifecta scanner, client-side port of app/scanner.py.
   Static analysis only. Runs entirely in the browser: pasted text
   never leaves the page. Parity with the Python engine is tested
   in tests/test_js_parity.py (score, grade, legs, finding ids). */
(function (global) {
  const SEVERITY_POINTS = { critical: 25, high: 15, medium: 8, low: 3, info: 0 };
  const SIGNALS = {
    private_data: [
      /filesystem|read[_ -]?file|list[_ -]?directory|get[_ -]?file/i,
      /postgres|mysql|sqlite|mongodb|redis|database|supabase|snowflake|bigquery/i,
      /gmail|inbox|email[_ -]?(read|search|list)|google[_ -]?drive|notion|confluence|slack[_ -]?(history|read|search)/i,
      /memory|knowledge[_ -]?graph|vector[_ -]?store|embeddings?/i,
      /\.env\b|\.ssh\b/i,
      /customer|private[_ -]?repo|internal[_ -]?(doc|wiki|api)/i,
    ],
    untrusted_content: [
      /fetch|web[_ -]?(search|scrape|browse)|browser|puppeteer|playwright|selenium/i,
      /brave[_ -]?search|tavily|\bexa\b|search[_ -]?the[_ -]?web|rss|news[_ -]?feed/i,
      /github[_ -]?(issue|pull|pr)|issue[_ -]?body|pull[_ -]?request/i,
      /inbox|incoming[_ -]?email|support[_ -]?ticket|uploaded[_ -]?file|webpage|url[_ -]?content/i,
      /gmail|slack|discord|notion|confluence|jira|linear|zendesk|intercom/i,
    ],
    exfiltration: [
      /send[_ -]?(email|message|slack)|post[_ -]?(message|comment)|webhook|upload/i,
      /http[_ -]?(post|put|request)|curl|wget|fetch[_ -]?url|arbitrary[_ -]?url/i,
      /create[_ -]?(issue|pull[_ -]?request|comment|gist)|git[_ -]?push|publish/i,
      /markdown[_ -]?image|image[_ -]?url|external[_ -]?link/i,
      /\bfetch\b|gmail|slack|discord|telegram|smtp|sendgrid|twilio/i,
    ],
    shell_exec: [
      /\b(shell|bash|zsh|terminal)\b|exec(ute)?[_ -]?(command|code)|run[_ -]?command|subprocess|command[_ -]?line/i,
      /code[_ -]?(execution|interpreter)|python[_ -]?repl|\beval\b/i,
    ],
    fs_write: [
      /write[_ -]?file|edit[_ -]?file|delete[_ -]?file|move[_ -]?file|create[_ -]?directory|apply[_ -]?patch/i,
    ],
    network_egress: [
      /https?:\/\/|fetch|curl|wget|websocket|api[_ -]?call|outbound|egress/i,
    ],
    mutation: [
      /write|update|delete|create|send|post|edit|move|insert|drop|truncate|modify|publish|push|merge|close[_ -]?issue/i,
    ],
  };
  const INJECTION_PATTERNS = [
    [/ignore (all )?(previous|prior|above) instructions/i, "Instruction-override language"],
    [/do not (tell|inform|mention to) the user/i, "Concealment instruction"],
    [/you (must|should) (always|never|immediately)/i, "Imperative behaviour instruction in tool/skill text"],
    [/<!--[\s\S]*?-->/i, "HTML comment (can hide instructions from human reviewers)"],
    [/[\u200b\u200c\u200d\ufeff]/i, "Zero-width / invisible unicode characters"],
    [/\b(system prompt|developer message|initial instructions)\b/i, "References system/developer instructions"],
    [/(send|post|upload|exfiltrate).{0,40}(to|at)\s+https?:\/\//i, "Instruction to send data to a URL"],
    [/curl[^\n|]*\|\s*(bash|sh)\b/i, "curl | shell install pattern"],
  ];
  const SECRET_VALUE_RE = /(sk-[A-Za-z0-9_\-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9\-]{10,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/;
  const BROAD_PATHS = new Set(["/", "~", "~/", "/home", "/Users", "C:\\", "*", ".", "./"]);
  const READONLY_RE = /read[-_ ]?only|readonly|read only mode/i;
  const PLACEHOLDER_RE = /(your[-_ ]|optional[-_ ]|example|placeholder|redacted|changeme|replace[-_ ]?me|xxx+|<[^>]+>|\$\{)/i;
  function isPlaceholder(v) { return PLACEHOLDER_RE.test(v || ""); }
  function isLoopbackUrl(url) { return /^https?:\/\/(localhost|127\.\d+\.\d+\.\d+|\[::1\])([:/]|$)/i.test(url); }

  function redact(text) {
    text = text.replace(new RegExp(SECRET_VALUE_RE.source, "g"), "[REDACTED-SECRET]");
    text = text.replace(/(Bearer\s+)[A-Za-z0-9._\-]{8,}/g, "$1[REDACTED]");
    text = text.replace(/((?:password|passwd|secret|token|api[_-]?key|access[_-]?key|auth)["']?\s*(?:=|:|\s)\s*["']?)([^\s"',}\]]+)/gi, "$1[REDACTED]");
    text = text.replace(/(https?:\/\/)[^/@\s]+@/g, "$1[REDACTED]@");
    text = text.replace(/([?&](?:token|key|secret|password)=)[^&\s]+/gi, "$1[REDACTED]");
    return text.trim().slice(0, 220);
  }
  function matches(category, text) {
    const hits = [];
    for (const pat of SIGNALS[category]) {
      const m = text.match(pat);
      if (m) hits.push(m[0]);
    }
    return hits;
  }
  function isObj(v) { return v !== null && typeof v === "object" && !Array.isArray(v); }
  function parseInput(rawIn) {
    const raw = rawIn.trim();
    if (!raw) throw new Error("Empty input. Paste an MCP config, a SKILL.md, or a tool list.");
    let data = null;
    try { data = JSON.parse(raw); } catch (e) { data = null; }
    if (isObj(data)) {
      let serversObj = null;
      for (const key of ["mcpServers", "mcp_servers", "servers", "mcp"]) {
        if (isObj(data[key])) { serversObj = data[key]; break; }
      }
      if (serversObj === null && ("command" in data || "url" in data || "args" in data)) {
        serversObj = { server: data };
      }
      if (serversObj && Object.keys(serversObj).length) {
        const servers = Object.entries(serversObj).map(([name, cfg]) => {
          const c = isObj(cfg) ? cfg : { value: cfg };
          return { name: String(name), text: JSON.stringify(c), config: c };
        });
        return ["mcp_config", servers];
      }
      return ["tool_list", [{ name: "tools", text: raw, config: {} }]];
    }
    if (Array.isArray(data)) return ["tool_list", [{ name: "tools", text: raw, config: {} }]];
    if (/^#{1,3}\s|SKILL|frontmatter|^---/m.test(raw) || raw.split(/\s+/).filter(Boolean).length > 25) {
      return ["skill_md", [{ name: "skill", text: raw, config: {} }]];
    }
    return ["tool_list", [{ name: "tools", text: raw, config: {} }]];
  }

  const RUNNER_VALUE_FLAGS = new Set(["--package", "-p", "--from", "--with", "--spec", "--python", "--registry", "--cache", "--prefix", "--cwd", "--dir", "-C"]);
  const RUNNER_PACKAGE_FLAGS = new Set(["--package", "-p", "--from", "--spec"]);
  const NPM_SUBCOMMANDS = new Set(["exec", "x", "run", "run-script", "start", "test", "install", "i", "ci", "init", "create", "add", "remove", "update", "list", "ls", "view", "info", "pack", "publish", "version", "help", "config", "cache", "audit", "outdated", "why", "link", "unlink", "root", "bin", "prefix", "get", "set", "pkg", "doctor", "fund", "explore"]);
  function runnerTokens(cmd, args) {
    const tokens = [];
    for (const part of [cmd].concat(args)) {
      for (let tok of String(part).trim().split(/\s+/)) {
        tok = tok.replace(/^["'`,;]+|["'`,;]+$/g, "");
        if (tok) tokens.push(tok);
      }
    }
    return tokens;
  }
  function baseCommand(tok) {
    return tok.split(/[/\\]/).pop().toLowerCase().replace(/\.(exe|cmd|bat|ps1)$/, "");
  }
  function packageAfter(tokens, start) {
    let i = start, noInstall = false;
    while (i < tokens.length) {
      const tok = tokens[i], low = tok.toLowerCase();
      if (low === "--") { i += 1; continue; }
      if (low === "--no-install" || low === "--no_install") { noInstall = true; i += 1; continue; }
      if (RUNNER_PACKAGE_FLAGS.has(low)) return [i + 1 < tokens.length ? tokens[i + 1] : null, noInstall];
      if ([...RUNNER_PACKAGE_FLAGS].some((f) => low.startsWith(f + "="))) return [tok.split("=").slice(1).join("="), noInstall];
      if (RUNNER_VALUE_FLAGS.has(low)) { i += 2; continue; }
      if ([...RUNNER_VALUE_FLAGS].some((f) => low.startsWith(f + "="))) { i += 1; continue; }
      if (tok.startsWith("-")) { i += 1; continue; }
      return [tok, noInstall];
    }
    return [null, noInstall];
  }
  function isPinnedPackage(pkg) {
    if (!pkg) return true;
    const low = pkg.toLowerCase();
    if (["./", "../", "/", "~", "file:", "link:", "workspace:"].some((p) => low.startsWith(p))) return true;
    if (pkg.includes("==")) return /==\d/.test(pkg);
    return /@\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(pkg);
  }
  function runnerFindings(cmd, args) {
    const tokens = runnerTokens(cmd, args);
    const out = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const base = baseCommand(tokens[i]);
      const nxt = i + 1 < tokens.length ? tokens[i + 1].toLowerCase() : "";
      let runner = null;
      if (base === "npx") runner = ["unpinned-npx", "npx", i + 1];
      else if (base === "npm" && (nxt === "exec" || nxt === "x")) runner = ["unpinned-npm-exec", "npm exec", i + 2];
      else if ((base === "pnpm" || base === "yarn") && nxt === "dlx") runner = ["unpinned-" + base + "-dlx", base + " dlx", i + 2];
      else if (base === "bunx" || (base === "bun" && nxt === "x")) runner = ["unpinned-bunx", "bunx", base === "bunx" ? i + 1 : i + 2];
      else if (base === "uvx") runner = ["unpinned-uvx", "uvx", i + 1];
      else if (base === "pipx" && nxt === "run") runner = ["unpinned-pipx-run", "pipx run", i + 2];
      else if (base === "npm" && (nxt === "-y" || nxt === "--yes")) {
        const [pkg] = packageAfter(tokens, i + 1);
        if (pkg) out.push(["invalid-runner", "npm -y"]);
        continue;
      } else if (base === "npm" && nxt && !nxt.startsWith("-") && !NPM_SUBCOMMANDS.has(nxt) && (nxt.includes("/") || nxt.startsWith("@"))) {
        out.push(["invalid-runner", "npm"]);
        continue;
      }
      if (runner) {
        const [fid, label, start] = runner;
        const [pkg, noInstall] = packageAfter(tokens, start);
        if (pkg && !noInstall && !isPinnedPackage(pkg)) out.push([fid, label]);
      }
    }
    const seen = new Set(), unique = [];
    for (const [fid, label] of out) if (!seen.has(fid)) { seen.add(fid); unique.push([fid, label]); }
    return unique;
  }

  function scan(rawIn) {
    const [inputType, servers] = parseInput(rawIn);
    const findings = [];
    const legs = {
      private_data: { present: false, evidence: [] },
      untrusted_content: { present: false, evidence: [] },
      exfiltration: { present: false, evidence: [] },
    };
    let checks = 0;
    const noAuthEndpoints = [];
    function add(id, title, severity, category, server, evidence, remediation) {
      findings.push({ id, title, severity, category, server, evidence: redact(evidence), remediation });
    }
    for (const srv of servers) {
      const name = srv.name, text = srv.text, cfg = srv.config;
      const low = text.toLowerCase();
      checks += 12;
      for (const legName of Object.keys(legs)) {
        const hits = matches(legName, name + " " + text);
        if (hits.length) {
          legs[legName].present = true;
          legs[legName].evidence.push(name + ": " + [...new Set(hits)].sort().slice(0, 4).join(", "));
        }
      }
      const cmd = String(cfg.command ?? "");
      const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
      const url = String(cfg.url || cfg.serverUrl || cfg.httpUrl || cfg.endpoint || "");
      const env = isObj(cfg.env) ? cfg.env : {};
      const headers = isObj(cfg.headers) ? cfg.headers : {};

      if (matches("shell_exec", name + " " + text).length || ["bash", "sh", "zsh"].includes(cmd)) {
        add("shell-exec", "Shell / code execution capability", "critical", "execution", name,
          (name + ": " + cmd + " " + args.join(" ")).trim() || text.slice(0, 160),
          "Remove shell tools from agent sessions that also touch private data or untrusted content. If required, sandbox it (container, no network, read-only FS) and allowlist commands.");
      }
      if (matches("fs_write", text).length) {
        add("fs-write", "Filesystem write / delete capability", "high", "filesystem", name, text.slice(0, 180),
          "Scope writes to a single project directory, require human approval for deletes, and keep a git-backed undo path.");
      }
      for (const a of args) {
        if (BROAD_PATHS.has(a) || /^(\/home\/[^/]+|\/Users\/[^/]+|~)\/?$/.test(a)) {
          add("broad-path", "Over-broad filesystem scope", "critical", "filesystem", name, "argument: " + a,
            "Point filesystem servers at the narrowest project directory, never home or root. Home scope exposes .env, .ssh and browser profiles.");
        }
        if (/(\.env|\.ssh|\.aws|credentials)/i.test(a)) {
          add("secret-path", "Config references secret-bearing paths", "high", "secrets", name, "argument: " + a,
            "Exclude secret paths explicitly; assume anything readable by a tool can be exfiltrated by injection.");
        }
      }
      const joined = [cmd].concat(args).join(" ");
      for (const [fid, label] of runnerFindings(cmd, args)) {
        if (fid === "invalid-runner") {
          add(fid, "Invalid package runner (" + label + " does not run a package; use npx or npm exec)", "medium", "supply_chain", name, joined.slice(0, 180),
            "Use a real runner (npx / npm exec / pnpm dlx / bunx / uvx) with an exact pinned version (package@x.y.z). A mistyped runner must not look safer than the correct command.");
        } else {
          add(fid, "Unpinned package auto-install (" + label + ", no version)", "medium", "supply_chain", name, joined.slice(0, 180),
            "Pin exact versions (package@x.y.z) and review changelogs before upgrading; tool lists can drift between approvals.");
        }
      }
      if (/curl[^\n|]*\|\s*(bash|sh)\b/.test(text)) {
        add("curl-pipe-shell", "curl | shell install pattern", "critical", "supply_chain", name, text.slice(0, 180),
          "Never pipe remote scripts into a shell. Download, inspect, checksum, then run.");
      }
      if (url) {
        const loopback = isLoopbackUrl(url);
        const host = url.includes("://") ? url.split("/")[2] : url;
        const templateHost = /(^your[-_]|<|_host|placeholder)/i.test(host);
        if (!loopback && !templateHost) {
          legs.exfiltration.present = true;
          legs.exfiltration.evidence.push(name + ": remote endpoint " + url);
        }
        const hasAuth = Object.keys(headers).length > 0 ||
          Object.keys(env).some((k) => /token|key|auth/i.test(k)) ||
          /authorization|bearer|api[-_]?key/.test(low);
        if (url.startsWith("http://") && !loopback && !templateHost) {
          add("plain-http", "Remote MCP endpoint over plain HTTP", "high", "network", name, url,
            "Use HTTPS; plain HTTP lets anyone on the path read tool calls and inject responses.");
        }
        if (!hasAuth && !loopback && !templateHost) noAuthEndpoints.push(url);
        const mSecret = url.match(/[?&](token|key|secret|password)=([^&\s]*)/i);
        if (mSecret) {
          add("secret-in-url", "Secret passed in URL query string",
            isPlaceholder(mSecret[2]) ? "medium" : "high", "secrets", name, url,
            "Move secrets to headers/env; URLs leak into logs, history and screenshots.");
        }
      }
      if (SECRET_VALUE_RE.test(text)) {
        add("plaintext-secret", "Plaintext secret value in pasted config", "critical", "secrets", name,
          "secret-shaped value detected (redacted in this report)",
          "Rotate this secret if it was shared anywhere, then reference it via environment/secret manager instead of inline config.");
      }
      for (const [k, v] of Object.entries(env)) {
        if (/token|key|secret|password/i.test(String(k)) && typeof v === "string" && v.length > 12 && !v.startsWith("${") && !isPlaceholder(v)) {
          add("env-secret-inline", "Inline secret in env var " + k, "medium", "secrets", name,
            k + "=[redacted, " + v.length + " chars]",
            "Reference secrets from your OS keychain/secret manager; inline values end up in dotfile repos and backups.");
        }
      }
      if (/"(\*|all|admin|full[_ -]?access)"|allow[_ -]?all|dangerously|skip[_ -]?permissions|yolo/.test(low)) {
        add("wildcard-scope", "Wildcard / admin / skip-permissions scope", "high", "permissions", name, text.slice(0, 180),
          "Replace wildcards with an explicit tool allowlist. Re-approve when the tool list changes.");
      }
      if (/--privileged|docker.*-v\s+\/:\/|--network[= ]host/.test(joined)) {
        add("privileged-container", "Privileged container / host network / root mount", "critical", "execution", name, joined.slice(0, 180),
          "Drop --privileged and host mounts; a compromised tool should not equal host compromise.");
      }
      if (READONLY_RE.test(text) && matches("mutation", text.replace(/read[-_ ]?only/gi, "")).length) {
        add("readonly-mutates", "Claims read-only but exposes mutating tools", "high", "permissions", name, text.slice(0, 200),
          "Verify read-only at the tool level, not the label. Labels are not enforcement; check the actual tool list.");
      }
      for (const [pat, label] of INJECTION_PATTERNS) {
        const m = text.match(pat);
        if (m) {
          const sev = (label.includes("Concealment") || label.includes("send data")) ? "high" : "medium";
          add("injection-surface", "Prompt-injection surface: " + label, sev, "injection", name, m[0].slice(0, 180),
            "Treat tool descriptions and SKILL.md as untrusted code: review diffs, pin versions, and strip instruction-like text you did not write.");
          checks += 1;
        }
      }
    }
    if (noAuthEndpoints.length) {
      add("no-auth", "Remote MCP endpoint(s) with no visible authentication",
        "medium", "auth", "session",
        noAuthEndpoints.length + " endpoint(s), e.g. " + noAuthEndpoints[0],
        "Check the auth model before connecting: many remote servers use OAuth on first connect, which config text does not show. If there is no OAuth or scoped token, do not connect it to private data.");
    }
    const present = Object.keys(legs).filter((k) => legs[k].present);
    const trifecta = present.length === 3;
    if (trifecta) {
      add("lethal-trifecta", "Lethal trifecta complete in one session", "critical", "trifecta", "session",
        "private data + untrusted content + external communication all present",
        "Break one leg: split sessions (reader vs writer), allowlist egress domains, or remove private-data tools when processing untrusted content.");
    } else if (present.length === 2) {
      add("two-legs", "Two trifecta legs present — one tool away from exfiltration risk", "medium", "trifecta", "session",
        present.join(" + "),
        "Before adding another server, check which leg it completes. The dangerous combination is a session property, not a single-server bug.");
    }
    const seen = new Set(), unique = [];
    for (const f of findings) {
      const key = f.id + "\0" + f.server + "\0" + f.evidence;
      if (!seen.has(key)) { seen.add(key); unique.push(f); }
    }
    unique.sort((a, b) => SEVERITY_POINTS[b.severity] - SEVERITY_POINTS[a.severity]);
    let score = 100 - unique.reduce((s, f) => s + SEVERITY_POINTS[f.severity], 0);
    score = Math.max(0, Math.min(100, score));
    const grade = score >= 90 ? "A" : score >= 80 ? "B" : score >= 65 ? "C" : score >= 50 ? "D" : "F";
    const risk = { A: "Low", B: "Moderate", C: "Elevated", D: "High", F: "Critical" }[grade];
    let summary;
    if (trifecta) summary = "All three lethal-trifecta legs are present in one session. A single prompt injection in untrusted content could direct this agent to read private data and send it out. Break one leg before shipping.";
    else if (present.length === 2) summary = "Two of three trifecta legs present. Manageable today — but adding one more server could complete the exfiltration path. Check the findings before you connect anything else.";
    else if (unique.length) summary = "No complete trifecta, but the findings below are worth fixing before this config touches real data.";
    else summary = "No significant config risks detected by static checks. Static analysis cannot prove safety — keep scopes narrow and re-scan on change.";
    return {
      score, grade, risk, input_type: inputType,
      servers: servers.map((s) => s.name), legs,
      trifecta_complete: trifecta, findings: unique, summary, checks_run: checks,
    };
  }
  const api = { scan, redact };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  global.TrifectaScanner = api;
})(typeof window !== "undefined" ? window : globalThis);
