"use strict";
/* Trifecta scanner, client-side port of app/scanner.py.
   Static analysis only. Runs entirely in the browser: pasted text
   never leaves the page. Parity with the Python engine is tested
   in tests/test_js_parity.py (score, grade, legs, finding ids).
   Verification-driven rules mirror the Python docstring: remote
   endpoint alone is not exfiltration, one token cannot satisfy
   multiple legs (fetch is dual-capability), auth is structural,
   mcp-remote/supergateway args are remote endpoints, unpinned
   installs aggregate per config per runner/package with a cap. */
(function (global) {
  const SEVERITY_POINTS = { critical: 25, high: 15, medium: 8, low: 3, info: 0 };
  const SIGNALS = {
    private_data: [
      /filesystem|read[_ -]?file|list[_ -]?directory|get[_ -]?file/i,
      /\b(postgres|mysql|sqlite|mongodb|redis|database|supabase|snowflake|bigquery)\b/i,
      /\bgmail\b|\binbox\b|email[_ -]?(read|search|list)|google[_ -]?(drive|calendar|docs|sheets)|\bgdrive\b|dropbox|onedrive/i,
      /\bnotion\b|\bconfluence\b|slack[_ -]?(history|read|search)|discord[_ -]?(history|read|search)/i,
      /\bmemory\b|customer|private[_ -]?(repo|doc|wiki|api|knowledge)|internal[_ -]?(doc|wiki|api|knowledge)/i,
      /(?<![\w.-])\.(env|ssh)(?![\w-])/i,
    ],
    untrusted_content: [
      /\bfetch\b|web[_ -]?(search|scrape|scraping|browse|content)|browser|puppeteer|playwright|selenium|scraper|scraping/i,
      /brave[_ -]?search|tavily|\bexa\b|search[_ -]?the[_ -]?web|\brss\b|news[_ -]?feed/i,
      /github[_ -]?(issue|pull|pr)|gitlab[_ -]?(issue|merge)|issue[_ -]?body|pull[_ -]?request/i,
      /\binbox\b|incoming[_ -]?email|support[_ -]?ticket|uploaded[_ -]?file|webpage|url[_ -]?content/i,
      /(gmail|slack|discord|notion|confluence|jira|linear|zendesk|intercom)[_ -]?(history|read|search|messages?|channels?|pages?|tickets?|issues?)/i,
    ],
    exfiltration: [
      /send[_ -]?(email|mail|message|sms|notification|slack|discord|telegram|whatsapp)|post[_ -]?(message|comment|to|webhook)|webhook|upload/i,
      /http[_ -]?(post|put|request)|curl|wget|fetch[_ -]?url|arbitrary[_ -]?url|\bfetch\b/i,
      /create[_ -]?(issue|pull[_ -]?request|comment|gist|page|message)|git[_ -]?push|publish|\bgithub\b|\bgitlab\b/i,
      /markdown[_ -]?image|image[_ -]?url|external[_ -]?link|outbound|egress|exfiltrat\w*/i,
      /\bsmtp\b|sendgrid|twilio/i,
    ],
    shell_exec: [
      /\b(shell|bash|zsh|terminal)\b|exec(ute)?[_ -]?(command|code)|run[_ -]?command|subprocess|command[_ -]?line/i,
      /code[_ -]?(execution|interpreter)|python[_ -]?repl|javascript[_ -]?repl/i,
      /(?<![-\w])eval(?![-\w])|eval[_ -](code|command|script|js|python)/i,
    ],
    fs_write: [
      /write[_ -]?file|edit[_ -]?file|delete[_ -]?file|move[_ -]?file|create[_ -]?directory|apply[_ -]?patch/i,
    ],
    mutation: [
      /(?<![a-z])(write|update|delete|create|send|post|edit|move|insert|drop|truncate|modify|publish|push|merge)(?![a-z])|close[_ -]?issue/i,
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
  const SECRET_VALUE_RE = /(sk-[A-Za-z0-9_\-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|ghu_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_\-]{16,}|xox[baprs]-[A-Za-z0-9\-]{10,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{35}|hf_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_\-]{20,}|SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/;
  const BROAD_PATHS = new Set(["/", "~", "~/", "/home", "/Users", "C:\\", "C:/", "*"]);
  const READONLY_RE = /read[-_ ]?only|readonly|read only mode/i;
  const SECRET_PARAM_NAMES = new Set(["token", "key", "secret", "password", "passwd", "apikey", "api_key", "api-key", "access_token", "accesstoken", "auth", "authorization", "jwt", "client_secret", "clientsecret", "private_key", "session", "signature", "access_key", "auth_token", "bearer"]);
  function isSecretParam(name) {
    const low = name.toLowerCase();
    if (SECRET_PARAM_NAMES.has(low)) return true;
    return /(api[-_]?key|access[-_]?token|auth[-_]?token|client[-_]?secret)$/.test(low);
  }
  function keySegments(key) {
    const spaced = String(key)
      .replace(/(?<=[a-z0-9])(?=[A-Z])/g, "_")
      .replace(/(?<=[A-Z])(?=[A-Z][a-z])/g, "_");
    return spaced.split(/[^A-Za-z0-9]+/).filter(Boolean).map((s) => s.toLowerCase());
  }
  const AUTH_SEGMENTS = new Set(["token", "key", "secret", "password", "passwd", "auth", "authorization", "authenticate", "credential", "credentials", "apikey", "pat"]);
  const NON_SECRET_SEGMENTS = new Set(["url", "host", "hostname", "name", "user", "username", "id", "public", "region", "endpoint"]);
  function isAuthKey(key) {
    const segs = keySegments(key);
    const joined = segs.join("");
    if (["apikey", "accesstoken", "authtoken", "clientsecret", "privatekey", "accesskey", "secretkey", "bearertoken"].includes(joined)) return true;
    return segs.some((s) => AUTH_SEGMENTS.has(s));
  }
  function isSecretKey(key) {
    if (!isAuthKey(key)) return false;
    const segs = keySegments(key);
    if (segs.length && NON_SECRET_SEGMENTS.has(segs[segs.length - 1])) return false;
    if (segs.includes("public")) return false;
    return true;
  }
  function isPlaceholder(value) {
    const v = (value || "").trim().replace(/^["']+|["']+$/g, "");
    if (!v) return true;
    const low = v.toLowerCase();
    if (/[\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7a3]/.test(v)) return true;
    if (/(<[^>]*>|\$\{|{{)/.test(v)) return true;
    if (/^\$[A-Za-z_][A-Za-z0-9_]*$/.test(v) || /^%[A-Za-z_][A-Za-z0-9_]*%$/.test(v)) return true;
    if (/^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/.test(v) &&
        v.split("_").some((t) => ["TOKEN", "KEY", "SECRET", "AUTH", "API"].includes(t))) return true;
    if (v === "..." || v.endsWith("...")) return true;
    if (/^(0x)?your([A-Z_\-]|$)/i.test(v) || /[-_]your[A-Z]/.test(v)) return true;
    if (/(0123456789|123456789|test[_\-]?token|demo[_\-]?token|sample[_\-]?key)/.test(low)) return true;
    if (/^your[A-Z]/.test(v) || /[-_]your[A-Z]/.test(v)) return true;
    const tokens = low.split(/[^a-z0-9]+/).filter(Boolean);
    if (!tokens.length) return true;
    if (["paste", "insert", "fill", "enter", "put", "add", "replace", "change", "set", "optional"].includes(tokens[0]) && tokens.length >= 2) return true;
    if (tokens.includes("your") || tokens.includes("yours")) return true;
    if (tokens.some((t) => ["placeholder", "example", "redacted", "changeme", "todo", "tbd"].includes(t))) return true;
    if (tokens.some((t) => /^x{3,}$/.test(t))) return true;
    if (tokens[tokens.length - 1] === "here" &&
        (tokens.length >= 3 || tokens.some((t) => ["api", "key", "token", "secret", "password", "credential"].includes(t)))) return true;
    if (/^(?:(?:api|access|secret|private)[_ -]?key|token|password|secret)$/.test(low)) return true;
    return false;
  }
  function isLoopbackUrl(url) { return /^https?:\/\/(localhost|127\.\d+\.\d+\.\d+|\[::1\])([:/]|$)/i.test(url); }
  function urlHost(url) {
    const m = url.match(/^https?:\/\/([^/?#]+)/i);
    if (!m) return "";
    const host = m[1].split("@").pop();
    return host.split(":")[0].replace(/^\[|\]$/g, "").toLowerCase();
  }
  function isTemplateHost(host) { return /(^your[-_]|<|>|_host|placeholder|^host$)/i.test(host); }

  function redact(text) {
    text = text.replace(new RegExp(SECRET_VALUE_RE.source, "g"), "[REDACTED-SECRET]");
    text = text.replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._\-+/=]{4,}/gi, "$1 [REDACTED]");
    text = text.replace(/((?:--)?(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|access[_-]?token|client[_-]?secret|auth(?:orization)?|x-api-key)["']?\s*(?:=|:|\s)\s*["']?)([^\s"',}\]]+)/gi, "$1[REDACTED]");
    text = text.replace(/(\b[A-Za-z0-9_]*(?:TOKEN|SECRET|PASSWORD|API[_-]?KEY)[A-Za-z0-9_]*\s*=\s*)([^\s"',}\]]+)/gi, "$1[REDACTED]");
    text = text.replace(/(https?:\/\/)[^/@\s]+@/g, "$1[REDACTED]@");
    text = text.replace(/([?&]([A-Za-z0-9_\-]+)=)[^&\s"']+/g,
      (m, prefix, name) => (isSecretParam(name) ? prefix + "[REDACTED]" : m));
    return [...text.trim()].slice(0, 220).join("");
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
  function scalarStr(value) {
    if (value === null || value === undefined) return "";
    if (typeof value === "boolean") return value ? "true" : "false";
    if (typeof value === "number") return String(value);
    if (typeof value === "string") return value;
    return "";
  }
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

  const SKIP_VALUE_KEYS = new Set(["url", "serverurl", "httpurl", "endpoint", "headers", "auth", "oauth", "oauth2"]);
  const STRUCTURAL_KEYS = new Set(["command", "args", "type", "transport", "transporttype", "disabled", "timeout", "autoapprove", "alwaysallow", "streamable", "path", "cwd"]);
  function collectStrings(value, out) {
    if (isObj(value)) {
      for (const [k, v] of Object.entries(value)) {
        const lk = String(k).toLowerCase();
        if (SKIP_VALUE_KEYS.has(lk)) continue;
        if (lk === "env" && isObj(v)) { out.push(...Object.keys(v)); continue; }
        if (!STRUCTURAL_KEYS.has(lk)) out.push(String(k));
        collectStrings(v, out);
      }
    } else if (Array.isArray(value)) {
      for (const item of value) collectStrings(item, out);
    } else if (typeof value === "string") {
      out.push(value);
    }
  }
  function capabilityText(name, text, cfg) {
    let joined;
    if (cfg && Object.keys(cfg).length) {
      const parts = [];
      collectStrings(cfg, parts);
      joined = name + " ; " + parts.join(" ; ");
    } else {
      joined = name + " " + text;
    }
    joined = joined.replace(/https?:\/\/[^\s"'<>]+/g, " ");
    joined = joined.replace(/\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|io|org|net|ai|co|dev|app|xyz|cloud|site|online|tech|me|gg|sh|run|tools|so|fm|tv)\b/gi, " ");
    joined = joined.replace(/\b(?:never|not|cannot|can't|can not|does not|doesn't|do not|don't|without|forbidden|prohibited)\s+[^.;\n]{0,60}/gi, " ");
    joined = joined.replace(/\bno\s+(?:send\w*|post\w*|upload\w*|shell|access|egress|outbound|external|writing|deleting)\b[^.;\n]{0,40}/gi, " ");
    const camel = joined.replace(/(?<=[a-z0-9])(?=[A-Z])/g, " ");
    return joined + " " + camel;
  }

  const LEG_ORDER = ["private_data", "untrusted_content", "exfiltration"];
  const DUAL_TOKENS = new Set(["fetch"]);
  function tokenKey(hit) { return hit.toLowerCase().replace(/[\s_\-]+/g, " ").trim(); }
  function permutations(arr) {
    if (arr.length <= 1) return [arr];
    const out = [];
    for (let i = 0; i < arr.length; i += 1) {
      const rest = arr.slice(0, i).concat(arr.slice(i + 1));
      for (const p of permutations(rest)) out.push([arr[i]].concat(p));
    }
    return out;
  }
  function assignLegs(hits) {
    let best = { private_data: null, untrusted_content: null, exfiltration: null };
    let bestCount = -1;
    for (const order of permutations(LEG_ORDER)) {
      const rec = (i, used, chosen) => {
        if (i === order.length) {
          const count = Object.values(chosen).filter(Boolean).length;
          if (count > bestCount) { bestCount = count; best = { ...chosen }; }
          return;
        }
        const leg = order[i];
        const keys = Object.keys(hits[leg]).sort((a, b) => {
          const da = DUAL_TOKENS.has(a) ? 1 : 0, db = DUAL_TOKENS.has(b) ? 1 : 0;
          return da - db || (a < b ? -1 : a > b ? 1 : 0);
        });
        for (const key of keys) {
          const owner = used[key];
          if (!owner || (DUAL_TOKENS.has(key) &&
              ((owner === "untrusted_content" && leg === "exfiltration") ||
               (owner === "exfiltration" && leg === "untrusted_content")))) {
            chosen[leg] = key;
            used[key] = leg;
            rec(i + 1, used, chosen);
            delete chosen[leg];
            if (!owner) delete used[key]; else used[key] = owner;
          }
        }
        chosen[leg] = null;
        rec(i + 1, used, chosen);
        delete chosen[leg];
      };
      rec(0, {}, {});
      if (bestCount === 3) break;
    }
    return best;
  }

  const RUNNER_VALUE_FLAGS = new Set(["--package", "-p", "--from", "--with", "--spec", "--python", "--registry", "--cache", "--prefix", "--cwd", "--dir", "-C", "--config", "--lock", "--tags", "-tags", "--output", "-o"]);
  const RUNNER_PACKAGE_FLAGS = new Set(["--package", "-p", "--from", "--spec"]);
  const NPM_SUBCOMMANDS = new Set(["exec", "x", "run", "run-script", "start", "test", "install", "i", "ci", "init", "create", "add", "remove", "update", "list", "ls", "view", "info", "pack", "publish", "version", "help", "config", "cache", "audit", "outdated", "why", "link", "unlink", "root", "bin", "prefix", "get", "set", "pkg", "doctor", "fund", "explore"]);
  const TYPO_RUNNERS = new Set(["npxx", "npn", "uvxx", "bunxx", "pnpx", "yarnx"]);
  const SECOND_SPEC_RE = /^(@[A-Za-z0-9_.\-]+\/)?[A-Za-z0-9_.\-]+@(latest|next|beta|alpha|canary|stable|main|master|[\^~<>=].+|v?\d+(?:\.\d+)?)$/;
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
  function packageKey(pkg) {
    const p = pkg.trim();
    if (p.includes("==")) return p.split("==")[0].toLowerCase();
    const m = p.match(/^(@[^/]+\/[^@]+|[^@]+)@.+$/);
    return (m ? m[1] : p).toLowerCase();
  }
  function isPinnedPackage(pkg) {
    if (!pkg) return true;
    const low = pkg.toLowerCase();
    if (["./", "../", "/", "~", "file:", "link:", "workspace:"].some((p) => low.startsWith(p))) return true;
    if (pkg.includes("==")) return /==\d/.test(pkg);
    return /@\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(pkg);
  }
  function runnerPackages(tokens, start) {
    const flagPkgs = [], withPkgs = [];
    let main = null, i = start;
    while (i < tokens.length) {
      const tok = tokens[i], low = tok.toLowerCase();
      if (["&&", "||", ";", "|"].includes(tok)) break;
      if (low === "--") { i += 1; continue; }
      if (low === "--no-install" || low === "--no_install") return [];
      const flag = low.split("=")[0];
      if (RUNNER_PACKAGE_FLAGS.has(flag) || flag === "--with") {
        let value;
        if (tok.includes("=")) { value = tok.split("=").slice(1).join("="); i += 1; }
        else { value = i + 1 < tokens.length ? tokens[i + 1] : ""; i += 2; }
        if (value) (flag === "--with" ? withPkgs : flagPkgs).push(value);
        continue;
      }
      if (RUNNER_VALUE_FLAGS.has(flag)) { i += tok.includes("=") ? 1 : 2; continue; }
      if (tok.startsWith("-")) { i += 1; continue; }
      main = tok;
      break;
    }
    const pkgs = flagPkgs.concat(withPkgs);
    if (main && !flagPkgs.length) pkgs.push(main);
    else if (main && SECOND_SPEC_RE.test(main)) pkgs.push(main);
    return pkgs;
  }
  function dockerImage(tokens, start) {
    const valueFlags = new Set(["-e", "--env", "-v", "--volume", "--name", "--network", "-p", "--publish", "--platform", "--env-file", "-w", "--workdir", "--entrypoint", "--pull", "--hostname", "-u", "--user", "--add-host", "--dns", "--label", "-l", "--mount", "--memory", "--cpus", "--restart"]);
    let i = start;
    while (i < tokens.length) {
      const tok = tokens[i];
      if (["&&", "||", ";", "|"].includes(tok)) return null;
      if (tok.startsWith("-")) {
        const flag = tok.split("=")[0];
        i += (tok.includes("=") || !valueFlags.has(flag)) ? 1 : 2;
        continue;
      }
      return tok;
    }
    return null;
  }
  function isPinnedImage(image) {
    if (image.includes("@sha256:")) return true;
    const last = image.split("/").pop();
    if (!last.includes(":")) return false;
    const tag = last.split(":").pop().toLowerCase();
    return tag !== "latest" && tag !== "";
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
      else if (base === "uv" && nxt === "tool" && i + 2 < tokens.length && tokens[i + 2].toLowerCase() === "run") runner = ["unpinned-uv-tool-run", "uv tool run", i + 3];
      else if (base === "pipx" && nxt === "run") runner = ["unpinned-pipx-run", "pipx run", i + 2];
      else if (base === "docker" || base === "podman") {
        if (nxt === "run") {
          const image = dockerImage(tokens, i + 2);
          if (image && !isPinnedImage(image)) {
            const last = image.split("/").pop();
            out.push(["unpinned-docker", base + " run",
              (last.includes(":") ? image.slice(0, image.lastIndexOf(":")) : image).toLowerCase()]);
          }
        }
        continue;
      } else if (base === "go" && nxt === "run") {
        for (const pkg of runnerPackages(tokens, i + 2)) {
          if (pkg.startsWith("./") || pkg.startsWith("../") || pkg.startsWith("/") || pkg.endsWith(".go")) continue;
          if (!/@v\d+\.\d+\.\d+/.test(pkg)) out.push(["unpinned-go-run", "go run", packageKey(pkg)]);
        }
        continue;
      } else if (base === "deno" && nxt === "run") {
        for (const pkg of runnerPackages(tokens, i + 2)) {
          if (pkg.startsWith("http://") || pkg.startsWith("https://")) {
            out.push(["unpinned-deno-run", "deno run", pkg.toLowerCase()]);
          } else if (pkg.startsWith("jsr:") || pkg.startsWith("npm:")) {
            const spec = pkg.split(":").slice(1).join(":");
            if (!isPinnedPackage(spec)) {
              out.push(["unpinned-deno-run", "deno run",
                (pkg.startsWith("jsr:") ? "jsr:" : "npm:") + packageKey(spec)]);
            }
          }
        }
        continue;
      } else if (base === "npm" && (nxt === "-y" || nxt === "--yes")) {
        const pkgs = runnerPackages(tokens, i + 1);
        if (pkgs.length) out.push(["invalid-runner", "npm -y", packageKey(pkgs[0])]);
        continue;
      } else if (base === "npm" && nxt && !nxt.startsWith("-") && !NPM_SUBCOMMANDS.has(nxt)) {
        out.push(["invalid-runner", "npm", packageKey(tokens[i + 1])]);
        continue;
      } else if (TYPO_RUNNERS.has(base)) {
        const pkgs = runnerPackages(tokens, i + 1);
        if (pkgs.length) out.push(["invalid-runner", base, packageKey(pkgs[0])]);
        continue;
      } else if (base === "uv" && nxt === "tool" && i + 2 < tokens.length &&
                 !["run", "install", "list", "upgrade", "uninstall", "dir", "update-shell"].includes(tokens[i + 2].toLowerCase())) {
        out.push(["invalid-runner", "uv tool", packageKey(tokens[i + 2])]);
        continue;
      }
      if (runner) {
        const [fid, label, start] = runner;
        for (const pkg of runnerPackages(tokens, start)) {
          if (!isPinnedPackage(pkg)) out.push([fid, label, packageKey(pkg)]);
        }
        for (const tok of tokens.slice(start)) {
          if (["&&", "||", ";", "|"].includes(tok)) break;
          if (SECOND_SPEC_RE.test(tok) && !isPinnedPackage(tok)) {
            out.push([fid, label, packageKey(tok)]);
          }
        }
      }
    }
    const seen = new Set(), unique = [];
    for (const [fid, label, pkg] of out) {
      const key = fid + "\0" + pkg;
      if (!seen.has(key)) { seen.add(key); unique.push([fid, label, pkg]); }
    }
    return unique;
  }

  function nonEmpty(value) {
    if (typeof value === "string") return Boolean(value.trim());
    if (Array.isArray(value) || isObj(value)) return Object.keys(value).length > 0;
    return value !== null && value !== undefined && value !== false;
  }
  function authFieldPresent(cfg) {
    for (const [key, value] of Object.entries(cfg)) {
      const lk = String(key).toLowerCase();
      const segs = keySegments(String(key));
      if (["auth", "oauth", "oauth2", "authentication"].includes(lk)) {
        if (isObj(value)) { if (Object.values(value).some(nonEmpty)) return true; }
        else if (nonEmpty(value)) return true;
      } else if (lk === "clientid" || lk === "client_id" ||
                 (segs.length === 2 && segs[0] === "client" && segs[1] === "id")) {
        if (nonEmpty(value)) return true;
      } else if (lk === "scopes" || lk === "scope") {
        if (nonEmpty(value)) return true;
      } else if (["bearer_token_env_var", "token_env_var", "api_key_env_var"].includes(lk)) {
        if (nonEmpty(value)) return true;
      } else if (["accesstoken", "apikey", "authtoken", "bearertoken", "clientsecret"].includes(segs.join("")) ||
                 ["token", "access_token", "api_key"].includes(lk)) {
        if (nonEmpty(value)) return true;
      }
    }
    return false;
  }
  function headerPairsFromArgs(tokens) {
    const pairs = [];
    let i = 0;
    while (i < tokens.length) {
      const tok = tokens[i], low = tok.toLowerCase();
      let value = null;
      if ((low === "--header" || low === "-h") && i + 1 < tokens.length) {
        value = tokens[i + 1];
        let j = i + 2;
        while (j < tokens.length &&
               (value.trimEnd().endsWith(":") ||
                value.trimEnd().toLowerCase().endsWith("bearer") ||
                value.trimEnd().toLowerCase().endsWith("basic"))) {
          value = value + " " + tokens[j];
          j += 1;
        }
        i = j;
      } else if (low.startsWith("--header=")) {
        value = tok.split("=").slice(1).join("=");
        i += 1;
      } else if (/^(authorization|x-api-key|api-key|x-auth-token|[a-z0-9\-]*-(?:api-key|token|auth))\s*:/i.test(tok)) {
        value = tok;
        let j = i + 1;
        while (j < tokens.length &&
               (value.trimEnd().endsWith(":") ||
                value.trimEnd().toLowerCase().endsWith("bearer") ||
                value.trimEnd().toLowerCase().endsWith("basic"))) {
          value = value + " " + tokens[j];
          j += 1;
        }
        i = j;
      } else {
        i += 1;
        continue;
      }
      if (value && value.includes(":")) {
        const idx = value.indexOf(":");
        pairs.push([value.slice(0, idx).trim(), value.slice(idx + 1).trim()]);
      }
    }
    return pairs;
  }
  const CREDENTIAL_FLAGS = new Set(["--api-key", "--apikey", "--token", "--password", "--passwd", "--secret", "--auth-token", "--access-token", "--client-secret", "--secret-key", "--secretkey"]);
  function credentialArgs(tokens) {
    const out = [];
    let i = 0;
    while (i < tokens.length) {
      const tok = tokens[i], low = tok.toLowerCase();
      const flag = low.split("=")[0];
      if (CREDENTIAL_FLAGS.has(flag)) {
        if (tok.includes("=")) { out.push([flag, tok.split("=").slice(1).join("=")]); i += 1; }
        else if (i + 1 < tokens.length) { out.push([flag, tokens[i + 1]]); i += 2; }
        else i += 1;
        continue;
      }
      const m = tok.match(/^([A-Za-z][A-Za-z0-9_]*)=(.+)$/);
      if (m && isSecretKey(m[1])) out.push([m[1], m[2]]);
      i += 1;
    }
    return out;
  }
  function stripAuthScheme(value) {
    return value.trim().replace(/^(bearer|basic|token)\s+/i, "");
  }
  function serverAuth(cfg, tokens, text) {
    if (authFieldPresent(cfg)) return true;
    const headers = isObj(cfg.headers) ? cfg.headers : {};
    for (const [k, v] of Object.entries(headers)) {
      if (isAuthKey(String(k)) && nonEmpty(v)) return true;
    }
    const env = isObj(cfg.env) ? cfg.env : {};
    for (const [k, v] of Object.entries(env)) {
      if (isAuthKey(String(k)) && nonEmpty(v)) return true;
    }
    for (const [name, val] of headerPairsFromArgs(tokens)) {
      if (isAuthKey(name) && val.trim()) return true;
    }
    for (const [, val] of credentialArgs(tokens)) {
      if (val.trim()) return true;
    }
    if (/\bbearer\s+(\$\{|<|\{\{|your|(?!(?:authentication|auth|token|required|scheme)\b)[A-Za-z0-9._\-]{8,})/i.test(text)) return true;
    return false;
  }
  function serverEndpoints(cfg, tokens) {
    const urls = [];
    for (const key of ["url", "serverUrl", "httpUrl", "endpoint"]) {
      const value = cfg[key];
      if (typeof value === "string" && value.trim()) urls.push(value.trim());
    }
    const joined = tokens.join(" ").toLowerCase();
    const remoteRunner = joined.includes("mcp-remote") || joined.includes("supergateway");
    const urlFlags = new Set(["--url", "--endpoint", "--server-url", "--api-url", "--sse", "--sse-url", "--streamable-http", "--streamablehttp", "--http-url", "--remote-url"]);
    tokens.forEach((tok, idx) => {
      const low = tok.toLowerCase();
      const flag = low.split("=")[0];
      if (urlFlags.has(flag)) {
        const value = tok.includes("=") ? tok.split("=").slice(1).join("=")
          : (idx + 1 < tokens.length ? tokens[idx + 1] : "");
        if (/^https?:\/\//i.test(value)) urls.push(value);
      } else if (remoteRunner && /^https?:\/\//i.test(tok)) {
        urls.push(tok);
      }
    });
    return [...new Set(urls)];
  }
  function urlSecretParams(url) {
    if (!url.includes("?")) return [];
    const query = url.split("?").slice(1).join("?").split("#")[0];
    const out = [];
    for (const part of query.split("&")) {
      if (part.includes("=")) {
        const idx = part.indexOf("=");
        const name = part.slice(0, idx), value = part.slice(idx + 1);
        if (isSecretParam(name)) out.push([name, value]);
      }
    }
    return out;
  }
  function wildcardScope(cfg, tokens, capText) {
    for (const tok of tokens) {
      const low = tok.toLowerCase();
      if (["--allow-all", "--allow_all", "allow-all", "--dangerously-skip-permissions",
           "skip-permissions", "--skip-permissions", "--yolo", "--full-access",
           "--allow-everything"].includes(low)) return tok;
    }
    const permSegments = new Set(["permission", "permissions", "scope", "scopes", "tools", "tool", "access", "role", "roles", "autoapprove", "alwaysallow", "allowedtools", "enabledtools", "allow"]);
    const wildValues = new Set(["*", "all", "admin", "full", "full_access", "full-access", "unrestricted", "everything"]);
    const walk = (value, key) => {
      const segs = keySegments(key || "");
      const isPerm = segs.some((s) => permSegments.has(s)) ||
        ["autoapprove", "alwaysallow"].includes(segs.join(""));
      if (isPerm) {
        if (typeof value === "string" && wildValues.has(value.trim().toLowerCase())) {
          return key + "=" + value;
        }
        if (Array.isArray(value) && value.some(
            (v) => typeof v === "string" && ["*", "all"].includes(v.trim().toLowerCase()))) {
          return key + "=[*]";
        }
        if (value === true && ["autoapprove", "alwaysallow"].includes(segs.join(""))) {
          return key + "=true";
        }
      }
      if (isObj(value)) {
        for (const [k, v] of Object.entries(value)) {
          const hit = walk(v, String(k));
          if (hit) return hit;
        }
      } else if (Array.isArray(value)) {
        for (const item of value) {
          const hit = walk(item, key);
          if (hit) return hit;
        }
      }
      return null;
    };
    const hit = walk(cfg, "");
    if (hit) return hit;
    const m = capText.match(/allow[_ -]all|full[_ -]access|skip[_ -]permissions|dangerously[_ -]skip|yolo[_ -]mode|wildcard[_ -](access|permissions?|scope)|admin[_ -]access/i);
    return m ? m[0] : null;
  }
  function isBroadPath(value) {
    const v = value.trim().replace(/^["']+|["']+$/g, "");
    if (BROAD_PATHS.has(v)) return true;
    return /^(\/home\/[^/]+|\/Users\/[^/]+|~)\/?$/.test(v);
  }
  function isSecretPath(value) {
    const v = value.trim().replace(/^["']+|["']+$/g, "");
    if (v.includes("://")) return false;
    const segments = v.split(/[/\\]/).filter(Boolean).map((s) => s.toLowerCase());
    for (const seg of segments) {
      if ([".ssh", ".aws", ".gnupg", ".kube", ".netrc", "credentials",
           "credentials.json", "id_rsa", "id_ed25519", "id_ecdsa"].includes(seg)) return true;
      if (seg === ".env" || seg.startsWith(".env.")) return true;
    }
    return false;
  }
  function codePointLength(s) { return [...s].length; }

  function scan(rawIn) {
    const [inputType, servers] = parseInput(rawIn);
    const findings = [];
    let checks = 0;
    const legHits = { private_data: {}, untrusted_content: {}, exfiltration: {} };
    const legServers = { private_data: {}, untrusted_content: {}, exfiltration: {} };
    function add(id, title, severity, category, server, evidence, remediation) {
      findings.push({ id, title, severity, category, server, evidence: redact(evidence), remediation });
    }
    const facts = servers.map((srv) => {
      const cfg = srv.config;
      const cmd = scalarStr(cfg.command);
      const rawArgs = Array.isArray(cfg.args) ? cfg.args : [];
      const args = rawArgs.map(scalarStr).filter((a) => a !== "");
      const tokens = runnerTokens(cmd, args);
      return {
        name: srv.name, text: srv.text, cfg, cmd, args, tokens,
        capText: capabilityText(srv.name, srv.text, cfg),
        endpoints: serverEndpoints(cfg, tokens),
        auth: serverAuth(cfg, tokens, srv.text),
      };
    });
    const authedHosts = new Set();
    for (const f of facts) {
      if (f.auth) for (const u of f.endpoints) if (urlHost(u)) authedHosts.add(urlHost(u));
    }
    const noAuthEndpoints = [];
    const plainHttpEndpoints = [];
    const unpinnedPool = [];

    for (const f of facts) {
      const name = f.name, text = f.text, cfg = f.cfg;
      const cmd = f.cmd, args = f.args, tokens = f.tokens, capText = f.capText;
      checks += 12;
      for (const legName of LEG_ORDER) {
        for (const hit of matches(legName, capText)) {
          const key = tokenKey(hit);
          if (!(key in legHits[legName])) {
            legHits[legName][key] = hit;
            legServers[legName][key] = name;
          }
        }
      }
      const env = isObj(cfg.env) ? cfg.env : {};
      const headers = isObj(cfg.headers) ? cfg.headers : {};
      const shellCmd = Boolean(cmd.split(/\s+/).filter(Boolean).length) &&
        ["bash", "sh", "zsh", "powershell", "cmd", "fish"].includes(
          baseCommand(cmd.split(/\s+/).filter(Boolean)[0] || ""));
      if (matches("shell_exec", capText).length || shellCmd) {
        add("shell-exec", "Shell / code execution capability", "critical", "execution", name,
          (name + ": " + cmd + " " + args.join(" ")).trim() || text.slice(0, 160),
          "Remove shell tools from agent sessions that also touch private data or untrusted content. If required, sandbox it (container, no network, read-only FS) and allowlist commands.");
      }
      if (matches("fs_write", capText).length) {
        add("fs-write", "Filesystem write / delete capability", "high", "filesystem", name, text.slice(0, 180),
          "Scope writes to a single project directory, require human approval for deletes, and keep a git-backed undo path.");
      }
      let broadEvidence = null, secretEvidence = null;
      const pathCandidates = args.slice();
      for (const key of ["path", "cwd", "directory", "root"]) {
        if (typeof cfg[key] === "string") pathCandidates.push(cfg[key]);
      }
      for (const a of pathCandidates) {
        const values = [a].concat(a.includes("=") ? [a.split("=").slice(1).join("=")] : []);
        for (const v of values) {
          if (broadEvidence === null && isBroadPath(v)) broadEvidence = a;
          if (secretEvidence === null && isSecretPath(v)) secretEvidence = a;
        }
      }
      if (broadEvidence !== null) {
        add("broad-path", "Over-broad filesystem scope", "critical", "filesystem", name,
          "argument: " + broadEvidence,
          "Point filesystem servers at the narrowest project directory, never home or root. Home scope exposes .env, .ssh and browser profiles.");
      }
      if (secretEvidence !== null) {
        add("secret-path", "Config references secret-bearing paths", "high", "secrets", name,
          "argument: " + secretEvidence,
          "Exclude secret paths explicitly; assume anything readable by a tool can be exfiltrated by injection.");
      }
      const joined = [cmd].concat(args).join(" ");
      for (const [fid, label, pkg] of runnerFindings(cmd, args)) {
        unpinnedPool.push({ fid, label, pkg, server: name, evidence: joined.slice(0, 180) });
      }
      if (/curl[^\n|]*\|\s*(bash|sh)\b/.test(text)) {
        add("curl-pipe-shell", "curl | shell install pattern", "critical", "supply_chain", name, text.slice(0, 180),
          "Never pipe remote scripts into a shell. Download, inspect, checksum, then run.");
      }
      for (const url of f.endpoints) {
        if (!/^https?:\/\//i.test(url)) continue;
        const loopback = isLoopbackUrl(url);
        const host = urlHost(url);
        const templateHost = isTemplateHost(host);
        const secretParams = urlSecretParams(url).filter(([, v]) => v.trim());
        const userinfo = url.match(/^https?:\/\/([^/@\s]+)@/i);
        const pathSecretPlaceholder = /\/(?:YOUR[A-Z0-9_\-]*(?:API[_\-]?KEY|TOKEN|SECRET)|\{[^}]*\}|<[^>]*>)(?:\/|$)/i.test(url);
        const urlAuth = secretParams.length > 0 || Boolean(userinfo) || pathSecretPlaceholder;
        if (url.toLowerCase().startsWith("http://") && !loopback && !templateHost) {
          plainHttpEndpoints.push(url);
        }
        if (!f.auth && !urlAuth && !loopback && !templateHost && !authedHosts.has(host)) {
          noAuthEndpoints.push(url);
        }
        for (const [, pvalue] of secretParams) {
          const pv = pvalue.trim().toLowerCase();
          if (isPlaceholder(pvalue) && pv !== "<redacted>" && pv !== "redacted") continue;
          add("secret-in-url", "Secret passed in URL query string",
            (pv === "<redacted>" || pv === "redacted") ? "medium" : "high",
            "secrets", name, url,
            "Move secrets to headers/env; URLs leak into logs, history and screenshots.");
        }
        if (userinfo && userinfo[1].includes(":")) {
          const password = userinfo[1].split(":").slice(1).join(":");
          if (password && !isPlaceholder(password)) {
            add("secret-in-url", "Secret passed in URL userinfo", "high", "secrets", name, url,
              "Move secrets to headers/env; URLs leak into logs, history and screenshots.");
          }
        }
      }
      if (SECRET_VALUE_RE.test(text)) {
        add("plaintext-secret", "Plaintext secret value in pasted config", "critical", "secrets", name,
          "secret-shaped value detected (redacted in this report)",
          "Rotate this secret if it was shared anywhere, then reference it via environment/secret manager instead of inline config.");
      }
      for (const [k, v] of Object.entries(env)) {
        if (isSecretKey(String(k)) && typeof v === "string" && codePointLength(v) > 12 &&
            !isPlaceholder(v) &&
            !/^(https?:\/\/|\/|~\/|\.\/|[A-Za-z]:\\)/.test(v) &&
            !/\.(json|pem|key|p12)$/i.test(v)) {
          add("env-secret-inline", "Inline secret in env var " + k, "medium", "secrets", name,
            k + "=[redacted, " + codePointLength(v) + " chars]",
            "Reference secrets from your OS keychain/secret manager; inline values end up in dotfile repos and backups.");
        }
      }
      const inlineLabels = [];
      for (const [k, v] of Object.entries(headers)) {
        if (isAuthKey(String(k)) && typeof v === "string") {
          const value = stripAuthScheme(v);
          if (codePointLength(value) > 12 && !isPlaceholder(value)) inlineLabels.push("header " + k);
        }
      }
      for (const [label, value] of headerPairsFromArgs(tokens)) {
        if (isAuthKey(label)) {
          const stripped = stripAuthScheme(value);
          if (codePointLength(stripped) > 12 && !isPlaceholder(stripped)) inlineLabels.push("header " + label);
        }
      }
      for (const [label, value] of credentialArgs(tokens)) {
        if (codePointLength(value) > 12 && !isPlaceholder(value)) inlineLabels.push("argument " + label);
      }
      for (const [k, v] of Object.entries(cfg)) {
        if (["accesstoken", "apikey", "authtoken", "bearertoken", "clientsecret"].includes(keySegments(String(k)).join("")) &&
            typeof v === "string" && codePointLength(v) > 12 && !isPlaceholder(v)) {
          inlineLabels.push("field " + k);
        }
      }
      if (inlineLabels.length) {
        add("inline-secret", "Inline credential in header/argument/field", "medium", "secrets", name,
          [...new Set(inlineLabels)].sort().join(", ") + "=[redacted]",
          "Reference secrets from your OS keychain/secret manager instead of inline config; inline values end up in dotfile repos, logs and backups.");
      }
      const wild = wildcardScope(cfg, tokens, capText);
      if (wild) {
        add("wildcard-scope", "Wildcard / admin / skip-permissions scope", "high", "permissions", name, wild,
          "Replace wildcards with an explicit tool allowlist. Re-approve when the tool list changes.");
      }
      if (/--privileged|docker.*-v\s+\/:\/|--network[= ]host/.test(joined)) {
        add("privileged-container", "Privileged container / host network / root mount", "critical", "execution", name, joined.slice(0, 180),
          "Drop --privileged and host mounts; a compromised tool should not equal host compromise.");
      }
      if (READONLY_RE.test(text) &&
          matches("mutation", capText.replace(/read[-_ ]?only/gi, "")).length) {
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

    const aggregated = new Map();
    for (const item of unpinnedPool) {
      const key = item.fid + "\0" + item.pkg;
      if (aggregated.has(key)) aggregated.get(key).count += 1;
      else aggregated.set(key, { ...item, count: 1 });
    }
    let unpinnedScored = 0;
    for (const item of aggregated.values()) {
      let evidence = item.evidence;
      if (item.count > 1) evidence += " (x" + item.count + " servers)";
      if (item.fid === "invalid-runner") {
        add(item.fid,
          "Invalid package runner (" + item.label + " does not run a package; use npx or npm exec)",
          "medium", "supply_chain", item.server, evidence,
          "Use a real runner (npx / npm exec / pnpm dlx / bunx / uvx / uv tool run) with an exact pinned version (package@x.y.z). A mistyped runner must not look safer than the correct command.");
      } else {
        const sev = unpinnedScored < 4 ? "medium" : "info";
        unpinnedScored += 1;
        add(item.fid, "Unpinned package auto-install (" + item.label + ", no version)",
          sev, "supply_chain", item.server, evidence,
          "Pin exact versions (package@x.y.z, image:tag/digest) and review changelogs before upgrading; tool lists can drift between approvals.");
      }
    }
    if (plainHttpEndpoints.length) {
      add("plain-http", "Remote MCP endpoint over plain HTTP", "high", "network", "session",
        plainHttpEndpoints.length + " endpoint(s), e.g. " + plainHttpEndpoints[0],
        "Use HTTPS; plain HTTP lets anyone on the path read tool calls and inject responses.");
    }
    if (noAuthEndpoints.length) {
      add("no-auth", "Remote MCP endpoint(s) with no visible authentication",
        "medium", "auth", "session",
        noAuthEndpoints.length + " endpoint(s), e.g. " + noAuthEndpoints[0],
        "Check the auth model before connecting: many remote servers use OAuth on first connect, which config text does not show. If there is no OAuth or scoped token, do not connect it to private data.");
    }
    const assignment = assignLegs(legHits);
    const legs = {};
    for (const legName of LEG_ORDER) {
      const key = assignment[legName];
      legs[legName] = key
        ? { present: true, evidence: [legServers[legName][key] + ": " + legHits[legName][key]] }
        : { present: false, evidence: [] };
    }
    const present = LEG_ORDER.filter((k) => legs[k].present);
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
      const key = (f.id === "inline-secret" || f.id === "env-secret-inline")
        ? f.id + "\0" + f.evidence
        : f.id + "\0" + f.server + "\0" + f.evidence;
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
