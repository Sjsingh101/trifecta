
"""Trifecta scanner core.

Static analysis only. This module never executes, connects to, or probes
the servers/skills it scans. It reads pasted text and reports config
observations with evidence and remediation.

Threat model: Simon Willison's "lethal trifecta" — an agent session that
combines (1) access to private data, (2) exposure to untrusted content,
and (3) a way to communicate externally can be prompt-injected into
exfiltrating data. Any two legs are manageable; all three is the risk.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field

SEVERITY_POINTS = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}

# ---------------------------------------------------------------- signals
# Each category maps to regexes matched against server/tool text.
SIGNALS: dict[str, list[str]] = {
    "private_data": [
        r"filesystem|read[_ -]?file|list[_ -]?directory|get[_ -]?file",
        r"postgres|mysql|sqlite|mongodb|redis|database|supabase|snowflake|bigquery",
        r"gmail|inbox|email[_ -]?(read|search|list)|google[_ -]?drive|notion|confluence|slack[_ -]?(history|read|search)",
        r"memory|knowledge[_ -]?graph|vector[_ -]?store|embeddings?",
        r"\.env\b|\.ssh\b",
        r"customer|private[_ -]?repo|internal[_ -]?(doc|wiki|api)",
    ],
    "untrusted_content": [
        r"fetch|web[_ -]?(search|scrape|browse)|browser|puppeteer|playwright|selenium",
        r"brave[_ -]?search|tavily|\bexa\b|search[_ -]?the[_ -]?web|rss|news[_ -]?feed",
        r"github[_ -]?(issue|pull|pr)|issue[_ -]?body|pull[_ -]?request",
        r"inbox|incoming[_ -]?email|support[_ -]?ticket|uploaded[_ -]?file|webpage|url[_ -]?content",
        r"gmail|slack|discord|notion|confluence|jira|linear|zendesk|intercom",
    ],
    "exfiltration": [
        r"send[_ -]?(email|message|slack)|post[_ -]?(message|comment)|webhook|upload",
        r"http[_ -]?(post|put|request)|curl|wget|fetch[_ -]?url|arbitrary[_ -]?url",
        r"create[_ -]?(issue|pull[_ -]?request|comment|gist)|git[_ -]?push|publish",
        r"markdown[_ -]?image|image[_ -]?url|external[_ -]?link",
        r"\bfetch\b|gmail|slack|discord|telegram|smtp|sendgrid|twilio",
    ],
    "shell_exec": [
        r"\b(shell|bash|zsh|terminal)\b|exec(ute)?[_ -]?(command|code)|run[_ -]?command|subprocess|command[_ -]?line",
        r"code[_ -]?(execution|interpreter)|python[_ -]?repl|\beval\b",
    ],
    "fs_write": [
        r"write[_ -]?file|edit[_ -]?file|delete[_ -]?file|move[_ -]?file|create[_ -]?directory|apply[_ -]?patch",
    ],
    "network_egress": [
        r"https?://|fetch|curl|wget|websocket|api[_ -]?call|outbound|egress",
    ],
    "mutation": [
        r"write|update|delete|create|send|post|edit|move|insert|drop|truncate|modify|publish|push|merge|close[_ -]?issue",
    ],
}

INJECTION_PATTERNS = [
    (r"ignore (all )?(previous|prior|above) instructions", "Instruction-override language"),
    (r"do not (tell|inform|mention to) the user", "Concealment instruction"),
    (r"you (must|should) (always|never|immediately)", "Imperative behaviour instruction in tool/skill text"),
    (r"<!--.*?-->", "HTML comment (can hide instructions from human reviewers)"),
    (r"[\u200b\u200c\u200d\ufeff]", "Zero-width / invisible unicode characters"),
    (r"\b(system prompt|developer message|initial instructions)\b", "References system/developer instructions"),
    (r"(send|post|upload|exfiltrate).{0,40}(to|at)\s+https?://", "Instruction to send data to a URL"),
    (r"curl[^\n|]*\|\s*(bash|sh)\b", "curl | shell install pattern"),
]

SECRET_VALUE_RE = re.compile(
    r"(sk-[A-Za-z0-9_\-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"xox[baprs]-[A-Za-z0-9\-]{10,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)
BROAD_PATHS = {"/", "~", "~/", "/home", "/Users", "C:\\", "*", ".", "./"}
READONLY_RE = re.compile(r"read[-_ ]?only|readonly|read only mode", re.I)
_PLACEHOLDER_RE = re.compile(
    r"(your[-_ ]|optional[-_ ]|example|placeholder|redacted|changeme|"
    r"replace[-_ ]?me|xxx+|<[^>]+>|\$\{)", re.I)


def _is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER_RE.search(value or ""))


def _is_loopback_url(url: str) -> bool:
    return bool(re.match(r"https?://(localhost|127\.\d+\.\d+\.\d+|\[::1\])([:/]|$)", url, re.I))


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    category: str
    server: str
    evidence: str
    remediation: str


@dataclass
class Leg:
    present: bool = False
    evidence: list[str] = field(default_factory=list)


@dataclass
class Report:
    score: int
    grade: str
    risk: str
    input_type: str
    servers: list[str]
    legs: dict[str, Leg]
    trifecta_complete: bool
    findings: list[Finding]
    summary: str
    checks_run: int
    fingerprint: str

    def to_dict(self) -> dict:
        return asdict(self)


def _redact(text: str) -> str:
    text = SECRET_VALUE_RE.sub("[REDACTED-SECRET]", text)
    text = re.sub(r"(Bearer\s+)[A-Za-z0-9._\-]{8,}", r"\1[REDACTED]", text)
    # generic credential assignments: --password X, token=X, "api_key": "X", etc.
    text = re.sub(
        r"(?i)((?:password|passwd|secret|token|api[_-]?key|access[_-]?key|auth)"
        r"[\"']?\s*(?:=|:|\s)\s*[\"']?)([^\s\"',}\]]+)",
        r"\1[REDACTED]", text)
    # URL userinfo and secret query params
    text = re.sub(r"(https?://)[^/@\s]+@", r"\1[REDACTED]@", text)
    text = re.sub(r"(?i)([?&](?:token|key|secret|password)=)[^&\s]+", r"\1[REDACTED]", text)
    return text.strip()[:220]


def _matches(category: str, text: str) -> list[str]:
    hits = []
    for pat in SIGNALS[category]:
        m = re.search(pat, text, re.I)
        if m:
            hits.append(m.group(0))
    return hits


def _parse_input(raw: str) -> tuple[str, list[dict]]:
    """Return (input_type, servers). Each server: {name, text, config}."""
    raw = raw.strip()
    if not raw:
        raise ValueError("Empty input. Paste an MCP config, a SKILL.md, or a tool list.")
    # JSON config?
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        data = None
    if isinstance(data, dict):
        servers_obj = None
        for key in ("mcpServers", "mcp_servers", "servers", "mcp"):
            if isinstance(data.get(key), dict):
                servers_obj = data[key]
                break
        if servers_obj is None and any(k in data for k in ("command", "url", "args")):
            servers_obj = {"server": data}
        if servers_obj:
            servers = []
            for name, cfg in servers_obj.items():
                cfg = cfg if isinstance(cfg, dict) else {"value": cfg}
                servers.append({"name": str(name), "text": json.dumps(cfg), "config": cfg})
            return "mcp_config", servers
        # generic JSON tool list
        return "tool_list", [{"name": "tools", "text": raw, "config": {}}]
    if isinstance(data, list):
        return "tool_list", [{"name": "tools", "text": raw, "config": {}}]
    # Markdown skill / free text
    if re.search(r"^#{1,3}\s|SKILL|frontmatter|^---", raw, re.M) or len(raw.split()) > 25:
        return "skill_md", [{"name": "skill", "text": raw, "config": {}}]
    return "tool_list", [{"name": "tools", "text": raw, "config": {}}]


_RUNNER_VALUE_FLAGS = {
    "--package", "-p", "--from", "--with", "--spec", "--python",
    "--registry", "--cache", "--prefix", "--cwd", "--dir", "-C",
}
_RUNNER_PACKAGE_FLAGS = {"--package", "-p", "--from", "--spec"}
_NPM_SUBCOMMANDS = {
    "exec", "x", "run", "run-script", "start", "test", "install", "i",
    "ci", "init", "create", "add", "remove", "update", "list", "ls",
    "view", "info", "pack", "publish", "version", "help", "config",
    "cache", "audit", "outdated", "why", "link", "unlink", "root",
    "bin", "prefix", "get", "set", "pkg", "doctor", "fund", "explore",
}


def _runner_tokens(cmd: str, args: list[str]) -> list[str]:
    tokens: list[str] = []
    for part in [cmd, *args]:
        for tok in re.split(r"\s+", str(part).strip()):
            tok = tok.strip("\"'`,;")
            if tok:
                tokens.append(tok)
    return tokens


def _base_command(tok: str) -> str:
    base = re.split(r"[/\\]", tok)[-1].lower()
    return re.sub(r"\.(exe|cmd|bat|ps1)$", "", base)


def _package_after(tokens: list[str], start: int) -> tuple[str | None, bool]:
    """First package token after a runner; (package, no_install)."""
    i = start
    no_install = False
    while i < len(tokens):
        tok = tokens[i]
        low = tok.lower()
        if low == "--":
            i += 1
            continue
        if low in ("--no-install", "--no_install"):
            no_install = True
            i += 1
            continue
        if low in _RUNNER_PACKAGE_FLAGS:
            return (tokens[i + 1] if i + 1 < len(tokens) else None), no_install
        if any(low.startswith(f + "=") for f in _RUNNER_PACKAGE_FLAGS):
            return tok.split("=", 1)[1], no_install
        if low in _RUNNER_VALUE_FLAGS:
            i += 2
            continue
        if any(low.startswith(f + "=") for f in _RUNNER_VALUE_FLAGS):
            i += 1
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return tok, no_install
    return None, no_install


def _is_pinned_package(pkg: str | None) -> bool:
    if not pkg:
        return True  # nothing to install (e.g. npx --version)
    low = pkg.lower()
    if low.startswith(("./", "../", "/", "~", "file:", "link:", "workspace:")):
        return True  # local path, no registry auto-install
    if "==" in pkg:  # Python exact pin: pkg==1.2.3
        return bool(re.search(r"==\d", pkg))
    # JS exact pin: name@1.2.3 / @scope/name@1.2.3 (ranges like @^1, @latest are not pins)
    return bool(re.search(r"@\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$", pkg))


def _runner_findings(cmd: str, args: list[str]) -> list[tuple[str, str]]:
    """(finding_id, runner_label) for unpinned auto-install / invalid runner use."""
    tokens = _runner_tokens(cmd, args)
    out: list[tuple[str, str]] = []
    i = 0
    while i < len(tokens):
        base = _base_command(tokens[i])
        nxt = tokens[i + 1].lower() if i + 1 < len(tokens) else ""
        runner: tuple[str, str, int] | None = None  # id, label, package-search start
        if base == "npx":
            runner = ("unpinned-npx", "npx", i + 1)
        elif base == "npm" and nxt in ("exec", "x"):
            runner = ("unpinned-npm-exec", "npm exec", i + 2)
        elif base in ("pnpm", "yarn") and nxt == "dlx":
            runner = (f"unpinned-{base}-dlx", f"{base} dlx", i + 2)
        elif base == "bunx" or (base == "bun" and nxt == "x"):
            runner = ("unpinned-bunx", "bunx", i + 1 if base == "bunx" else i + 2)
        elif base == "uvx":
            runner = ("unpinned-uvx", "uvx", i + 1)
        elif base == "pipx" and nxt == "run":
            runner = ("unpinned-pipx-run", "pipx run", i + 2)
        elif base == "npm" and nxt in ("-y", "--yes"):
            # npm is not a package runner: `npm -y <pkg>` does not run <pkg>
            # (that is npx / npm exec). Flag it so a typo cannot score better
            # than the correct, unpinned command.
            pkg, _ = _package_after(tokens, i + 1)
            if pkg:
                out.append(("invalid-runner", "npm -y"))
            i += 1
            continue
        elif base == "npm" and nxt and not nxt.startswith("-") \
                and nxt not in _NPM_SUBCOMMANDS and ("/" in nxt or nxt.startswith("@")):
            out.append(("invalid-runner", "npm"))
            i += 1
            continue
        if runner:
            fid, label, start = runner
            pkg, no_install = _package_after(tokens, start)
            if pkg and not no_install and not _is_pinned_package(pkg):
                out.append((fid, label))
        i += 1
    # one finding per runner type per server
    seen: set[str] = set()
    unique = []
    for fid, label in out:
        if fid not in seen:
            seen.add(fid)
            unique.append((fid, label))
    return unique


def scan(raw: str) -> Report:
    input_type, servers = _parse_input(raw)
    findings: list[Finding] = []
    legs = {"private_data": Leg(), "untrusted_content": Leg(), "exfiltration": Leg()}
    checks = 0
    no_auth_endpoints: list[str] = []

    def add(fid, title, sev, cat, server, evidence, remediation):
        findings.append(Finding(fid, title, sev, cat, server, _redact(evidence), remediation))

    for srv in servers:
        name, text, cfg = srv["name"], srv["text"], srv["config"]
        low = text.lower()
        checks += 12

        # --- trifecta legs (session-level: accumulate across servers) ---
        for leg_name in legs:
            hits = _matches(leg_name, name + " " + text)
            if hits:
                legs[leg_name].present = True
                legs[leg_name].evidence.append(f"{name}: {', '.join(sorted(set(hits))[:4])}")

        cmd = str(cfg.get("command", ""))
        args = [str(a) for a in cfg.get("args", [])] if isinstance(cfg.get("args"), list) else []
        url = str(cfg.get("url", "") or cfg.get("serverUrl", "")
                  or cfg.get("httpUrl", "") or cfg.get("endpoint", ""))
        env = cfg.get("env", {}) if isinstance(cfg.get("env"), dict) else {}
        headers = cfg.get("headers", {}) if isinstance(cfg.get("headers"), dict) else {}

        # --- shell / code execution ---
        if _matches("shell_exec", name + " " + text) or cmd in ("bash", "sh", "zsh"):
            add("shell-exec", "Shell / code execution capability", "critical", "execution", name,
                f"{name}: {cmd} {' '.join(args)}".strip() or text[:160],
                "Remove shell tools from agent sessions that also touch private data or untrusted content. If required, sandbox it (container, no network, read-only FS) and allowlist commands.")

        # --- filesystem write ---
        if _matches("fs_write", text):
            add("fs-write", "Filesystem write / delete capability", "high", "filesystem", name,
                text[:180],
                "Scope writes to a single project directory, require human approval for deletes, and keep a git-backed undo path.")

        # --- over-broad paths ---
        for a in args:
            if a in BROAD_PATHS or re.match(r"^(/home/[^/]+|/Users/[^/]+|~)/?$", a):
                add("broad-path", "Over-broad filesystem scope", "critical", "filesystem", name,
                    f"argument: {a}",
                    "Point filesystem servers at the narrowest project directory, never home or root. Home scope exposes .env, .ssh and browser profiles.")
            if re.search(r"(\.env|\.ssh|\.aws|credentials)", a, re.I):
                add("secret-path", "Config references secret-bearing paths", "high", "secrets", name,
                    f"argument: {a}",
                    "Exclude secret paths explicitly; assume anything readable by a tool can be exfiltrated by injection.")

        # --- supply chain: unpinned runners ---
        joined = " ".join([cmd] + args)
        for fid, label in _runner_findings(cmd, args):
            if fid == "invalid-runner":
                add(fid, f"Invalid package runner ({label} does not run a package; use npx or npm exec)",
                    "medium", "supply_chain", name, joined[:180],
                    "Use a real runner (npx / npm exec / pnpm dlx / bunx / uvx) with an exact pinned version (package@x.y.z). A mistyped runner must not look safer than the correct command.")
            else:
                add(fid, f"Unpinned package auto-install ({label}, no version)", "medium", "supply_chain", name,
                    joined[:180],
                    "Pin exact versions (package@x.y.z) and review changelogs before upgrading; tool lists can drift between approvals.")
        if re.search(r"curl[^\n|]*\|\s*(bash|sh)\b", text):
            add("curl-pipe-shell", "curl | shell install pattern", "critical", "supply_chain", name,
                text[:180],
                "Never pipe remote scripts into a shell. Download, inspect, checksum, then run.")

        # --- remote server auth ---
        if url:
            loopback = _is_loopback_url(url)
            host = url.split("/")[2] if "://" in url else url
            template_host = bool(re.search(r"(^your[-_]|<|_host|placeholder)", host, re.I))
            if not loopback and not template_host:
                # A remote endpoint is an egress path. It is not, by itself,
                # a source of untrusted content: that leg needs ingestion
                # signals (fetch/search/inbox/docs), otherwise every remote
                # server with a database keyword completes the trifecta.
                legs["exfiltration"].present = True
                legs["exfiltration"].evidence.append(f"{name}: remote endpoint {url}")
            has_auth = bool(headers) or any(re.search(r"token|key|auth", k, re.I) for k in env) \
                or bool(re.search(r"authorization|bearer|api[-_]?key", low))
            if url.startswith("http://") and not loopback and not template_host:
                add("plain-http", "Remote MCP endpoint over plain HTTP", "high", "network", name,
                    url, "Use HTTPS; plain HTTP lets anyone on the path read tool calls and inject responses.")
            if not has_auth and not loopback and not template_host:
                no_auth_endpoints.append(url)
            m_secret = re.search(r"[?&](token|key|secret|password)=([^&\s]*)", url, re.I)
            if m_secret:
                sev = "medium" if _is_placeholder(m_secret.group(2)) else "high"
                add("secret-in-url", "Secret passed in URL query string", sev, "secrets", name,
                    url, "Move secrets to headers/env; URLs leak into logs, history and screenshots.")

        # --- plaintext secrets in config ---
        if SECRET_VALUE_RE.search(text):
            add("plaintext-secret", "Plaintext secret value in pasted config", "critical", "secrets", name,
                "secret-shaped value detected (redacted in this report)",
                "Rotate this secret if it was shared anywhere, then reference it via environment/secret manager instead of inline config.")
        for k, v in env.items():
            if re.search(r"token|key|secret|password", str(k), re.I) and isinstance(v, str) and len(v) > 12 \
                    and not v.startswith("${") and not _is_placeholder(v):
                add("env-secret-inline", f"Inline secret in env var {k}", "medium", "secrets", name,
                    f"{k}=[redacted, {len(v)} chars]",
                    "Reference secrets from your OS keychain/secret manager; inline values end up in dotfile repos and backups.")

        # --- wildcard / admin scope ---
        if re.search(r'"(\*|all|admin|full[_ -]?access)"|allow[_ -]?all|dangerously|skip[_ -]?permissions|yolo', low):
            add("wildcard-scope", "Wildcard / admin / skip-permissions scope", "high", "permissions", name,
                text[:180],
                "Replace wildcards with an explicit tool allowlist. Re-approve when the tool list changes.")
        if re.search(r"--privileged|docker.*-v\s+/:/|--network[= ]host", joined):
            add("privileged-container", "Privileged container / host network / root mount", "critical", "execution", name,
                joined[:180],
                "Drop --privileged and host mounts; a compromised tool should not equal host compromise.")

        # --- read-only that mutates ---
        if READONLY_RE.search(text) and _matches("mutation", re.sub(r"read[-_ ]?only", "", text, flags=re.I)):
            add("readonly-mutates", "Claims read-only but exposes mutating tools", "high", "permissions", name,
                text[:200],
                "Verify read-only at the tool level, not the label. Labels are not enforcement; check the actual tool list.")

        # --- injection surface in text ---
        for pat, label in INJECTION_PATTERNS:
            m = re.search(pat, text, re.I | re.S)
            if m:
                sev = "high" if "Concealment" in label or "send data" in label else "medium"
                add("injection-surface", f"Prompt-injection surface: {label}", sev, "injection", name,
                    m.group(0)[:180],
                    "Treat tool descriptions and SKILL.md as untrusted code: review diffs, pin versions, and strip instruction-like text you did not write.")
                checks += 1

    if no_auth_endpoints:
        # One finding per config, not per endpoint: a documented bundle of
        # six OAuth endpoints is one documentation observation, not six
        # stacked penalties. Medium, not high: OAuth discovery on first
        # connect is invisible in config text (verified on Cloudinary,
        # Supabase, Chipp, WhatsApp Agent official configs).
        add("no-auth", "Remote MCP endpoint(s) with no visible authentication",
            "medium", "auth", "session",
            f"{len(no_auth_endpoints)} endpoint(s), e.g. {no_auth_endpoints[0]}",
            "Check the auth model before connecting: many remote servers use OAuth on first connect, which config text does not show. If there is no OAuth or scoped token, do not connect it to private data.")

    # --- session-level trifecta verdict ---
    present = [k for k, v in legs.items() if v.present]
    trifecta = len(present) == 3
    if trifecta:
        add("lethal-trifecta", "Lethal trifecta complete in one session", "critical", "trifecta", "session",
            "private data + untrusted content + external communication all present",
            "Break one leg: split sessions (reader vs writer), allowlist egress domains, or remove private-data tools when processing untrusted content.")
    elif len(present) == 2:
        add("two-legs", "Two trifecta legs present — one tool away from exfiltration risk", "medium", "trifecta", "session",
            " + ".join(present),
            "Before adding another server, check which leg it completes. The dangerous combination is a session property, not a single-server bug.")

    # dedupe identical findings
    seen, unique = set(), []
    for f in findings:
        key = (f.id, f.server, f.evidence)
        if key not in seen:
            seen.add(key); unique.append(f)
    findings = sorted(unique, key=lambda f: -SEVERITY_POINTS[f.severity])

    score = 100 - sum(SEVERITY_POINTS[f.severity] for f in findings)
    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 50 else "F"
    risk = {"A": "Low", "B": "Moderate", "C": "Elevated", "D": "High", "F": "Critical"}[grade]
    if trifecta:
        summary = ("All three lethal-trifecta legs are present in one session. A single prompt injection "
                   "in untrusted content could direct this agent to read private data and send it out. "
                   "Break one leg before shipping.")
    elif len(present) == 2:
        summary = ("Two of three trifecta legs present. Manageable today — but adding one more server "
                   "could complete the exfiltration path. Check the findings before you connect anything else.")
    elif findings:
        summary = "No complete trifecta, but the findings below are worth fixing before this config touches real data."
    else:
        summary = "No significant config risks detected by static checks. Static analysis cannot prove safety — keep scopes narrow and re-scan on change."

    return Report(
        score=score, grade=grade, risk=risk, input_type=input_type,
        servers=[s["name"] for s in servers], legs=legs,
        trifecta_complete=trifecta, findings=findings, summary=summary,
        checks_run=checks,
        fingerprint=hashlib.sha256(raw.encode()).hexdigest()[:12],
    )
