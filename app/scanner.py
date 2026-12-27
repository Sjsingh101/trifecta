"""Trifecta scanner core.

Static analysis only. This module never executes, connects to, or probes
the servers/skills it scans. It reads pasted text and reports config
observations with evidence and remediation.

Threat model: Simon Willison's "lethal trifecta" — an agent session that
combines (1) access to private data, (2) exposure to untrusted content,
and (3) a way to communicate externally can be prompt-injected into
exfiltrating data. Any two legs are manageable; all three is the risk.

Verification-driven rules (official-scan audit, 1,009 configs):
- A remote endpoint alone is not an exfiltration leg; exfiltration needs
  a send/post/fetch-url/webhook-style signal. URLs/hostnames are stripped
  from leg keyword text (a supabase.co hostname is not private data).
- One keyword token cannot satisfy multiple legs (a bare "inbox" or
  "gmail" name is not a lethal trifecta); each leg needs distinct
  evidence. "fetch" is the one dual-capability token: fetching an
  arbitrary URL both ingests untrusted content and can carry data out.
- Auth is structural: auth/oauth/clientId/scopes/accessToken/apiKey
  fields, auth-named non-empty headers, auth-segment env keys with
  non-empty values, --header/credential args, and secret URL params
  (placeholder values count as documented auth, not as a secret).
  Bare words like "bearer", an Accept header, MONKEY/AUTHOR_NAME env
  keys, and empty auth values do not count.
- mcp-remote/supergateway URL + header args are parsed as remote
  endpoints. Unpinned installs cover docker/go/deno/uv tool and
  second-package payloads, aggregated per config per runner/package
  with a scored cap so bundles do not stack unboundedly.
"""
from __future__ import annotations

import hashlib
import itertools
import json
import re
from dataclasses import asdict, dataclass, field

SEVERITY_POINTS = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}

# ---------------------------------------------------------------- signals
# Each category maps to regexes matched against capability text (server
# name + structured config strings minus URLs/hostnames/env values, or
# raw skill text minus URLs/hostnames and negated clauses).
SIGNALS: dict[str, list[str]] = {
    "private_data": [
        r"filesystem|read[_ -]?file|list[_ -]?directory|get[_ -]?file",
        r"\b(postgres|mysql|sqlite|mongodb|redis|database|supabase|snowflake|bigquery)\b",
        r"\bgmail\b|\binbox\b|email[_ -]?(read|search|list)|google[_ -]?(drive|calendar|docs|sheets)|\bgdrive\b|dropbox|onedrive",
        r"\bnotion\b|\bconfluence\b|slack[_ -]?(history|read|search)|discord[_ -]?(history|read|search)",
        r"\bmemory\b|customer|private[_ -]?(repo|doc|wiki|api|knowledge)|internal[_ -]?(doc|wiki|api|knowledge)",
        r"(?<![\w.-])\.(env|ssh)(?![\w-])",
    ],
    "untrusted_content": [
        r"\bfetch\b|web[_ -]?(search|scrape|scraping|browse|content)|browser|puppeteer|playwright|selenium|scraper|scraping",
        r"brave[_ -]?search|tavily|\bexa\b|search[_ -]?the[_ -]?web|\brss\b|news[_ -]?feed",
        r"github[_ -]?(issue|pull|pr)|gitlab[_ -]?(issue|merge)|issue[_ -]?body|pull[_ -]?request",
        r"\binbox\b|incoming[_ -]?email|support[_ -]?ticket|uploaded[_ -]?file|webpage|url[_ -]?content",
        r"(gmail|slack|discord|notion|confluence|jira|linear|zendesk|intercom)[_ -]?(history|read|search|messages?|channels?|pages?|tickets?|issues?)",
    ],
    "exfiltration": [
        r"send[_ -]?(email|mail|message|sms|notification|slack|discord|telegram|whatsapp)|post[_ -]?(message|comment|to|webhook)|webhook|upload",
        r"http[_ -]?(post|put|request)|curl|wget|fetch[_ -]?url|arbitrary[_ -]?url|\bfetch\b",
        r"create[_ -]?(issue|pull[_ -]?request|comment|gist|page|message)|git[_ -]?push|publish|\bgithub\b|\bgitlab\b",
        r"markdown[_ -]?image|image[_ -]?url|external[_ -]?link|outbound|egress|exfiltrat\w*",
        r"\bsmtp\b|sendgrid|twilio",
    ],
    "shell_exec": [
        r"\b(shell|bash|zsh|terminal)\b|exec(ute)?[_ -]?(command|code)|run[_ -]?command|subprocess|command[_ -]?line",
        r"code[_ -]?(execution|interpreter)|python[_ -]?repl|javascript[_ -]?repl",
        # eval only as a capability word, never inside a hyphenated
        # product name (iris-eval is an evaluation product, not eval()).
        r"(?<![-\w])eval(?![-\w])|eval[_ -](code|command|script|js|python)",
    ],
    "fs_write": [
        r"write[_ -]?file|edit[_ -]?file|delete[_ -]?file|move[_ -]?file|create[_ -]?directory|apply[_ -]?patch",
    ],
    "mutation": [
        r"(?<![a-z])(write|update|delete|create|send|post|edit|move|insert|drop|truncate|modify|publish|push|merge)(?![a-z])|close[_ -]?issue",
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
    r"(sk-[A-Za-z0-9_\-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|"
    r"ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|ghu_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_\-]{16,}|"
    r"xox[baprs]-[A-Za-z0-9\-]{10,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|"
    r"AIza[0-9A-Za-z_\-]{35}|hf_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{20,}|"
    r"pypi-[A-Za-z0-9_\-]{20,}|SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}|"
    r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)
# "." and "./" are deliberately absent: `--repos .` is a project scope,
# not home/root exposure.
BROAD_PATHS = {"/", "~", "~/", "/home", "/Users", "C:\\", "C:/", "*"}
READONLY_RE = re.compile(r"read[-_ ]?only|readonly|read only mode", re.I)

_SECRET_PARAM_NAMES = {
    "token", "key", "secret", "password", "passwd", "apikey", "api_key",
    "api-key", "access_token", "accesstoken", "auth", "authorization",
    "jwt", "client_secret", "clientsecret", "private_key", "session",
    "signature", "access_key", "auth_token", "bearer",
}


def _is_secret_param(name: str) -> bool:
    low = name.lower()
    if low in _SECRET_PARAM_NAMES:
        return True
    # tavilyApiKey, x-api-key, my_access_token, ...
    return bool(re.search(r"(api[-_]?key|access[-_]?token|auth[-_]?token|client[-_]?secret)$", low))


def _key_segments(key: str) -> list[str]:
    """Split a config/env key into word segments (snake, kebab, camel)."""
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", str(key))
    spaced = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", "_", spaced)
    return [s.lower() for s in re.split(r"[^A-Za-z0-9]+", spaced) if s]


_AUTH_SEGMENTS = {"token", "key", "secret", "password", "passwd", "auth",
                  "authorization", "authenticate",
                  "credential", "credentials", "apikey", "pat"}
_NON_SECRET_SEGMENTS = {"url", "host", "hostname", "name", "user",
                        "username", "id", "public", "region", "endpoint"}


def _is_auth_key(key: str) -> bool:
    """Auth-segment key with word boundaries: API_KEY/GITHUB_TOKEN yes,
    MONKEY (contains KEY) and AUTHOR_NAME (contains AUTH) no."""
    segs = _key_segments(key)
    joined = "".join(segs)
    if joined in ("apikey", "accesstoken", "authtoken", "clientsecret",
                  "privatekey", "accesskey", "secretkey", "bearertoken"):
        return True
    return any(s in _AUTH_SEGMENTS for s in segs)


def _is_secret_key(key: str) -> bool:
    if not _is_auth_key(key):
        return False
    segs = _key_segments(key)
    # CLIENT_ID / API_KEY_ID / PUBLIC_KEY / TOKEN_URL are identifiers or
    # locations, not secret values. A trailing id segment wins.
    if segs and segs[-1] in _NON_SECRET_SEGMENTS:
        return False
    if "public" in segs:
        return False
    return True


def _is_placeholder(value: str) -> bool:
    """Anchored placeholder lexicon: segment-based, so a real secret that
    merely contains 'example' as a substring is not excused, while
    paste-...-here / DACAST API KEY HERE / insert-your-key / CJK
    instructions / <...> / ${...} / {{...}} / xxx are."""
    v = (value or "").strip().strip("\"'")
    if not v:
        return True
    low = v.lower()
    if re.search(r"[\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7a3]", v):
        return True  # instruction text, not an ASCII credential
    if re.search(r"(<[^>]*>|\$\{|{{)", v):
        return True
    if re.match(r"^\$[A-Za-z_][A-Za-z0-9_]*$", v) or re.match(r"^%[A-Za-z_][A-Za-z0-9_]*%$", v):
        return True
    if re.fullmatch(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+", v) and any(
            t in ("TOKEN", "KEY", "SECRET", "AUTH", "API")
            for t in v.split("_")):
        return True  # bare env-var name reference, e.g. ENV1_API_TOKEN
    if v == "..." or v.endswith("..."):
        return True
    if re.match(r"^(0x)?your([A-Z_\-]|$)", v, re.I) or re.search(r"[-_]your[A-Z]", v):
        return True
    if re.search(r"(0123456789|123456789|test[_\-]?token|demo[_\-]?token|sample[_\-]?key)", low):
        return True  # published test/example credential
    if re.match(r"^your[A-Z]", v) or re.search(r"[-_]your[A-Z]", v):
        return True  # yourSecretKey, yourRegion
    tokens = [t for t in re.split(r"[^a-z0-9]+", low) if t]
    if not tokens:
        return True
    if tokens[0] in ("paste", "insert", "fill", "enter", "put", "add",
                     "replace", "change", "set", "optional") and len(tokens) >= 2:
        return True
    if "your" in tokens or "yours" in tokens:
        return True
    if any(t in ("placeholder", "example", "redacted", "changeme",
                 "todo", "tbd") for t in tokens):
        return True
    if any(re.fullmatch(r"x{3,}", t) for t in tokens):
        return True
    if tokens[-1] == "here" and (
            len(tokens) >= 3 or any(t in ("api", "key", "token", "secret",
                                          "password", "credential")
                                    for t in tokens)):
        return True
    if re.fullmatch(r"(api|access|secret|private)[_ -]?key|token|password|secret", low):
        return True
    return False


def _is_loopback_url(url: str) -> bool:
    return bool(re.match(r"https?://(localhost|127\.\d+\.\d+\.\d+|\[::1\])([:/]|$)", url, re.I))


def _url_host(url: str) -> str:
    m = re.match(r"https?://([^/?#]+)", url, re.I)
    if not m:
        return ""
    host = m.group(1).rsplit("@", 1)[-1]
    return host.split(":")[0].strip("[]").lower()


def _is_template_host(host: str) -> bool:
    return bool(re.search(r"(^your[-_]|<|>|_host|placeholder|^host$)", host, re.I))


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
    text = re.sub(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._\-+/=]{4,}", r"\1 [REDACTED]", text)
    # credential assignments: --password X, --api-key=X, token=X,
    # "apiKey": "X", Authorization: X, x-api-key: X, KEY=value
    text = re.sub(
        r"(?i)((?:--)?(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|"
        r"access[_-]?token|client[_-]?secret|auth(?:orization)?|x-api-key)"
        r"[\"']?\s*(?:=|:|\s)\s*[\"']?)([^\s\"',}\]]+)",
        r"\1[REDACTED]", text)
    text = re.sub(
        r"(?i)(\b[A-Za-z0-9_]*(?:TOKEN|SECRET|PASSWORD|API[_-]?KEY)[A-Za-z0-9_]*\s*=\s*)"
        r"([^\s\"',}\]]+)", r"\1[REDACTED]", text)
    # URL userinfo and secret query params (all known secret param names)
    text = re.sub(r"(https?://)[^/@\s]+@", r"\1[REDACTED]@", text)

    def _param_sub(m: re.Match) -> str:
        return m.group(1) + "[REDACTED]" if _is_secret_param(m.group(2)) else m.group(0)

    text = re.sub(r"([?&]([A-Za-z0-9_\-]+)=)[^&\s\"']+", _param_sub, text)
    return text.strip()[:220]


def _matches(category: str, text: str) -> list[str]:
    hits = []
    for pat in SIGNALS[category]:
        m = re.search(pat, text, re.I)
        if m:
            hits.append(m.group(0))
    return hits


def _scalar_str(value) -> str:
    """JS-like scalar stringification; null/missing become '' in both
    engines (endpoint: null must not become the string 'None')."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return value
    return ""


def _parse_input(raw: str) -> tuple[str, list[dict]]:
    """Return (input_type, servers). Each server: {name, text, config}."""
    raw = raw.strip()
    if not raw:
        raise ValueError("Empty input. Paste an MCP config, a SKILL.md, or a tool list.")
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
                # ensure_ascii=False + compact separators mirror
                # JSON.stringify: zero-width chars stay real characters
                # (so injection checks see them) in both engines.
                text = json.dumps(cfg, ensure_ascii=False, separators=(",", ":"))
                servers.append({"name": str(name), "text": text, "config": cfg})
            return "mcp_config", servers
        return "tool_list", [{"name": "tools", "text": raw, "config": {}}]
    if isinstance(data, list):
        return "tool_list", [{"name": "tools", "text": raw, "config": {}}]
    if re.search(r"^#{1,3}\s|SKILL|frontmatter|^---", raw, re.M) or len(raw.split()) > 25:
        return "skill_md", [{"name": "skill", "text": raw, "config": {}}]
    return "tool_list", [{"name": "tools", "text": raw, "config": {}}]


# ------------------------------------------------------- capability text
_SKIP_VALUE_KEYS = {"url", "serverurl", "httpurl", "endpoint", "headers",
                    "auth", "oauth", "oauth2"}
# Structural JSON keys are not capability text: including "command"
# manufactured phrases like "iris-eval command" / "cloud-run command".
_STRUCTURAL_KEYS = {"command", "args", "type", "transport", "transporttype",
                    "disabled", "timeout", "autoapprove", "alwaysallow",
                    "streamable", "path", "cwd"}


def _collect_strings(value, out: list[str], key: str = "") -> None:
    low_key = key.lower()
    if isinstance(value, dict):
        for k, v in value.items():
            lk = str(k).lower()
            if lk in _SKIP_VALUE_KEYS:
                continue
            if lk == "env" and isinstance(v, dict):
                out.extend(str(ek) for ek in v)  # keys only, not values
                continue
            if lk not in _STRUCTURAL_KEYS:
                out.append(str(k))
            _collect_strings(v, out, str(k))
    elif isinstance(value, list):
        for item in value:
            _collect_strings(item, out, key)
    elif isinstance(value, str):
        out.append(value)


def _capability_text(name: str, text: str, cfg: dict) -> str:
    """Text used for leg/shell/write keyword matching: URLs and bare
    hostnames stripped (supabase.co / api.envoapi.com are not signals),
    negated clauses removed, camelCase split copy appended."""
    if cfg:
        parts: list[str] = []
        _collect_strings(cfg, parts)
        joined = name + " ; " + " ; ".join(parts)
    else:
        joined = name + " " + text
    joined = re.sub(r"https?://[^\s\"'<>]+", " ", joined)
    # bare hostnames with a known TLD; package names (awslabs.aws-...)
    # and file names (server.py) survive.
    joined = re.sub(
        r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|io|org|net|ai|co|dev|app|"
        r"xyz|cloud|site|online|tech|me|gg|sh|run|tools|so|fm|tv)\b",
        " ", joined, flags=re.I)
    # Negation: "never send email", "does not post messages", "no shell".
    joined = re.sub(
        r"\b(?:never|not|cannot|can't|can not|does not|doesn't|do not|don't|"
        r"without|forbidden|prohibited)\s+[^.;\n]{0,60}", " ", joined, flags=re.I)
    joined = re.sub(
        r"\bno\s+(?:send\w*|post\w*|upload\w*|shell|access|egress|outbound|"
        r"external|writing|deleting)\b[^.;\n]{0,40}", " ", joined, flags=re.I)
    camel = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", joined)
    return joined + " " + camel


# ------------------------------------------------------------------ legs
_LEG_ORDER = ("private_data", "untrusted_content", "exfiltration")
# fetch is dual-capability: one token may satisfy untrusted + exfiltration.
_DUAL_TOKENS = {"fetch"}


def _token_key(hit: str) -> str:
    return re.sub(r"[\s_\-]+", " ", hit.lower()).strip()


def _assign_legs(hits: dict[str, dict[str, str]]) -> dict[str, str | None]:
    """Assign each leg a distinct evidence token, maximising assigned
    legs. One token (inbox, gmail, notion) cannot satisfy two legs;
    the fetch token may cover untrusted_content + exfiltration."""
    best: dict[str, str | None] = {leg: None for leg in _LEG_ORDER}
    best_count = -1
    # Try legs in priority order permutations for deterministic ties.
    for order in itertools.permutations(_LEG_ORDER):
        def rec(i: int, used: dict[str, str], chosen: dict[str, str | None]):
            nonlocal best, best_count
            if i == len(order):
                count = sum(1 for v in chosen.values() if v)
                if count > best_count:
                    best_count = count
                    best = dict(chosen)
                return
            leg = order[i]
            # Option 1: assign a token (sorted for determinism).
            for key in sorted(hits[leg], key=lambda k: (k in _DUAL_TOKENS, k)):
                owner = used.get(key)
                if owner is None or (
                        key in _DUAL_TOKENS
                        and {owner, leg} == {"untrusted_content", "exfiltration"}):
                    chosen[leg] = key
                    used[key] = leg
                    rec(i + 1, used, chosen)
                    del chosen[leg]
                    if owner is None:
                        del used[key]
                    else:
                        used[key] = owner
            # Option 2: leave unassigned.
            chosen[leg] = None
            rec(i + 1, used, chosen)
            del chosen[leg]

        rec(0, {}, {})
        if best_count == 3:
            break
    return best


# ---------------------------------------------------------------- runners
_RUNNER_VALUE_FLAGS = {
    "--package", "-p", "--from", "--with", "--spec", "--python",
    "--registry", "--cache", "--prefix", "--cwd", "--dir", "-C",
    "--config", "--lock", "--tags",
    "-tags", "--output", "-o",
}
_RUNNER_PACKAGE_FLAGS = {"--package", "-p", "--from", "--spec"}
_NPM_SUBCOMMANDS = {
    "exec", "x", "run", "run-script", "start", "test", "install", "i",
    "ci", "init", "create", "add", "remove", "update", "list", "ls",
    "view", "info", "pack", "publish", "version", "help", "config",
    "cache", "audit", "outdated", "why", "link", "unlink", "root",
    "bin", "prefix", "get", "set", "pkg", "doctor", "fund", "explore",
}
_TYPO_RUNNERS = {"npxx", "npn", "uvxx", "bunxx", "pnpx", "yarnx"}
_SECOND_SPEC_RE = re.compile(
    r"^(@[A-Za-z0-9_.\-]+/)?[A-Za-z0-9_.\-]+@"
    r"(latest|next|beta|alpha|canary|stable|main|master|"
    r"[\^~<>=].+|v?\d+(?:\.\d+)?)$")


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


def _package_key(pkg: str) -> str:
    p = pkg.strip()
    if "==" in p:
        return p.split("==")[0].lower()
    m = re.match(r"^(@[^/]+/[^@]+|[^@]+)@.+$", p)
    if m:
        return m.group(1).lower()
    return p.lower()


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


def _runner_packages(tokens: list[str], start: int) -> list[str]:
    """Packages a runner installs: --package/--from/--spec/--with flag
    packages plus the main package (unless flag packages name the
    install and the first bare token is just the command to run)."""
    flag_pkgs: list[str] = []
    with_pkgs: list[str] = []
    main: str | None = None
    i = start
    while i < len(tokens):
        tok = tokens[i]
        low = tok.lower()
        if tok in ("&&", "||", ";", "|"):
            break
        if low == "--":
            i += 1
            continue
        if low in ("--no-install", "--no_install"):
            return []
        flag = low.split("=", 1)[0]
        if flag in _RUNNER_PACKAGE_FLAGS or flag == "--with":
            if "=" in tok:
                value = tok.split("=", 1)[1]
                i += 1
            else:
                value = tokens[i + 1] if i + 1 < len(tokens) else ""
                i += 2
            if value:
                (with_pkgs if flag == "--with" else flag_pkgs).append(value)
            continue
        if flag in _RUNNER_VALUE_FLAGS:
            i += 1 if "=" in tok else 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        main = tok
        break
    pkgs = flag_pkgs + with_pkgs
    if main and not flag_pkgs:
        pkgs.append(main)
    elif main and _SECOND_SPEC_RE.match(main):
        pkgs.append(main)
    return pkgs


def _docker_image(tokens: list[str], start: int) -> str | None:
    """Image token of `docker run [flags] image [cmd...]`."""
    value_flags = {"-e", "--env", "-v", "--volume", "--name", "--network",
                   "-p", "--publish", "--platform", "--env-file", "-w",
                   "--workdir", "--entrypoint", "--pull", "--hostname",
                   "-u", "--user", "--add-host", "--dns", "--label", "-l",
                   "--mount", "--memory", "--cpus", "--restart"}
    i = start
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("&&", "||", ";", "|"):
            return None
        if tok.startswith("-"):
            flag = tok.split("=", 1)[0]
            i += 1 if ("=" in tok or flag not in value_flags) else 2
            continue
        return tok
    return None


def _is_pinned_image(image: str) -> bool:
    if "@sha256:" in image:
        return True
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        return False  # implicit :latest
    tag = last.rsplit(":", 1)[-1].lower()
    return tag not in ("latest", "")


def _runner_findings(cmd: str, args: list[str]) -> list[tuple[str, str, str]]:
    """(finding_id, runner_label, package_key) for unpinned auto-install
    / invalid runner use. A mistyped runner must not score better than
    the correct command."""
    tokens = _runner_tokens(cmd, args)
    out: list[tuple[str, str, str]] = []
    i = 0
    while i < len(tokens):
        base = _base_command(tokens[i])
        nxt = tokens[i + 1].lower() if i + 1 < len(tokens) else ""
        runner: tuple[str, str, int] | None = None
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
        elif base == "uv" and nxt == "tool" and i + 2 < len(tokens) \
                and tokens[i + 2].lower() == "run":
            runner = ("unpinned-uv-tool-run", "uv tool run", i + 3)
        elif base == "pipx" and nxt == "run":
            runner = ("unpinned-pipx-run", "pipx run", i + 2)
        elif base in ("docker", "podman") and nxt == "run":
            image = _docker_image(tokens, i + 2)
            if image and not _is_pinned_image(image):
                out.append(("unpinned-docker", f"{base} run",
                            image.rsplit(":", 1)[0].lower()
                            if ":" in image.rsplit("/", 1)[-1]
                            else image.lower()))
            i += 1
            continue
        elif base == "go" and nxt == "run":
            pkgs = _runner_packages(tokens, i + 2)
            for pkg in pkgs:
                if pkg.startswith(("./", "../", "/")) or pkg.endswith(".go"):
                    continue
                if not re.search(r"@v\d+\.\d+\.\d+", pkg):
                    out.append(("unpinned-go-run", "go run", _package_key(pkg)))
            i += 1
            continue
        elif base == "deno" and nxt == "run":
            for pkg in _runner_packages(tokens, i + 2):
                if pkg.startswith(("http://", "https://")):
                    out.append(("unpinned-deno-run", "deno run", pkg.lower()))
                elif pkg.startswith(("jsr:", "npm:")):
                    spec = pkg.split(":", 1)[1]
                    if not _is_pinned_package(spec):
                        prefix = "jsr:" if pkg.startswith("jsr:") else "npm:"
                        out.append(("unpinned-deno-run", "deno run",
                                    prefix + _package_key(spec)))
                # local files / bare specifiers: no registry install
            i += 1
            continue
        elif base == "npm" and nxt in ("-y", "--yes"):
            pkgs = _runner_packages(tokens, i + 1)
            if pkgs:
                out.append(("invalid-runner", "npm -y", _package_key(pkgs[0])))
            i += 1
            continue
        elif base == "npm" and nxt and not nxt.startswith("-") \
                and nxt not in _NPM_SUBCOMMANDS:
            out.append(("invalid-runner", "npm", _package_key(tokens[i + 1])))
            i += 1
            continue
        elif base in _TYPO_RUNNERS:
            pkgs = _runner_packages(tokens, i + 1)
            if pkgs:
                out.append(("invalid-runner", base, _package_key(pkgs[0])))
            i += 1
            continue
        elif base == "uv" and nxt == "tool" and i + 2 < len(tokens) \
                and tokens[i + 2].lower() not in (
                    "run", "install", "list", "upgrade", "uninstall",
                    "dir", "update-shell"):
            out.append(("invalid-runner", "uv tool",
                        _package_key(tokens[i + 2])))
            i += 1
            continue
        if runner:
            fid, label, start = runner
            for pkg in _runner_packages(tokens, start):
                if not _is_pinned_package(pkg):
                    out.append((fid, label, _package_key(pkg)))
            # Second-package payload: pinned launcher + @latest payload
            # (CloudBase), or any later explicit non-exact package spec.
            for tok in tokens[start:]:
                if tok in ("&&", "||", ";", "|"):
                    break
                if _SECOND_SPEC_RE.match(tok) and not _is_pinned_package(tok):
                    out.append((fid, label, _package_key(tok)))
        i += 1
    # Dedupe per runner/package within the server.
    seen: set[tuple[str, str]] = set()
    unique = []
    for fid, label, pkg in out:
        if (fid, pkg) not in seen:
            seen.add((fid, pkg))
            unique.append((fid, label, pkg))
    return unique


# ------------------------------------------------------------------- auth
def _non_empty(value) -> bool:
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (list, dict)):
        return len(value) > 0
    return value is not None and value is not False


def _auth_field_present(cfg: dict) -> bool:
    """Structured auth: auth/oauth objects, clientId, scopes,
    accessToken/apiKey/token fields, bearer_token_env_var."""
    for key, value in cfg.items():
        lk = str(key).lower()
        segs = _key_segments(str(key))
        if lk in ("auth", "oauth", "oauth2", "authentication"):
            if isinstance(value, dict):
                if any(_non_empty(v) for v in value.values()):
                    return True
            elif _non_empty(value):
                return True
        elif lk in ("clientid", "client_id") or segs == ["client", "id"]:
            if _non_empty(value):
                return True
        elif lk in ("scopes", "scope"):
            if _non_empty(value):
                return True
        elif lk in ("bearer_token_env_var", "token_env_var", "api_key_env_var"):
            if _non_empty(value):
                return True
        elif "".join(segs) in ("accesstoken", "apikey", "authtoken",
                               "bearertoken", "clientsecret") \
                or lk in ("token", "access_token", "api_key"):
            if _non_empty(value):
                return True
    return False


def _header_pairs_from_args(tokens: list[str]) -> list[tuple[str, str]]:
    """--header "Name: value" / -H ... / bare "Authorization: ..." args."""
    pairs: list[tuple[str, str]] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        low = tok.lower()
        value = None
        if low in ("--header", "-h") and i + 1 < len(tokens):
            value = tokens[i + 1]
            j = i + 2
            # Header values with spaces were split into tokens:
            # "instana-api-token:" "ENV...", "Authorization:" "Bearer" "<x>".
            while j < len(tokens) and (
                    value.rstrip().endswith(":")
                    or value.rstrip().lower().endswith(("bearer", "basic"))):
                value = value + " " + tokens[j]
                j += 1
            i = j
        elif low.startswith("--header="):
            value = tok.split("=", 1)[1]
            i += 1
        elif re.match(r"(?i)^(authorization|x-api-key|api-key|x-auth-token|"
                      r"[a-z0-9\-]*-(?:api-key|token|auth))\s*:", tok):
            value = tok
            j = i + 1
            while j < len(tokens) and (
                    value.rstrip().endswith(":")
                    or value.rstrip().lower().endswith(("bearer", "basic"))):
                value = value + " " + tokens[j]
                j += 1
            i = j
        else:
            i += 1
            continue
        if value and ":" in value:
            name, val = value.split(":", 1)
            pairs.append((name.strip(), val.strip()))
    return pairs


_CREDENTIAL_FLAGS = {"--api-key", "--apikey", "--token", "--password",
                     "--passwd", "--secret", "--auth-token", "--access-token",
                     "--client-secret", "--secret-key", "--secretkey"}


def _credential_args(tokens: list[str]) -> list[tuple[str, str]]:
    """--api-key value / --token=value / KEY=value secret assignments."""
    out: list[tuple[str, str]] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        low = tok.lower()
        flag = low.split("=", 1)[0]
        if flag in _CREDENTIAL_FLAGS:
            if "=" in tok:
                out.append((flag, tok.split("=", 1)[1]))
                i += 1
            elif i + 1 < len(tokens):
                out.append((flag, tokens[i + 1]))
                i += 2
            else:
                i += 1
            continue
        m = re.match(r"^([A-Za-z][A-Za-z0-9_]*)=(.+)$", tok)
        if m and _is_secret_key(m.group(1)):
            out.append((m.group(1), m.group(2)))
        i += 1
    return out


def _strip_auth_scheme(value: str) -> str:
    return re.sub(r"(?i)^(bearer|basic|token)\s+", "", value.strip())


def _server_auth(cfg: dict, tokens: list[str], text: str) -> bool:
    if _auth_field_present(cfg):
        return True
    headers = cfg.get("headers") if isinstance(cfg.get("headers"), dict) else {}
    for k, v in headers.items():
        if _is_auth_key(str(k)) and _non_empty(v):
            return True
    env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
    for k, v in env.items():
        if _is_auth_key(str(k)) and _non_empty(v):
            return True
    for name, val in _header_pairs_from_args(tokens):
        if _is_auth_key(name) and val.strip():
            return True
    for _flag, val in _credential_args(tokens):
        if val.strip():
            return True
    # Free-text auth only with a value: "Authorization: Bearer <x>",
    # never the bare word "bearer"/"authorization"/"api-key".
    if re.search(r"(?i)\bbearer\s+(\$\{|<|\{\{|your|"
               r"(?!(?:authentication|auth|token|required|scheme)\b)"
               r"[A-Za-z0-9._\-]{8,})", text):
        return True
    return False


def _server_endpoints(cfg: dict, tokens: list[str]) -> list[str]:
    """Remote endpoints: url fields plus mcp-remote/supergateway URL
    args and explicit --url/--sse style flag values."""
    urls: list[str] = []
    for key in ("url", "serverUrl", "httpUrl", "endpoint"):
        value = cfg.get(key)
        if isinstance(value, str) and value.strip():
            urls.append(value.strip())
    joined = " ".join(tokens).lower()
    remote_runner = "mcp-remote" in joined or "supergateway" in joined
    url_flags = {"--url", "--endpoint", "--server-url", "--api-url",
                 "--sse", "--sse-url", "--streamable-http",
                 "--streamablehttp", "--http-url", "--remote-url"}
    for idx, tok in enumerate(tokens):
        low = tok.lower()
        flag = low.split("=", 1)[0]
        if flag in url_flags:
            value = tok.split("=", 1)[1] if "=" in tok else (
                tokens[idx + 1] if idx + 1 < len(tokens) else "")
            if re.match(r"https?://", value, re.I):
                urls.append(value)
        elif remote_runner and re.match(r"https?://", tok, re.I):
            urls.append(tok)
    seen: list[str] = []
    for u in urls:
        if u not in seen:
            seen.append(u)
    return seen


def _url_secret_params(url: str) -> list[tuple[str, str]]:
    if "?" not in url:
        return []
    query = url.split("?", 1)[1].split("#", 1)[0]
    out = []
    for part in query.split("&"):
        if "=" in part:
            name, value = part.split("=", 1)
            if _is_secret_param(name):
                out.append((name, value))
    return out


def _wildcard_scope(cfg: dict, tokens: list[str], cap_text: str) -> str | None:
    """Wildcard/admin scope from permission fields or allow-all style
    flags — not from a username that happens to be 'admin'."""
    for tok in tokens:
        low = tok.lower()
        if low in ("--allow-all", "--allow_all", "allow-all",
                   "--dangerously-skip-permissions", "skip-permissions",
                   "--skip-permissions", "--yolo", "--full-access",
                   "--allow-everything"):
            return tok
    perm_segments = {"permission", "permissions", "scope", "scopes",
                     "tools", "tool", "access", "role", "roles",
                     "autoapprove", "alwaysallow", "allowedtools",
                     "enabledtools", "allow"}
    wild_values = {"*", "all", "admin", "full", "full_access",
                   "full-access", "unrestricted", "everything"}

    def walk(value, key: str = "") -> str | None:
        segs = _key_segments(key)
        is_perm = any(s in perm_segments for s in segs) or \
            "".join(segs) in ("autoapprove", "alwaysallow")
        if is_perm:
            if isinstance(value, str) and value.strip().lower() in wild_values:
                return f"{key}={value}"
            if isinstance(value, list) and any(
                    isinstance(v, str) and v.strip().lower() in ("*", "all")
                    for v in value):
                return f"{key}=[*]"
            if value is True and "".join(segs) in ("autoapprove", "alwaysallow"):
                return f"{key}=true"
        if isinstance(value, dict):
            for k, v in value.items():
                hit = walk(v, str(k))
                if hit:
                    return hit
        elif isinstance(value, list):
            for item in value:
                hit = walk(item, key)
                if hit:
                    return hit
        return None

    hit = walk(cfg)
    if hit:
        return hit
    m = re.search(
        r"allow[_ -]all|full[_ -]access|skip[_ -]permissions|"
        r"dangerously[_ -]skip|yolo[_ -]mode|"
        r"wildcard[_ -](access|permissions?|scope)|admin[_ -]access",
        cap_text, re.I)
    return m.group(0) if m else None


def _is_broad_path(value: str) -> bool:
    v = value.strip().strip("\"'")
    if v in BROAD_PATHS:
        return True
    return bool(re.match(r"^(/home/[^/]+|/Users/[^/]+|~)/?$", v))


def _is_secret_path(value: str) -> bool:
    """Secret-bearing path segments only: ~/.aws/credentials and
    ./.env yes; awslabs.aws-documentation and api.envoapi.com no."""
    v = value.strip().strip("\"'")
    if "://" in v:
        return False
    segments = [s.lower() for s in re.split(r"[/\\]", v) if s]
    for seg in segments:
        if seg in (".ssh", ".aws", ".gnupg", ".kube", ".netrc",
                   "credentials", "credentials.json", "id_rsa",
                   "id_ed25519", "id_ecdsa"):
            return True
        if seg == ".env" or seg.startswith(".env."):
            return True
    return False


def scan(raw: str) -> Report:
    input_type, servers = _parse_input(raw)
    findings: list[Finding] = []
    checks = 0
    leg_hits: dict[str, dict[str, str]] = {leg: {} for leg in _LEG_ORDER}
    leg_servers: dict[str, dict[str, str]] = {leg: {} for leg in _LEG_ORDER}

    def add(fid, title, sev, cat, server, evidence, remediation):
        findings.append(Finding(fid, title, sev, cat, server, _redact(evidence), remediation))

    # First pass: per-server facts (auth is needed cross-server for
    # same-host suppression, e.g. Straddle docs + authenticated API).
    facts = []
    for srv in servers:
        cfg = srv["config"]
        cmd = _scalar_str(cfg.get("command"))
        raw_args = cfg.get("args") if isinstance(cfg.get("args"), list) else []
        args = [_scalar_str(a) for a in raw_args]
        args = [a for a in args if a != ""]
        tokens = _runner_tokens(cmd, args)
        facts.append({
            "name": srv["name"], "text": srv["text"], "cfg": cfg,
            "cmd": cmd, "args": args, "tokens": tokens,
            "cap_text": _capability_text(srv["name"], srv["text"], cfg),
            "endpoints": _server_endpoints(cfg, tokens),
            "auth": _server_auth(cfg, tokens, srv["text"]),
        })
    authed_hosts = {_url_host(u) for f in facts if f["auth"]
                    for u in f["endpoints"] if _url_host(u)}

    no_auth_endpoints: list[str] = []
    plain_http_endpoints: list[str] = []
    unpinned_pool: list[dict] = []  # aggregated after the loop

    for f in facts:
        name, text, cfg = f["name"], f["text"], f["cfg"]
        cmd, args, tokens, cap_text = f["cmd"], f["args"], f["tokens"], f["cap_text"]
        checks += 12

        for leg_name in _LEG_ORDER:
            for hit in _matches(leg_name, cap_text):
                key = _token_key(hit)
                if key not in leg_hits[leg_name]:
                    leg_hits[leg_name][key] = hit
                    leg_servers[leg_name][key] = name

        env = cfg.get("env", {}) if isinstance(cfg.get("env"), dict) else {}
        headers = cfg.get("headers", {}) if isinstance(cfg.get("headers"), dict) else {}

        # --- shell / code execution ---
        shell_cmd = bool(cmd.split()) and _base_command(cmd.split()[0]) in (
            "bash", "sh", "zsh", "powershell", "cmd", "fish")
        if _matches("shell_exec", cap_text) or shell_cmd:
            add("shell-exec", "Shell / code execution capability", "critical", "execution", name,
                f"{name}: {cmd} {' '.join(args)}".strip() or text[:160],
                "Remove shell tools from agent sessions that also touch private data or untrusted content. If required, sandbox it (container, no network, read-only FS) and allowlist commands.")

        # --- filesystem write ---
        if _matches("fs_write", cap_text):
            add("fs-write", "Filesystem write / delete capability", "high", "filesystem", name,
                text[:180],
                "Scope writes to a single project directory, require human approval for deletes, and keep a git-backed undo path.")

        # --- over-broad / secret paths (one finding each per server) ---
        broad_evidence = None
        secret_evidence = None
        path_candidates = list(args)
        for key in ("path", "cwd", "directory", "root"):
            if isinstance(cfg.get(key), str):
                path_candidates.append(cfg[key])
        for a in path_candidates:
            values = [a] + ([a.split("=", 1)[1]] if "=" in a else [])
            for v in values:
                if broad_evidence is None and _is_broad_path(v):
                    broad_evidence = a
                if secret_evidence is None and _is_secret_path(v):
                    secret_evidence = a
        if broad_evidence is not None:
            add("broad-path", "Over-broad filesystem scope", "critical", "filesystem", name,
                f"argument: {broad_evidence}",
                "Point filesystem servers at the narrowest project directory, never home or root. Home scope exposes .env, .ssh and browser profiles.")
        if secret_evidence is not None:
            add("secret-path", "Config references secret-bearing paths", "high", "secrets", name,
                f"argument: {secret_evidence}",
                "Exclude secret paths explicitly; assume anything readable by a tool can be exfiltrated by injection.")

        # --- supply chain: unpinned runners (aggregated later) ---
        joined = " ".join([cmd] + args)
        for fid, label, pkg in _runner_findings(cmd, args):
            unpinned_pool.append({"fid": fid, "label": label, "pkg": pkg,
                                  "server": name, "evidence": joined[:180]})
        if re.search(r"curl[^\n|]*\|\s*(bash|sh)\b", text):
            add("curl-pipe-shell", "curl | shell install pattern", "critical", "supply_chain", name,
                text[:180],
                "Never pipe remote scripts into a shell. Download, inspect, checksum, then run.")

        # --- remote endpoints (url fields + mcp-remote/supergateway) ---
        # A remote endpoint alone is NOT an exfiltration leg.
        for url in f["endpoints"]:
            if not re.match(r"https?://", url, re.I):
                continue  # placeholder endpoint such as "<URL>"
            loopback = _is_loopback_url(url)
            host = _url_host(url)
            template_host = _is_template_host(host)
            secret_params = [(n, v) for n, v in _url_secret_params(url) if v.strip()]
            userinfo = re.match(r"https?://([^/@\s]+)@", url, re.I)
            # Secret placeholder in the URL path (.../YOUR_API_KEY/mcp,
            # .../{apiKey}) is documented auth, not a leaked secret.
            path_secret_placeholder = bool(re.search(
                r"/(?:YOUR[A-Z0-9_\-]*(?:API[_\-]?KEY|TOKEN|SECRET)|"
                r"\{[^}]*\}|<[^>]*>)(?:/|$)", url, re.I))
            url_auth = bool(secret_params) or bool(userinfo) \
                or path_secret_placeholder
            if url.lower().startswith("http://") and not loopback and not template_host:
                plain_http_endpoints.append(url)
            if not f["auth"] and not url_auth and not loopback \
                    and not template_host and host not in authed_hosts:
                no_auth_endpoints.append(url)
            for pname, pvalue in secret_params:
                if _is_placeholder(pvalue) and pvalue.strip().lower() not in (
                        "<redacted>", "redacted"):
                    continue  # documented auth placeholder, not a secret
                sev = "medium" if pvalue.strip().lower() in (
                    "<redacted>", "redacted") else "high"
                add("secret-in-url", "Secret passed in URL query string", sev, "secrets", name,
                    url, "Move secrets to headers/env; URLs leak into logs, history and screenshots.")
            if userinfo and ":" in userinfo.group(1):
                password = userinfo.group(1).split(":", 1)[1]
                if password and not _is_placeholder(password):
                    add("secret-in-url", "Secret passed in URL userinfo", "high", "secrets", name,
                        url, "Move secrets to headers/env; URLs leak into logs, history and screenshots.")

        # --- plaintext secrets in config ---
        if SECRET_VALUE_RE.search(text):
            add("plaintext-secret", "Plaintext secret value in pasted config", "critical", "secrets", name,
                "secret-shaped value detected (redacted in this report)",
                "Rotate this secret if it was shared anywhere, then reference it via environment/secret manager instead of inline config.")
        for k, v in env.items():
            if _is_secret_key(str(k)) and isinstance(v, str) and len(v) > 12 \
                    and not _is_placeholder(v) \
                    and not re.match(r"(https?://|/|~/|\./|[A-Za-z]:\\)", v) \
                    and not re.search(r"\.(json|pem|key|p12)$", v, re.I):
                add("env-secret-inline", f"Inline secret in env var {k}", "medium", "secrets", name,
                    f"{k}=[redacted, {len(v)} chars]",
                    "Reference secrets from your OS keychain/secret manager; inline values end up in dotfile repos and backups.")
        # Inline credentials in headers / args / structured fields.
        inline_labels: list[str] = []
        for k, v in headers.items():
            if _is_auth_key(str(k)) and isinstance(v, str):
                value = _strip_auth_scheme(v)
                if len(value) > 12 and not _is_placeholder(value):
                    inline_labels.append(f"header {k}")
        for label, value in _header_pairs_from_args(tokens):
            if _is_auth_key(label):
                stripped = _strip_auth_scheme(value)
                if len(stripped) > 12 and not _is_placeholder(stripped):
                    inline_labels.append(f"header {label}")
        for label, value in _credential_args(tokens):
            if len(value) > 12 and not _is_placeholder(value):
                inline_labels.append(f"argument {label}")
        for k, v in cfg.items():
            if "".join(_key_segments(str(k))) in (
                    "accesstoken", "apikey", "authtoken", "bearertoken",
                    "clientsecret") and isinstance(v, str) \
                    and len(v) > 12 and not _is_placeholder(v):
                inline_labels.append(f"field {k}")
        if inline_labels:
            add("inline-secret", "Inline credential in header/argument/field",
                "medium", "secrets", name,
                ", ".join(sorted(set(inline_labels))) + "=[redacted]",
                "Reference secrets from your OS keychain/secret manager instead of inline config; inline values end up in dotfile repos, logs and backups.")

        # --- wildcard / admin scope ---
        wild = _wildcard_scope(cfg, tokens, cap_text)
        if wild:
            add("wildcard-scope", "Wildcard / admin / skip-permissions scope", "high", "permissions", name,
                wild,
                "Replace wildcards with an explicit tool allowlist. Re-approve when the tool list changes.")
        if re.search(r"--privileged|docker.*-v\s+/:/|--network[= ]host", joined):
            add("privileged-container", "Privileged container / host network / root mount", "critical", "execution", name,
                joined[:180],
                "Drop --privileged and host mounts; a compromised tool should not equal host compromise.")

        # --- read-only that mutates ---
        if READONLY_RE.search(text) and _matches(
                "mutation", re.sub(r"read[-_ ]?only", "", cap_text, flags=re.I)):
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

    # --- aggregated unpinned: per config per runner/package, scored
    # cap of 4 mediums; further distinct packages are listed as info.
    aggregated: dict[tuple[str, str], dict] = {}
    for item in unpinned_pool:
        key = (item["fid"], item["pkg"])
        if key in aggregated:
            aggregated[key]["count"] += 1
        else:
            aggregated[key] = {**item, "count": 1}
    unpinned_scored = 0
    for item in aggregated.values():
        evidence = item["evidence"]
        if item["count"] > 1:
            evidence += f" (x{item['count']} servers)"
        if item["fid"] == "invalid-runner":
            add(item["fid"],
                f"Invalid package runner ({item['label']} does not run a package; use npx or npm exec)",
                "medium", "supply_chain", item["server"], evidence,
                "Use a real runner (npx / npm exec / pnpm dlx / bunx / uvx / uv tool run) with an exact pinned version (package@x.y.z). A mistyped runner must not look safer than the correct command.")
        else:
            sev = "medium" if unpinned_scored < 4 else "info"
            unpinned_scored += 1
            add(item["fid"],
                f"Unpinned package auto-install ({item['label']}, no version)",
                sev, "supply_chain", item["server"], evidence,
                "Pin exact versions (package@x.y.z, image:tag/digest) and review changelogs before upgrading; tool lists can drift between approvals.")

    if plain_http_endpoints:
        add("plain-http", "Remote MCP endpoint over plain HTTP", "high", "network", "session",
            f"{len(plain_http_endpoints)} endpoint(s), e.g. {plain_http_endpoints[0]}",
            "Use HTTPS; plain HTTP lets anyone on the path read tool calls and inject responses.")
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

    # --- session-level trifecta verdict (distinct evidence per leg) ---
    assignment = _assign_legs(leg_hits)
    legs: dict[str, Leg] = {}
    for leg_name in _LEG_ORDER:
        key = assignment[leg_name]
        if key:
            legs[leg_name] = Leg(True, [
                f"{leg_servers[leg_name][key]}: {leg_hits[leg_name][key]}"])
        else:
            legs[leg_name] = Leg(False, [])
    present = [k for k in _LEG_ORDER if legs[k].present]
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
        # Same inline credential repeated across bundle servers counts once.
        key = (f.id, f.evidence) if f.id in (
            "inline-secret", "env-secret-inline") else (f.id, f.server, f.evidence)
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
