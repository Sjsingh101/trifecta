"""Scan a config pasted in a GitHub issue / comment. Static analysis only.

Input arrives via environment variables (ISSUE_BODY / COMMENT_BODY),
never shell interpolation. The first fenced code block is extracted,
size-capped, and scanned with app.scanner. Nothing in the config is
executed, contacted, or probed.

Outputs:
  - markdown comment written to $COMMENT_FILE (default scan-comment.md)
  - labels=... appended to $GITHUB_OUTPUT when set
    (trifecta-pass / trifecta-fail, plus trifecta-complete when applicable)

Comment safety: evidence is already secret-redacted by the scanner;
here we additionally neutralise markdown/HTML injection and @mentions
in every user-controlled string before it goes into the comment.
"""
from __future__ import annotations

import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.scanner import scan  # noqa: E402

MAX_BODY_CHARS = 64 * 1024
MAX_CONFIG_CHARS = 32 * 1024
FENCE_RE = re.compile(r"```[^\n`]*\n(.*?)```", re.S)
PASS_MIN_SCORE = 80

FOOTER = (
    "\n---\nStatic analysis of config text only. No server in the config "
    "was contacted or executed. A clean score is not an audit. "
    "Scan locally at https://sjsingh101.github.io/trifecta/ or add the "
    "GitHub Action (`sjsingh101/trifecta@v1.1.0`) to CI. "
    "Comment `/trifecta` with an updated config in a code block to re-scan.\n"
)


def extract_config(body: str) -> str | None:
    """First fenced code block, size-capped. None if absent/oversized."""
    if len(body) > MAX_BODY_CHARS:
        body = body[:MAX_BODY_CHARS]
    m = FENCE_RE.search(body)
    if not m:
        return None
    config = m.group(1).strip()
    if not config or len(config) > MAX_CONFIG_CHARS:
        return None
    return config


def md_escape(text: str) -> str:
    """Neutralise markdown/HTML/mention injection in user-controlled text."""
    text = str(text)
    text = text.replace("\\", "\\\\")
    for ch in "`<>&|[]()#*_~":
        text = text.replace(ch, "\\" + ch)
    # Prevent @mentions pinging people from a bot comment.
    text = text.replace("@", "@\u200b")
    # Collapse newlines so a finding cannot break out of its table row.
    text = re.sub(r"\s*\n\s*", " ", text)
    return text.strip()[:300]


def build_comment(body: str) -> tuple[str, list[str]]:
    config = extract_config(body or "")
    if config is None:
        return (
            "## Trifecta scan\n\n"
            "No config found. Paste your MCP config or SKILL.md in a "
            "fenced code block (max 32 KB), redact secrets first, and "
            "comment `/trifecta` to re-scan.\n" + FOOTER,
            [],
        )
    try:
        r = scan(config)
    except ValueError as e:
        return (f"## Trifecta scan\n\nCould not scan that input: {md_escape(str(e))}\n"
                + FOOTER, [])
    legs = ", ".join(k.replace("_", " ") for k, v in r.legs.items()
                     if v.present) or "none"
    passed = r.score >= PASS_MIN_SCORE and not r.trifecta_complete
    lines = [
        "## Trifecta scan",
        "",
        f"**{r.score}/100, grade {r.grade}** "
        f"({'lethal trifecta complete' if r.trifecta_complete else 'trifecta not complete'}; "
        f"legs: {legs})",
        "",
        md_escape(r.summary),
        "",
    ]
    if r.findings:
        lines += ["| Severity | Finding | Server | Evidence | Fix |",
                  "|---|---|---|---|---|"]
        for f in r.findings:
            lines.append(
                f"| {f.severity} | {md_escape(f.title)} | {md_escape(f.server)} "
                f"| {md_escape(f.evidence)} | {md_escape(f.remediation)} |")
        lines.append("")
    else:
        lines += ["No findings.", ""]
    lines.append(f"**Result: {'PASS' if passed else 'FAIL'}** "
                 f"(pass = score >= {PASS_MIN_SCORE} and no complete trifecta)")
    labels = ["trifecta-pass" if passed else "trifecta-fail"]
    if r.trifecta_complete:
        labels.append("trifecta-complete")
    return "\n".join(lines) + "\n" + FOOTER, labels


def main() -> int:
    comment_body = os.environ.get("COMMENT_BODY") or ""
    issue_body = os.environ.get("ISSUE_BODY") or ""
    # "/trifecta" alone re-scans the config in the issue body; a code
    # block in the comment itself takes precedence.
    body = comment_body if extract_config(comment_body) else issue_body
    comment, labels = build_comment(body)
    out = Path(os.environ.get("COMMENT_FILE", "scan-comment.md"))
    out.write_text(comment, encoding="utf-8")
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write("labels=" + ",".join(labels) + "\n")
    print(f"wrote {out} ({len(comment)} chars), labels={labels}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
