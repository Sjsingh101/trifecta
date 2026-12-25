"""Trifecta CLI. Static analysis only; reuses app.scanner.scan.

Usage:
  python -m app.cli scan [PATH ...] [--min-score 80]
      [--fail-on-grade C] [--fail-on-trifecta]
      [--format text|json|markdown|sarif]
      [--github] [--summary-file PATH] [--output-file PATH]

With no PATH, common MCP config locations are auto-discovered.
Exit codes: 0 = pass, 1 = threshold failed, 2 = usage / no input.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

try:
    from app.scanner import scan
except ImportError:  # run as a script: python app/cli.py
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from app.scanner import scan

DISCOVERY = [
    ".mcp.json", "mcp.json", ".cursor/mcp.json", ".vscode/mcp.json",
    "claude_desktop_config.json", ".claude/mcp.json", "SKILL.md",
    ".github/muse-instructions.md",
]
GRADE_ORDER = {"A": 5, "B": 4, "C": 3, "D": 2, "F": 1}
SEV_LEVEL = {"critical": "error", "high": "error", "medium": "warning",
             "low": "note", "info": "note"}


def discover(root: Path) -> list[Path]:
    return [root / p for p in DISCOVERY if (root / p).is_file()]


def evidence_line(text: str, finding) -> int | None:
    """Best-effort 1-based line for a finding's evidence/server in the file."""
    lines = text.splitlines()
    tokens = [t for t in re.split(r"[^A-Za-z0-9_./-]+", finding.evidence)
              if len(t) >= 4 and t not in ("argument", "server")]
    for tok in tokens + [finding.server]:
        for i, line in enumerate(lines, 1):
            if tok and tok in line:
                return i
    return None


def scan_files(paths: list[Path]) -> list[dict]:
    results = []
    for p in paths:
        text = p.read_text(encoding="utf-8", errors="replace")
        report = scan(text)
        d = report.to_dict()
        for f, fd in zip(report.findings, d["findings"]):
            fd["line"] = evidence_line(text, f)
        d["path"] = str(p)
        results.append(d)
    return results


def verdict(results, min_score, fail_grade, fail_trifecta):
    reasons = []
    for r in results:
        if r["score"] < min_score:
            reasons.append(f"{r['path']}: score {r['score']} below min-score {min_score}")
        if fail_grade and GRADE_ORDER[r["grade"]] < GRADE_ORDER[fail_grade]:
            reasons.append(f"{r['path']}: grade {r['grade']} below {fail_grade}")
        if fail_trifecta and r["trifecta_complete"]:
            reasons.append(f"{r['path']}: lethal trifecta complete")
    return reasons


def fmt_text(results, reasons):
    out = []
    for r in results:
        legs = ", ".join(k for k, v in r["legs"].items() if v["present"]) or "none"
        out.append(f"{r['path']}: {r['score']}/100 grade {r['grade']} "
                   f"trifecta={'complete' if r['trifecta_complete'] else 'no'} legs=[{legs}]")
        for f in r["findings"]:
            loc = f":{f['line']}" if f.get("line") else ""
            out.append(f"  [{f['severity']}] {f['id']} ({f['server']}){loc}: {f['title']}")
            out.append(f"    evidence: {f['evidence']}")
            out.append(f"    fix: {f['remediation']}")
    out.append("FAIL: " + "; ".join(reasons) if reasons else "PASS")
    return "\n".join(out) + "\n"


def fmt_markdown(results, reasons):
    out = ["## Trifecta scan", ""]
    for r in results:
        legs = ", ".join(k.replace("_", " ") for k, v in r["legs"].items()
                         if v["present"]) or "none"
        out += [f"**`{r['path']}`: {r['score']}/100, grade {r['grade']}** "
                f"({'lethal trifecta complete' if r['trifecta_complete'] else 'trifecta not complete'}; legs: {legs})", ""]
        if r["findings"]:
            out += ["| Severity | Finding | Server | Evidence | Fix |",
                    "|---|---|---|---|---|"]
            for f in r["findings"]:
                ev = f["evidence"].replace("|", "\\|")
                fix = f["remediation"].replace("|", "\\|")
                out.append(f"| {f['severity']} | {f['title']} | {f['server']} | `{ev}` | {fix} |")
            out.append("")
        else:
            out += ["No findings.", ""]
    out.append(("**Result: FAIL** - " + "; ".join(reasons)) if reasons
               else "**Result: PASS**")
    out += ["", "Static analysis of config text only. A clean score is not an audit."]
    return "\n".join(out) + "\n"


def fmt_sarif(results):
    rules, seen, sarif_results = [], set(), []
    for r in results:
        for f in r["findings"]:
            if f["id"] not in seen:
                seen.add(f["id"])
                rules.append({"id": f["id"], "name": f["id"],
                              "shortDescription": {"text": f["title"]},
                              "help": {"text": f["remediation"]}})
            loc = {"artifactLocation": {"uri": r["path"]}}
            if f.get("line"):
                loc["region"] = {"startLine": f["line"]}
            sarif_results.append({
                "ruleId": f["id"], "level": SEV_LEVEL[f["severity"]],
                "message": {"text": f"{f['title']} ({f['server']}): {f['evidence']}"},
                "locations": [{"physicalLocation": loc}]})
    return json.dumps({"version": "2.1.0",
                       "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                       "runs": [{"tool": {"driver": {"name": "Trifecta",
                                 "informationUri": "https://github.com/sjsingh101/trifecta",
                                 "rules": rules}},
                                 "results": sarif_results}]}, indent=2) + "\n"


def github_annotations(results):
    def esc(s):
        return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    lines = []
    for r in results:
        for f in r["findings"]:
            kind = "error" if SEV_LEVEL[f["severity"]] == "error" else "warning"
            props = f"file={r['path']}" + (f",line={f['line']}" if f.get("line") else "")
            lines.append(f"::{kind} {props},title=Trifecta {f['id']}::"
                         f"{esc(f['title'] + ' - ' + f['evidence'])}")
    return lines


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="trifecta")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan MCP config / SKILL.md files")
    s.add_argument("paths", nargs="*", help="files to scan (default: auto-discover)")
    s.add_argument("--min-score", type=int, default=0)
    s.add_argument("--fail-on-grade", choices=list(GRADE_ORDER), default=None,
                   help="fail if grade is worse than this letter")
    s.add_argument("--fail-on-trifecta", action="store_true")
    s.add_argument("--format", choices=["text", "json", "markdown", "sarif"],
                   default="text")
    s.add_argument("--github", action="store_true",
                   help="emit ::warning/::error annotations")
    s.add_argument("--summary-file", default=None,
                   help="append markdown report here (e.g. $GITHUB_STEP_SUMMARY)")
    s.add_argument("--output-file", default=None,
                   help="also write the formatted report to this file")
    args = ap.parse_args(argv)

    paths = [Path(p) for p in args.paths] or discover(Path.cwd())
    missing = [str(p) for p in paths if not p.is_file()]
    if not paths or missing:
        print("trifecta: no config found" + (f": {', '.join(missing)}" if missing
              else f" (looked for {', '.join(DISCOVERY)}); pass a path"),
              file=sys.stderr)
        return 2
    try:
        results = scan_files(paths)
    except ValueError as e:
        print(f"trifecta: {e}", file=sys.stderr)
        return 2

    reasons = verdict(results, args.min_score, args.fail_on_grade,
                      args.fail_on_trifecta)
    if args.format == "json":
        body = json.dumps({"results": results, "pass": not reasons,
                           "fail_reasons": reasons}, indent=2) + "\n"
    elif args.format == "markdown":
        body = fmt_markdown(results, reasons)
    elif args.format == "sarif":
        body = fmt_sarif(results)
    else:
        body = fmt_text(results, reasons)
    sys.stdout.write(body)
    if args.github:
        for line in github_annotations(results):
            print(line)
    if args.summary_file:
        with open(args.summary_file, "a", encoding="utf-8") as fh:
            fh.write(fmt_markdown(results, reasons))
    if args.output_file:
        Path(args.output_file).write_text(body, encoding="utf-8")

    out_file = os.environ.get("GITHUB_OUTPUT")
    if out_file:
        worst = min(results, key=lambda r: r["score"])
        with open(out_file, "a", encoding="utf-8") as fh:
            fh.write(f"score={worst['score']}\ngrade={worst['grade']}\n"
                     f"trifecta-complete={str(any(r['trifecta_complete'] for r in results)).lower()}\n")
    return 1 if reasons else 0


if __name__ == "__main__":
    raise SystemExit(main())
