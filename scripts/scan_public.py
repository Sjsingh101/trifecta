"""Scan documented public MCP example configs -> data/leaderboard.json + LEADERBOARD.md.

Framing: config observations about published README example patterns,
date-stamped, with remediation. Not vulnerability claims about projects.
"""
import json
import pathlib
import sys
from datetime import date

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from app.scanner import scan  # noqa: E402


def main():
    entries = json.loads((ROOT / "data/public_configs.json").read_text())
    rows = []
    for e in entries:
        r = scan(json.dumps(e["config"]))
        rows.append({
            "name": e["name"], "source_repo": e["source_repo"], "source_url": e["source_url"],
            "score": r.score, "grade": r.grade, "risk": r.risk,
            "trifecta_complete": r.trifecta_complete,
            "legs": {k: v.present for k, v in r.legs.items()},
            "findings": [f.__dict__ for f in r.findings],
            "top_finding": r.findings[0].title if r.findings else None,
            "scanned_on": str(date.today()),
            "note": e["note"],
        })
    rows.sort(key=lambda x: x["score"])
    (ROOT / "data/leaderboard.json").write_text(json.dumps(rows, indent=2) + "\n")
    docs_rows = [{key: row[key] for key in
                  ("name", "score", "grade", "trifecta_complete", "source_url", "top_finding")}
                 for row in rows]
    (ROOT / "docs/leaderboard.json").write_text(
        json.dumps(docs_rows, indent=2) + "\n")

    n = len(rows)
    indiv = [r for r in rows if "combined" not in r["name"] and "home dir" not in r["name"]]
    trifecta = sum(r["trifecta_complete"] for r in rows)
    unpinned_indiv = sum(any(f["id"].startswith("unpinned") for f in r["findings"]) for r in indiv)
    avg = round(sum(r["score"] for r in rows) / n, 1)
    avg_indiv = round(sum(r["score"] for r in indiv) / len(indiv), 1)
    lines = [
        "# Public MCP config scan — leaderboard",
        "",
        f"Scanned {date.today().isoformat()} · {len(indiv)} documented individual example configs "
        f"(average {avg_indiv}/100; {unpinned_indiv} of {len(indiv)} use unpinned auto-install npx -y / uvx) "
        f"plus a home-directory variant and a combined-session composite — {n} rows total, "
        f"average across all rows {avg}/100 · {trifecta} row(s) complete the lethal trifecta.",
        "",
        "**Headline:** individual documented servers mostly score A/B. The risk is combinatorial —",
        "the typical combined dev setup (filesystem + fetch + GitHub in one session) completes the",
        "lethal trifecta even though each server alone looks fine. That is the session-level property",
        "Simon Willison's framing predicts, and it is what Trifecta checks.",
        "",
        "| Config (documented example) | Score | Grade | Trifecta | Top observation | Source |",
        "|---|---:|---|---|---|---|",
    ]
    for r in rows:
        lines.append(f"| {r['name']} | {r['score']} | {r['grade']} | "
                     f"{'⚠ complete' if r['trifecta_complete'] else '—'} | {r['top_finding'] or 'none'} | "
                     f"[{r['source_repo']}]({r['source_url']}) |")
    lines += [
        "",
        "## Methodology & ethics",
        "- Inputs are minimal documented example configs as published in project READMEs (sources linked), plus two clearly-labelled derived rows: a home-directory filesystem variant and a combined-session composite.",
        "- Static analysis only: no server was contacted, probed, or executed.",
        "- Findings are config-pattern observations with remediation, not vulnerability claims.",
        "- Maintainers: if a row misrepresents your documented example, open an issue and it will be corrected.",
        "- Reproduce: `python3 scripts/scan_public.py` (deterministic, stdlib only).",
    ]
    # Preserve the official-servers sample section (generated from
    # data/official-scan/ by scripts/scan_official.py) across regenerations.
    leaderboard = ROOT / "LEADERBOARD.md"
    official = ""
    if leaderboard.exists():
        old = leaderboard.read_text()
        start = old.find("<!-- official-sample:start -->")
        end = old.find("<!-- official-sample:end -->")
        if start != -1 and end != -1:
            official = old[start:end + len("<!-- official-sample:end -->")]
    text = "\n".join(lines) + "\n"
    if official:
        text = text.replace("\n## Methodology & ethics",
                            "\n" + official + "\n\n## Methodology & ethics")
    leaderboard.write_text(text)
    print(f"{n} rows ({len(indiv)} individual) · avg all {avg} · avg individual {avg_indiv} · trifecta {trifecta} · unpinned individual {unpinned_indiv}/{len(indiv)}")
    for r in rows:
        print(f"{r['score']:>3} {r['grade']}  {r['name']}")


if __name__ == "__main__":
    main()
