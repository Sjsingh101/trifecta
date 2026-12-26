"""Scan extracted official MCP configs -> data/official_leaderboard.json.

Input: data/official-scan/page-*.json, each a list of
{name, detail_url, config, method, note} extracted from
https://mcpservers.org/official detail pages (documented install
config only; see LEADERBOARD.md methodology). Static analysis only:
no server is contacted, probed, or executed.
"""
import collections
import json
import pathlib
import statistics
import sys
from datetime import date

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from app.scanner import scan  # noqa: E402


def main():
    entries = []
    for path in sorted((ROOT / "data/official-scan").glob("page-*.json")):
        entries.extend(json.loads(path.read_text()))
    attempted = [e for e in entries if e.get("detail_url")]
    complete = [e for e in attempted
                if "partially fetched" not in str(e.get("note", "")).lower()]
    detail_pages_attempted = len(attempted)
    detail_pages_complete = len(complete)
    detail_pages_partial = detail_pages_attempted - detail_pages_complete
    not_fetched = len(entries) - detail_pages_attempted
    no_extractable_config = sum(not e.get("config") for e in complete)
    rows = []
    for e in entries:
        if not e.get("config"):
            continue
        r = scan(json.dumps(e["config"]))
        rows.append({
            "name": e["name"], "detail_url": e.get("detail_url"),
            "method": e.get("method"), "score": r.score, "grade": r.grade,
            "trifecta_complete": r.trifecta_complete,
            "legs": {k: v.present for k, v in r.legs.items()},
            "findings": [{"id": f.id, "title": f.title, "severity": f.severity}
                         for f in r.findings],
            "top_finding": r.findings[0].title if r.findings else None,
        })
    rows.sort(key=lambda x: (x["score"], x["name"].lower()))
    scores = [r["score"] for r in rows]
    finding_counts = collections.Counter(
        f["id"] for r in rows for f in r["findings"])
    stats = {
        "scanned_on": str(date.today()),
        "listed_total": 1359,
        "sampled_listings": len(entries),
        "detail_pages_attempted": detail_pages_attempted,
        "detail_pages_complete": detail_pages_complete,
        "detail_pages_partial": detail_pages_partial,
        "config_scanned": len(rows),
        "no_extractable_config": no_extractable_config,
        "not_fetched": not_fetched,
        "avg_score": round(statistics.mean(scores), 1) if scores else None,
        "median_score": statistics.median(scores) if scores else None,
        "grade_counts": dict(sorted(collections.Counter(
            r["grade"] for r in rows).items())),
        "trifecta_complete": sum(r["trifecta_complete"] for r in rows),
        "leg_counts": {leg: sum(r["legs"][leg] for r in rows)
                       for leg in ("private_data", "untrusted_content",
                                   "exfiltration")},
        "unpinned": sum(any(f["id"].startswith("unpinned")
                            for f in r["findings"]) for r in rows),
        "finding_counts": dict(finding_counts.most_common()),
        "method_counts": dict(collections.Counter(
            r["method"] for r in rows)),
    }
    out = {"stats": stats, "rows": rows}
    (ROOT / "data/official_leaderboard.json").write_text(
        json.dumps(out, indent=2) + "\n")
    print(json.dumps(stats, indent=2))
    for r in rows[:10]:
        print(f"WORST {r['score']:>3} {r['grade']} {r['name']} :: {r['top_finding']}")
    for r in rows[-5:]:
        print(f"BEST  {r['score']:>3} {r['grade']} {r['name']}")


if __name__ == "__main__":
    main()
