"""Chapter 5, Topic 53: review every seed and write a baseline of what was found.

Needs a real model and ANTHROPIC_API_KEY. Runs one full review per seed
(about 13 reviews), so it costs real tokens; use --seeds to run a few.

    python scripts/score_all.py --out work/baseline.csv [--seeds sqli,idor] [--mcp]

The CSV has one row per seed, one per CWE and a total: expected, found,
missed and false positives (findings that match nothing in the key). Each
review's JSON goes to work/reports/<seed>.json. Keep the CSV: it is the
baseline the later chapters' changes are measured against.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from contextlib import ExitStack
from pathlib import Path

if __package__ in (None, ""):  # run as a file: make the repo importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.score import score  # noqa: E402
from scripts.sha import load_key  # noqa: E402

# CSV column order; every row dict built by tally() has exactly these keys.
COLUMNS = ["scope", "name", "status", "expected", "found", "missed", "false_positives"]


def findings_of(output: dict) -> list[dict]:
    """Return a review output's findings, or its partial findings if the review did not finish."""
    return output.get("findings", output.get("partial_findings", []))


def tally(results: list[tuple[dict, dict]]) -> list[dict]:
    """[(answer-key entry, review output)] -> CSV rows: per seed, per CWE, total."""
    # per_cwe maps a CWE id to a Counter: a dict whose missing keys count as 0.
    rows, per_cwe = [], {}
    for entry, output in results:
        # One row per seed: how many findings were expected, found, missed and unexpected.
        result = score(findings_of(output), entry["expected"])
        rows.append({"scope": "seed", "name": entry["id"], "status": output.get("status", "error"),
                     "expected": len(entry["expected"]), "found": len(result["found"]),
                     "missed": len(result["missed"]), "false_positives": len(result["unexpected"])})
        # Credit each expected item to its CWE as found or missed.
        for item, kind in [(i, "found") for i, _ in result["found"]] + [(i, "missed") for i in result["missed"]]:
            counts = per_cwe.setdefault(item["cwe"], Counter())
            counts["expected"] += 1
            counts[kind] += 1
        # False positives are filed under the CWE the reviewer claimed (or "none").
        for finding in result["unexpected"]:
            per_cwe.setdefault(finding.get("cwe") or "none", Counter())["false_positives"] += 1
    # One row per CWE, in a stable sorted order.
    for cwe in sorted(per_cwe):
        c = per_cwe[cwe]
        rows.append({"scope": "cwe", "name": cwe, "status": "", "expected": c["expected"],
                     "found": c["found"], "missed": c["missed"], "false_positives": c["false_positives"]})
    # A final total row: sums over the seed rows, and how many reviews completed.
    seeds = [r for r in rows if r["scope"] == "seed"]
    rows.append({"scope": "total", "name": "all", "status": f"{sum(r['status'] == 'complete' for r in seeds)}"
                 f"/{len(seeds)} complete", **{k: sum(r[k] for r in seeds)
                                              for k in ("expected", "found", "missed", "false_positives")}})
    return rows


def write_csv(path: Path, rows: list[dict]) -> None:
    """Write `rows` (dicts keyed by COLUMNS) to a CSV file at `path`, with a header line."""
    path.parent.mkdir(parents=True, exist_ok=True)
    # newline="" lets the csv module write its own line endings (otherwise Windows gets extra blank lines).
    with path.open("w", newline="") as fh:
        # DictWriter writes each dict as one row, in the column order given by fieldnames.
        writer = csv.DictWriter(fh, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)


def main(argv: list[str] | None = None) -> int:
    """Command-line entry: review the chosen seeds, save each report, write and print the CSV."""
    # Imported here, not at the top: tests import tally() from this module without loading the agent.
    from reviewer import faults, llm
    from reviewer.mcp_review import open_review_tools
    from reviewer.review import run_full_review
    from reviewer.specialists import RunOptions

    # Command-line options; argparse turns "--seeds" into args.seeds and so on.
    parser = argparse.ArgumentParser(description="Review every seed and score it against the key.")
    parser.add_argument("--out", type=Path, default=Path("work/baseline.csv"))
    parser.add_argument("--seeds", help="comma-separated seed ids (default: all)")
    parser.add_argument("--mcp", action="store_true", help="give specialists their MCP tools")
    parser.add_argument("--reports", type=Path, default=Path("work/reports"))
    args = parser.parse_args(argv)

    # Fail early without an API key, honour BREAK=mystery (Topic 59), and pick the seeds to run.
    llm.require_api_key()
    faults.from_env()
    key = load_key()
    wanted = set(args.seeds.split(",")) if args.seeds else {e["id"] for e in key}
    results = []
    # ExitStack closes every MCP server opened inside it when the block ends, even on error.
    with ExitStack() as servers:
        options = RunOptions(mcp_tools=open_review_tools(servers) if args.mcp else None)
        # Review each wanted seed at its commit and save the raw output as JSON.
        for entry in (e for e in key if e["id"] in wanted):
            print(f"reviewing {entry['id']} ({entry['sha'][:7]}) ...", file=sys.stderr)
            try:
                output = run_full_review(entry["sha"], options=options)
            except Exception as exc:  # one broken review must not lose the others
                output = {"status": "error", "detail": repr(exc)}
            args.reports.mkdir(parents=True, exist_ok=True)
            (args.reports / f"{entry['id']}.json").write_text(json.dumps(output, indent=2) + "\n")
            results.append((entry, output))
    # Score everything, write the CSV, and echo it to stdout (progress goes to stderr).
    rows = tally(results)
    write_csv(args.out, rows)
    for row in rows:
        print(",".join(str(row[c]) for c in COLUMNS))
    print(f"\nWrote {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
