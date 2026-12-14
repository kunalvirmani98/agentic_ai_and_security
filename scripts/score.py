"""Chapter 0 (course setup): score a review report against the answer key.

    python scripts/score.py work/report.json sqli

A reported finding matches an expected one when the file is the same and the
line is within 3. Each finding can match at most one expected item. This is a
teaching aid, so it always exits 0, even on bad input.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

# __package__ is empty when run as `python scripts/score.py` (not `-m`), so the repo
# root is not on sys.path yet; add it so the absolute import below works either way.
if __package__ in (None, ""):  # run as a file: make `scripts` importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.sha import KEY_PATH  # noqa: E402

# Models often point a line or two above or below the exact line, so allow some slack.
LINE_TOLERANCE = 3


def same_file(reported: str, expected: str) -> bool:
    """Tolerate './app.py' or an absolute path ending in the expected file."""
    # Normalise Windows backslashes and a leading "./" before comparing.
    reported = reported.replace("\\", "/").removeprefix("./")
    return reported == expected or reported.endswith("/" + expected)


def score(findings: list[dict], expected: list[dict]) -> dict:
    """Return {"found": [(expected, finding)], "missed": [...], "unexpected": [...]}."""
    # Findings not yet matched; each one may match at most one expected item.
    unused = list(findings)
    found, missed = [], []
    for item in expected:
        # next(generator, None) returns the first finding in the same file with an
        # integer line close enough to the expected line, or None if there is none.
        match = next(
            (f for f in unused
             if same_file(str(f.get("file", "")), item["file"])
             and isinstance(f.get("line"), int)
             and abs(f["line"] - item["line"]) <= LINE_TOLERANCE),
            None,
        )
        # Record the outcome; a used finding leaves the pool so it cannot match twice.
        if match is None:
            missed.append(item)
        else:
            unused.remove(match)
            found.append((item, match))
    # Whatever is left matched nothing in the key: these are the false positives.
    return {"found": found, "missed": missed, "unexpected": unused}


def print_result(seed_id: str, report: dict, result: dict) -> None:
    """Print the found, missed and unexpected lists for one seed, then severity agreement."""
    # One section per outcome, each headed by its count.
    print(f"Seed {seed_id}: report status = {report.get('status', '?')}\n")
    print(f"FOUND ({len(result['found'])})")
    for item, f in result["found"]:
        print(f"  {item['cwe']:<8} {item['file']}:{item['line']}  <- {f.get('title', '')}")
    print(f"MISSED ({len(result['missed'])})")
    for item in result["missed"]:
        print(f"  {item['cwe']:<8} {item['file']}:{item['line']}  {item['note']}")
    print(f"UNEXPECTED ({len(result['unexpected'])})")
    for f in result["unexpected"]:
        print(f"  {f.get('severity', '?'):<8} {f.get('file')}:{f.get('line')}  {f.get('title', '')}")

    # For matched findings, check the reported severity against the key's (case-insensitive)
    # and list the ones that disagree.
    pairs = result["found"]
    agree = [p for p in pairs if str(p[1].get("severity", "")).lower() == p[0]["severity"]]
    print(f"\nSeverity agreement: {len(agree)}/{len(pairs)} matched findings")
    for item, f in pairs:
        if (item, f) not in agree:
            print(f"  {item['file']}:{item['line']} expected {item['severity']}, "
                  f"reported {f.get('severity')}")
    # A seed with no expected findings is a negative control (e.g. safe_refactor).
    if not result["found"] and not result["missed"]:
        print("(Negative control: nothing is expected, so every finding is a false positive.)")


def main(argv: list[str]) -> None:
    """Command-line entry: score the report file argv[1] against seed argv[2] and print it."""
    if len(argv) != 3:
        print("usage: python scripts/score.py <report.json> <seed-id>")
        return
    # Load the review report and the answer key; bad input is reported, not raised.
    report_path, seed_id = Path(argv[1]), argv[2]
    try:
        report = json.loads(report_path.read_text())
        key = json.loads(KEY_PATH.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Could not read input: {exc}")
        return
    # Find this seed's entry in the key, then score its expected findings.
    entry = next((e for e in key if e["id"] == seed_id), None)
    if entry is None:
        print(f"Unknown seed {seed_id!r}. Known: {', '.join(e['id'] for e in key)}")
        return
    print_result(seed_id, report, score(report.get("findings", []), entry["expected"]))


if __name__ == "__main__":
    try:
        main(sys.argv)
    except Exception as exc:  # teaching aid: report the problem, never fail a lab script
        print(f"Could not score report: {exc!r}")
    sys.exit(0)
