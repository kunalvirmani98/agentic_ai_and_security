"""Chapter 5, Topic 52: findings as SARIF 2.1.0, checked against a schema. Offline.

Run: python -m demos.ch5.d03_sarif        (add --quiet for the output only)

Builds SARIF from a fixed review output for the sqli seed (no model call):
one confirmed SQL injection and one scanner disagreement a human must
look at. Then validates it.

The schema used is tests/data/sarif-2.1.0-subset.schema.json, written for
this course: it checks the structure this reviewer emits (version, run,
tool driver, rules with CWE tags and security-severity, results with
level, message and a repo-relative location). It is NOT the official OASIS
SARIF 2.1.0 schema, which is far larger; the official one was not vendored.

Watch for:
- level comes from severity: high -> "error", medium -> "warning".
- Each rule carries "external/cwe/cwe-89"-style tags and a numeric
  "security-severity" string, which GitHub code scanning uses to rank alerts.
- Locations are repo-relative, so annotations land on the right line.
- An incomplete review would set invocations[0].executionSuccessful=false.
"""

import json
from pathlib import Path

import jsonschema

from demos import narrate
from demos.ch1.common import banner, table, target_and_key
from reviewer.sarif import build_sarif

TEXT = 60  # longest string shown in the JSON; longer ones are cut to fit a projector
SCHEMA = Path(__file__).resolve().parents[2] / "tests" / "data" / "sarif-2.1.0-subset.schema.json"


def fixed_output(entry: dict) -> dict:
    line = entry["expected"][0]["line"]
    return {"status": "complete", "commit": entry["sha"], "max_severity": "high", "findings": [
        {"file": "app.py", "line": line, "severity": "high", "category": "security", "cwe": "CWE-89",
         "title": "SQL built from ?q= and ?sort= with an f-string",
         "recommendation": "Use ? parameters for q; check sort against an allow-list of columns.",
         "status": "confirmed", "sources": ["bandit", "security"]},
        {"file": "app.py", "line": line + 1, "severity": "medium", "category": "security", "cwe": None,
         "title": "semgrep exists-then-open: needs a human", "recommendation": "Scanner disagreement.",
         "status": "needs_human", "sources": ["semgrep"]},
    ]}


def shortened(value):
    """A copy of the SARIF for the screen, with long strings cut. Still valid JSON;
    the SARIF that is validated below is the full one."""
    if isinstance(value, dict):
        return {k: shortened(v) for k, v in value.items()}
    if isinstance(value, list):
        return [shortened(v) for v in value]
    if isinstance(value, str) and len(value) > TEXT:
        return value[:TEXT - 3] + "..."
    return value


def main() -> None:
    narrate.start("Findings become SARIF 2.1.0, the file format code-scanning tools read, "
                  "and a schema checks it before anything uploads it.", "Chapter 5, Topic 52")
    _, key = target_and_key()

    narrate.step(1, "Build SARIF from a fixed review of the sqli seed",
                 "No model call: two hand-written findings, one confirmed SQL injection "
                 "and one scanner disagreement for a human, so the output is the same "
                 "every run. Long text is cut on screen to fit.")
    review = fixed_output(next(e for e in key if e["id"] == "sqli"))
    sarif = build_sarif(review)
    run = sarif["runs"][0]
    banner("SARIF 2.1.0 for the sqli seed")
    print(json.dumps(shortened(sarif), indent=2))
    mapping = ", ".join(f"{f['severity']} -> {r['level']}"
                        for f, r in zip(review["findings"], run["results"]))
    narrate.result(f"{len(run['results'])} results under {len(run['tool']['driver']['rules'])} "
                   f"rules. Severity became level: {mapping}. executionSuccessful is "
                   f"{json.dumps(run['invocations'][0]['executionSuccessful'])}, because "
                   f"the review status is '{review['status']}'.")

    narrate.step(2, "Validate it against the course's subset schema",
                 "Code scanning tools reject or misplace malformed SARIF, so we check the "
                 "structure before any upload. This schema is written for the course; it "
                 "is not the official OASIS one.")
    banner("Validation (course subset schema, not the official OASIS schema)")
    errors = list(jsonschema.Draft7Validator(json.loads(SCHEMA.read_text())).iter_errors(sarif))
    print("  valid" if not errors else "\n".join(f"  INVALID: {e.message}" for e in errors))
    print()
    table(["ruleId", "level", "location"], [
        [r["ruleId"], r["level"], "{}:{}".format(
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            r["locations"][0]["physicalLocation"]["region"]["startLine"])]
        for r in run["results"]])
    print()
    table(["rule", "tags", "security-severity"], [
        [rule["id"], ", ".join(rule["properties"]["tags"]),
         rule["properties"]["security-severity"]] for rule in run["tool"]["driver"]["rules"]])
    narrate.result(f"{len(errors)} schema error(s). Each rule carries CWE tags and a numeric "
                   "security-severity, which GitHub code scanning uses to rank alerts, and "
                   "each location is a repo-relative path and line.")
    narrate.expect(not errors, "0 schema errors", str(len(errors)),
                   "reviewer/sarif.py changed the structure it emits")
    narrate.shows("SARIF is how a reviewer's findings reach the tools developers already "
                  "use: annotations on the right line of a pull request, ranked by "
                  "severity. Checking it against a schema in a test means a broken file "
                  "fails here, not silently in CI.")


if __name__ == "__main__":
    main()
