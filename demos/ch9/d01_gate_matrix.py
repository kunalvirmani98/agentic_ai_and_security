"""Chapter 9, Topic 84: every combination the gate can see, and what it decides.

Offline: the gate is a pure function (reviewer/ci/gate.py) with
config/gate.yaml. No model, no network.
Run: python -m demos.ch9.d01_gate_matrix [--quiet]

Each row is one report with a single finding at the given severity (none =
no findings), in needs_human (column "human?") or confirmed, with or without an
accept-risk override from an allowed person.

Watch for: incomplete always fails, even with an override; an override
turns a blocking finding into a warning and is listed with who and why;
medium only warns; low and info never matter.
"""

import textwrap
from itertools import product

from demos import narrate
from demos.ch1.common import banner, table
from reviewer.ci import gate

SEVERITIES = ["critical", "high", "medium", "low", "info", "none"]


def report(status: str, severity: str, needs_human: bool) -> dict:
    findings = [] if severity == "none" else [{
        "id": "f00d", "file": "app.py", "line": 7, "severity": severity,
        "status": "needs_human" if needs_human else "confirmed"}]
    key = "findings" if status == "complete" else "partial_findings"
    extra = {} if status == "complete" else {"incomplete_specialists": [
        {"specialist": "compliance", "stop_reason": "max_steps"}]}
    return {"status": status, "max_severity": severity, key: findings, **extra}


def why(result: dict) -> str:
    """The gate's first reason, without the part other columns already show.

    "high f00d app.py:7: confirmed" -> "confirmed"; "review incomplete: compliance
    (max_steps)" -> "compliance (max_steps)". Keeps the table projector-wide."""
    first = (result["failures"] or result["warnings"] or ["-"])[0]
    return first.split(": ", 1)[-1][:28]


def main() -> None:
    narrate.start("The CI gate turns a review report into pass or fail, the same way "
                  "every time, and an override never rescues an incomplete review.",
                  "Chapter 9, Topic 84")
    config = gate.load_config()
    accepted = [gate.Override("f00d", "security-lead", "fixed in the next release, ticket SEC-42", "temporal")]

    narrate.step(1, "Run the gate on every combination it can see",
                 "The gate is a pure function of report, config and overrides, so we can "
                 "try all of them in a second, with no model and no network.")
    rows, counts = [], {"pass": 0, "fail": 0}
    incomplete_passed = 0
    for status, severity, needs_human, override in product(["complete", "incomplete"], SEVERITIES,
                                                           [False, True], [False, True]):
        result = gate.evaluate(report(status, severity, needs_human), config, accepted if override else [])
        counts[result["decision"]] += 1
        incomplete_passed += status == "incomplete" and result["decision"] == "pass"
        rows.append([status, severity, "yes" if needs_human else "no", "yes" if override else "no",
                     result["decision"].upper(), result["exit_code"], why(result)])
    banner("Gate decisions (config/gate.yaml)")
    table(["status", "severity", "human?", "override", "gate", "exit", "first reason"], rows)
    print(f"\n  {len(rows)} combinations: {counts['pass']} pass, {counts['fail']} fail")
    narrate.result(f"{counts['fail']} of {len(rows)} reports fail the gate. "
                   f"{incomplete_passed} incomplete report(s) passed.")
    narrate.expect(incomplete_passed == 0, "no incomplete report to pass",
                   f"{incomplete_passed}", "config/gate.yaml or gate.py now lets an "
                   "override or a low severity rescue an incomplete review")

    narrate.step(2, "Show how one accepted risk appears in the PR summary",
                 "An override must be visible: who accepted the risk, and why, sit next "
                 "to the finding they accepted.")
    example = gate.evaluate(report("complete", "high", False), config, accepted)
    banner("How an override is reported")
    for line in gate.summary_md(example).splitlines():
        # Display only: long Markdown lines wrap so they fit the projector.
        print(textwrap.fill(line, 88, subsequent_indent="    ", break_on_hyphens=False) or "")
    who = ", ".join(f"{o['by']} ({'applied' if o['applied'] else 'not applied'})"
                    for o in example["overrides"]) or "nobody"
    narrate.result(f"A confirmed high finding gave {example['decision'].upper()} (exit "
                   f"{example['exit_code']}), with {len(example['warnings'])} warning(s). "
                   f"Override listed: {who}.")
    narrate.expect(example["decision"] == "pass", "PASS with the override",
                   example["decision"].upper(), "the override no longer matches the finding id")

    narrate.shows("A gate is a plain rule, not another model: the same report always gets the "
                  "same answer, and you can test every case. Overrides exist, but they are "
                  "named, explained and printed, and none of them can make an unfinished "
                  "review look finished.")


if __name__ == "__main__":
    main()
