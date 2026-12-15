"""Chapter 1, Topics 4 and 13: a merge gate must fail closed.

Needs a real model: ANTHROPIC_API_KEY and REVIEW_MODEL in .env, and the
target repo built. Runs the reviewer on the pickle seed with --max-steps 2
and then 12 (up to 14 model calls).
Run: python -m demos.ch1.d07_fail_closed        (add --quiet for the output only)

Watch for: with 2 steps the run usually ends "incomplete" (max_steps). A
naive gate that reads output.get("findings", []) sees an empty list and lets
remote code execution merge. The fail-closed gate blocks anything that is not
"complete". (If the model happens to finish in 2 steps, both gates agree.)
"""

import json

from demos import narrate
from demos.ch1.common import banner, clip, table
from reviewer import llm
from reviewer.run_review import review, to_output
from scripts.sha import load_key, sha_for

BLOCKING = {"critical", "high"}
STEPS = (2, 12)
# What each budget is meant to show, and the likely reason if a run does not.
EXPECTED = {2: ("incomplete", "the model finished in 2 steps; then both gates agree "
                              "and the contrast below disappears"),
            12: ("complete", "the model did not submit a valid report in 12 steps "
                             "(see stop_reason above)")}


def naive_gate(output: dict) -> str:
    bad = [f for f in output.get("findings", []) if f["severity"] in BLOCKING]
    return f"BLOCK ({len(bad)} critical/high)" if bad else "ALLOW"


def fail_closed_gate(output: dict, exit_code: int) -> str:
    # An incomplete review is not "no findings": a human has to look at it.
    if exit_code != 0 or output.get("status") != "complete":
        return f"BLOCK (review incomplete: {output.get('stop_reason')})"
    return naive_gate(output)


def shown(output: dict) -> dict:
    """The output with model-written text cut short, so every JSON line fits the projector."""
    out = {k: clip(v, 60) if isinstance(v, str) else v for k, v in output.items()}
    if "findings" in output:
        out["findings"] = [clip(f"{f['severity']} {f['file']}:{f['line']} {f['title']}", 70)
                           for f in output["findings"]]
    return out


def plain(output: dict, code: int) -> str:
    """One run's output in words: status, why it stopped, and the findings key."""
    if "findings" in output:
        return (f"status '{output['status']}', exit {code}, "
                f"{len(output['findings'])} finding(s).")
    return (f"status '{output['status']}' ({output.get('stop_reason')}), exit {code}, "
            "and no findings key at all.")


def main() -> None:
    narrate.start("A review that stops early must block the merge, not pass as clean.",
                  "Chapter 1, Topics 4 and 13")
    llm.require_api_key()
    sha = sha_for("pickle", load_key())
    rows = []
    why = {2: "Two steps are too few to read the diff and submit a report, so this run "
              "should run out of steps, like a real run that hits its budget.",
           12: "The normal budget: enough room to read the change and submit a report "
               "on the pickle bug, a critical remote code execution."}
    for n, steps in enumerate(STEPS, 1):
        narrate.step(n, f"Review the pickle seed ({sha[:7]}) with --max-steps {steps}",
                     why[steps])
        output, code = to_output(review(sha, max_steps=steps), sha)
        banner(f"run_review output with --max-steps {steps} (exit code {code})")
        print(json.dumps(shown(output), indent=2))
        narrate.result(plain(output, code))
        status, reason = EXPECTED[steps]
        narrate.expect(output["status"] == status, f"status '{status}'",
                       f"'{output['status']}'", reason)
        # Clipped only if a long stop reason would push the table past the projector.
        rows.append([steps, code, naive_gate(output), clip(fail_closed_gate(output, code), 45)])

    narrate.step(3, "Show both runs to two merge gates",
                 "The naive gate reads output.get('findings', []), so a missing key looks "
                 "like an empty list. The fail-closed gate first checks that the review "
                 "is complete, and sends anything else to a human.")
    banner("Topics 4 and 13: what a merge gate concludes")
    table(["steps", "exit", "naive gate", "fail-closed gate"], rows)
    naive, closed = rows[0][2], rows[0][3]
    narrate.result(f"for the 2-step run the naive gate says {naive} and the fail-closed "
                   f"gate says {closed}.")
    narrate.expect(naive == "ALLOW" and closed.startswith("BLOCK"),
                   "naive ALLOW and fail-closed BLOCK for the 2-step run",
                   f"{naive} and {closed}",
                   "the 2-step run finished, so there was nothing to fail closed on")

    narrate.shows("A run that stops early has not reviewed the code, so it must block "
                  "the merge, never pass as 'no findings'. A gate that reads a missing key "
                  "as an empty list lets a critical bug through. That is what failing "
                  "closed means: unknown is treated as unsafe.")


if __name__ == "__main__":
    main()
