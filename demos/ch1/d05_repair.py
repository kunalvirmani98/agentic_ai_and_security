"""Chapter 1, Topic 9: the validator's error message is the repair prompt.

Offline: no API key needed (a scripted FakeClient plays the model).
Run: python -m demos.ch1.d05_repair        (add --quiet for the output blocks only)

Watch for: the first submission has an invalid severity ("severe") AND
evidence that is not in the file. The validator reports both problems in one
message, naming the exact fields, because the model gets only one retry.
That message is all the model sees; the second submission fixes both.
"""

import json
import textwrap

from demos import narrate
from demos.ch1.common import banner, use_offline_model
from reviewer import llm
from reviewer.harness import Budget, Hooks, Registry, run_agent
from reviewer.schema import SUBMIT_SPEC, make_validator
from tests.fakes import FakeClient

APP = ('def search(term):\n'
       '    sql = f"SELECT * FROM patients WHERE name LIKE \'%{term}%\'"\n'
       '    return db.execute(sql)\n')
FIRST = {"commit": "abc1234", "summary": "Search is injectable.", "findings": [{
    "file": "app.py", "line": 2, "severity": "severe", "category": "security",
    "title": "SQL injection in search", "evidence": "cursor.execute(query % user_input)",
    "recommendation": "Use placeholders.", "confidence": 0.9, "cwe": "CWE-89"}]}
SECOND = {**FIRST, "findings": [{**FIRST["findings"][0], "severity": "high",
                                  "evidence": "sql = f\"SELECT * FROM patients WHERE name LIKE '%{term}%'\""}]}


def submit(report):
    return {"text": "Submitting my report.", "tool_uses": [{"name": "submit_report", "input": report}]}


def show(title, report):
    banner(title)
    print(json.dumps(report["findings"][0], indent=2))


def where(finding) -> str:
    """Plain words for the two fields this demo is about."""
    found = "is" if finding["evidence"] in APP else "is NOT"
    return f"severity '{finding['severity']}', and the evidence {found} in app.py"


def main() -> None:
    narrate.start("A rejected report goes back to the model as an error it can fix.",
                  "Chapter 1, Topic 9")
    use_offline_model()

    narrate.step(1, "Run the agent loop with a scripted model that submits twice",
                 "The script plays a model that gets its report wrong, then fixes it. "
                 "The validator and the loop are the real ones from reviewer/.")
    client = FakeClient([submit(FIRST), submit(SECOND)])
    llm.set_client(client)
    run = run_agent("system", "review abc1234", Registry(), SUBMIT_SPEC,
                    make_validator({"app.py": APP}.get), Budget(), Hooks())
    llm.reset_client()
    narrate.result(f"the loop made {len(client.requests)} model calls and stopped with "
                   f"'{run.stop_reason}'. The next steps show why it took two.")

    narrate.step(2, "Look at the first submission",
                 "This is what the model sent as its finished report.")
    show("Submission 1 (from the model)", FIRST)
    narrate.result(f"the first finding has {where(FIRST['findings'][0])}.")

    narrate.step(3, "Look at what the model got back",
                 "The model never sees our code, only this tool result. A precise "
                 "message naming each bad field is what lets it repair the report.")
    seen = client.requests[1]["messages"][-1]["content"][0]
    parts = seen["content"].split("; ")
    banner("What the model saw back (tool_result, is_error=%s)" % seen["is_error"])
    for part in parts:  # wrapped so a long validator message fits the projector
        print(textwrap.fill(part, 86, initial_indent="  ", subsequent_indent="    "))
    problems = seen["content"].count("findings[")
    narrate.result(f"is_error={seen['is_error']}, and the message names {problems} "
                   "problem(s) at once, field by field.")
    narrate.expect(problems == 2, "2 problems in one message", str(problems),
                   "the validator in reviewer/schema.py changed how it reports errors")

    narrate.step(4, "Look at the second submission",
                 "The model has one retry. It can only fix what the message told it.")
    show("Submission 2 (after the one repair attempt)", SECOND)
    narrate.result(f"the finding now has {where(SECOND['findings'][0])}.")

    banner("Result")
    print(f"  stop_reason = {run.stop_reason}; model calls = {len(client.requests)}")
    narrate.expect(run.stop_reason == "submitted" and len(client.requests) == 2,
                   "'submitted' after 2 calls",
                   f"'{run.stop_reason}' after {len(client.requests)} calls",
                   "the validator or the one-retry rule in reviewer/harness.py changed")

    narrate.shows("A validation error is feedback, not a crash. The harness sends the "
                  "exact problems back as the tool result, and the model fixes its own "
                  "report in one extra step. Vague errors would waste that one retry.")


if __name__ == "__main__":
    main()
