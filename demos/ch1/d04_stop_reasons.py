"""Chapter 1, Topic 4: every way a run can end, and what the pipeline is told.

Offline: no API key needed (a scripted FakeClient plays the model).
Run: python -m demos.ch1.d04_stop_reasons        (add --quiet for the table only)

Watch for: only "submitted" produces status "complete" and exit code 0.
Every other stop reason is "incomplete", exits 2, and carries NO findings
key, so no pipeline can mistake a run that gave up for a clean review.
"""

from demos import narrate
from demos.ch1.common import banner, table, use_offline_model
from reviewer import llm
from reviewer.harness import Budget, Hooks, Registry, Tool, run_agent
from reviewer.run_review import to_output
from reviewer.schema import SUBMIT_SPEC, make_validator
from tests.fakes import FakeClient

FILES = {"app.py": "import os\nos.system(cmd)\n"}
FINDING = {"file": "app.py", "line": 2, "severity": "high", "category": "security",
           "title": "Command injection", "evidence": "os.system(cmd)",
           "recommendation": "Use a list of arguments.", "confidence": 0.9, "cwe": "CWE-78"}
GOOD = {"commit": "abc1234", "summary": "One issue.", "findings": [FINDING]}
BAD = {**GOOD, "findings": [{**FINDING, "severity": "urgent"}]}


def call(name, args):
    return {"text": "Plan: next step.", "tool_uses": [{"name": name, "input": args}]}


ECHO = call("echo", {"text": "same"})
# (what the scripted model does, its script, budget). Labels stay short so the
# table fits a projector.
SCENARIOS = [
    ("reads, then submits", [call("echo", {"text": "a"}), call("submit_report", GOOD)], Budget()),
    ("never submits", [call("echo", {"text": str(i)}) for i in range(5)], Budget(max_steps=2)),
    ("one 200k-token call", [{**ECHO, "input_tokens": 200_000}], Budget()),
    ("same call 3 times", [ECHO, ECHO, ECHO], Budget()),
    ("prose, no tool call", ["Looks fine to me, ship it!"], Budget()),
    ("invalid report twice", [call("submit_report", BAD)] * 2, Budget()),
]


def play(script, budget):
    """One run of the real harness, with a scripted model in place of a real one."""
    registry = Registry()
    registry.register(Tool("echo", "Echo text.", {"type": "object", "properties": {
        "text": {"type": "string"}}}, lambda text: f"echo: {text}"))
    llm.set_client(FakeClient(script))
    return run_agent("system", "review abc1234", registry, SUBMIT_SPEC,
                     make_validator(FILES.get), budget, Hooks())


def main() -> None:
    narrate.start("A run can end in many ways, and only one of them is a finished review.",
                  "Chapter 1, Topic 4")
    use_offline_model()

    narrate.step(1, f"Play {len(SCENARIOS)} scripted models through the real agent loop",
                 "Each script makes the run end a different way: a good report, running "
                 "out of steps or tokens, looping, chatting instead of reporting, or a bad "
                 "report. No API key is needed; a fake client replays the script.")
    runs = [(behaviour, play(script, budget)) for behaviour, script, budget in SCENARIOS]
    llm.reset_client()
    reasons = [run.stop_reason for _, run in runs]
    narrate.result(f"{len(runs)} runs ended with these stop reasons: {', '.join(reasons)}.")

    narrate.step(2, "Ask run_review what it would tell the pipeline about each run",
                 "The pipeline never sees the conversation, only this output and the exit "
                 "code, so this is what a merge gate would act on.")
    rows = []
    for behaviour, run in runs:
        output, code = to_output(run, "abc1234")
        found = f"{len(output['findings'])} found" if "findings" in output else "absent"
        gate = "trust" if code == 0 else "BLOCK"
        rows.append([behaviour, run.stop_reason, output["status"], code, found, gate])

    banner("Topic 4: stop reasons -> what run_review reports to the pipeline")
    table(["model behaviour", "stop_reason", "status", "exit", "findings", "gate"], rows)

    complete = [row[1] for row in rows if row[2] == "complete"]
    others = [row for row in rows if row[2] != "complete"]
    absent = sum(row[4] == "absent" for row in others)
    blocked = sum(row[5] == "BLOCK" for row in rows)
    narrate.result(f"{len(complete)} of {len(rows)} runs are complete "
                   f"({', '.join(complete) or 'none'}). {absent} of the other {len(others)} "
                   f"have no findings key at all. The gate blocks {blocked} runs.")
    narrate.expect(complete == ["submitted"] and absent == len(others),
                   "only 'submitted' complete, no findings key elsewhere",
                   f"complete: {complete or 'none'}",
                   "to_output or the report validator in reviewer/ has changed")
    narrate.say("Only 'submitted' is complete. Everything else fails closed.")

    narrate.shows("'The run ended' is not 'the review is done'. Any stop reason except "
                  "'submitted' means the agent gave up, so it must be reported as "
                  "incomplete, never as an empty list of findings. An empty list would "
                  "tell the merge gate the code is clean.")


if __name__ == "__main__":
    main()
