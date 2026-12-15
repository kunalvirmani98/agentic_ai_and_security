"""Chapter 8, Topic 70: a compliance finding may cite only controls it was shown.

Offline: a scripted FakeClient plays the model and an in-memory knowledge
base (tests/fakes.FakeKB, built from kb/sources) stands in for pgvector.
Run: python -m demos.ch8.d02_citation_check [--quiet]

Watch for: the model searches the internal policy, then cites GDPR Art. 9
(real, in the knowledge base, but never returned to it) and HIPAA
164.308(a)(1) (real-looking, not in the knowledge base). Both are rejected,
by name. The repair cites INTERNAL LOG-1, which the search returned, and
passes.
"""

import textwrap

from demos import narrate
from demos.ch1.common import banner, use_offline_model
from reviewer import llm
from reviewer.harness import Budget, Hooks, Registry, run_agent
from reviewer.kb import cite, retrieve
from reviewer.schema import SUBMIT_SPEC, make_validator
from reviewer.tools import REPO_ROOT
from tests.fakes import FakeClient, FakeKB

APP = ('def show(patient):\n'
       '    log.info("patient %s diagnosis=%s", patient.id, patient.diagnosis)\n')
FINDING = {"file": "app.py", "line": 2, "severity": "high", "category": "compliance",
           "title": "Diagnosis written to application logs",
           "evidence": 'log.info("patient %s diagnosis=%s", patient.id, patient.diagnosis)',
           "recommendation": "Log the record ID only.", "confidence": 0.9, "cwe": "CWE-532"}
INVENTED = [{"framework": "GDPR", "id": "Art. 9"}, {"framework": "HIPAA", "id": "164.308(a)(1)"}]
RETRIEVED = [{"framework": "INTERNAL", "id": "LOG-1"}]


def turn(name, args, text):
    return {"text": text, "tool_uses": [{"name": name, "input": args}]}


def submit(controls):
    return turn("submit_report", {"commit": "abc1234", "summary": "One problem.",
                                  "findings": [{**FINDING, "controls": controls}]}, "Submitting.")


def main() -> None:
    narrate.start("A compliance finding may cite only controls the agent's own search "
                  "returned in this run; anything else is rejected by name.", "Chapter 8, Topic 70")
    use_offline_model()

    narrate.step(1, "Run a scripted agent that searches the knowledge base",
                 "The model plays three turns we wrote: one search, one report with "
                 "made-up citations, and one repaired report. The check records what "
                 "every search returned.")
    retrieve.set_backend(FakeKB.from_sources(REPO_ROOT / "kb" / "sources"))
    client = FakeClient([turn("search_controls", {"query": "health data diagnosis in logs",
                                                  "framework": "INTERNAL", "k": 3}, "Find the policy."),
                         submit(INVENTED), submit(RETRIEVED)])
    llm.set_client(client)
    retrieved: set = set()
    registry = Registry()
    registry.register(retrieve.make_search_tool(retrieved))
    validate = cite.require_controls(make_validator({"app.py": APP}.get), retrieved)
    run = run_agent("system", "review abc1234", registry, SUBMIT_SPEC, validate, Budget(), Hooks())
    llm.reset_client()
    retrieve.set_backend(None)

    banner("1. search_controls returned (and recorded in the run's retrieved set)")
    for framework, control_id in sorted(retrieved):
        print(f"  {framework} {control_id}")
    narrate.result(f"The search returned {len(retrieved)} control(s). Only these may be "
                   f"cited in this run. The agent took {len(run.steps)} model turn(s).")

    narrate.step(2, "Check the first report, which cites controls it never searched for",
                 "One citation is real but was never returned to the model; the other "
                 "only looks real. A reader cannot tell either from a true citation.")
    banner("2. First report cites: " + ", ".join(f"{c['framework']} {c['id']}" for c in INVENTED))
    rejection = client.requests[2]["messages"][-1]["content"][0]["content"]
    parts = rejection.removeprefix("ERROR: report rejected: ").split(". Fix")[0].split("; ")
    for part in parts:
        # Display only: a long reason wraps, its continuation lines up under the first word.
        print(textwrap.fill(f"REJECTED  {part}", 86, initial_indent="  ", subsequent_indent=" " * 12))
    named = [c for c in INVENTED if f"{c['framework']} {c['id']}" in rejection]
    narrate.result(f"{len(named)} of {len(INVENTED)} invented citations rejected by name. The "
                   "rejection went back to the model as its tool result, so it can repair.")
    narrate.expect(len(named) == len(INVENTED), f"all {len(INVENTED)} rejected", f"{len(named)}",
                   "reviewer/kb/cite.py now accepts a control the search did not return")

    narrate.step(3, "Check the repaired report",
                 "The model now cites only what the search returned, so the check lets "
                 "the report through.")
    banner("3. Repair cites: INTERNAL LOG-1")
    controls = run.report["findings"][0]["controls"] if run.report else None
    print(f"  stop_reason = {run.stop_reason}; controls = {controls}")
    narrate.result(f"The run stopped with '{run.stop_reason}'; the accepted report cites "
                   + (", ".join(f"{c['framework']} {c['id']}" for c in controls) if controls
                      else "nothing") + ".")
    narrate.expect(run.stop_reason == "submitted", "stop_reason 'submitted'", f"'{run.stop_reason}'",
                   "the repaired citation was rejected too, or the scripted turns ran out")

    narrate.shows("A model will happily cite a rule that sounds right. Checking each citation "
                  "against what the agent actually retrieved in this run turns a confident "
                  "guess into an error the model must fix before its report is accepted.")


if __name__ == "__main__":
    main()
