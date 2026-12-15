"""Chapter 2, Topic 17: what a prose handoff loses that a validated object keeps.

Offline-capable: without ANTHROPIC_API_KEY it uses a scripted FakeClient
(canned summary and verdicts, clearly labelled). With a key it calls real
models (REVIEW_MODEL writes the summary, VERIFIER_MODEL judges). Uses
work/target if built, otherwise a throwaway copy in a temp dir.
Run: python -m demos.ch2.d03_handoff_loss        (add --quiet for the tables only)

Watch for: the summary reads well but drops the file, line, evidence and
CWE. Without a file and line the verifier cannot even find the code, so the
same real finding goes from "confirmed" to "uncertain".
"""

import json
import os
import textwrap

from demos import narrate
from demos.ch1.common import banner, table, target_and_key
from reviewer import llm
from reviewer.schema import Finding
from reviewer.tools import make_reader
from reviewer.verifier import ask_verifier, check
from tests.fakes import FakeClient
from tests.helpers import verdict

CANNED_SUMMARY = ("Heads up: the patient lookup now writes patients' names and diagnoses into the "
                  "application log while debugging. That is sensitive health information ending "
                  "up in logs, so it should be cleaned up before release.")


def clip(text: str, limit: int) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[:limit - 3] + "..."


def main() -> None:
    narrate.start("a finding handed over as prose loses the details the next agent needs; "
                  "a validated object keeps them.", "Chapter 2, Topic 17")
    offline = not llm.has_api_key()
    if offline:
        for var in ("REVIEW_MODEL", "VERIFIER_MODEL"):
            os.environ[var] = os.environ.get(var) or "fake-model (offline)"
        llm.set_client(FakeClient([CANNED_SUMMARY, verdict("confirmed", 0.92),
                                   verdict("uncertain", 0.3, "No file or line: cannot find the code.")]))
        # Not narration: it says the results below are canned, so it shows even with --quiet.
        print(f"(offline: no {llm.api_key_var()}, so the model replies below are SCRIPTED)")

    narrate.step(1, "Build the pii_log finding as a validated object",
                 "Every field is pinned down by the Finding schema: file, line, evidence, CWE "
                 "and so on.")
    repo, key = target_and_key()
    entry = next(e for e in key if e["id"] == "pii_log")
    item = entry["expected"][0]
    line = make_reader(entry["sha"], repo)(item["file"]).splitlines()[item["line"] - 1].strip()
    finding = Finding(file=item["file"], line=item["line"], severity="high", category="compliance",
                      title="Patient name and diagnosis written to logs", evidence=line,
                      recommendation="Log the record ID only (LOG-1).", confidence=0.9,
                      cwe="CWE-532").model_dump()
    narrate.result(f"{len(finding)} fields; it points at {finding['file']}:{finding['line']} "
                   f"({finding['cwe']}) in commit {entry['sha'][:7]}.")

    narrate.step(2, "Ask a model to summarise it for a colleague in plain prose",
                 "This is what agents do when a handoff is free text: one writes a paragraph, "
                 "the next one reads it.")
    response = llm.get_client().messages.create(model=llm.model("review"), max_tokens=2000, messages=[{
        "role": "user", "content": "Summarise this code-review finding for a colleague in one short "
                                   f"paragraph of plain prose:\n{json.dumps(finding)}"}])
    prose = " ".join(b.text for b in response.content if b.type == "text").strip()
    narrate.result(f"a {len(prose.split())}-word summary from "
                   f"{'the SCRIPTED offline model' if offline else llm.model('review')}.")

    narrate.step(3, "Hand the verifier each version and ask for a verdict",
                 "With the object it can open the exact file and line; with the prose it gets "
                 "only the words.")
    as_object = check(finding, entry["sha"], repo)
    as_prose = ask_verifier(prose, None)
    llm.reset_client()
    narrate.result(f"object: {as_object['verdict']} ({as_object['confidence']:.2f}); "
                   f"prose: {as_prose['verdict']} ({as_prose['confidence']:.2f}).")

    narrate.step(4, "Compare what survived", "A field the prose does not state is gone for good.")
    banner("Topic 17: the prose handoff")
    print(textwrap.fill(prose, narrate.WIDTH, initial_indent="  ", subsequent_indent="  "))
    banner("Topic 17: which fields survive")
    flat = " ".join(prose.lower().split())
    survived = {k: " ".join(str(v).lower().split()) in flat for k, v in finding.items()}
    table(["field", "validated object", "verbatim in the prose?"],
          [[k, clip(v, 40), "yes" if survived[k] else "LOST"] for k, v in finding.items()])
    banner("Topic 17: the verifier's verdict on each handoff")
    table(["handoff", "verdict", "confidence", "reason"],
          [[name, v["verdict"], f"{v['confidence']:.2f}", clip(v["reason"], 42)]
           for name, v in (("validated object", as_object), ("prose summary", as_prose))])

    lost = [k for k, kept in survived.items() if not kept]
    narrate.result(f"{len(lost)} of {len(finding)} fields LOST in the prose "
                   f"({', '.join(lost) or 'none'}).")
    narrate.expect(bool(lost), "some fields lost in the prose", "every field kept",
                   "the model copied every value word for word; run it again.")
    narrate.expect(as_object["verdict"] == "confirmed" and as_prose["verdict"] != "confirmed",
                   "'confirmed' for the object and not for the prose",
                   f"'{as_object['verdict']}' and '{as_prose['verdict']}'",
                   "the verifier model judged differently this run; verdicts vary.")

    narrate.shows("Hand off structured data between agents, not prose. Whatever a schema does "
                  "not pin down gets lost, or made up, along the way, and the next agent "
                  "cannot check what it was never given.")


if __name__ == "__main__":
    main()
