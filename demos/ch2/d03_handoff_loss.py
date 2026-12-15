"""Chapter 2, Topic 17: what a prose handoff loses that a validated object keeps.

Offline-capable: without ANTHROPIC_API_KEY it uses a scripted FakeClient
(canned summary and verdicts, clearly labelled). With a key it calls real
models (REVIEW_MODEL writes the summary, VERIFIER_MODEL judges). Uses
work/target if built, otherwise a throwaway copy in a temp dir.
Run: python -m demos.ch2.d03_handoff_loss

Watch for: the summary reads well but drops the file, line, evidence and
CWE. Without a file and line the verifier cannot even find the code, so the
same real finding goes from "confirmed" to "uncertain".
"""

import json
import os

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


def main() -> None:
    offline = not llm.has_api_key()
    if offline:
        for var in ("REVIEW_MODEL", "VERIFIER_MODEL"):
            os.environ[var] = os.environ.get(var) or "fake-model (offline)"
        llm.set_client(FakeClient([CANNED_SUMMARY, verdict("confirmed", 0.92),
                                   verdict("uncertain", 0.3, "No file or line: cannot find the code.")]))
        print(f"(offline: no {llm.api_key_var()}, so the model replies below are SCRIPTED)")
    repo, key = target_and_key()
    entry = next(e for e in key if e["id"] == "pii_log")
    item = entry["expected"][0]
    line = make_reader(entry["sha"], repo)(item["file"]).splitlines()[item["line"] - 1].strip()
    finding = Finding(file=item["file"], line=item["line"], severity="high", category="compliance",
                      title="Patient name and diagnosis written to logs", evidence=line,
                      recommendation="Log the record ID only (LOG-1).", confidence=0.9,
                      cwe="CWE-532").model_dump()

    response = llm.get_client().messages.create(model=llm.model("review"), max_tokens=2000, messages=[{
        "role": "user", "content": "Summarise this code-review finding for a colleague in one short "
                                   f"paragraph of plain prose:\n{json.dumps(finding)}"}])
    prose = " ".join(b.text for b in response.content if b.type == "text").strip()
    as_object = check(finding, entry["sha"], repo)
    as_prose = ask_verifier(prose, None)
    llm.reset_client()

    banner("Topic 17: the prose handoff")
    print(f"  {prose}")
    banner("Topic 17: which fields survive")
    flat = " ".join(prose.lower().split())
    table(["field", "validated object", "verbatim in the prose?"],
          [[k, str(v)[:50], "yes" if " ".join(str(v).lower().split()) in flat else "LOST"]
           for k, v in finding.items()])
    banner("Topic 17: the verifier's verdict on each handoff")
    table(["handoff", "verdict", "confidence", "reason"],
          [[name, v["verdict"], f"{v['confidence']:.2f}", v["reason"][:60]]
           for name, v in (("validated object", as_object), ("prose summary", as_prose))])


if __name__ == "__main__":
    main()
