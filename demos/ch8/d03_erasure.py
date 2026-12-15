"""Chapter 8, Topic 75: erase one subject's data from the trace file and finding memory.

Offline, but needs the pgvector container and DATABASE_URL
(deploy/pgvector/README.md). Uses its own span file and subject registry
under work/, never your real ones, and does not touch Langfuse.
Run: python -m demos.ch8.d03_erasure [--quiet]

Writes two traces (one tagged with the subject, one not) and finding_memory
rows for the subject and for someone else, then runs
scripts/erase_subject.py --tag and checks both stores again.

Watch for: only the tagged trace and the subject's rows go; the other
trace and the other subject's rows stay.
"""

import json
import os
import sys

from demos import narrate
from demos.ch1.common import banner
from reviewer.tools import REPO_ROOT

WORK = REPO_ROOT / "work"
SPANS, REGISTRY = WORK / "ch8_erasure_spans.jsonl", WORK / "ch8_erasure_subjects.jsonl"
os.environ.update(TRACE_FILE=str(SPANS), SUBJECTS_FILE=str(REGISTRY), LANGFUSE_HOST="")

from reviewer import subjects, telemetry  # noqa: E402  (after the env: they read it)
from reviewer.kb import db, memory  # noqa: E402
from scripts import erase_subject  # noqa: E402

TAG, OTHER = "TICKET-4711", "TICKET-0815"


def count_spans(tag: str) -> int:
    if not SPANS.exists():
        return 0
    traces = {json.loads(line)["trace_id"] for line in SPANS.read_text().splitlines()
              if (json.loads(line)["attributes"] or {}).get("subject.tag") == tag}
    return sum(json.loads(line)["trace_id"] in traces for line in SPANS.read_text().splitlines())


def state() -> dict[str, tuple[int, int]]:
    """Print and return, per subject, (spans in the trace file, finding_memory rows)."""
    counts = {tag: (count_spans(tag), memory.count(tag)) for tag in (TAG, OTHER)}
    for tag, (spans, rows) in counts.items():
        print(f"  {tag}: {spans} span(s) in {SPANS.name}, {rows} finding_memory row(s)")
    return counts


def main() -> int:
    narrate.start("One person's data can be erased from every store that holds it, "
                  "and nobody else's is touched.", "Chapter 8, Topic 75")
    if not db.available():
        print("Needs the pgvector container and DATABASE_URL: see deploy/pgvector/README.md.", file=sys.stderr)
        return 1
    for path in (SPANS, REGISTRY):
        path.unlink(missing_ok=True)
    for tag in (TAG, OTHER):  # a clean start if the demo ran before
        memory.erase(tag)
    telemetry.use_exporters()

    narrate.step(1, f"Store data about two subjects, {TAG} and {OTHER}",
                 "A review can leave personal data in traces and in finding memory. Each "
                 "write is tagged with its subject, so we can find it again later.")
    for tag in (TAG, OTHER):  # one review-shaped trace per subject
        with telemetry.span("review", {"review.commit": "abc1234", **subjects.attributes(tag)}):
            subjects.record(tag, "trace", telemetry.current_trace_id())
            with telemetry.span("specialist compliance"):
                with telemetry.span("chat demo-model"):
                    pass
    telemetry.flush()
    memory.remember(TAG, ["Diagnosis of patient CLN-104233 written to the app log",
                          "Patient CLN-104233's e-mail sent to the analytics endpoint"])
    memory.remember(OTHER, ["Session token logged on login failure"])
    banner("1. Before erasure")
    before = state()
    narrate.result(f"{TAG} has {before[TAG][0]} span(s) and {before[TAG][1]} row(s); "
                   f"{OTHER} has {before[OTHER][0]} span(s) and {before[OTHER][1]} row(s).")

    narrate.step(2, f"Erase {TAG} with scripts/erase_subject.py",
                 "This is what runs when a person asks to be forgotten. It deletes the "
                 "tagged data, then checks each store again rather than trusting the delete.")
    banner(f"2. python -m scripts.erase_subject --tag {TAG}")
    code = erase_subject.main(["--tag", TAG])
    narrate.result(f"erase_subject exited with code {code} "
                   f"({'every store clean' if code == 0 else 'something remains'}).")

    narrate.step(3, "Count both subjects again",
                 "Erasure must be complete for one subject and must not touch anyone else.")
    banner("3. After erasure")
    after = state()
    gone = after[TAG] == (0, 0)
    kept = after[OTHER] == before[OTHER] and all(after[OTHER])
    print(f"\n  {TAG} erased: {'yes' if gone else 'NO'};  {OTHER} untouched: {'yes' if kept else 'NO'};"
          f"  erase_subject exit code {code}")
    narrate.result(f"{TAG} now has {after[TAG][0]} span(s) and {after[TAG][1]} row(s); {OTHER} "
                   f"still has {after[OTHER][0]} span(s) and {after[OTHER][1]} row(s).")
    narrate.expect(gone and kept and code == 0, f"{TAG} gone and {OTHER} unchanged",
                   f"{TAG} {after[TAG]}, {OTHER} {after[OTHER]}, exit code {code}",
                   "a store was written without its subject tag, so erasure could not find it")
    memory.erase(OTHER)  # leave the demo table empty

    narrate.shows("An agent that keeps traces and memory keeps personal data. Tag every write "
                  "with its subject when you make it; then erasure is a lookup, and you can "
                  "prove it worked by counting again.")
    return 0 if gone and kept and code == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
