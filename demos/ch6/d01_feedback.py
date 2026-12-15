"""Chapter 6, Topic 58: a human marks a finding as a false positive, on its trace.

Needs a real model (ANTHROPIC_API_KEY and the model variables) AND Langfuse
(LANGFUSE_HOST, LANGFUSE_PUBLIC_KEY, LANGFUSE_SECRET_KEY; see
deploy/langfuse/README.md). Use synthetic data only on Langfuse Cloud.

    python -m demos.ch6.d01_feedback [seed] [--quiet]     # default seed: pii_log

Runs one review, waits until Langfuse has its trace, then posts a
"false_positive" score on that trace naming one finding, and prints the
trace URL. In the UI the score sits next to the spans that produced the
finding, so whoever tunes the prompt sees the feedback and its cause together.

Watch for: the score's id is derived from the trace and the finding, so
running the scoring step twice for the same finding updates one score
instead of adding a second.
"""

from __future__ import annotations

import hashlib
import sys
import textwrap
import time
from datetime import datetime, timedelta, timezone

from demos import narrate
from demos.ch1.common import banner, target_and_key
from reviewer import llm, telemetry
from reviewer.review import run_full_review
from reviewer.specialists import RunOptions
from scripts import langfuse_api


def wait_for_trace(trace_id: str, since: datetime, seconds: int = 90) -> int:
    """Langfuse ingests asynchronously; poll until the trace's spans are readable."""
    deadline = time.time() + seconds
    while time.time() < deadline:
        found = langfuse_api.observations(since, datetime.now(timezone.utc) + timedelta(minutes=1), trace_id)
        if found:
            return len(found)
        time.sleep(3)
    return 0


def main() -> None:
    narrate.start("A person's feedback on a finding is stored on the trace that produced "
                  "it, so cause and verdict sit side by side.", "Chapter 6, Topic 58")
    llm.require_api_key()
    if not langfuse_api.configured():
        sys.exit("This demo needs Langfuse: set LANGFUSE_HOST, LANGFUSE_PUBLIC_KEY and\n"
                 "LANGFUSE_SECRET_KEY (see deploy/langfuse/README.md).")
    argv = narrate.args()  # positional arguments, without --quiet
    seed = argv[0] if argv else "pii_log"
    repo, key = target_and_key()
    entry = next((e for e in key if e["id"] == seed), None) or sys.exit(f"Unknown seed {seed!r}")

    narrate.step(1, f"Review the {seed} seed with a real model",
                 "We need a real trace with real findings before anyone can give feedback "
                 "on one of them.")
    banner(f"1. Review the {seed} seed ({entry['sha'][:7]})")
    started = datetime.now(timezone.utc) - timedelta(minutes=1)
    output = run_full_review(entry["sha"], options=RunOptions(repo=repo))
    telemetry.flush()  # the Langfuse exporter batches; send now
    findings = output.get("findings", output.get("partial_findings", []))
    trace_id = output["trace_id"]
    print(f"  status {output['status']}, {len(findings)} finding(s), trace {trace_id}")
    narrate.result(f"The review ended '{output['status']}' with {len(findings)} finding(s), "
                   "all recorded under one trace id.")
    if not findings:
        sys.exit("  No findings to give feedback on. Try another seed.")

    narrate.step(2, "Wait until Langfuse shows the trace",
                 "Langfuse stores spans in the background, so a trace appears a few "
                 "seconds after the review ends. We poll for up to 90 seconds.")
    banner("2. Wait for Langfuse to show the trace")
    count = wait_for_trace(trace_id, started)
    if not count:
        sys.exit(f"  Trace {trace_id} not found in Langfuse after 90s. Check the keys\n"
                 "  and that the worker is running (docker compose logs langfuse-worker).")
    print(f"  {count} observation(s) stored under trace {trace_id}")
    narrate.result(f"Langfuse now holds {count} observation(s) (spans) for this review.")

    finding = findings[0]
    where = f"{finding['file']}:{finding['line']}"
    narrate.step(3, f"Mark {where} as a false positive, on its trace",
                 "This is what a human reviewer does when the agent is wrong. Stored on "
                 "the trace, the verdict sits next to the spans that led to the finding.")
    banner(f"3. A reviewer says {where} is a false positive")
    # Derived from trace and finding, so posting the same feedback again updates one score.
    score_id = hashlib.sha256(f"{trace_id}:{where}:{finding.get('cwe')}".encode()).hexdigest()[:32]
    result = langfuse_api.create_score(
        trace_id, "false_positive", 1, comment=f"{where} {finding.get('title', '')}"[:500],
        score_id=score_id, metadata={k: finding.get(k) for k in ("file", "line", "cwe", "severity",
                                                                    "status", "source", "sources")})
    print(textwrap.fill(f"Langfuse answered: {result}", 88, initial_indent="  ", subsequent_indent="    "))
    url = langfuse_api.trace_url(trace_id)
    print(f"\n  Trace:\n  {url}")  # own line: a URL cannot wrap and stay clickable
    narrate.result(f"Score {score_id[:8]}... (false_positive = 1) was posted on the trace for "
                   f"{where}. Run this step again and the same score is updated, not doubled.")
    narrate.trainer(f"Open the trace URL above in a browser. Show the false_positive score "
                    f"for {where} on the trace, then open the specialist span that reported it.")

    narrate.shows("Feedback is most useful where the evidence is. A verdict stored on the "
                  "trace lets whoever tunes the prompt see what the agent read and decided "
                  "right next to the human who said it was wrong.")


if __name__ == "__main__":
    main()
