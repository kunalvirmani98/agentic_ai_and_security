"""Chapter 3, Topics 27 and 34 (Chapter 6, Topic 56; Chapter 8, Topic 75): start a review workflow and wait for its result.

Needs a running Temporal server and worker (docs/ch3_lab.md).

    python -m reviewer.temporal.start <sha> [--approval-timeout 2m] [--subject TAG]

Exit 0 when the review is complete and nothing is blocked; 2 otherwise.

Chapter 6: the starter owns the review's root span. Its W3C trace context
goes into the workflow input, so the worker's activity spans join the same
trace. The root span stays open until the result (and any approval) is in.

Chapter 8: --subject records the trace and workflow IDs against the tag, so
scripts/erase_subject.py can delete the workflow history later.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import secrets
import sys

from temporalio.client import Client, WorkflowHandle

from reviewer import subjects, telemetry
from reviewer.temporal.activities import ReviewRequest
from reviewer.temporal.workflow import TASK_QUEUE, ReviewWorkflow, workflow_id
from reviewer.tools import check_commit, resolve_commit, target_repo

UNITS = {"s": 1, "m": 60, "h": 3600}


def parse_duration(text: str) -> float:
    """"90s", "2m", "24h" or plain seconds. Returns the duration in seconds."""
    text = text.strip().lower()
    if text and text[-1] in UNITS:
        return float(text[:-1]) * UNITS[text[-1]]
    return float(text)


def full_sha(sha: str) -> str:
    """Use the full SHA so start, signal and status agree on the workflow id."""
    check_commit(sha)
    try:
        return resolve_commit(sha, target_repo())
    except ValueError:
        return sha  # target repo not here: trust the SHA as typed


async def connect() -> Client:
    """A Temporal client for TEMPORAL_ADDRESS (default: a local dev server)."""
    return await Client.connect(os.environ.get("TEMPORAL_ADDRESS", "localhost:7233"))


async def start_review(client: Client, commit: str, approval_timeout: float) -> WorkflowHandle:
    """Start ReviewWorkflow for `commit` and return a handle to it (without waiting for the result)."""
    # Chapter 7: one redaction key per review, shared by all its activities. It sits
    # in the workflow history: protect that history like the code under review.
    request = ReviewRequest(commit, approval_timeout, telemetry.inject(), secrets.token_hex(16))
    # The id is derived from the commit, so a second start for the same commit is refused
    # while the first runs. The task queue is where the worker is listening.
    return await client.start_workflow(ReviewWorkflow.run, request,
                                       id=workflow_id(commit), task_queue=TASK_QUEUE)


def gate(report: dict) -> bool:
    """True (pass) when the review completed and no human chose to block it."""
    blocked = report.get("approval", {}).get("decision") == "block"
    return report.get("status") == "complete" and not blocked


async def main(argv: list[str] | None = None) -> int:
    """Start a review, wait for its report, print it as JSON; return the exit code (0 pass, 2 block)."""
    parser = argparse.ArgumentParser(description="Start a durable review of one commit.")
    parser.add_argument("sha")
    parser.add_argument("--approval-timeout", default="24h", help='e.g. "2m", "24h"')
    parser.add_argument("--subject", type=subjects.check, metavar="TAG",
                        help="tag this review's stored data for later erasure")
    args = parser.parse_args(argv)
    commit = full_sha(args.sha)

    # The root span stays open for the whole wait, so every activity span nests under it.
    with telemetry.span("review", {**telemetry.review_attributes(commit),
                                   **subjects.attributes(args.subject)}) as root:
        handle = await start_review(await connect(), commit, parse_duration(args.approval_timeout))
        # Chapter 8: record where this review's data lives, so it can be erased later.
        if args.subject:
            subjects.record(args.subject, "trace", telemetry.current_trace_id())
            subjects.record(args.subject, "workflow", handle.id)
        print(f"Started workflow {handle.id}. Waiting for the result...", file=sys.stderr)
        # handle.result() waits until the workflow returns (including any human approval).
        report = await handle.result()
        telemetry.record_review_result(root, report)
    print(json.dumps(report, indent=2))
    print(f"gate: {'PASS' if gate(report) else 'BLOCK'}", file=sys.stderr)
    return 0 if gate(report) else 2


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
