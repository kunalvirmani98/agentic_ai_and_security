"""Chapter 3, Topic 34 (Chapter 9, Topic 84): send a human approval decision to a waiting review.

    python -m reviewer.temporal.signal <sha> block|accept_risk --by NAME --note TEXT [--finding ID ...]

Chapter 9: --finding names the findings whose risk is accepted (their "id" in
the report); reviewer/ci/gate.py lists each as an override with who and why.
"""

import argparse
import asyncio

from reviewer.temporal.activities import Approval
from reviewer.temporal.start import connect, full_sha
from reviewer.temporal.workflow import DECISIONS, ReviewWorkflow, workflow_id


async def main(argv: list[str] | None = None) -> None:
    """Parse the command line and send the decision to the commit's workflow as a signal.

    A signal is a one-way message to a running workflow: Temporal stores it in the
    history and calls the workflow's @workflow.signal method (ReviewWorkflow.approve).
    """
    parser = argparse.ArgumentParser(description="Approve or block a review awaiting a decision.")
    parser.add_argument("sha")
    parser.add_argument("decision", choices=DECISIONS)
    parser.add_argument("--by", required=True, help="who is deciding (recorded in the report)")
    parser.add_argument("--note", default="")
    parser.add_argument("--finding", action="append", default=[], metavar="ID",
                        help="a finding id whose risk is accepted (repeatable)")
    args = parser.parse_args(argv)

    # A handle addresses an existing workflow by id; it does not start anything.
    handle = (await connect()).get_workflow_handle(workflow_id(full_sha(args.sha)))
    await handle.signal(ReviewWorkflow.approve, Approval(args.decision, args.by, args.note, args.finding))
    print(f"Sent {args.decision!r} by {args.by} to {handle.id}")


if __name__ == "__main__":
    asyncio.run(main())  # run the async main() to completion on a fresh event loop
