"""Chapter 3, Topic 34: ask a running review where it is (a Temporal query).

    python -m reviewer.temporal.status <sha>
"""

import argparse
import asyncio

from reviewer.temporal.start import connect, full_sha
from reviewer.temporal.workflow import ReviewWorkflow, workflow_id


async def main(argv: list[str] | None = None) -> None:
    """Print the workflow's execution state (from the server) and review status (from a query).

    A query is a read-only call to a running workflow: the worker runs the workflow's
    @workflow.query method (ReviewWorkflow.current_status) and returns its value.
    """
    parser = argparse.ArgumentParser(description="Show a review workflow's status.")
    parser.add_argument("sha")
    args = parser.parse_args(argv)

    # describe() asks the server (RUNNING, COMPLETED, ...); query() asks the workflow itself.
    handle = (await connect()).get_workflow_handle(workflow_id(full_sha(args.sha)))
    execution = (await handle.describe()).status
    print(f"{handle.id}: execution {execution.name if execution else 'UNKNOWN'}, "
          f"review status {await handle.query(ReviewWorkflow.current_status)!r}")


if __name__ == "__main__":
    asyncio.run(main())
