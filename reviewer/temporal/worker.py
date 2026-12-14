"""Chapter 3, Topic 27: the worker that runs the review workflow and activities.

Needs a real model (ANTHROPIC_API_KEY and the model variables) and a Temporal
server (temporal server start-dev). See docs/ch3_lab.md.

    python -m reviewer.temporal.worker
"""

import asyncio
import os
import signal
from concurrent.futures import ThreadPoolExecutor

from temporalio.client import Client
from temporalio.worker import Worker

from reviewer import faults, llm
from reviewer.temporal.activities import plan_activity, specialist_activity, verify_and_merge_activity
from reviewer.temporal.workflow import TASK_QUEUE, ReviewWorkflow


def crash_on_ctrl_c() -> None:
    """Make Ctrl-C end the process at once, with no clean-up (exit code 130 = 128 + SIGINT)."""
    # The lab kills this worker on purpose. A polite shutdown would wait for
    # the model call in flight to finish; exiting at once behaves like a real
    # crash, and Temporal's heartbeat timeout is what notices and retries.
    signal.signal(signal.SIGINT, lambda *_: (print("\nWorker killed."), os._exit(130)))


async def main() -> None:
    """Connect to Temporal and run a worker for the review workflow and its activities until killed.

    A worker polls a task queue on the Temporal server and runs whatever workflow and
    activity tasks it finds there. The server itself never runs our code.
    """
    llm.require_api_key()
    faults.from_env()  # Chapter 6, Topic 59: BREAK=mystery applies in the worker, where the work runs
    crash_on_ctrl_c()
    address = os.environ.get("TEMPORAL_ADDRESS", "localhost:7233")
    client = await Client.connect(address)
    # The activities are plain (sync) functions: they run on these threads so
    # a slow model call never blocks the worker's event loop.
    with ThreadPoolExecutor(max_workers=8) as executor:
        worker = Worker(client, task_queue=TASK_QUEUE, workflows=[ReviewWorkflow],
                        activities=[plan_activity, specialist_activity, verify_and_merge_activity],
                        activity_executor=executor)
        # worker.run() polls until the process stops.
        print(f"Worker on task queue {TASK_QUEUE!r} at {address}. Ctrl-C to stop.")
        await worker.run()


if __name__ == "__main__":
    asyncio.run(main())
