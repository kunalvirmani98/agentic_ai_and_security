"""Chapter 3, Topic 30: watch exponential backoff between retries.

No API key. Needs a Temporal dev server:

  Terminal 1:  temporal server start-dev
  Terminal 2:  python -m demos.ch3.d03_retry_backoff     (add --quiet for the table only)

Watch for: the activity fails on attempts 1-3 and succeeds on attempt 4.
The gaps between attempts grow about 2s, 4s, 8s: the same RetryPolicy the
review workflow uses (initial 2s, coefficient 2.0, capped at 60s).
"""

import asyncio
import logging
import os
import sys
import time
from datetime import datetime, timedelta

from temporalio import activity, workflow
from temporalio.client import Client
from temporalio.worker import Worker

# The workflow sandbox re-imports this module; pass these through so it does
# not re-import (and restrict) the reviewer package they pull in.
with workflow.unsafe.imports_passed_through():
    from demos import narrate
    from demos.ch1.common import banner, table
    from reviewer.temporal.workflow import RETRY

FAILURES = 3
ADDRESS = os.environ.get("TEMPORAL_ADDRESS", "localhost:7233")
_last: list[float] = []


@activity.defn
async def flaky_call() -> str:
    # Plain print, not narrate: this live log IS the demo, and tests read it.
    attempt, now = activity.info().attempt, time.monotonic()
    gap = f"(+{now - _last[-1]:.1f}s)" if _last else ""
    _last.append(now)
    outcome = "fails" if attempt <= FAILURES else "succeeds"
    print(f"[{datetime.now():%H:%M:%S.%f}"[:-3] + f"] attempt {attempt} {gap:>8} {outcome}", flush=True)
    if attempt <= FAILURES:
        raise RuntimeError(f"pretend 503 on attempt {attempt}")
    return f"succeeded on attempt {attempt}"


@workflow.defn
class FlakyWorkflow:
    @workflow.run
    async def run(self) -> str:
        return await workflow.execute_activity(flaky_call, start_to_close_timeout=timedelta(seconds=10),
                                               retry_policy=RETRY)


async def run_demo(client: Client) -> str:
    _last.clear()
    async with Worker(client, task_queue="ch3-backoff", workflows=[FlakyWorkflow], activities=[flaky_call]):
        return await client.execute_workflow(FlakyWorkflow.run, id=f"ch3-backoff-{int(time.time())}",
                                             task_queue="ch3-backoff")


def planned_waits(retries: int) -> list[float]:
    """The wait before each retry that RETRY asks for: initial x coefficient^n, capped."""
    first, cap = RETRY.initial_interval.total_seconds(), RETRY.maximum_interval.total_seconds()
    return [min(first * RETRY.backoff_coefficient ** n, cap) for n in range(retries)]


async def main() -> None:
    narrate.start("Temporal retries a failed activity for you, waiting longer before each "
                  "new attempt.", "Chapter 3, Topic 30")
    # Each failure is already in the live log; Temporal's own warning (with a full
    # traceback) would bury it on the projector.
    logging.getLogger("temporalio").setLevel(logging.ERROR)
    narrate.step(1, "Read the retry policy the review workflow uses",
                 "Retries are configuration on the activity call, not a loop we write.")
    first, coeff = RETRY.initial_interval.total_seconds(), RETRY.backoff_coefficient
    narrate.result(f"first retry after {first:.0f}s, each wait x{coeff}, at most "
                   f"{RETRY.maximum_interval.total_seconds():.0f}s, up to "
                   f"{RETRY.maximum_attempts} attempts.")

    narrate.step(2, f"Run an activity that fails its first {FAILURES} attempts",
                 "Like a model API answering 503 or 429 for a while. Temporal records each "
                 "failure and schedules the next attempt itself. Live log below.")
    try:
        client = await Client.connect(ADDRESS)
    except Exception as exc:  # no server: say what to run instead of a stack trace
        sys.exit(f"No Temporal server at {ADDRESS} ({type(exc).__name__}). "
                 "In terminal 1 run: temporal server start-dev")
    outcome = await run_demo(client)
    waits = [b - a for a, b in zip(_last, _last[1:])]
    narrate.result(f"{outcome}, after {len(_last)} attempts in {_last[-1] - _last[0]:.1f}s.")

    narrate.step(3, "Compare the real waits with the policy", "Each wait should roughly double.")
    banner("Topic 30: attempts and the wait before each")
    plan = planned_waits(len(waits))
    table(["attempt", "outcome", "waited before it", "policy asked for"],
          [[1, "fails" if FAILURES else "succeeds", "-", "-"]] +
          [[n, "fails" if n <= FAILURES else "succeeds", f"{w:.1f}s", f"{p:.0f}s"]
           for n, (w, p) in enumerate(zip(waits, plan), 2)])
    # A busy machine adds a little delay; a second or a quarter of the wait is still "on plan".
    off = [n for n, (w, p) in enumerate(zip(waits, plan)) if abs(w - p) > max(1.0, 0.25 * p)]
    narrate.result("waits of " + ", ".join(f"{w:.1f}s" for w in waits) + ".")
    # Seen in practice: on a freshly started dev server the FIRST retry on a new task
    # queue comes a few seconds late; a second run of the demo shows 2s, 4s, 8s.
    reason = ("the first retry on a fresh server or task queue is often a few seconds late "
              "while Temporal sets the queue up. Run the demo again." if off == [0] and
              waits[0] > plan[0] else "a busy worker or server added delay, or RETRY in "
              "reviewer/temporal/workflow.py changed.")
    narrate.expect(not off, "waits of about " + ", ".join(f"{p:.0f}s" for p in plan),
                   ", ".join(f"{w:.1f}s" for w in waits), reason)

    narrate.shows("Retries with backoff are configuration, not code you write. Temporal "
                  "retries a failed model call for you and spaces the attempts out, so you do "
                  "not hammer an API that is already struggling.")


if __name__ == "__main__":
    asyncio.run(main())
