"""Chapter 3, Topic 26: a crashed worker resumes; finished activities do not run again.

No API key. Needs a Temporal dev server and three terminals:

  Terminal 1:  temporal server start-dev
  Terminal 2:  python -m demos.ch3.d01_replay_basics worker
  Terminal 3:  python -m demos.ch3.d01_replay_basics start

Terminal 3 then tells the trainer, step by step, when to act: while terminal
2 shows "activity 2: working", press Ctrl-C in terminal 2 to kill the worker,
then start it again in terminal 2 (same command). Add --quiet to either
command to skip the narration and the pauses.

Watch for: activity 1 is NOT printed again (its result is in the history).
About 3 seconds after the kill (the heartbeat timeout), activity 2 starts
over with attempt=2, then activity 3 runs, and terminal 3
prints all three results. The event history is at http://localhost:8233.
"""

import asyncio
import os
import re
import signal
import sys
import time
from datetime import datetime, timedelta

from temporalio import activity, workflow
from temporalio.client import Client
from temporalio.common import RetryPolicy
from temporalio.worker import Worker

# The workflow sandbox re-imports this module on every run; pass these helpers
# through so it does not re-import (and restrict) the reviewer package they pull in.
with workflow.unsafe.imports_passed_through():
    from demos import narrate
    from demos.ch1.common import banner, table

TASK_QUEUE = "ch3-demos"
SECONDS = 8
ADDRESS = os.environ.get("TEMPORAL_ADDRESS", "localhost:7233")
WORKER_CMD = "python -m demos.ch3.d01_replay_basics worker"


@activity.defn
async def slow_step(n: int) -> str:
    # Plain print, not narrate: this progress log IS the demo, and tests read it.
    attempt = activity.info().attempt
    print(f"[{datetime.now():%H:%M:%S}] activity {n} attempt={attempt}: started", flush=True)
    for second in range(1, SECONDS + 1):
        await asyncio.sleep(1)
        activity.heartbeat(second)  # lets Temporal notice a dead worker within 3s
        print(f"    activity {n}: working {second}/{SECONDS}", flush=True)
    print(f"[{datetime.now():%H:%M:%S}] activity {n} attempt={attempt}: done", flush=True)
    return f"activity {n} finished on attempt {attempt}"


@workflow.defn
class ThreeSteps:
    @workflow.run
    async def run(self) -> list[str]:
        results = []
        for n in (1, 2, 3):
            results.append(await workflow.execute_activity(
                slow_step, n, start_to_close_timeout=timedelta(seconds=60),
                heartbeat_timeout=timedelta(seconds=3),
                retry_policy=RetryPolicy(initial_interval=timedelta(seconds=1))))
        return results


async def connect() -> Client:
    try:
        return await Client.connect(ADDRESS)
    except Exception as exc:  # no server: say what to run instead of a stack trace
        sys.exit(f"No Temporal server at {ADDRESS} ({type(exc).__name__}). "
                 "In terminal 1 run: temporal server start-dev")


def crash(*_) -> None:
    """Ctrl-C handler: exit at once, like a crash, instead of shutting down politely."""
    narrate.say("\nWorker killed. Start it again with the same command to resume.")
    sys.stdout.flush()  # os._exit skips Python's own flush
    os._exit(130)


async def worker() -> None:
    narrate.start("a killed worker picks up where it stopped: finished activities are not "
                  "run again.", "Chapter 3, Topic 26")
    narrate.step(1, f"Run a worker on task queue {TASK_QUEUE!r}",
                 "The worker runs the workflow and activity code. Temporal only stores the "
                 "history. If a run is already in progress, this worker replays its history "
                 "and carries on from the first step without a recorded result.")
    client = await connect()
    signal.signal(signal.SIGINT, crash)
    narrate.result(f"connected to {ADDRESS}; waiting for work. Progress lines appear below.")
    await Worker(client, task_queue=TASK_QUEUE, workflows=[ThreeSteps], activities=[slow_step]).run()


async def start() -> None:
    narrate.start("a killed worker picks up where it stopped: finished activities are not "
                  "run again.", "Chapter 3, Topic 26")
    narrate.step(1, f"Start workflow ThreeSteps: three activities of {SECONDS} seconds each",
                 "Temporal writes each finished activity's result into the workflow's event "
                 "history. That history, not the worker's memory, is the source of truth.")
    client = await connect()
    workflow_id = f"ch3-three-steps-{int(time.time())}"
    handle = await client.start_workflow(ThreeSteps.run, id=workflow_id, task_queue=TASK_QUEUE)
    narrate.result(f"started {workflow_id}. Its history is in the web UI at "
                   "http://localhost:8233.")

    narrate.step(2, "Kill the worker during activity 2",
                 "This is the crash: the process doing the work dies half way through a step, "
                 "after activity 1 has already finished.")
    # input() blocks; run it in a thread so this client's event loop keeps going.
    await asyncio.to_thread(narrate.trainer,
                            "Go to terminal 2. As soon as it prints 'activity 2: working', press "
                            "Ctrl-C there. Then come back to this terminal.")

    narrate.step(3, "Start the worker again",
                 "The new worker replays the history: activity 1 already has a result, so it is "
                 "skipped. Activity 2 never finished, so after the 3-second heartbeat timeout it "
                 "runs again as attempt 2.")
    await asyncio.to_thread(narrate.trainer,
                            f"In terminal 2, run the worker again (up arrow, then Enter): "
                            f"{WORKER_CMD}. Check that 'activity 1' is not printed again, then "
                            "come back here.")

    narrate.step(4, "Wait for the workflow to finish",
                 "The result says which attempt finished each activity.")
    lines = await handle.result()
    attempts = {int(n): int(a) for n, a in
                (re.search(r"activity (\d+) finished on attempt (\d+)", s).groups() for s in lines)}
    banner("Topic 26: which attempt finished each activity")
    table(["activity", "finished on attempt"], [[n, a] for n, a in attempts.items()])
    narrate.result(", ".join(f"activity {n} on attempt {a}" for n, a in attempts.items()) + ".")
    if narrate.expect(attempts.get(1) == 1 and attempts.get(2, 1) > 1,
                      "activity 1 on attempt 1 and activity 2 on attempt 2 or later",
                      f"activity 1 on {attempts.get(1)}, activity 2 on {attempts.get(2)}",
                      "the worker was not killed while activity 2 was running (killed during "
                      "activity 1 or 3, or not at all)."):
        narrate.say("Activity 1 ran once even though the worker died after it: replay handed "
                    "back its recorded result instead of running it again.")

    narrate.shows("Temporal records every finished step. After a crash a new worker replays "
                  "that history and continues from the step that had not finished, so "
                  "finished work, and the model calls you paid for, is not repeated.")


if __name__ == "__main__":
    mode = narrate.args()
    if mode not in (["worker"], ["start"]):
        sys.exit("usage: python -m demos.ch3.d01_replay_basics worker|start [--quiet]")
    asyncio.run(worker() if mode == ["worker"] else start())
