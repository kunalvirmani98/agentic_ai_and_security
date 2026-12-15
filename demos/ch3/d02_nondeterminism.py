"""Chapter 3, Topic 28: why workflow code must be deterministic.

No API key and no server: it uses Temporal's test server, which the SDK
downloads the first time (needs internet once).
Run: python -m demos.ch3.d02_nondeterminism        (add --quiet for the tables only)

Watch for: the buggy workflow decides how many activities to run with
random.randint. Replaying its recorded history (what a restarted worker
does) makes a NEW random choice, which often no longer matches the history:
Temporal stops with a NondeterminismError. The fixed workflow uses
workflow.random(), which is seeded from the history and replays identically.
"""

import asyncio
import logging
import random
import re
from datetime import timedelta

from temporalio import activity, workflow
from temporalio.runtime import LoggingConfig, Runtime, TelemetryConfig, TelemetryFilter
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Replayer, UnsandboxedWorkflowRunner, Worker

# The workflow sandbox re-imports this module; pass the print helpers through
# so it does not re-import (and restrict) the reviewer package they pull in.
with workflow.unsafe.imports_passed_through():
    from demos import narrate
    from demos.ch1.common import banner, table

REPLAYS = 8
OK = "OK, same decisions as the history"
# Keep Temporal's own warnings off the projector; the demo prints what matters.
QUIET = Runtime(telemetry=TelemetryConfig(logging=LoggingConfig(
    filter=TelemetryFilter(core_level="ERROR", other_level="ERROR"))))
logging.getLogger("temporalio").setLevel(logging.ERROR)


@activity.defn
async def check_file(n: int) -> str:
    return f"checked file {n}"


async def check_some_files(count: int) -> int:
    for n in range(count):
        await workflow.execute_activity(check_file, n, start_to_close_timeout=timedelta(seconds=10))
    return count


@workflow.defn
class BuggySampler:
    @workflow.run
    async def run(self) -> int:
        return await check_some_files(random.randint(1, 3))  # BUG: a new value on every replay


@workflow.defn
class FixedSampler:
    @workflow.run
    async def run(self) -> int:
        return await check_some_files(workflow.random().randint(1, 3))  # same value on replay


def explain(exc: Exception) -> str:
    """The history event the replay tripped over, e.g. "at event 17 (WorkflowExecutionCompleted)".

    Temporal's full message is too long for the projector; the event is the useful part."""
    found = re.search(r"HistoryEvent\(id: (\d+), (\w+)\)", str(exc))
    if found:
        return f"at event {found.group(1)} ({found.group(2)})"
    text = " ".join(str(exc).split())
    return ": " + (text if len(text) <= 55 else text[:52] + "...")


async def record_and_replay(env, cls, sandboxed: bool) -> tuple[int, int]:
    """Run `cls` once for real, then replay its history REPLAYS times.

    Returns (files the real run checked, replays that matched the history)."""
    # The SDK's sandbox would stop BuggySampler on its first run, so for it we
    # switch the sandbox off to show what happens on replay.
    runner = {} if sandboxed else {"workflow_runner": UnsandboxedWorkflowRunner()}
    async with Worker(env.client, task_queue="ch3-nd", workflows=[cls], activities=[check_file], **runner):
        handle = await env.client.start_workflow(cls.run, id=f"nd-{cls.__name__}", task_queue="ch3-nd")
        count = await handle.result()
        history = await handle.fetch_history()
    rows = []
    for i in range(1, REPLAYS + 1):
        try:
            await Replayer(workflows=[cls], runtime=QUIET, **runner).replay_workflow(history)
            rows.append([i, OK])
        except Exception as exc:
            rows.append([i, f"{type(exc).__name__} {explain(exc)}"])
    banner(f"Topic 28: {cls.__name__}, run once, then replayed {REPLAYS} times")
    print(f"  {cls.__name__}: the real run checked {count} file(s); "
          f"history has {len(history.events)} events.")
    table(["replay", "outcome"], rows)
    return count, sum(1 for _, outcome in rows if outcome == OK)


async def main() -> None:
    narrate.start("workflow code must make the same decisions every time it is replayed, "
                  "or Temporal refuses to go on.", "Chapter 3, Topic 28")
    async with await WorkflowEnvironment.start_time_skipping(runtime=QUIET) as env:
        narrate.step(1, "Run BuggySampler once, then replay its history",
                     "It picks how many files to check with random.randint inside workflow "
                     "code. A replay is what a restarted worker does: it re-runs the code "
                     "against the recorded history.")
        count, matched = await record_and_replay(env, BuggySampler, sandboxed=False)
        broken = REPLAYS - matched
        # Wording avoids the error's class name: tests look for it in the table only.
        narrate.result(f"the real run checked {count} file(s); {broken} of {REPLAYS} replays "
                       "drew a different number, so the code no longer matched the history "
                       "at the event shown, and Temporal stopped.")
        narrate.expect(broken > 0, f"at least 1 of {REPLAYS} replays to fail", "all of them OK",
                       "randint happened to repeat the same number every time (about 1 run "
                       "in 6,500). Run the demo again.")

        narrate.step(2, "Run FixedSampler once, then replay its history",
                     "Same logic, but the number comes from workflow.random(), which Temporal "
                     "seeds from the history, so a replay draws the same number.")
        count, matched = await record_and_replay(env, FixedSampler, sandboxed=True)
        narrate.result(f"the real run checked {count} file(s); {matched} of {REPLAYS} replays "
                       "matched the history.")
        narrate.expect(matched == REPLAYS, f"all {REPLAYS} replays to match",
                       f"{matched}", "FixedSampler no longer uses workflow.random().")

    narrate.say("\nThe SDK's sandbox catches most of these early: with it on, BuggySampler "
                "fails on its first run with \"Cannot access random.randint.__call__ from "
                "inside a workflow\" (RestrictedWorkflowAccessError).")
    narrate.shows("Temporal rebuilds a workflow by re-running its code against the history. "
                  "If the code makes a different choice the second time, the history no "
                  "longer fits, so Temporal stops rather than guess. Randomness, the clock "
                  "and I/O (model calls included) belong in activities, or must come from "
                  "workflow.random() / workflow.now().")


if __name__ == "__main__":
    asyncio.run(main())
