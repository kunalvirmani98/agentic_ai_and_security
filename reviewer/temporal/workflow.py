"""Chapter 3, Topics 27, 28, 31 and 34: the review as a durable Temporal workflow.

Workflow code must be deterministic: on replay Temporal re-runs it against
the recorded history and expects the same decisions. So no clock, no
randomness and no I/O here (use workflow.now() for time); all of that lives
in activities, whose results come back from the history on replay.

Chapter 6, Topic 56: no spans are created here (a span reads the clock and
exports over the network). The trace context is copied from the request
into each activity's input as plain data; the activities open the spans.
Chapter 7: the redaction key travels the same way.
"""

from __future__ import annotations

import asyncio
from dataclasses import asdict
from datetime import timedelta

from temporalio import workflow
from temporalio.common import RetryPolicy

# Topic 28: activities import the SDK, git and the clock. Passing them
# through keeps the workflow sandbox from re-importing them per run.
with workflow.unsafe.imports_passed_through():
    from reviewer.temporal.activities import (
        Approval, ReviewRequest, SpecialistTask, VerifyTask,
        plan_activity, specialist_activity, verify_and_merge_activity,
    )

TASK_QUEUE = "code-review"
BLOCKING = ("high", "critical")
DECISIONS = ("block", "accept_risk")

# Topic 30: exponential backoff (2s, 4s, 8s, ... capped at 60s), 6 attempts.
# Errors that no retry can fix fail at once.
RETRY = RetryPolicy(initial_interval=timedelta(seconds=2), backoff_coefficient=2.0,
                    maximum_interval=timedelta(seconds=60), maximum_attempts=6,
                    non_retryable_error_types=["AuthenticationError", "BadRequestError"])


def workflow_id(commit: str) -> str:
    """The workflow id for reviewing `commit`: "review-<sha>"."""
    # One workflow per commit: starting the same review twice is refused
    # while the first is still running.
    return f"review-{commit}"


# @workflow.defn marks the class as a workflow. A worker creates one instance per run; if
# that instance is lost (worker crash, cache eviction), replaying the history rebuilds it.
@workflow.defn
class ReviewWorkflow:
    """The review: plan, run the specialists in parallel, verify and merge, then ask a human if needed."""

    def __init__(self) -> None:
        """Start state: no approval yet. `status` is what the current_status query reports."""
        self.status = "started"
        self.approval: Approval | None = None

    @workflow.signal
    def approve(self, approval: Approval) -> None:
        """Signal handler: store a human decision (sent by temporal/signal.py).

        Signals may arrive at any time; wait_for_approval() notices the stored value.
        """
        if approval.decision in DECISIONS:  # anything else is not a decision
            self.approval = approval
        else:
            workflow.logger.warning(f"ignoring unknown decision {approval.decision!r}")

    @workflow.query
    def current_status(self) -> str:
        """Query handler: the review's current stage. Queries read state and must not change it."""
        return self.status

    @workflow.run
    async def run(self, request: ReviewRequest) -> dict:
        """The workflow's main method: run the review of request.commit and return the report.

        Each execute_activity() asks the worker to run an activity and waits for its result.
        On replay, finished activities are not run again: their results come from the history.
        """
        # Step 1: the plan. start_to_close_timeout caps one attempt; RETRY governs re-attempts.
        self.status = "planning"
        plan = await workflow.execute_activity(
            plan_activity, request, start_to_close_timeout=timedelta(minutes=5), retry_policy=RETRY)

        self.status = "reviewing"  # Topic 31: specialists in parallel
        # Step 2: one activity per planned specialist, all started at once. gather() waits for
        # them all; return_exceptions=True returns a failure as a value instead of raising, so
        # one failed specialist does not cancel the others. A missed heartbeat fails an attempt.
        outcomes = await asyncio.gather(*[
            workflow.execute_activity(
                specialist_activity, SpecialistTask(name, request.commit, plan["briefs"][name],
                                                  request.trace_context, request.review_key),
                start_to_close_timeout=timedelta(minutes=10),
                heartbeat_timeout=timedelta(seconds=30), retry_policy=RETRY)
            for name in plan["specialists"]], return_exceptions=True)
        results = [self.as_result(name, outcome) for name, outcome in zip(plan["specialists"], outcomes)]

        # Step 3: verify the findings and merge them into one report.
        self.status = "verifying"
        report = await workflow.execute_activity(
            verify_and_merge_activity, VerifyTask(request.commit, plan, results, request.trace_context,
                                  request.review_key),
            start_to_close_timeout=timedelta(minutes=10), retry_policy=RETRY)

        # Step 4: high or critical findings wait for a human decision.
        if report["max_severity"] in BLOCKING:
            report["approval"] = await self.wait_for_approval(request)
        self.status = "done"
        return report

    @staticmethod
    def as_result(name: str, outcome: object) -> dict:
        """A specialist that failed after all retries is incomplete, not fatal.

        Takes one gather() outcome (a result dict or an exception); returns a result dict.
        """
        # Cancellation (e.g. the workflow itself was cancelled) must still propagate.
        if isinstance(outcome, asyncio.CancelledError):
            raise outcome
        # Temporal wraps an activity's failure in an ActivityError; its .cause holds the
        # activity's own error, which is the useful part of the message.
        if isinstance(outcome, BaseException):
            cause = getattr(outcome, "cause", None) or outcome
            return {"specialist": name, "stop_reason": "activity_failed", "report": None,
                    "tokens": 0, "detail": f"{type(cause).__name__}: {cause}"}
        return outcome

    async def wait_for_approval(self, request: ReviewRequest) -> dict:
        """Wait for the approve signal, up to the request's timeout; return the decision as a dict."""
        # Topic 34: a human decides on high/critical findings, and silence
        # never approves. No answer in time is recorded as a block.
        self.status = "awaiting_approval"
        # wait_condition re-checks the lambda whenever the workflow's state may have changed
        # (e.g. after a signal). Its timeout is a durable timer kept by the server, so the wait
        # survives worker restarts, even over hours.
        try:
            await workflow.wait_condition(lambda: self.approval is not None,
                                          timeout=timedelta(seconds=request.approval_timeout_seconds))
        except asyncio.TimeoutError:
            return {"decision": "block", "by": "timeout", "at": workflow.now().isoformat(),
                    "note": "no decision before the approval timeout"}
        # workflow.now() is the deterministic workflow clock, safe on replay (unlike datetime.now()).
        return {**asdict(self.approval), "at": workflow.now().isoformat()}
