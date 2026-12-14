"""Chapter 3, Topics 27, 29 and 30 (Chapter 6, Topic 56): the review's steps as Temporal activities.

Activities are where the non-deterministic work lives: model calls, git, the
clock. Temporal records each activity's result in the workflow history, so
after a crash a finished activity is never run (or paid for) again.

Chapter 6: each task carries the W3C trace context the workflow copied from
the starter, so every activity's span is a child of the review's root span,
and the attempt number shows which spans were retries.

Chapter 7: the tasks also carry the review's redaction key, so every
activity's Redactor gives a value the same placeholder (the verifier must
see the same <PERSON_...> as the specialist that reported it).
"""

from __future__ import annotations

import contextlib
import contextvars
import os
import threading
from dataclasses import dataclass, field
from typing import Callable

import anthropic
from temporalio import activity
from temporalio.exceptions import ApplicationError

from reviewer import llm, redact, telemetry
from reviewer.planner import plan_review
from reviewer.review import finish_review
from reviewer.specialists import run_specialist

KEEP_ALIVE_SECONDS = 10  # well inside the workflow's 30-second heartbeat timeout


# The dataclasses below are activity and workflow inputs. Temporal serialises them to
# JSON and stores them in the workflow history, so they hold plain data only.
@dataclass
class ReviewRequest:
    """The workflow's input: which commit to review, and how long to wait for a human."""
    commit: str
    approval_timeout_seconds: float = 24 * 60 * 60
    trace_context: dict = field(default_factory=dict)  # Chapter 6: W3C traceparent, as data
    review_key: str = ""  # Chapter 7: redaction key; one per review, never logged


@dataclass
class SpecialistTask:
    """Input to one specialist_activity: the specialist's name and the planner's brief for it."""
    name: str
    commit: str
    brief: str
    trace_context: dict = field(default_factory=dict)
    review_key: str = ""


@dataclass
class VerifyTask:
    """Input to verify_and_merge_activity: the plan and every specialist's result."""
    commit: str
    plan: dict
    results: list[dict]
    trace_context: dict = field(default_factory=dict)
    review_key: str = ""


@dataclass
class Approval:
    """A human decision sent to a waiting workflow as a signal (see temporal/signal.py)."""
    decision: str  # "block" | "accept_risk"
    by: str
    note: str = ""
    # Chapter 9: the findings whose risk is accepted (ids from the report); the CI gate
    # treats each as an override. A default keeps older workflow histories readable.
    finding_ids: list[str] = field(default_factory=list)


class SimulatedRateLimit(Exception):
    """LAB AID ONLY. FAKE_RATE_LIMITS=N makes specialist_activity fail its first
    N attempts with this (retryable) error, so the lab can watch Temporal retry
    without waiting for a real 429. Never set it outside the lab."""


def _call(fn: Callable, *args, **kwargs):
    """Run fn(*args, **kwargs) for an activity, leaving retries to Temporal.

    Errors no retry can fix become non-retryable ApplicationErrors; others propagate and
    Temporal retries them under the workflow's RetryPolicy.
    """
    # Topic 29: with SDK retries on, a 429 would be retried inside the
    # activity AND by Temporal, multiplying attempts and hiding them from the
    # history. max_retries=0 for every client created in this process.
    llm.set_default_max_retries(0)
    try:
        return fn(*args, **kwargs)
    except (anthropic.AuthenticationError, anthropic.BadRequestError) as exc:
        # Topic 30: retrying cannot fix a bad key or a malformed request.
        # `type` names the error so RetryPolicy.non_retryable_error_types can match it too.
        raise ApplicationError(str(exc), type=type(exc).__name__, non_retryable=True) from exc


@contextlib.contextmanager
def keep_alive(last_step: list[int]):
    """Heartbeat every few seconds even during one long model call.

    on_step heartbeats only after a call returns; a single slow call could
    outlast the 30s heartbeat timeout. This ticker dies with the worker, so a
    crashed worker is still noticed within the timeout.
    """
    stop = threading.Event()

    # A heartbeat tells the Temporal server "this attempt is still alive". If none arrives
    # within the heartbeat timeout, the server fails the attempt and schedules a retry.
    def tick() -> None:
        """Send a heartbeat with the latest step every KEEP_ALIVE_SECONDS until told to stop."""
        # stop.wait(n) sleeps up to n seconds; it returns True early once stop is set.
        while not stop.wait(KEEP_ALIVE_SECONDS):
            activity.heartbeat(last_step[0])

    # activity.heartbeat() finds the current activity through contextvars, which a new
    # thread does not inherit: run tick inside a copy of this thread's context.
    # daemon=True: the thread never keeps the process alive on its own.
    thread = threading.Thread(target=contextvars.copy_context().run, args=(tick,), daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()  # the call is over, however it ended: stop the ticker


@contextlib.contextmanager
def activity_span(carrier: dict, review_key: str = ""):
    """A span for this activity attempt, parented on the context the workflow passed in,
    with the review's Redactor current."""
    # activity.info(): this attempt's activity type, attempt number (1, 2, ...) and workflow id.
    info = activity.info()
    # Make the review's Redactor current (same key, same placeholders), then open the span
    # as a child of the trace context the workflow passed in.
    with redact.review(review_key or None), telemetry.span(f"activity {info.activity_type}", parent=telemetry.extract(carrier),
                        **{"temporal.activity": info.activity_type, "temporal.attempt": info.attempt,
                           "temporal.workflow_id": info.workflow_id}) as span:
        try:
            yield span
        finally:
            telemetry.flush()  # the worker may be killed next (the Chapter 3 lab does)


# @activity.defn registers a function as a Temporal activity; the worker runs it when
# the workflow asks. Its return value is recorded in the history.
@activity.defn
def plan_activity(request: ReviewRequest) -> dict:
    """Activity: plan the review of request.commit; returns the planner's plan dict."""
    with activity_span(request.trace_context, request.review_key):
        return _call(plan_review, request.commit)


@activity.defn
def specialist_activity(task: SpecialistTask) -> dict:
    """Activity: run one specialist on the commit; returns its result dict.

    Heartbeats as it works, so a crashed worker is noticed and the attempt retried.
    """
    attempt = activity.info().attempt
    with activity_span(task.trace_context, task.review_key):  # failed attempts get a span too
        # Lab aid: fail the first FAKE_RATE_LIMITS attempts to show Temporal's retries.
        fake_limits = int(os.environ.get("FAKE_RATE_LIMITS") or 0)
        activity.logger.info(f"specialist {task.name}: attempt {attempt}")
        if attempt <= fake_limits:
            raise SimulatedRateLimit(f"LAB AID: simulated rate limit on attempt {attempt} "
                                     f"(FAKE_RATE_LIMITS={fake_limits})")
        # A one-item list so on_step can update it and the keep-alive thread can read it.
        last_step = [0]

        def on_step(step) -> None:
            """Called by the specialist loop after each step: remember it and heartbeat."""
            last_step[0] = step.n
            activity.heartbeat(step.n)  # Topic 27: "still alive, at step n"

        with keep_alive(last_step):
            return _call(run_specialist, task.name, task.commit, task.brief, on_step, attempt=attempt)


@activity.defn
def verify_and_merge_activity(task: VerifyTask) -> dict:
    """Activity: verify the specialists' findings and merge them; returns the final report."""
    with activity_span(task.trace_context, task.review_key):
        return _call(finish_review, task.commit, task.plan, task.results)
