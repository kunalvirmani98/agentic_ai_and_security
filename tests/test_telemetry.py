"""Chapter 6, Topics 55-56: spans, their nesting and attributes, and trace context across Temporal."""

import base64
import dataclasses
import json

from temporalio import converter
from temporalio.testing import ActivityEnvironment

from reviewer import telemetry
from reviewer.harness import Registry, Tool
from reviewer.review import run_full_review
from reviewer.specialists import RunOptions
from reviewer.temporal import activities
from reviewer.temporal.activities import SpecialistTask
from tests.helpers import report, tool_turn


def by_name(spans, prefix):
    return [s for s in spans.get_finished_spans() if s.name.startswith(prefix)]


def test_spans_nest_review_specialist_model_and_tool(target_build, fake_model, spans):
    entry = target_build["by_id"]["safe_refactor"]  # routing picks security only, no findings
    fake_model([tool_turn("submit_plan", {"specialists": ["security"], "briefs": {}}),
                {**tool_turn("read_file", {"path": "app.py"}), "input_tokens": 123, "output_tokens": 45},
                tool_turn("submit_report", report(entry["sha"]))])
    out = run_full_review(entry["sha"], options=RunOptions(repo=target_build["target"]))

    (review,) = by_name(spans, "review")
    (plan,), (specialist,) = by_name(spans, "plan"), by_name(spans, "specialist security")
    (verify,), (merge,) = by_name(spans, "verify"), by_name(spans, "merge")
    for child in (plan, specialist, verify, merge):
        assert child.parent.span_id == review.context.span_id
    planner_call, *specialist_calls = by_name(spans, "chat ")
    assert planner_call.parent.span_id == plan.context.span_id
    assert {c.parent.span_id for c in specialist_calls} == {specialist.context.span_id}
    (tool,) = by_name(spans, "execute_tool")
    assert tool.parent.span_id == specialist.context.span_id
    assert len({s.context.trace_id for s in spans.get_finished_spans()}) == 1
    assert out["trace_id"] == f"{review.context.trace_id:032x}"

    # GenAI attribute names on the model call, run facts on the specialist and the review.
    call = specialist_calls[0].attributes
    assert call["gen_ai.request.model"] == "fake-review-model"
    assert (call["gen_ai.usage.input_tokens"], call["gen_ai.usage.output_tokens"]) == (123, 45)
    assert call["gen_ai.response.finish_reasons"] == ("tool_use",)
    assert "gen_ai.prompt" not in call  # TRACE_CONTENT is off
    assert specialist.attributes["specialist.stop_reason"] == "submitted"
    assert (specialist.attributes["specialist.findings"], specialist.attributes["specialist.attempt"]) == (0, 1)
    assert dict(tool.attributes) == {"gen_ai.tool.name": "read_file", "tool.args": '{"path": "app.py"}',
                                     "tool.output_chars": tool.attributes["tool.output_chars"], "tool.error": False}
    attrs = review.attributes
    assert attrs["review.commit"] == entry["sha"] and attrs["review.status"] == "complete"
    assert attrs["review.max_severity"] == "none" and len(attrs["review.prompt_hash"]) == 12
    assert attrs["review.model"] == "fake-review-model" and attrs["review.version"]


def test_tool_errors_are_flagged(spans):
    registry = Registry()
    registry.register(Tool("boom", "Fails.", {"type": "object", "properties": {}},
                           lambda: 1 / 0))
    assert registry.run("boom", {}).startswith("ERROR: ZeroDivisionError")
    registry.run("missing", {"x": "y" * 500})
    boom, missing = by_name(spans, "execute_tool")
    assert boom.attributes["tool.error"] and missing.attributes["tool.error"]
    assert missing.attributes["tool.args"].endswith("chars)")  # long args are summarised
    assert "tool.error_message" not in boom.attributes  # TRACE_CONTENT is off
    assert boom.status.status_code.name == "ERROR"  # shown in red by trace viewers


def test_tool_error_message_only_with_trace_content_on(spans, monkeypatch):
    monkeypatch.setenv("TRACE_CONTENT", "on")
    registry = Registry()
    registry.register(Tool("ok", "Works.", {"type": "object", "properties": {}}, lambda: "fine"))
    registry.run("ok", {})
    registry.run("missing", {})
    ok, missing = by_name(spans, "execute_tool")
    assert "tool.error_message" not in ok.attributes  # outputs are never recorded
    assert "unknown tool 'missing'" in missing.attributes["tool.error_message"]


def test_trace_content_on_records_redacted_content(fake_model, spans, monkeypatch, capsys):
    from reviewer import llm

    monkeypatch.setenv("TRACE_CONTENT", "on")
    monkeypatch.setattr(telemetry, "_warned", False)
    llm.call_model(fake_model(["hello"]), model="m", max_tokens=10,
                   messages=[{"role": "user", "content": "the code; ask ada@example.test"}])
    (call,) = by_name(spans, "chat ")
    assert "the code" in call.attributes["gen_ai.prompt"] and "hello" in call.attributes["gen_ai.completion"]
    assert "ada@example.test" not in call.attributes["gen_ai.prompt"]  # Chapter 7
    assert capsys.readouterr().err == ""
    monkeypatch.setenv("REDACT", "0")  # only unredacted content earns the warning
    llm.call_model(fake_model(["hello"]), model="m", max_tokens=10, messages=[{"role": "user", "content": "x"}])
    assert "UNREDACTED" in capsys.readouterr().err


def test_json_lines_exporter_writes_one_record_per_span(tmp_path):
    path = tmp_path / "spans.jsonl"
    telemetry.use_exporters([telemetry.JsonLinesExporter(path)])
    with telemetry.span("review", **{"review.commit": "abc"}):
        with telemetry.span("plan", **{"plan.specialists": ["security"], "skip": None}):
            pass
    plan, review = [json.loads(line) for line in path.read_text().splitlines()]
    assert plan["parent_id"] == review["span_id"] and plan["trace_id"] == review["trace_id"]
    assert plan["attributes"] == {"plan.specialists": ["security"]} and review["parent_id"] is None


def test_langfuse_settings(monkeypatch):
    monkeypatch.setenv("LANGFUSE_PUBLIC_KEY", "pk-lf-1")
    monkeypatch.setenv("LANGFUSE_SECRET_KEY", "sk-lf-2")
    assert telemetry.langfuse_settings() is None  # host is "" in tests
    monkeypatch.setenv("LANGFUSE_HOST", "http://localhost:3000/")
    endpoint, headers = telemetry.langfuse_settings()
    assert endpoint == "http://localhost:3000/api/public/otel/v1/traces"
    assert base64.b64decode(headers["Authorization"].removeprefix("Basic ")) == b"pk-lf-1:sk-lf-2"
    assert headers["x-langfuse-ingestion-version"] == "4"


def test_activity_context_round_trips(spans, monkeypatch):
    """Starter span -> workflow input (as data) -> activity span, a child, with its attempt."""
    monkeypatch.delenv("FAKE_RATE_LIMITS", raising=False)

    def fake_specialist(name, commit, brief, on_step, attempt=1):
        with telemetry.span("specialist inner", **{"specialist.attempt": attempt}):
            return {"specialist": name}

    monkeypatch.setattr(activities, "run_specialist", fake_specialist)
    with telemetry.span("review") as root:
        carrier = telemetry.inject()
    assert set(carrier) == {"traceparent"}
    # What Temporal stores in the history and hands the worker:
    payload = converter.default().payload_converter
    task = payload.from_payloads(payload.to_payloads([SpecialistTask("security", "abc1234", "", carrier)]),
                                 [SpecialistTask])[0]
    assert task.trace_context == carrier

    env = ActivityEnvironment()
    env.info = dataclasses.replace(env.info, attempt=3)
    env.run(activities.specialist_activity, task)
    (act,), (inner,) = by_name(spans, "activity "), by_name(spans, "specialist inner")
    assert act.context.trace_id == root.context.trace_id and act.parent.span_id == root.context.span_id
    assert act.attributes["temporal.attempt"] == 3 and inner.attributes["specialist.attempt"] == 3
    assert inner.parent.span_id == act.context.span_id


def test_seed_for_reads_the_answer_key(target_build, monkeypatch):
    monkeypatch.setenv("SEEDS_FILE", str(target_build["target"].parent / "seeds.json"))
    assert telemetry.seed_for(target_build["by_id"]["idor"]["sha"][:7]) == "idor"
    assert telemetry.seed_for("0000000") is None
