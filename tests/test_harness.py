"""Chapter 1, Topics 3-7: the registry, hooks, budget, trimming and the loop."""

import pytest

from reviewer.harness import Budget, Hooks, LoopDetected, Registry, Tool, run_agent, trim_context
from reviewer.schema import SUBMIT_SPEC, make_validator
from tests.helpers import unwrap

FILES = {"app.py": "import os\nos.system(cmd)\n"}
GOOD = {"commit": "abc1234", "summary": "One issue.", "findings": [{
    "file": "app.py", "line": 2, "severity": "high", "category": "security",
    "title": "Command injection", "evidence": "os.system(cmd)",
    "recommendation": "Use a list.", "confidence": 0.9, "cwe": "CWE-78"}]}
BAD = {**GOOD, "findings": [{**GOOD["findings"][0], "severity": "urgent"}]}


def boom():
    raise RuntimeError("disk on fire")


def make_registry():
    registry = Registry()
    registry.register(Tool("echo", "Echo text.", {"type": "object", "properties": {
        "text": {"type": "string"}}, "required": ["text"]}, lambda text: f"echo: {text}"))
    registry.register(Tool("boom", "Always fails.", {"type": "object", "properties": {}}, boom))
    return registry


def call(name, args=None, text="Plan: next step."):
    return {"text": text, "tool_uses": [{"name": name, "input": args or {}}]}


def submit(report):
    return call("submit_report", report, text="Submitting.")


def agent(budget=None, hooks=None, **kwargs):
    return run_agent("system", "review abc1234", make_registry(), SUBMIT_SPEC,
                     make_validator(FILES.get), budget or Budget(), hooks or Hooks(), **kwargs)


# Registry (Topic 5)
def test_registry_turns_every_failure_into_a_string():
    registry = make_registry()
    assert registry.run("nope", {}) == "ERROR: unknown tool 'nope'. Available tools: boom, echo"
    assert registry.run("echo", {"wrong": 1}).startswith("ERROR: bad arguments for echo:")
    assert registry.run("boom", {}) == "ERROR: RuntimeError: disk on fire"
    assert registry.run("echo", {"text": "hi"}) == "echo: hi"


def test_registry_refuses_tools_that_are_not_read_only():
    with pytest.raises(ValueError, match="read-only"):
        Registry().register(Tool("write_file", "Writes.", {}, print, read_only=False))


def test_specs_expose_only_name_description_and_schema():
    assert {tuple(sorted(spec)) for spec in make_registry().specs()} == {
        ("description", "input_schema", "name")}


# Hooks (Topic 7)
def test_allow_list_blocks_and_third_identical_call_raises():
    hooks = Hooks(allowed={"echo"})
    assert "not allowed" in hooks.before_tool("boom", {})
    assert hooks.before_tool("echo", {"text": "a"}) is None
    assert hooks.before_tool("echo", {"text": "a"}) is None
    assert hooks.before_tool("echo", {"text": "b"}) is None  # different args: fine
    with pytest.raises(LoopDetected):
        hooks.before_tool("echo", {"text": "a"})


# Context trimming (Topic 6)
def test_trim_context_keeps_last_four_and_labels_older_ones():
    messages, labels = [{"role": "user", "content": "task"}], {}
    for i in range(6):
        labels[f"t{i}"] = f'read_file({{"path": "f{i}.py"}})'
        messages.append({"role": "assistant", "content": []})
        messages.append({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": f"t{i}", "content": f"body {i}"}]})
    trim_context(messages, labels)
    contents = [m["content"][0]["content"] for m in messages[2::2]]
    assert contents[:2] == ['[elided: read_file({"path": "f0.py"}). Call again if you need it.]',
                            '[elided: read_file({"path": "f1.py"}). Call again if you need it.]']
    assert contents[2:] == ["body 2", "body 3", "body 4", "body 5"]


def test_trim_context_never_elides_the_diff():
    messages, labels = [{"role": "user", "content": "task"}], {"d": "get_diff({})"}
    messages.append({"role": "user", "content": [{"type": "tool_result", "tool_use_id": "d", "content": "DIFF"}]})
    for i in range(6):
        labels[f"t{i}"] = f'read_file({{"path": "f{i}.py"}})'
        messages.append({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": f"t{i}", "content": f"body {i}"}]})
    trim_context(messages, labels)
    assert messages[1]["content"][0]["content"] == "DIFF"
    assert messages[2]["content"][0]["content"].startswith("[elided:")
    trim_context(messages, labels, keep=1, pinned=())  # the hard trim may drop it
    assert messages[1]["content"][0]["content"].startswith("[elided:")


# The loop (Topics 3 and 4)
def test_happy_path_submits(fake_model):
    client = fake_model([call("echo", {"text": "hi"}), submit(GOOD)])
    run = agent()
    assert run.stop_reason == "submitted" and run.report == GOOD
    assert len(client.requests) == 2 and run.tokens == 30
    tool_result = client.requests[1]["messages"][-1]["content"][0]
    assert unwrap(tool_result["content"]) == "echo: hi" and tool_result["is_error"] is False
    assert tool_result["content"].startswith('<untrusted kind="tool:echo"')  # Chapter 7
    assert client.requests[0]["tools"][-1]["name"] == "submit_report"


def test_max_steps_two_stops_incomplete(fake_model):
    client = fake_model([call("echo", {"text": "a"}), call("echo", {"text": "b"}), submit(GOOD)])
    run = agent(budget=Budget(max_steps=2))
    assert run.stop_reason == "max_steps" and run.report is None
    assert len(client.requests) == 2


def test_budget_is_checked_before_the_call(fake_model):
    client = fake_model([call("echo", {"text": "a"}), submit(GOOD)])
    assert agent(budget=Budget(max_steps=0)).stop_reason == "max_steps"
    assert client.requests == []
    client = fake_model([{**call("echo", {"text": "a"}), "input_tokens": 150}, submit(GOOD)])
    assert agent(budget=Budget(max_tokens=100)).stop_reason == "max_tokens"
    assert len(client.requests) == 1


def test_invalid_report_gets_exactly_one_repair(fake_model):
    client = fake_model([submit(BAD), submit(BAD), submit(GOOD)])
    run = agent()
    assert run.stop_reason == "invalid_report" and run.report is None
    assert len(client.requests) == 2
    repair = client.requests[1]["messages"][-1]["content"][0]
    assert repair["is_error"] and "findings[0].severity" in repair["content"]
    assert "findings[0].severity" in run.detail


def test_one_repair_can_succeed(fake_model):
    fake_model([submit(BAD), submit(GOOD)])
    assert agent().stop_reason == "submitted"


def test_tool_exception_does_not_crash_the_loop(fake_model):
    client = fake_model([call("boom"), submit(GOOD)])
    run = agent()
    assert run.stop_reason == "submitted"
    result = client.requests[1]["messages"][-1]["content"][0]
    assert unwrap(result["content"]) == "ERROR: RuntimeError: disk on fire" and result["is_error"]


def test_loop_detected_and_stopped_without_report(fake_model):
    fake_model([call("echo", {"text": "a"})] * 3)
    assert agent().stop_reason == "loop_detected"
    fake_model(["All done, looks fine to me."])
    assert agent().stop_reason == "stopped_without_report"


def test_on_step_and_trace(fake_model, capsys):
    fake_model([call("echo", {"text": "hi"}, text="I will echo."), submit(GOOD)])
    seen = []
    agent(on_step=seen.append, trace=True)
    assert [s.n for s in seen] == [1, 2] and seen[0].actions == ['echo({"text": "hi"})']
    err = capsys.readouterr().err
    assert "[1] PLAN: I will echo." in err and 'ACT: echo({"text": "hi"})' in err
    assert "OBSERVE: 8 chars, 'echo: hi'" in err and "tokens in/out: 10/5" in err


# Topic 24: cycle detection and the context guard
from reviewer.harness import find_cycle  # noqa: E402


def test_find_cycle_patterns():
    assert find_cycle(list("ABABAB")) == "A -> B repeated 3 times"
    assert find_cycle(list("AAAAAA")) == "A repeated 6 times"
    assert find_cycle(list("ABCABC")) == "A -> B -> C repeated 2 times"
    assert find_cycle(list("ABABA")) is None            # window not full yet
    assert find_cycle(list("ABCDEF")) is None


def test_hooks_catch_an_alternating_loop_the_counter_misses():
    hooks = Hooks(max_repeats=100)
    calls = [("echo", {"text": "a"}), ("echo", {"text": "b"})] * 3
    with pytest.raises(LoopDetected, match="cycle"):
        for name, args in calls:
            hooks.before_tool(name, args)
    off = Hooks(max_repeats=100, detect_cycles=False)
    for name, args in calls * 2:
        off.before_tool(name, args)


def test_alternating_loop_ends_the_run(fake_model):
    fake_model([call("echo", {"text": "a"}), call("echo", {"text": "b"})] * 3)
    run = agent(hooks=Hooks(max_repeats=100))
    assert run.stop_reason == "loop_detected" and "cycle" in run.detail


def test_context_guard_ends_with_context_overflow(fake_model):
    client = fake_model([submit(GOOD)], token_count=200_000)
    run = agent()
    assert run.stop_reason == "context_overflow" and client.requests == []
    assert len(client.count_requests) == 2  # measured, trimmed, measured again


def test_context_guard_trims_to_the_last_result_and_carries_on(fake_model):
    def count(request):  # 50k per tool result that has not been elided yet
        results = [b for m in request["messages"] if isinstance(m["content"], list)
                   for b in m["content"] if isinstance(b, dict) and b.get("type") == "tool_result"]
        return 50_000 * sum(not str(b["content"]).startswith("[elided") for b in results)

    client = fake_model([call("echo", {"text": str(i)}) for i in range(3)] + [submit(GOOD)],
                        token_count=count)
    run = agent()
    assert run.stop_reason == "submitted"
    last = client.requests[-1]["messages"]
    kept = [b["content"] for m in last if isinstance(m["content"], list) for b in m["content"]
            if isinstance(b, dict) and b.get("type") == "tool_result"]
    assert unwrap(kept[-1]) == "echo: 2" and all(k.startswith("[elided") for k in kept[:-1])


def test_api_context_error_ends_the_run_but_other_errors_propagate(fake_model):
    import anthropic

    from tests.helpers import bad_request

    fake_model([bad_request("prompt is too long: 250000 tokens > 200000 maximum")])
    run = agent(context_limit=None)
    assert run.stop_reason == "context_overflow"
    fake_model([bad_request("messages: roles must alternate")])
    with pytest.raises(anthropic.BadRequestError):
        agent(context_limit=None)
