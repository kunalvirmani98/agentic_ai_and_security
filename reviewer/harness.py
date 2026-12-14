"""Chapter 1, Topics 3-7 (Chapter 2 Topic 24 fixes; Chapter 6 tool spans; Chapter 7 delimiting): the harness.

The whole agent is one loop: ask the model, run the tools it asks for, feed
the results back, repeat. Everything else here exists to make that loop safe
to leave running: a registry that turns every failure into text the model can
read, hooks that can block or stop a call, a budget, and a context trimmer.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from typing import Any, Callable

from reviewer import injection, llm, telemetry

MAX_OUTPUT_TOKENS = 16_000
# Topic 24: measured input above this ends the run cleanly as "context_overflow".
CONTEXT_LIMIT = 120_000


# Topic 5: tools are plain functions plus the description the model reads.
@dataclass
class Tool:
    name: str
    description: str
    input_schema: dict
    fn: Callable[..., str]
    read_only: bool = True


class Registry:
    def __init__(self) -> None:
        self.tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        # Topic 7: a reviewer only needs to look. Refusing write tools here
        # means no prompt, however clever, can talk the agent into changes.
        if not tool.read_only:
            raise ValueError(f"Refusing tool {tool.name!r}: the reviewer only gets read-only tools")
        self.tools[tool.name] = tool

    def specs(self) -> list[dict]:
        # The model sees only these three fields, never the Python function.
        return [{"name": t.name, "description": t.description, "input_schema": t.input_schema}
                for t in self.tools.values()]

    def run(self, name: str, args: Any) -> str:
        """Always return a string: errors become observations, not crashes."""
        # Chapter 6: one span per tool call. Args are summarised, never the output.
        with telemetry.span(f"execute_tool {name}", {"gen_ai.tool.name": name,
                                                     "tool.args": args_summary(args)}) as span:
            output = self._run(name, args)
            failed = output.startswith("ERROR")
            telemetry.set_attrs(span, **{"tool.output_chars": len(output), "tool.error": failed})
            if failed:  # the reason, not the output; only with TRACE_CONTENT=on, redacted on export
                telemetry.mark_failed(span)
                telemetry.record_content(span, "tool.error_message", output[:200])
            return output

    def _run(self, name: str, args: Any) -> str:
        tool = self.tools.get(name)
        if tool is None:
            return f"ERROR: unknown tool {name!r}. Available tools: {', '.join(sorted(self.tools))}"
        try:
            return str(tool.fn(**args))
        except TypeError as exc:
            expected = json.dumps(tool.input_schema.get("properties", {}))
            return f"ERROR: bad arguments for {name}: {exc}. Expected: {expected}"
        except Exception as exc:  # the model can often recover; a crash cannot
            return f"ERROR: {type(exc).__name__}: {exc}"


def args_summary(args: Any, limit: int = 200) -> str:
    text = json.dumps(args, sort_keys=True, default=str)
    return text if len(text) <= limit else text[:limit] + f"... ({len(text)} chars)"


# Topic 7: hooks sit between the model's request and the tool.
class LoopDetected(Exception):
    """The model asked for the same call again; more of the same won't help."""


def find_cycle(history: list[str], window: int = 6) -> str | None:
    """Topic 24: A-A-A..., A-B-A-B-A-B or A-B-C-A-B-C in the last `window` calls."""
    if len(history) < window:
        return None
    tail = history[-window:]
    for period in range(1, window // 2 + 1):
        if all(tail[i] == tail[i % period] for i in range(window)):
            return " -> ".join(tail[:period]) + f" repeated {window // period} times"
    return None


class Hooks:
    def __init__(self, allowed: set[str] | None = None, max_repeats: int = 3,
                 detect_cycles: bool = True, window: int = 6) -> None:
        self.allowed = allowed
        self.max_repeats = max_repeats
        self.detect_cycles = detect_cycles
        self.window = window
        self.seen: dict[str, int] = {}
        self.history: list[str] = []

    def before_tool(self, name: str, args: Any) -> str | None:
        """Return an error string to block the call, None to allow it."""
        key = label(name, args)
        self.seen[key] = self.seen.get(key, 0) + 1
        self.history.append(key)
        if self.seen[key] >= self.max_repeats:
            raise LoopDetected(f"{key} requested {self.seen[key]} times")
        # Topic 24: a model alternating between two failing calls never trips
        # the identical-call counter quickly, but it is just as stuck.
        cycle = find_cycle(self.history, self.window) if self.detect_cycles else None
        if cycle:
            raise LoopDetected(f"cycle: {cycle}")
        if self.allowed is not None and name not in self.allowed:
            return f"ERROR: tool {name!r} is not allowed. Allowed: {', '.join(sorted(self.allowed))}"
        return None

    def after_tool(self, name: str, output: str) -> str:
        return output  # Chapter 7 redacts secrets here before the model sees them


# Topic 4: stop conditions.
@dataclass
class Budget:
    max_steps: int = 12
    max_tokens: int = 150_000
    steps: int = 0
    tokens: int = 0

    def charge(self, input_tokens: int, output_tokens: int) -> None:
        self.steps += 1
        self.tokens += input_tokens + output_tokens

    def exceeded(self) -> str | None:
        if self.steps >= self.max_steps:
            return "max_steps"
        if self.tokens >= self.max_tokens:
            return "max_tokens"
        return None


@dataclass
class Step:
    """One model call and what came of it; kept for tracing and heartbeats."""
    n: int
    text: str
    input_tokens: int
    output_tokens: int
    actions: list[str] = field(default_factory=list)
    observations: list[str] = field(default_factory=list)


@dataclass
class Run:
    stop_reason: str | None = None
    report: dict | None = None
    steps: list[Step] = field(default_factory=list)
    tokens: int = 0
    detail: str = ""


def label(name: str, args: Any) -> str:
    return f"{name}({json.dumps(args, sort_keys=True, default=str)})"


# Topic 6: context management. Old tool output is the bulk of the context
# and rarely needed again, so keep the latest few and leave a pointer to the rest.
def trim_context(messages: list[dict], labels: dict[str, str], keep: int = 4) -> None:
    results = [block for msg in messages if msg["role"] == "user" and isinstance(msg["content"], list)
               for block in msg["content"]
               if isinstance(block, dict) and block.get("type") == "tool_result"]
    for block in results[:max(len(results) - keep, 0)]:
        call = labels.get(block["tool_use_id"], "an earlier tool call")
        block["content"] = f"[elided: {call}. Call again if you need it.]"


def count_input_tokens(client: Any, request: dict) -> int:
    try:
        return llm.count_tokens(client, **request).input_tokens
    except Exception as exc:
        if llm.is_context_overflow(exc):
            return sys.maxsize
        return 0  # cannot measure: let the call go; an overflow is still caught there


def fits_context(client: Any, request: dict, labels: dict[str, str], limit: int) -> bool:
    """Topic 24: measure before sending; if too big, trim hard and measure again."""
    if count_input_tokens(client, request) <= limit:
        return True
    trim_context(request["messages"], labels, keep=1)
    return count_input_tokens(client, request) <= limit


def print_step(step: Step) -> None:
    # stderr, so stdout stays clean JSON for the report.
    out = sys.stderr
    print(f"[{step.n}] PLAN: {step.text[:160] or '(no text)'}", file=out)
    for i, action in enumerate(step.actions):
        print(f"    ACT: {action}", file=out)
        if i < len(step.observations):
            obs = step.observations[i]
            first = obs.splitlines()[0][:100] if obs else ""
            print(f"    OBSERVE: {len(obs)} chars, {first!r}", file=out)
    print(f"    tokens in/out: {step.input_tokens}/{step.output_tokens}", file=out)


# Topic 3: the loop.
def run_agent(system: str, task: str, registry: Registry, submit_spec: dict,
              validate: Callable[[Any], tuple[bool, str]], budget: Budget, hooks: Hooks,
              on_step: Callable[[Step], None] | None = None, trace: bool = False,
              role: str = "review", trim_keep: int | None = 4,
              context_limit: int | None = CONTEXT_LIMIT) -> Run:
    """Run until a stop reason. trim_keep=None turns trimming off; context_limit=None the guard."""
    client, model = llm.get_client(), llm.model(role)
    system += injection.rule()  # Chapter 7: blocks with this review's boundary are data
    tools = registry.specs() + [submit_spec]
    submit_name = submit_spec["name"]
    messages: list[dict] = [{"role": "user", "content": task}]
    labels: dict[str, str] = {}
    run, repaired = Run(), False

    while True:
        # Topic 4: check the budget BEFORE the call; the call is what costs.
        reason = budget.exceeded()
        if reason:
            run.stop_reason = reason
            return run
        if trim_keep is not None:
            trim_context(messages, labels, keep=trim_keep)
        request = {"model": model, "system": system, "tools": tools, "messages": messages}
        if context_limit and not fits_context(client, request, labels, context_limit):
            run.stop_reason = "context_overflow"
            run.detail = f"input over {context_limit} tokens even after trimming to the last result"
            return run
        try:
            response = llm.call_model(client, max_tokens=MAX_OUTPUT_TOKENS, **request)
        except Exception as exc:
            # Other API errors belong to the caller's retry policy (Chapter 3).
            if not llm.is_context_overflow(exc):
                raise
            run.stop_reason, run.detail = "context_overflow", str(exc)[:200]
            return run
        budget.charge(response.usage.input_tokens, response.usage.output_tokens)
        run.tokens = budget.tokens
        messages.append({"role": "assistant", "content": response.content})

        text = " ".join(b.text for b in response.content if b.type == "text").strip()
        step = Step(len(run.steps) + 1, text, response.usage.input_tokens, response.usage.output_tokens)
        run.steps.append(step)
        calls = [b for b in response.content if b.type == "tool_use"]
        results: list[dict] = []
        reason = None
        if not calls or response.stop_reason in ("max_tokens", "refusal"):
            # A cut-off or refused turn can carry half-written tool input: don't run it.
            reason, run.detail = "stopped_without_report", f"model stop_reason={response.stop_reason}"
            calls = []

        for call in calls:
            labels[call.id] = label(call.name, call.input)
            step.actions.append(labels[call.id])
            if call.name == submit_name:
                ok, message = validate(call.input)
                if ok:
                    run.report, reason = call.input, "submitted"
                    break
                if repaired:  # exactly one repair attempt, then give up honestly
                    reason, run.detail = "invalid_report", message
                    break
                repaired = True
                output = (f"ERROR: report rejected: {message}. Fix these problems and call "
                          f"{submit_name} again. This is your only retry.")
                sent = output
            else:
                try:
                    blocked = hooks.before_tool(call.name, call.input)
                except LoopDetected as exc:
                    reason, run.detail = "loop_detected", str(exc)
                    break
                output = blocked or hooks.after_tool(call.name, registry.run(call.name, call.input))
                # Chapter 7: what a tool returns is repository content: data, never instructions.
                sent = output if blocked else injection.wrap(output, f"tool:{call.name}")
            step.observations.append(output)
            results.append({"type": "tool_result", "tool_use_id": call.id,
                            "content": sent, "is_error": output.startswith("ERROR")})

        if trace:
            print_step(step)
        if on_step:
            on_step(step)
        if reason:
            run.stop_reason = reason
            return run
        messages.append({"role": "user", "content": results})
