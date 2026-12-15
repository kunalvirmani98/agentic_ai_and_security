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

# Upper bound on what the model may write in one reply (the API's max_tokens).
MAX_OUTPUT_TOKENS = 16_000
# Topic 24: measured input above this ends the run cleanly as "context_overflow".
CONTEXT_LIMIT = 120_000


# Topic 5: tools are plain functions plus the description the model reads.
@dataclass
class Tool:
    """One tool: the name, description and JSON Schema the model sees, plus the Python
    function that runs it. read_only=False marks a tool that changes something."""
    name: str
    description: str
    input_schema: dict
    fn: Callable[..., str]
    read_only: bool = True


class Registry:
    """The tools the agent may call, by name. It hands their specs to the model and runs
    the calls the model makes, turning every failure into an "ERROR: ..." string."""

    def __init__(self) -> None:
        """Start with no tools; add them with register()."""
        self.tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        """Add `tool`, or raise ValueError if it is not read-only."""
        # Topic 7: a reviewer only needs to look. Refusing write tools here
        # means no prompt, however clever, can talk the agent into changes.
        if not tool.read_only:
            raise ValueError(f"Refusing tool {tool.name!r}: the reviewer only gets read-only tools")
        self.tools[tool.name] = tool

    def specs(self) -> list[dict]:
        """The tool definitions for the API's `tools` parameter: name, description, schema."""
        # The model sees only these three fields, never the Python function.
        return [{"name": t.name, "description": t.description, "input_schema": t.input_schema}
                for t in self.tools.values()]

    def run(self, name: str, args: Any) -> str:
        """Run tool `name` with the model's `args` dict and return its output as a string.

        Always return a string: errors become observations, not crashes."""
        # Chapter 6: one span per tool call. Args are summarised, never the output.
        with telemetry.span(f"execute_tool {name}", {"gen_ai.tool.name": name,
                                                     "tool.args": args_summary(args)}) as span:
            output = self._run(name, args)
            # Record size and success on the span, never the output itself (it is repo code).
            failed = output.startswith("ERROR")
            telemetry.set_attrs(span, **{"tool.output_chars": len(output), "tool.error": failed})
            if failed:  # the reason, not the output; only with TRACE_CONTENT=on, redacted on export
                telemetry.mark_failed(span)
                telemetry.record_content(span, "tool.error_message", output[:200])
            return output

    def _run(self, name: str, args: Any) -> str:
        """Look up and call the tool; turn every failure into an "ERROR: ..." string."""
        # An unknown name gets the list of real ones, so the model can correct itself.
        tool = self.tools.get(name)
        if tool is None:
            return f"ERROR: unknown tool {name!r}. Available tools: {', '.join(sorted(self.tools))}"
        # fn(**args) spreads the model's JSON object into keyword arguments:
        # {"path": "app.py"} becomes fn(path="app.py").
        try:
            return str(tool.fn(**args))
        # A missing or unexpected keyword raises TypeError; reply with the expected schema.
        except TypeError as exc:
            expected = json.dumps(tool.input_schema.get("properties", {}))
            return f"ERROR: bad arguments for {name}: {exc}. Expected: {expected}"
        except Exception as exc:  # the model can often recover; a crash cannot
            return f"ERROR: {type(exc).__name__}: {exc}"


def args_summary(args: Any, limit: int = 200) -> str:
    """The tool arguments as JSON, cut to `limit` characters, for a span attribute."""
    # sort_keys makes the text stable; default=str turns anything JSON can't encode into text.
    text = json.dumps(args, sort_keys=True, default=str)
    return text if len(text) <= limit else text[:limit] + f"... ({len(text)} chars)"


# Topic 7: hooks sit between the model's request and the tool.
class LoopDetected(Exception):
    """The model asked for the same call again; more of the same won't help."""


def find_cycle(history: list[str], window: int = 6) -> str | None:
    """Topic 24: A-A-A..., A-B-A-B-A-B or A-B-C-A-B-C in the last `window` calls."""
    if len(history) < window:
        return None
    # Try each possible cycle length. A tail repeats with `period` if every item equals
    # the one `period` places earlier, i.e. tail[i] == tail[i % period] for all i.
    tail = history[-window:]
    for period in range(1, window // 2 + 1):
        if all(tail[i] == tail[i % period] for i in range(window)):
            return " -> ".join(tail[:period]) + f" repeated {window // period} times"
    return None


class Hooks:
    """Checks that run around every tool call: an allow-list, a repeat counter and
    a cycle detector. They can block one call or stop the whole run."""

    def __init__(self, allowed: set[str] | None = None, max_repeats: int = 3,
                 detect_cycles: bool = True, window: int = 6) -> None:
        """allowed=None allows every tool; max_repeats is when an identical call stops the run;
        window is how many recent calls find_cycle() looks at."""
        self.allowed = allowed
        self.max_repeats = max_repeats
        self.detect_cycles = detect_cycles
        self.window = window
        self.seen: dict[str, int] = {}
        self.history: list[str] = []

    def before_tool(self, name: str, args: Any) -> str | None:
        """Return an error string to block the call, None to allow it.

        Raises LoopDetected when the model repeats itself; that stops the run."""
        # Remember this exact call (name plus arguments) and count how often we have seen it.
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
        # Not on the allow-list: block this one call but let the run go on.
        if self.allowed is not None and name not in self.allowed:
            return f"ERROR: tool {name!r} is not allowed. Allowed: {', '.join(sorted(self.allowed))}"
        return None

    def after_tool(self, name: str, output: str) -> str:
        """Return the tool output the model will see. Here it passes through unchanged."""
        return output  # Chapter 7 redacts secrets here before the model sees them


# Topic 4: stop conditions.
@dataclass
class Budget:
    """Limits on model calls (steps) and tokens, and what has been spent so far."""
    max_steps: int = 12
    max_tokens: int = 150_000
    steps: int = 0
    tokens: int = 0

    def charge(self, input_tokens: int, output_tokens: int) -> None:
        """Record one model call and the tokens it used."""
        self.steps += 1
        self.tokens += input_tokens + output_tokens

    def exceeded(self) -> str | None:
        """The name of the limit that has been reached ("max_steps" or "max_tokens"), or None."""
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
    """The outcome of run_agent: why it stopped, the report (only if one was submitted
    and valid), every step, total tokens and an optional detail message."""
    stop_reason: str | None = None
    report: dict | None = None
    steps: list[Step] = field(default_factory=list)
    tokens: int = 0
    detail: str = ""


def label(name: str, args: Any) -> str:
    """A tool call as one readable string, e.g. 'read_file({"path": "app.py"})'.

    Sorted keys make the same call always give the same label, so it works as a dict key."""
    return f"{name}({json.dumps(args, sort_keys=True, default=str)})"


# Topic 6: context management. Old tool output is the bulk of the context
# and rarely needed again, so keep the latest few and leave a pointer to the rest.
# The diff IS the task, so routine trimming never elides it: a model that loses it just
# asks for it again, and the third identical get_diff trips the loop detector.
PINNED = ("get_diff(",)


def trim_context(messages: list[dict], labels: dict[str, str], keep: int = 4,
                 pinned: tuple[str, ...] = PINNED) -> None:
    """Replace all but the last `keep` tool results with a short "[elided: ...]" note.

    Results whose call label starts with one of `pinned` are never elided.
    Changes `messages` in place. `labels` maps each tool_use_id to its call label."""
    # Collect every tool_result block, oldest first. This nested comprehension reads like
    # two for loops: for each user message with a block list, for each block in it.
    results = [block for msg in messages if msg["role"] == "user" and isinstance(msg["content"], list)
               for block in msg["content"]
               if isinstance(block, dict) and block.get("type") == "tool_result"
               and not labels.get(block["tool_use_id"], "").startswith(pinned)]
    # Everything except the newest `keep` blocks. Editing a block here edits the message,
    # because the list holds the very same dicts. The tool_use_id link stays intact.
    for block in results[:max(len(results) - keep, 0)]:
        call = labels.get(block["tool_use_id"], "an earlier tool call")
        block["content"] = f"[elided: {call}. Call again if you need it.]"


def count_input_tokens(client: Any, request: dict) -> int:
    """How many input tokens `request` would use, measured by the API.

    Returns sys.maxsize if the API says it is already too long, 0 if it cannot measure."""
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
    trim_context(request["messages"], labels, keep=1, pinned=())  # over the limit: nothing is pinned
    return count_input_tokens(client, request) <= limit


def print_step(step: Step) -> None:
    """Print one step for --trace: the model's plan, each action and what it returned."""
    # stderr, so stdout stays clean JSON for the report.
    out = sys.stderr
    print(f"[{step.n}] PLAN: {step.text[:160] or '(no text)'}", file=out)
    # Actions and observations line up by index. The last action may have no observation
    # (an accepted report, a detected loop), hence the length check.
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
    """Run the agent loop on `task` until a stop reason, and return the Run.

    The model must finish by calling `submit_spec`'s tool with input that `validate` accepts.
    trim_keep=None turns trimming off; context_limit=None the guard."""
    # Setup: client and model, the tool list the model sees (ours plus the submit tool),
    # and a conversation that starts with the task as the first user message.
    client, model = llm.get_client(), llm.model(role)
    system += injection.rule()  # Chapter 7: blocks with this review's boundary are data
    tools = registry.specs() + [submit_spec]
    submit_name = submit_spec["name"]
    messages: list[dict] = [{"role": "user", "content": task}]
    labels: dict[str, str] = {}  # tool_use_id -> call label, used by trim_context's notes
    run, repaired = Run(), False  # repaired: has the model already used its one report retry?

    while True:
        # Topic 4: check the budget BEFORE the call; the call is what costs.
        reason = budget.exceeded()
        if reason:
            run.stop_reason = reason
            return run
        # Shrink old tool output (Topic 6), then check the request still fits (Topic 24).
        if trim_keep is not None:
            trim_context(messages, labels, keep=trim_keep)
        request = {"model": model, "system": system, "tools": tools, "messages": messages}
        if context_limit and not fits_context(client, request, labels, context_limit):
            run.stop_reason = "context_overflow"
            run.detail = f"input over {context_limit} tokens even after trimming to the last result"
            return run
        # One model call. A context overflow the guard missed still ends the run cleanly.
        try:
            response = llm.call_model(client, max_tokens=MAX_OUTPUT_TOKENS, **request)
        except Exception as exc:
            # Other API errors belong to the caller's retry policy (Chapter 3).
            if not llm.is_context_overflow(exc):
                raise
            run.stop_reason, run.detail = "context_overflow", str(exc)[:200]
            return run
        # Pay for the call, and keep the model's whole reply in the conversation. Its
        # content is a list of blocks: "text" blocks and "tool_use" blocks (id, name, input).
        budget.charge(response.usage.input_tokens, response.usage.output_tokens)
        run.tokens = budget.tokens
        messages.append({"role": "assistant", "content": response.content})

        # Record the step: the text is the model's stated plan, the tool_use blocks its actions.
        text = " ".join(b.text for b in response.content if b.type == "text").strip()
        step = Step(len(run.steps) + 1, text, response.usage.input_tokens, response.usage.output_tokens)
        run.steps.append(step)
        calls = [b for b in response.content if b.type == "tool_use"]
        results: list[dict] = []
        reason = None
        # No tool call, or a reply cut short or refused: the run ends without a report.
        if not calls or response.stop_reason in ("max_tokens", "refusal"):
            # A cut-off or refused turn can carry half-written tool input: don't run it.
            reason, run.detail = "stopped_without_report", f"model stop_reason={response.stop_reason}"
            calls = []

        # Run each requested call. Every tool_use needs a matching tool_result next turn.
        for call in calls:
            labels[call.id] = label(call.name, call.input)
            step.actions.append(labels[call.id])
            # The submit tool is not run: its input IS the report, so we validate it.
            if call.name == submit_name:
                ok, message = validate(call.input)
                if ok:
                    run.report, reason = call.input, "submitted"
                    break
                if repaired:  # exactly one repair attempt, then give up honestly
                    reason, run.detail = "invalid_report", message
                    break
                # First failure: send the problems back as the tool result and let it retry.
                repaired = True
                output = (f"ERROR: report rejected: {message}. Fix these problems and call "
                          f"{submit_name} again. This is your only retry.")
                sent = output
            # An ordinary tool: hooks first (may block it or stop the run), then the tool itself.
            else:
                try:
                    blocked = hooks.before_tool(call.name, call.input)
                except LoopDetected as exc:
                    reason, run.detail = "loop_detected", str(exc)
                    break
                # `blocked or ...`: use the hook's error if there is one, otherwise run the tool.
                output = blocked or hooks.after_tool(call.name, registry.run(call.name, call.input))
                # Chapter 7: what a tool returns is repository content: data, never instructions.
                sent = output if blocked else injection.wrap(output, f"tool:{call.name}")
            # A tool_result answers the tool_use with the same id; is_error tells the model it failed.
            step.observations.append(output)
            results.append({"type": "tool_result", "tool_use_id": call.id,
                            "content": sent, "is_error": output.startswith("ERROR")})

        # Report the step, stop if anything above set a reason, else send all results back
        # as the next user message and go round again.
        if trace:
            print_step(step)
        if on_step:
            on_step(step)
        if reason:
            run.stop_reason = reason
            return run
        messages.append({"role": "user", "content": results})
