"""Chapter 2, Topic 16 (Chapter 4, Topic 44; Chapter 6, Topic 55; Chapter 8, Topic 70): specialists, each with its own prompt, tools and budget.

A specialist is the Chapter 1 agent with a narrower job. Each run gets a
fresh registry built from its allow-list and a fresh message list, so one
specialist never sees another's context (or another's mistakes).

Chapter 4: with --mcp, each allow-list grows by MCP_TOOLS. Without it,
nothing here changes.

Chapter 5: "security" is now the static code checker (reviewer/checker.py):
its own prompt, report schema and validator, a context pack and scanner
signals in its first message, and severities set by the rubric.

Chapter 8: "compliance" searches the knowledge base (search_controls) and
must cite controls it was shown; COMPLIANCE_GET_POLICY=1 (or
RunOptions.get_policy) brings back Chapter 2's get_policy and its rule.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from reviewer.harness import CONTEXT_LIMIT, Budget, Hooks, Registry, Step, Tool, run_agent
from reviewer import checker, telemetry
from reviewer.context import find_callers_tool
from reviewer.kb import cite, retrieve
from reviewer.prompts import COMPLIANCE_KB_SYSTEM, COMPLIANCE_SYSTEM, MCP_HINTS, make_task
from reviewer.schema import SUBMIT_SPEC, make_validator
from reviewer.tools import make_policy_tool, make_reader, make_tools, policy_sections

# One entry per specialist: its system prompt, the tool names it may call (its
# allow-list) and its own step and token budget. "checker": True marks the one
# that runs as the Chapter 5 static checker.
SPECIALISTS = {
    "security": {"system": checker.CHECKER_SYSTEM, "checker": True,
                 "tools": ["get_diff", "read_file", "search_code", "find_callers"],
                 "max_steps": 14, "max_tokens": 180_000},
    "compliance": {"system": COMPLIANCE_KB_SYSTEM, "tools": ["get_diff", "read_file", "search_controls"],
                   "max_steps": 10, "max_tokens": 120_000},
}

# Chapter 4, Topic 44: extra tools from MCP servers. Read-only tools only:
# no specialist ever gets repo__comment_on_commit or tickets__create_issue.
# Names are "<server>__<tool>", the way reviewer/mcp_bridge.py names bridged tools.
MCP_TOOLS = {
    # Chapter 5: the checker gets scanner results as signals, not as tools.
    "security": ["app__get_route_policy", "cve__lookup_package"],
    "compliance": ["app__get_field_classification", "tickets__search_issues"],
}


@dataclass
class RunOptions:
    """Switches the --break demos flip. Defaults are the safe, fixed behaviour.

    One RunOptions goes to every specialist in a review; each field changes one protection."""
    repo: Path | None = None
    caps: bool | None = None          # None: tools.CAPS_ENABLED (on)
    trim: bool = True                 # Chapter 1 context trimming
    bare_policy_miss: bool = False    # get_policy misses say only "not found"
    loop_guard: bool = True           # repeat and cycle detection
    context_limit: int | None = CONTEXT_LIMIT
    mcp_tools: dict[str, Tool] | None = None  # Chapter 4 --mcp: bridged tools by name
    signals: bool = True              # Chapter 5: give the checker scanner signals
    defences: str = "all"             # Chapter 7: none | delimit | detect | all
    # default_factory runs when each RunOptions is created, so the environment
    # variable is read then, not once at import time.
    get_policy: bool = field(         # Chapter 8: compliance uses get_policy, not search_controls
        default_factory=lambda: os.environ.get("COMPLIANCE_GET_POLICY") == "1")


def require_policy_citation(validate: Callable) -> Callable:
    """Compliance findings must name the policy section they rely on.

    Takes a validator and returns a stricter one: same (ok, message) answer, plus a
    problem for every finding whose recommendation names no policy section ID."""
    ids = list(policy_sections())

    def checked(data):
        """Run the wrapped validator, then check every finding's recommendation for a section ID."""
        # Keep the wrapped validator's message so the model sees every problem at once.
        ok, message = validate(data)
        problems = [] if ok else [message]
        # The data comes straight from the model, so check its shape before trusting it.
        found = data.get("findings") if isinstance(data, dict) else None
        for i, finding in enumerate(found if isinstance(found, list) else []):
            text = finding.get("recommendation", "") if isinstance(finding, dict) else ""
            if not any(section in str(text) for section in ids):
                problems.append(f"findings[{i}].recommendation must cite a policy section ID "
                                f"({', '.join(ids)})")
        return (False, "; ".join(problems)) if problems else (True, "ok")

    return checked


def run_specialist(name: str, commit: str, brief: str, on_step: Callable[[Step], None] | None = None,
                   trace: bool = False, options: RunOptions | None = None,
                   max_tokens: int | None = None, attempt: int = 1) -> dict:
    """Chapter 6: one span per run; attempt > 1 means Temporal is retrying it.

    Runs specialist `name` on `commit` with the planner's `brief` and returns its result
    dict (report, stop_reason, tokens, steps, detail). Only counts go on the span."""
    with telemetry.span(f"specialist {name}", {"specialist.name": name, "specialist.attempt": attempt}) as span:
        result = _run_specialist(name, commit, brief, on_step, trace, options, max_tokens)
        # The report is None when the specialist never submitted one.
        report = result["report"] or {}
        telemetry.set_attrs(span, **{"specialist.stop_reason": result["stop_reason"],
                                     "specialist.findings": len(report.get("findings") or []),
                                     "specialist.steps": result["steps"],
                                     "specialist.tokens": result["tokens"]})
        return result


def _run_specialist(name: str, commit: str, brief: str, on_step, trace: bool,
                    options: RunOptions | None, max_tokens: int | None) -> dict:
    """Build one specialist's tools, prompt, validator and budget, run the agent loop, return its result."""
    spec, options = SPECIALISTS[name], options or RunOptions()
    # Build every tool a specialist could use, keyed by name. The allow-list
    # below picks which of them this specialist actually gets.
    pool = {tool.name: tool for tool in make_tools(commit, options.repo, caps=options.caps)}
    pool["get_policy"] = make_policy_tool(options.bare_policy_miss)
    pool["find_callers"] = find_callers_tool(commit, options.repo)
    retrieved: set = set()  # Chapter 8: every control search_controls showed this run
    pool["search_controls"] = retrieve.make_search_tool(retrieved)
    # Chapter 8 switch: compliance swaps search_controls for get_policy and the matching prompt.
    names, system = list(spec["tools"]), spec["system"]
    if name == "compliance" and options.get_policy:
        names, system = [n if n != "search_controls" else "get_policy" for n in names], COMPLIANCE_SYSTEM
    # Chapter 4 --mcp: add the bridged tools and one prompt hint on how to use them.
    if options.mcp_tools:
        pool.update(options.mcp_tools)
        names += MCP_TOOLS[name]
        system += MCP_HINTS[name]

    registry = Registry()  # fresh per run: only this specialist's tools
    for tool_name in names:
        registry.register(pool[tool_name])
    # Hooks block any tool outside the allow-list. With the loop guard off,
    # a huge repeat limit and no cycle check mean loops are never stopped.
    allowed = set(names)
    hooks = Hooks(allowed) if options.loop_guard else \
        Hooks(allowed, max_repeats=10**9, detect_cycles=False)

    # The first message (task), the submit tool and the validator depend on the
    # specialist: the checker brings its own schema, context pack and signals.
    read, submit, extra = make_reader(commit, options.repo), SUBMIT_SPEC, {}
    if spec.get("checker"):
        prepared = checker.prepare(commit, options.repo, options.signals)
        validate = checker.make_checker_validator(read, prepared["signals"])
        task, submit = checker.task(commit, prepared, options.signals), checker.SUBMIT_SPEC
        extra = {"signals": prepared["signals"]}  # for the cross-check after verify
    else:
        validate, task = make_validator(read), make_task(commit)
    # Compliance findings must also cite their source: a policy section, or a
    # knowledge-base control that search_controls returned in this run.
    if name == "compliance":
        validate = require_policy_citation(validate) if options.get_policy else \
            cite.require_controls(validate, retrieved)
    # The review's remaining tokens (max_tokens) can only lower this specialist's own budget.
    budget = Budget(max_steps=spec["max_steps"],
                    max_tokens=min(spec["max_tokens"], max_tokens or spec["max_tokens"]))
    task += f"\n\nBrief from the planner: {brief}" if brief else ""

    run = run_agent(system, task, registry, submit, validate, budget, hooks,
                    on_step=on_step, trace=trace, trim_keep=4 if options.trim else None,
                    context_limit=options.context_limit)
    # Chapter 5: the rubric, not the model, sets the checker's final severities.
    report = checker.apply_rubric(run.report) if spec.get("checker") and run.report else run.report
    # **extra adds "signals" for the checker only; finish_review looks for that key.
    return {"specialist": name, "stop_reason": run.stop_reason, "report": report,
            "tokens": run.tokens, "steps": len(run.steps), "detail": run.detail, **extra}
