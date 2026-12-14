"""Chapter 1, Topic 13: review one commit from the command line.

Needs a real model and ANTHROPIC_API_KEY.

    python -m reviewer.run_review <sha> [--max-steps N] [--trace] [--out report.json]

Exit 0 with "status": "complete" when the agent submitted a valid report.
Exit 2 with "status": "incomplete" and the stop reason otherwise. An
incomplete run never prints a findings list: an empty list would read as
"nothing wrong here", which the run did not establish.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from reviewer import llm
from reviewer.harness import Budget, Hooks, Registry, Run, Tool, run_agent
from reviewer.prompts import REVIEWER_SYSTEM, make_task
from reviewer.schema import SUBMIT_SPEC, Report, make_validator
from reviewer.tools import make_reader, make_tools


def review(commit: str, max_steps: int = 12, trace: bool = False, repo: Path | None = None,
           on_step=None, tools: list[Tool] | None = None) -> Run:
    """Review one commit and return the Run (stop reason, report, steps, tokens).

    `tools` lets a demo swap in variants (e.g. vaguer descriptions)."""
    # Register the tools and allow exactly those names in the hooks.
    tools = tools or make_tools(commit, repo)  # make_tools validates the SHA first
    registry = Registry()
    for tool in tools:
        registry.register(tool)
    hooks = Hooks(allowed={tool.name for tool in tools})
    # The validator reads files at the same commit as the tools, so findings are checked
    # against the code the model actually saw.
    validate = make_validator(make_reader(commit, repo))
    return run_agent(REVIEWER_SYSTEM, make_task(commit), registry, SUBMIT_SPEC, validate,
                     Budget(max_steps=max_steps), hooks, on_step=on_step, trace=trace)


def to_output(run: Run, commit: str) -> tuple[dict, int]:
    """Turn a Run into (the JSON-ready output dict, the exit code): 0 complete, 2 incomplete."""
    usage = {"steps": len(run.steps), "tokens": run.tokens}
    if run.stop_reason == "submitted" and run.report is not None:
        # Round-trip through the model to get a clean dict with every field present.
        # {**report} spreads the report's keys into the output dict.
        report = Report.model_validate(run.report).model_dump()
        return {"status": "complete", **report, "usage": usage}, 0
    # Anything else is incomplete: say why, and deliberately include no findings key.
    output = {"status": "incomplete", "stop_reason": run.stop_reason, "commit": commit, "usage": usage}
    if run.detail:
        output["detail"] = run.detail
    return output, 2


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point: parse the arguments, run the review, print JSON.

    Returns the exit code. argv=None means "use sys.argv"; tests pass a list."""
    parser = argparse.ArgumentParser(description="Review one commit of TARGET_REPO.")
    parser.add_argument("sha")
    parser.add_argument("--max-steps", type=int, default=12)
    parser.add_argument("--trace", action="store_true", help="print each step to stderr")
    parser.add_argument("--out", type=Path, help="also write the JSON to this file")
    args = parser.parse_args(argv)

    # Fail fast without a key, then review. A bad SHA is reported like any incomplete run.
    llm.require_api_key()
    try:
        output, code = to_output(review(args.sha, args.max_steps, args.trace), args.sha)
    except ValueError as exc:  # bad or unknown SHA
        output, code = {"status": "incomplete", "stop_reason": "error", "detail": str(exc)}, 2

    # The JSON goes to stdout (trace lines go to stderr), and optionally to a file.
    text = json.dumps(output, indent=2)
    print(text)
    if args.out:
        args.out.write_text(text + "\n")
    return code


if __name__ == "__main__":
    sys.exit(main())
