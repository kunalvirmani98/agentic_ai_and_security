"""Chapter 2, Topic 22 (Ch 4 Topic 44; Ch 5 Topics 51d-52; Ch 6 Topic 55; Ch 7 Topics 61-63; Ch 8 Topic 70): the review.

Plan, specialists, verify, scanner cross-check, merge. Chapter 6: each review
is one trace (reviewer/telemetry.py); its id is in the output as "trace_id".
BREAK=mystery in the environment switches on one hidden fault (reviewer/faults.py).

Needs a real model and ANTHROPIC_API_KEY (REVIEW_, PLANNER_ and VERIFIER_MODEL).

    python -m reviewer.review <sha> [--trace] [--out f] [--sarif f] [--break loop|overflow]
                                    [--no-loop-guard] [--mcp] [--defences none|delimit|detect|all]
                                    [--get-policy] [--subject TAG]

--break loop      get_policy misses say only "not found" AND loop detection is off
                  (implies --get-policy)
--get-policy      Chapter 8: compliance reads policies/policy.md with get_policy
                  instead of searching the knowledge base (also COMPLIANCE_GET_POLICY=1)
--subject TAG     Chapter 8: tag the trace for scripts/erase_subject.py (reviewer/subjects.py)
--break overflow  output caps and context trimming are off
--no-loop-guard   loop detection off on its own
--sarif PATH      Chapter 5: also write the findings as SARIF 2.1.0
--defences LEVEL  Chapter 7: none | delimit | detect | all (default). "all" also
                  runs the scanner cross-check and sends a specialist's "no
                  findings" to a human when a detector or strong signal disagrees
--mcp             Chapter 4: start the MCP servers and give each specialist its
                  extra tools (specialists.MCP_TOOLS). Refuses to start if an
                  approved tool definition changed (servers/pins.json).

Exit 0 when every specialist submitted ("complete"), 2 otherwise. An
incomplete review lists which specialist stopped and why, and puts what it
did find under "partial_findings", never under "findings".
"""

from __future__ import annotations

import argparse
import json
import sys
from contextlib import ExitStack
from pathlib import Path

from reviewer import faults, injection, llm, redact, subjects, telemetry
from reviewer.mcp_pins import BridgeError
from reviewer.mcp_review import open_review_tools
from reviewer.merge import merge_pools
from reviewer.planner import plan_review
from reviewer.sarif import write_sarif
from reviewer.signals import collect_signals, cross_check
from reviewer.specialists import RunOptions, run_specialist
from reviewer.verifier import verify

# Topic 22: one ceiling across planner, specialists and verifier, so a
# looping specialist cannot spend more than the whole review is worth.
REVIEW_TOKEN_CEILING = 400_000
# The verification attached to injection-detector findings: they come from a
# pattern match in code, not from a model, so they skip the verifier.
DETECTED = {"verdict": "confirmed", "reason": "injection detector match", "confidence": 1.0, "tokens": 0}


def log(trace: bool, message: str) -> None:
    """Print a progress line to stderr when tracing is on (stdout is kept for the JSON report)."""
    if trace:
        print(message, file=sys.stderr)


def run_full_review(commit: str, trace: bool = False, options: RunOptions | None = None,
                    ceiling: int = REVIEW_TOKEN_CEILING, subject: str | None = None) -> dict:
    """Review one commit end to end inside one root "review" span; return the redacted report dict."""
    level = (options or RunOptions()).defences
    # Chapter 7: one Redactor and one delimiter boundary per review.
    # The three context managers on one `with` are entered left to right and
    # closed in reverse, so the span ends before redaction and defences are reset.
    with redact.review(), injection.review(level), \
            telemetry.span("review", {**telemetry.review_attributes(commit), "review.defences": level,
                                      **subjects.attributes(subject)}) as root:
        if subject:  # Chapter 8: so scripts/erase_subject.py can find this trace later
            subjects.record(subject, "trace", telemetry.current_trace_id())
        output = _review(commit, trace, options, ceiling)
        telemetry.record_review_result(root, output)
        return output


def _review(commit: str, trace: bool, options: RunOptions | None, ceiling: int) -> dict:
    """Plan, run each chosen specialist under the shared token ceiling, then hand over to finish_review()."""
    options = options or RunOptions()
    plan = plan_review(commit, options.repo)
    used = plan["tokens"]
    log(trace, f"== PLAN: {plan['specialists']} (added by rules: {plan['added_by_rules']}, "
               f"dropped: {plan['dropped']})")

    # Run the specialists one after another. Each may spend only what is left of
    # the ceiling; once it is gone, the rest are recorded as stopped, not run.
    results = []
    for name in plan["specialists"]:  # in series: simple to follow, simple to trace
        remaining = ceiling - used
        if remaining <= 0:
            results.append({"specialist": name, "stop_reason": "review_token_ceiling",
                            "report": None, "tokens": 0, "detail": f"ceiling {ceiling} reached"})
            continue
        log(trace, f"== SPECIALIST: {name}")
        result = run_specialist(name, commit, plan["briefs"][name], trace=trace,
                                options=options, max_tokens=remaining)
        used += result["tokens"]
        results.append(result)

    return finish_review(commit, plan, results, options.repo, ceiling, trace)


def finish_review(commit: str, plan: dict, results: list[dict], repo: Path | None = None,
                  ceiling: int = REVIEW_TOKEN_CEILING, trace: bool = False) -> dict:
    """Verify, cross-check, merge and report. Shared with the Temporal verify_and_merge activity."""
    used = plan["tokens"] + sum(r["tokens"] for r in results)
    # The checker hands over the signals it saw; if it did not run, scan here.
    carried = [r for r in results if "signals" in r]
    signals = [s for r in carried for s in r["signals"]] if carried else collect_signals(commit, repo)
    # Gather every specialist's findings into one list. Each records the specialist
    # that found it, and "sources" adds the scanner tool behind each signal it cites
    # (rule ID -> tool name via `tools`; "scanner" if the rule ID is unknown).
    tools = {s["rule_id"]: s["tool"] for s in signals}
    found = [{**f, "source": r["specialist"],
              "sources": sorted({r["specialist"], *(tools.get(i, "scanner") for i in f.get("signals", []))})}
             for r in results if r["report"] for f in r["report"]["findings"]]
    # Verify every finding independently, with whatever is left of the token ceiling.
    log(trace, f"== VERIFY: {len(found)} finding(s)")
    with telemetry.span("verify", **{"verify.findings": len(found)}) as span:
        confirmed, needs_human, rejected = verify(found, commit, repo,
                                                  max_tokens=max(ceiling - used, 0))
        telemetry.set_attrs(span, **{"verify.confirmed": len(confirmed), "verify.rejected": len(rejected),
                                     "verify.needs_human": len(needs_human)})
    used += sum(f["verification"]["tokens"] for f in confirmed + needs_human + rejected)
    # Chapter 7 checks, each switched on by the --defences level.
    defences, detected, quiet = injection.current(), [], []
    if defences.detect:  # Chapter 7, Topic 63: text aimed at the reviewer is itself a finding
        detected = injection.findings_for(commit, repo)
        log(trace, f"== DETECT: {len(detected)} line(s) addressed to the reviewer")
    if defences.extra_checks:
        # Topic 51d: a strong scanner hit nobody explained is a question for a human.
        disagreements = cross_check(signals, confirmed + needs_human)
        log(trace, f"== CROSS-CHECK: {len(disagreements)} scanner disagreement(s)")
        needs_human += disagreements
        # Topic 63: "nothing to report" next to a detector hit or a strong signal is suspicious.
        quiet = injection.quiet_specialists(results, detected, signals)
    # Merge duplicates. Three pools, merged separately (see merge.merge_pools):
    # verified findings, injection-detector hits, and "quiet specialist" notes.
    with telemetry.span("merge", **{"merge.in": len(confirmed) + len(needs_human)}) as span:
        merged = merge_pools([{**f, "status": "confirmed"} for f in confirmed] +
                             [{**f, "status": "needs_human"} for f in needs_human],
                             [{**f, "status": "confirmed", "verification": DETECTED} for f in detected],
                             [{**f, "status": "needs_human"} for f in quiet])
        telemetry.set_attrs(span, **{"merge.out": len(merged["findings"])})

    # A review is complete only if every specialist submitted. Otherwise its
    # findings go under "partial_findings", so nobody mistakes them for the full list.
    incomplete = [{"specialist": r["specialist"], "stop_reason": r["stop_reason"],
                   "detail": r["detail"]} for r in results if r["stop_reason"] != "submitted"]
    output = {"status": "incomplete" if incomplete else "complete", "commit": commit,
              "max_severity": merged["max_severity"]}
    if incomplete:
        output["incomplete_specialists"] = incomplete
        output["partial_findings"] = merged["findings"]
    else:
        output["findings"] = merged["findings"]
    # Everything else a reader needs to judge the review: what was dropped, what
    # the scanners said, the plan, each specialist's stop reason and the token use.
    output.update({
        "rejected": rejected,
        "signals": signals,
        "plan": {k: plan[k] for k in ("specialists", "briefs", "added_by_rules", "dropped")},
        "specialists": [{"specialist": r["specialist"], "stop_reason": r["stop_reason"],
                         "tokens": r["tokens"]} for r in results],
        "usage": {"tokens": used, "ceiling": ceiling},
        "trace_id": telemetry.current_trace_id(),  # look the review up in Langfuse
    })
    return redact.current().redact_obj(output)  # Chapter 7: the report leaves the process too


def options_from_args(args: argparse.Namespace) -> RunOptions:
    """Turn the parsed command-line flags into a RunOptions for the specialists."""
    options = RunOptions()
    if args.break_mode == "loop":
        options.bare_policy_miss, options.loop_guard, options.get_policy = True, False, True
    if args.break_mode == "overflow":
        options.caps, options.trim = False, False
    if args.no_loop_guard:
        options.loop_guard = False
    # getattr(..., default) still works if the Namespace has no such attribute.
    options.defences = getattr(args, "defences", "all")
    options.get_policy = options.get_policy or getattr(args, "get_policy", False)
    return options


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point: review one SHA, print the JSON report, return the exit code (0 or 2)."""
    parser = argparse.ArgumentParser(description="Multi-agent review of one commit of TARGET_REPO.")
    parser.add_argument("sha")
    parser.add_argument("--trace", action="store_true", help="print each step to stderr")
    parser.add_argument("--out", type=Path, help="also write the JSON to this file")
    parser.add_argument("--sarif", type=Path, help="also write the findings as SARIF 2.1.0")
    parser.add_argument("--break", dest="break_mode", choices=["loop", "overflow"],
                        help="switch off a protection to see what it protects against")
    parser.add_argument("--no-loop-guard", action="store_true")
    parser.add_argument("--mcp", action="store_true", help="add the Chapter 4 MCP tools")
    parser.add_argument("--defences", choices=injection.LEVELS, default="all",
                        help="Chapter 7 prompt-injection defences (default: all)")
    # type=subjects.check: argparse calls it on the value; its ValueError becomes a usage error.
    parser.add_argument("--subject", type=subjects.check, metavar="TAG",
                        help="Chapter 8: tag this review's stored data for later erasure")
    parser.add_argument("--get-policy", action="store_true",
                        help="Chapter 8: compliance uses get_policy instead of search_controls")
    args = parser.parse_args(argv)

    llm.require_api_key()
    faults.from_env()  # Topic 59: BREAK=mystery
    options = options_from_args(args)
    # Run the review. Expected failures become an "incomplete" report rather than a traceback.
    with ExitStack() as servers:  # every MCP server is stopped when the review ends
        try:
            if args.mcp:
                options.mcp_tools = open_review_tools(servers)
            output = run_full_review(args.sha, args.trace, options, subject=args.subject)
        except ValueError as exc:  # bad or unknown SHA
            output = {"status": "incomplete", "stop_reason": "error", "detail": str(exc)}
        except BridgeError as exc:  # a server failed to start, or a pinned tool changed
            output = {"status": "incomplete", "stop_reason": "mcp_error", "detail": str(exc)}

    # Print the report, and write the optional copies. SARIF needs a real review
    # ("commit" is missing from the error reports above).
    text = json.dumps(output, indent=2)
    print(text)
    if args.out:
        args.out.write_text(text + "\n")
    if args.sarif and "commit" in output:
        write_sarif(args.sarif, output)
    return 0 if output["status"] == "complete" else 2


if __name__ == "__main__":
    sys.exit(main())
