"""Chapter 6, Topics 55-57: what a trace tells you that the review's answer does not.

Runs one review of a seed, then reads its trace and answers three questions:
where did the time go, what failed quietly, and who used the tokens. The
answers are computed from the spans, not written in advance.

Run (offline, no key): python -m demos.ch6.d02_trace_tour [--quiet]
  A scripted model plays the agents, with simulated 0.6-1.6 s latency per
  call. Tools, redaction and the knowledge base run for real.
Run (real model, needs ANTHROPIC_API_KEY): python -m demos.ch6.d02_trace_tour --real pickle

Watch for: the review says "complete" and the compliance specialist says
"0 findings". The trace shows its only search failed, and where the
seconds really went. The demo sets TRACE_CONTENT=on (redacted) so a failed
tool span also carries its error message.

Same spans, another viewer (OpenTelemetry is vendor-neutral): start Jaeger,
  docker run --rm -d --name jaeger -p 127.0.0.1:16686:16686 -p 127.0.0.1:4318:4318 jaegertracing/jaeger:2.23.0
then add --otlp http://localhost:4318/v1/traces and open the printed link.
"""

import argparse
import json
import os
import random
import textwrap
import time
from collections import defaultdict

from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from demos import narrate
from demos.ch1.common import banner, target_and_key
from reviewer import llm, telemetry
from reviewer.review import run_full_review
from reviewer.specialists import RunOptions
from reviewer.tools import make_reader

BAR = 28  # waterfall width: name, bar, seconds and flag together stay under 90 characters


def scripted_model(entry, repo):
    """The model's turns for the sqli seed; latency is simulated, everything else is real."""
    from tests.fakes import FakeClient

    item = entry["expected"][0]
    line = make_reader(entry["sha"], repo)(item["file"]).splitlines()[item["line"] - 1].strip()
    finding = {"file": item["file"], "line": item["line"], "severity": item["severity"],
               "category": item["category"], "title": "Search builds SQL from the query string",
               "evidence": line, "recommendation": "Use a parameterised query.", "confidence": 0.9,
               "cwe": item["cwe"], "source": "request.args['q']", "sink": "sqlite3 execute()",
               "path": ["app.py:search"]}
    report = lambda *f: {"commit": entry["sha"], "summary": "Reviewed.", "findings": list(f)}  # noqa: E731
    turns = [("submit_plan", {"specialists": ["security", "compliance"], "briefs": {}}, 1800, 120),
             ("read_file", {"path": "../../.env"}, 4200, 60), ("read_file", {"path": "app.py"}, 4500, 70),
             ("search_code", {"pattern": "execute("}, 7900, 65), ("submit_report", report(finding), 9400, 410),
             ("search_controls", {"query": "personal data in logs"}, 3900, 55),
             ("submit_report", report(), 5200, 140),
             ("submit_verdict", {"verdict": "confirmed", "reason": "Query is built with an f-string.",
                                 "confidence": 0.92}, 2600, 160)]
    client = FakeClient([{"text": "Plan: next step.", "tool_uses": [{"name": n, "input": a}],
                          "input_tokens": i, "output_tokens": o} for n, a, i, o in turns])
    create, rng = client.messages.create, random.Random()  # own RNG: never seed the global one
    client.messages.create = lambda **kw: (time.sleep(rng.uniform(0.6, 1.6)), create(**kw))[1]
    for role in ("REVIEW", "PLANNER", "VERIFIER"):
        os.environ[f"{role}_MODEL"] = f"scripted-{role.lower()}-model"
    llm.set_client(client)


def waterfall(spans):
    root = next(s for s in spans if s["parent_id"] is None)
    t0, total = root["t"], root["duration_ms"]
    depth = lambda s: 0 if s["parent_id"] is None else 1 + depth(by_id[s["parent_id"]])  # noqa: E731
    by_id = {s["span_id"]: s for s in spans}
    for s in sorted(spans, key=lambda s: s["t"]):
        start = int((s["t"] - t0) / total * BAR)
        width = max(1, round(s["duration_ms"] / total * BAR))
        bar = " " * start + "#" * min(width, BAR - start)  # plain ASCII: it goes on a projector
        flag = "  x tool.error" if s["attributes"].get("tool.error") else ""
        print(f"  {'  ' * depth(s) + s['name']:<34.34} |{bar:<{BAR}}| {s['duration_ms'] / 1000:5.1f} s{flag}")


def where_time_went(spans) -> dict:
    """Print the time split and return it, so the narration can use this run's numbers."""
    root = next(s for s in spans if s["parent_id"] is None)
    model = sum(s["duration_ms"] for s in spans if s["name"].startswith("chat "))
    tools = sum(s["duration_ms"] for s in spans if s["name"].startswith("execute_tool"))
    print(f"  total {root['duration_ms'] / 1000:.1f} s = model calls {model / 1000:.1f} s"
          f" + tool calls {tools / 1000:.1f} s + other {(root['duration_ms'] - model - tools) / 1000:.1f} s")
    children = defaultdict(float)
    for s in spans:
        if s["parent_id"]:
            children[s["parent_id"]] += s["duration_ms"]
    gaps = sorted(((s["duration_ms"] - children[s["span_id"]], s["name"]) for s in spans
                   if s["parent_id"] and children[s["span_id"]]), reverse=True)
    slow_tool = max((s for s in spans if s["name"].startswith("execute_tool")), key=lambda s: s["duration_ms"])
    print(f"  biggest gap inside a step, outside any child span: {gaps[0][0] / 1000:.1f} s in '{gaps[0][1]}'")
    print(f"  slowest tool call: {slow_tool['name']} {slow_tool['duration_ms'] / 1000:.1f} s")
    return {"total": root["duration_ms"], "model": model, "tools": tools, "gap": gaps[0][0],
            "gap_in": gaps[0][1], "slow_tool": slow_tool["name"], "slow_ms": slow_tool["duration_ms"]}


def quiet_failures(spans) -> list[dict]:
    """Print each failed tool call with the specialist that carried on; return them."""
    by_id = {s["span_id"]: s for s in spans}
    failed = []
    for s in [s for s in spans if s["attributes"].get("tool.error")]:
        owner = by_id[s["parent_id"]]["attributes"]
        reason = json.loads(s["attributes"].get("tool.error_message", '""'))
        print(f"  {s['name']} {s['attributes'].get('tool.args', '')}"[:88])
        # A long error wraps instead of being cut, so the whole message stays readable.
        print(textwrap.fill(f"error: {reason[:200]}", 88, initial_indent="    ",
                            subsequent_indent="           "))
        print(f"    inside '{owner.get('specialist.name', '?')}', which still reported "
              f"'{owner.get('specialist.stop_reason')}' with {owner.get('specialist.findings')} finding(s)")
        failed.append({"tool": s["name"], "specialist": owner.get("specialist.name", "?"),
                       "stop": owner.get("specialist.stop_reason")})
    if not failed:
        print("  (no tool errors)")
    return failed


def arrows(numbers: list[int]) -> str:
    """Input tokens per call as "a -> b -> c"; a long run keeps its ends so the line fits."""
    shown = [f"{i:,}" for i in numbers]
    if len(shown) > 5:
        shown = shown[:2] + ["..."] + shown[-2:]
    return " -> ".join(shown)


def who_used_tokens(spans) -> dict:
    """Print tokens per step and return {step: (tokens, [input tokens per call])}."""
    by_id = {s["span_id"]: s for s in spans}
    use, inputs = defaultdict(int), defaultdict(list)
    for s in sorted(spans, key=lambda s: s["t"]):
        if s["name"].startswith("chat "):
            owner = by_id[s["parent_id"]]["name"]
            a = s["attributes"]
            use[owner] += a.get("gen_ai.usage.input_tokens", 0) + a.get("gen_ai.usage.output_tokens", 0)
            inputs[owner].append(a.get("gen_ai.usage.input_tokens", 0))
    total = sum(use.values())
    for owner, n in sorted(use.items(), key=lambda kv: -kv[1]):
        print(f"  {owner[:22]:<22} {n:>7,} tokens {n / total:4.0%}  inputs: {arrows(inputs[owner])}")
    return {owner: (n, inputs[owner]) for owner, n in use.items()}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("seed", nargs="?", default="sqli")
    parser.add_argument("--real", action="store_true", help="use the configured model (needs a key)")
    parser.add_argument("--otlp", help="also send spans to this OTLP/HTTP endpoint, e.g. Jaeger")
    parser.add_argument("--quiet", action="store_true", help="print only the tables, no narration")
    args = parser.parse_args()
    narrate.start("A trace answers what the review's answer cannot: where the time went, "
                  "what failed quietly, and who used the tokens.", "Chapter 6, Topics 55-57",
                  quiet=args.quiet)
    os.environ["TRACE_CONTENT"] = "on"  # redacted on export; lets failed tool spans say why
    repo, key = target_and_key()
    entry = next(e for e in key if e["id"] == args.seed)
    if args.real:
        llm.require_api_key()
    elif args.seed != "sqli":
        raise SystemExit("The scripted model only knows the sqli seed; use --real for others.")
    else:
        scripted_model(entry, repo)
    memory, exporters = InMemorySpanExporter(), []
    if args.otlp:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        exporters.append(OTLPSpanExporter(endpoint=args.otlp))
    telemetry.use_exporters([memory, *exporters])  # this demo never writes work/spans.jsonl

    narrate.step(1, f"Review the {args.seed} seed and look only at the answer",
                 "The answer is all that a caller of the reviewer sees. "
                 + ("A real model plays the agents." if args.real else
                    "A scripted model plays the agents; tools, redaction and the knowledge "
                    "base run for real."))
    banner(f"1. The review's answer ({'real' if args.real else 'scripted'} model, seed {args.seed})")
    out = run_full_review(entry["sha"], options=RunOptions(repo=repo))
    telemetry.flush()
    print(f"  status {out['status']}, max severity {out.get('max_severity')}, "
          f"{len(out.get('findings', []))} finding(s). That is all a caller sees.")
    spans = [{**telemetry.as_record(s), "t": s.start_time / 1e6} for s in memory.get_finished_spans()]
    narrate.result(f"The review reports '{out['status']}' with {len(out.get('findings', []))} "
                   "finding(s). Nothing in the answer says how it got there.")

    narrate.step(2, "Draw the trace as a waterfall",
                 "Each span is one timed piece of work. Indentation shows which step called "
                 "what, and the bar shows when it ran.")
    banner(f"2. The trace: {len(spans)} spans, trace_id {out['trace_id']}")
    waterfall(spans)
    flagged = sum(1 for s in spans if s["attributes"].get("tool.error"))
    narrate.result(f"{len(spans)} spans in one trace; {flagged} of them carry tool.error.")

    narrate.step(3, "Ask: where did the time go?",
                 "Speeding up an agent starts with knowing which part is slow, and the "
                 "answer alone does not tell you.")
    banner("3. Where did the time go?")
    t = where_time_went(spans)
    narrate.result(f"Model calls took {t['model'] / t['total']:.0%} of the {t['total'] / 1000:.1f} s; "
                   f"the slowest tool was {t['slow_tool']} at {t['slow_ms'] / 1000:.1f} s. "
                   f"{t['gap'] / 1000:.1f} s inside '{t['gap_in']}' is covered by no child span.")
    if t["gap_in"] == "plan":
        # The first model call is the planner's, and redaction loads its model on first use.
        narrate.say("That gap is most likely the redaction model loading before the first "
                    "model call. Wrap it in telemetry.span(...) and the next trace names it.")

    narrate.step(4, "Ask: what failed quietly?",
                 "An agent can recover from a failed tool call and still report success. "
                 "Only the spans record the failure.")
    banner("4. What failed quietly?")
    failed = quiet_failures(spans)
    carried_on = [f for f in failed if f["stop"] == "submitted"]
    narrate.result(f"{len(failed)} tool call(s) failed; {len(carried_on)} of them were inside a "
                   "specialist that still submitted its report. The answer in step 1 shows "
                   "none of this.")
    if not args.real:  # the scripted turns plant two failing calls; a real model may not
        narrate.expect(len(failed) == 2, "2 failed tool calls", f"{len(failed)}",
                       "DATABASE_URL is set, so search_controls reached a database; "
                       "run with DATABASE_URL= to see it fail")

    narrate.step(5, "Ask: who used the tokens?",
                 "Tokens are cost. The trace shows which step spent them and how the input "
                 "grows call by call.")
    banner("5. Who used the tokens?")
    use = who_used_tokens(spans)
    top, (n, calls) = max(use.items(), key=lambda kv: kv[1][0])
    narrate.result(f"'{top}' used {n:,} of {sum(v[0] for v in use.values()):,} tokens. Its input "
                   f"went from {calls[0]:,} to {calls[-1]:,} tokens over {len(calls)} call(s), "
                   "because the harness re-sends the whole history each time.")

    if args.otlp:
        narrate.step(6, "Open the same trace in Jaeger",
                     "OpenTelemetry is vendor-neutral: the same spans, sent to another "
                     "viewer, with no code change.")
        banner("6. The same trace in another viewer")
        url = f"http://localhost:16686/trace/{out['trace_id']}"
        print(f"  {url}  (Jaeger)")
        narrate.trainer(f"Open {url} in a browser and show the same waterfall in Jaeger.")

    narrate.shows("An agent's answer says what it concluded, not how. The trace records every "
                  "step with its time, tokens and errors, so a slow step or a tool that failed "
                  "quietly shows up even when the review says it is complete.")


if __name__ == "__main__":
    main()
