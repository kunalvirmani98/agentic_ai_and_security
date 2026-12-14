"""Chapter 6, Topics 55-57: what a trace tells you that the review's answer does not.

Runs one review of a seed, then reads its trace and answers three questions:
where did the time go, what failed quietly, and who used the tokens. The
answers are computed from the spans, not written in advance.

Run (offline, no key): python -m demos.ch6.d02_trace_tour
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
import time
from collections import defaultdict

from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from demos.ch1.common import banner, target_and_key
from reviewer import llm, telemetry
from reviewer.review import run_full_review
from reviewer.specialists import RunOptions
from reviewer.tools import make_reader

BAR = 40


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
        bar = " " * start + "█" * min(width, BAR - start)
        flag = "  ✗ tool.error" if s["attributes"].get("tool.error") else ""
        print(f"  {'  ' * depth(s) + s['name']:<36.36} |{bar:<{BAR}}| {s['duration_ms'] / 1000:5.1f} s{flag}")


def where_time_went(spans):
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
    print("    That is work no span covers. Here: loading the redaction model before the first")
    print("    model call. Wrap it in telemetry.span(...) and the next trace names it.")
    print(f"  slowest tool call: {slow_tool['name']} {slow_tool['duration_ms'] / 1000:.1f} s")


def quiet_failures(spans):
    by_id = {s["span_id"]: s for s in spans}
    failed = [s for s in spans if s["attributes"].get("tool.error")]
    for s in failed:
        owner = by_id[s["parent_id"]]["attributes"]
        reason = json.loads(s["attributes"].get("tool.error_message", '""'))
        print(f"  {s['name']} {s['attributes'].get('tool.args', '')}\n    error: {reason[:110]}\n"
              f"    inside '{owner.get('specialist.name', '?')}', which still reported "
              f"'{owner.get('specialist.stop_reason')}' with {owner.get('specialist.findings')} finding(s)")
    print("  (no tool errors)" if not failed else "  The report alone shows none of this.")


def who_used_tokens(spans):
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
        print(f"  {owner:<22} {n:>7,} tokens  {n / total:4.0%}   input per call: "
              + " → ".join(f"{i:,}" for i in inputs[owner]))
    print("  Input grows call by call: the harness re-sends the whole history each time.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("seed", nargs="?", default="sqli")
    parser.add_argument("--real", action="store_true", help="use the configured model (needs a key)")
    parser.add_argument("--otlp", help="also send spans to this OTLP/HTTP endpoint, e.g. Jaeger")
    args = parser.parse_args()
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

    banner(f"1. The review's answer ({'real' if args.real else 'scripted'} model, seed {args.seed})")
    out = run_full_review(entry["sha"], options=RunOptions(repo=repo))
    telemetry.flush()
    print(f"  status {out['status']}, max severity {out.get('max_severity')}, "
          f"{len(out.get('findings', []))} finding(s). That is all a caller sees.")
    spans = [{**telemetry.as_record(s), "t": s.start_time / 1e6} for s in memory.get_finished_spans()]

    banner(f"2. The trace: {len(spans)} spans, trace_id {out['trace_id']}")
    waterfall(spans)
    banner("3. Where did the time go?")
    where_time_went(spans)
    banner("4. What failed quietly?")
    quiet_failures(spans)
    banner("5. Who used the tokens?")
    who_used_tokens(spans)
    if args.otlp:
        banner("6. The same trace in another viewer")
        print(f"  http://localhost:16686/trace/{out['trace_id']}  (Jaeger; same spans, no code change)")


if __name__ == "__main__":
    main()
