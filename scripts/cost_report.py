"""Chapter 6, Topic 57: what each review cost, read from its trace.

    python scripts/cost_report.py --since today|YYYY-MM-DD [--from-langfuse]

Reads work/spans.jsonl (or, with --from-langfuse, the same spans back from
Langfuse) and prices model calls with config/pricing.json. Per review: cost,
wall time, steps and stop reason per specialist, and retries counted apart
(a retried attempt's tokens are spent, but its steps are not the review's).
Then each specialist's share of the cost and the most expensive seed.
A model with no price shows its tokens and "price missing".
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __package__ in (None, ""):  # run as a file: make the repo importable
    sys.path.insert(0, str(ROOT))

from scripts import langfuse_api  # noqa: E402


def load_spans(path: Path) -> list[dict]:
    """Read a JSON-lines span file (one JSON object per line) into a list; [] if it does not exist."""
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()] if path.exists() else []


def since_date(text: str) -> datetime:
    """Turn "today" or "YYYY-MM-DD" into local midnight of that day, as a timezone-aware datetime."""
    day = datetime.now().date() if text == "today" else datetime.strptime(text, "%Y-%m-%d").date()
    # astimezone() on a naive datetime treats it as local time and attaches the local timezone,
    # so it can be compared with the UTC timestamps in the spans.
    return datetime(day.year, day.month, day.day).astimezone()  # local midnight


def when(stamp: str) -> datetime:
    """Parse a span's ISO-8601 timestamp; a trailing "Z" is rewritten as the "+00:00" offset."""
    return datetime.fromisoformat(stamp.replace("Z", "+00:00"))


class Cost:
    """Dollars for priced calls, tokens for the rest."""

    def __init__(self) -> None:
        """Start at zero: dollars, input and output tokens, and tokens with no price."""
        self.usd, self.tokens_in, self.tokens_out, self.missing = 0.0, 0, 0, 0

    def add(self, model: str, tokens_in: int, tokens_out: int, pricing: dict) -> None:
        """Add one model call's tokens, priced from `pricing` (the parsed config/pricing.json)."""
        price = pricing.get("models", {}).get(model) or {}
        self.tokens_in, self.tokens_out = self.tokens_in + tokens_in, self.tokens_out + tokens_out
        # No price for this model: count its tokens as unpriced rather than guess a dollar figure.
        if price.get("input_per_million") is None or price.get("output_per_million") is None:
            self.missing += tokens_in + tokens_out
        else:
            self.usd += (tokens_in * price["input_per_million"] + tokens_out * price["output_per_million"]) / 1e6

    def __iadd__(self, other: "Cost") -> "Cost":
        """Support `a += b`: add another Cost's totals into this one."""
        self.usd += other.usd
        self.tokens_in += other.tokens_in
        self.tokens_out += other.tokens_out
        self.missing += other.missing
        return self

    def size(self, by_tokens: bool) -> float:
        """A number to rank or share costs by: total tokens if `by_tokens`, otherwise dollars."""
        return float(self.tokens_in + self.tokens_out) if by_tokens else self.usd

    def __str__(self) -> str:
        """Readable form, e.g. "$0.0123 (1,000 in / 200 out tokens)", noting any missing price."""
        tokens = f"{self.tokens_in:,} in / {self.tokens_out:,} out tokens"
        if not self.missing:
            return f"${self.usd:.4f} ({tokens})"
        return f"price missing ({tokens})" if not self.usd else f"${self.usd:.4f} + price missing ({tokens})"


def attempt_of(span: dict) -> tuple[tuple, int] | None:
    """(which run, attempt number) for a specialist run or a Temporal activity span."""
    a = span["attributes"]
    if "specialist.attempt" in a:
        return ("specialist", a["specialist.name"]), int(a["specialist.attempt"])
    if "temporal.attempt" in a:
        return ("activity", a["temporal.activity"]), int(a["temporal.attempt"])
    return None


def ancestors(span: dict, by_id: dict):
    """Yield `span`, then its parent, grandparent and so on up to the root (by_id: span id -> span)."""
    # A generator: the caller can stop early (e.g. with next()) without walking the whole chain.
    while span:
        yield span
        span = by_id.get(span.get("parent_id"))


def owner(span: dict, by_id: dict) -> str:
    """Name who a model call belongs to: its specialist, "planner", "verifier" or "other"."""
    # The nearest ancestor that says who it is wins.
    for s in ancestors(span, by_id):
        if "specialist.name" in s["attributes"]:
            return s["attributes"]["specialist.name"]
        if s["name"] in ("plan", "verify"):
            return {"plan": "planner", "verify": "verifier"}[s["name"]]
    return "other"


def is_retry(span: dict, by_id: dict, last: dict) -> bool:
    """Spent inside an attempt that a later attempt of the same run replaced."""
    # The nearest enclosing attempt span, as (run, attempt number); `last` holds each run's final attempt.
    holder = next((attempt_of(s) for s in ancestors(span, by_id) if attempt_of(s)), None)
    return bool(holder) and holder[1] < last[holder[0]]


def summarise(trace: list[dict], pricing: dict) -> dict:
    """Summarise one trace (all spans of one review): cost, per-owner cost, retries, time, specialists."""
    # Index spans by id so we can walk from a span up to its parents.
    by_id = {s["span_id"]: s for s in trace}
    # The highest attempt number seen for each run; lower attempts were retried away.
    last = defaultdict(int)
    for run, attempt in filter(None, map(attempt_of, trace)):
        last[run] = max(last[run], attempt)
    # Price every model-call span; retried attempts go to retry_cost, the rest to their owner.
    total, retry_cost, per_owner = Cost(), Cost(), defaultdict(Cost)
    for s in (s for s in trace if "gen_ai.request.model" in s["attributes"]):
        a, call = s["attributes"], Cost()
        call.add(a["gen_ai.request.model"], int(a.get("gen_ai.usage.input_tokens") or 0),
                 int(a.get("gen_ai.usage.output_tokens") or 0), pricing)
        total += call
        if is_retry(s, by_id, last):
            retry_cost += call
        else:
            per_owner[owner(s, by_id)] += call
    # Only each specialist's final attempt reports the steps and stop reason that count.
    finals = [s["attributes"] for s in trace if "specialist.attempt" in s["attributes"]
              and attempt_of(s)[1] == last[attempt_of(s)[0]]]
    # Wall time comes from the "review" root span if there is one, else from the earliest
    # start to the latest end of any span.
    root = next((s for s in trace if s["name"] == "review"), None)
    start, end = min(when(s["start"]) for s in trace), max(when(s["end"]) for s in trace)
    attrs = root["attributes"] if root else {}
    return {"trace_id": trace[0]["trace_id"], "start": start, "seed": attrs.get("review.seed"),
            "commit": attrs.get("review.commit", "?"), "status": attrs.get("review.status", "?"),
            "wall_s": ((when(root["end"]) - when(root["start"])) if root else end - start).total_seconds(),
            "cost": total, "per_owner": dict(per_owner), "retry_cost": retry_cost,
            # Retries are Temporal's: one per activity attempt after the first.
            "retries": sum(int(s["attributes"].get("temporal.attempt") or 1) > 1 for s in trace),
            "specialists": {a["specialist.name"]: (a.get("specialist.steps"), a.get("specialist.stop_reason"))
                            for a in finals}}


def report(spans: list[dict], since: datetime, pricing: dict) -> tuple[list[dict], dict[str, Cost]]:
    """Group spans into traces and summarise each review since `since`, oldest first.

    Returns (review summaries, total Cost per owner across those reviews).
    """
    # Group spans by trace id: one trace is one review (or one demo run).
    traces = defaultdict(list)
    for s in spans:
        traces[s["trace_id"]].append(s)
    # Traces with no model call (a tool-only demo, say) cost nothing: leave them out.
    reviews = sorted((summarise(t, pricing) for t in traces.values()
                      if any("gen_ai.request.model" in s["attributes"] for s in t)), key=lambda r: r["start"])
    reviews = [r for r in reviews if r["start"] >= since]
    # Add up each owner's cost over all the reviews in the window.
    shares = defaultdict(Cost)
    for r in reviews:
        for name, cost in r["per_owner"].items():
            shares[name] += cost
    return reviews, dict(shares)


def print_report(reviews: list[dict], shares: dict[str, Cost]) -> None:
    """Print each review's cost breakdown, then each owner's share and the most expensive seed."""
    if not reviews:
        print("No reviews in that window.")
        return
    # One block per review: header line, then specialists, planner/verifier and retries.
    for r in reviews:
        label = f"review {r['commit'][:7]} (seed {r['seed'] or '?'})" if r["commit"] != "?" else \
            "no review span (a demo, or a review whose root span has not ended)"
        print(f"{label} trace {r['trace_id']}  status {r['status']}  wall {r['wall_s']:.1f}s\n"
              f"  cost {r['cost']}")
        for name, (steps, stop) in sorted(r["specialists"].items()):
            print(f"  {name}: {steps} steps, stop {stop}, {r['per_owner'].get(name, Cost())}")
        for name in ("planner", "verifier"):
            if name in r["per_owner"]:
                print(f"  {name}: {r['per_owner'][name]}")
        print(f"  retries: {r['retries']} extra attempt(s), {r['retry_cost']}")
    # One unpriced model makes dollars incomparable, so then shares are of tokens.
    by_tokens = any(r["cost"].missing for r in reviews)
    # `or 1` avoids dividing by zero when every cost is zero.
    whole = sum(c.size(by_tokens) for c in shares.values()) or 1
    print(f"\nShare of {'tokens' if by_tokens else 'cost'} (retries excluded):")
    for name, cost in sorted(shares.items(), key=lambda kv: -kv[1].size(by_tokens)):
        print(f"  {name:<12} {100 * cost.size(by_tokens) / whole:5.1f}%  {cost}")
    top = max(reviews, key=lambda r: r["cost"].size(by_tokens))
    print(f"\nMost expensive: seed {top['seed'] or '?'} ({top['commit'][:7]}), {top['cost']}")


def main(argv: list[str] | None = None) -> int:
    """Command-line entry: load spans (file or Langfuse), price them and print the report."""
    parser = argparse.ArgumentParser(description="Cost, time and steps per review, from the traces.")
    parser.add_argument("--since", default="today", help='"today" or YYYY-MM-DD (local time)')
    parser.add_argument("--from-langfuse", action="store_true", help="read spans from Langfuse")
    parser.add_argument("--spans", type=Path, default=ROOT / "work" / "spans.jsonl")
    parser.add_argument("--pricing", type=Path, default=ROOT / "config" / "pricing.json")
    args = parser.parse_args(argv)
    # The same span dicts either way: Langfuse observations are reshaped to match the file.
    since = since_date(args.since)
    spans = langfuse_api.spans_since(since) if args.from_langfuse else load_spans(args.spans)
    # report() returns a (reviews, shares) tuple; * unpacks it into print_report's two arguments.
    print_report(*report(spans, since, json.loads(args.pricing.read_text())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
