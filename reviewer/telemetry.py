"""Chapter 6, Topics 55-56: tracing every review with OpenTelemetry.

Two exporters:
- always, one JSON line per finished span in work/spans.jsonl (TRACE_FILE),
  so tracing and scripts/cost_report.py work offline;
- when LANGFUSE_HOST, LANGFUSE_PUBLIC_KEY and LANGFUSE_SECRET_KEY are set,
  OTLP over HTTP (protobuf) to Langfuse.

Spans nest: review > plan | specialist > model call | tool call, then
verify > model call, then merge. Model-call spans use the OpenTelemetry
GenAI attribute names (gen_ai.*), which Langfuse and most backends read.

TRACE_CONTENT=off (default) records sizes and counts, never prompts or code.
"on" records them. Chapter 7: every exporter is wrapped in RedactingExporter,
so string attributes, recorded content and exception messages are redacted
before they are written or sent (the prompts are already redacted by llm.py).

OpenTelemetry in brief: a TracerProvider hands out tracers; a tracer
opens spans; when a span ends, each span processor attached to the provider
receives it; the processor passes it to an exporter, which writes or sends it.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from opentelemetry import context as otel_context
from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import Event, ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import (BatchSpanProcessor, SimpleSpanProcessor,
                                            SpanExporter, SpanExportResult)
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTENT_CHARS = 20_000  # cap on one recorded prompt or completion, so a span stays a sane size
_provider: TracerProvider | None = None  # built lazily by use_exporters(); one per process
_warned = False  # content_on() prints its "unredacted content" warning only once
SERVICE = Resource.create({"service.name": "code-reviewer"})  # how trace viewers name us


class RedactingExporter(SpanExporter):
    """Chapter 7: redact every string attribute (and event attribute) before the inner exporter.

    A wrapper: takes any exporter, and hands it copies of the spans with their strings redacted.
    """

    def __init__(self, inner: SpanExporter) -> None:
        """Wrap `inner`, the exporter that really writes or sends the spans."""
        self.inner = inner

    def export(self, spans: list[ReadableSpan]) -> SpanExportResult:
        """Called by the span processor with finished spans; pass on redacted copies."""
        return self.inner.export([self._redacted(s) for s in spans])

    def _redacted(self, s: ReadableSpan) -> ReadableSpan:
        """A copy of span `s` with every string attribute, and every string in its events, redacted."""
        from reviewer import redact  # imported here: redact is only needed once a span is exported

        # The review's Redactor, so a value gets the same placeholder in traces as in prompts.
        r = redact.current()

        # Attributes are str, bool, int, float, or tuples of those (the SDK stores lists as tuples).
        # Redact plain strings and strings inside tuples; leave numbers and booleans alone.
        def clean_attrs(attrs):
            return {k: r.redact(v, "text") if isinstance(v, str) else
                    tuple(r.redact(x, "text") if isinstance(x, str) else x for x in v) if isinstance(v, tuple)
                    else v for k, v in (attrs or {}).items()}

        # Events include recorded exceptions; their exception.message attribute is redacted here too.
        events = [Event(e.name, clean_attrs(e.attributes), e.timestamp) for e in s.events]
        # A finished span is read-only, so build a new one: same ids, times and status,
        # cleaned attributes and events.
        return ReadableSpan(name=s.name, context=s.context, parent=s.parent, resource=s.resource,
                            attributes=clean_attrs(s.attributes), events=events, links=s.links, kind=s.kind,
                            status=s.status, start_time=s.start_time, end_time=s.end_time,
                            instrumentation_scope=s.instrumentation_scope)

    def shutdown(self) -> None:
        """Pass shutdown on to the wrapped exporter."""
        self.inner.shutdown()

    def force_flush(self, timeout_millis: int = 30_000) -> bool:
        """Pass a flush request on to the wrapped exporter; True when it finished in time."""
        return self.inner.force_flush(timeout_millis)


class JsonLinesExporter(SpanExporter):
    """One JSON object per span, appended as it ends."""

    def __init__(self, path: Path) -> None:
        """Remember the file to append to (created on the first export)."""
        self.path = Path(path)

    def export(self, spans: list[ReadableSpan]) -> SpanExportResult:
        """Append each span as one JSON line; report success to the span processor."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a") as fh:
            for s in spans:
                # default=str: anything json cannot encode is written as its str() form.
                fh.write(json.dumps(as_record(s), default=str) + "\n")
        return SpanExportResult.SUCCESS


def as_record(s: ReadableSpan) -> dict:
    """A finished span as a plain dict: hex ids, ISO times, duration, status and attributes."""
    # OTel times are integer nanoseconds since the epoch; show them as UTC ISO timestamps.
    stamp = lambda ns: datetime.fromtimestamp(ns / 1e9, timezone.utc).isoformat()  # noqa: E731
    # Ids are integers; trace viewers show them as zero-padded hex (32 digits trace, 16 span).
    return {"trace_id": f"{s.context.trace_id:032x}", "span_id": f"{s.context.span_id:016x}",
            "parent_id": f"{s.parent.span_id:016x}" if s.parent else None, "name": s.name,
            "start": stamp(s.start_time), "end": stamp(s.end_time),
            "duration_ms": round((s.end_time - s.start_time) / 1e6, 1),
            "status": s.status.status_code.name, "attributes": dict(s.attributes or {})}


def langfuse_settings() -> tuple[str, dict] | None:
    """(OTLP traces endpoint, headers) when all three LANGFUSE_ variables are set."""
    # Read the three settings; an empty or missing one means "Langfuse is off".
    host, public, secret = (os.environ.get(v, "").strip() for v in
                            ("LANGFUSE_HOST", "LANGFUSE_PUBLIC_KEY", "LANGFUSE_SECRET_KEY"))
    if not (host and public and secret):
        return None
    # Langfuse uses HTTP Basic auth: base64 of "public:secret".
    token = base64.b64encode(f"{public}:{secret}".encode()).decode()
    # Langfuse's base is {host}/api/public/otel; an explicit endpoint must name
    # the traces path. Ingestion version 4 makes spans show up at once.
    return (f"{host.rstrip('/')}/api/public/otel/v1/traces",
            {"Authorization": f"Basic {token}", "x-langfuse-ingestion-version": "4"})


def langfuse_exporter() -> SpanExporter | None:
    """An OTLP exporter pointed at Langfuse, or None when Langfuse is not configured."""
    settings = langfuse_settings()
    if settings is None:
        return None
    # Imported only when needed, so offline runs never load the OTLP exporter package.
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

    return OTLPSpanExporter(endpoint=settings[0], headers=settings[1])  # protobuf over HTTP


def use_exporters(exporters: list[SpanExporter] | None = None) -> TracerProvider:
    """(Re)build the provider. None: the JSON-lines file, plus Langfuse if configured.

    Tests pass their own exporters (e.g. an in-memory one). Every exporter is wrapped in
    RedactingExporter. Returns the new provider, which span() uses from now on.
    """
    global _provider
    if exporters is None:
        # Default set-up. SimpleSpanProcessor exports each span the moment it ends,
        # so the local file is complete even if the process is killed.
        file = JsonLinesExporter(Path(os.environ.get("TRACE_FILE", REPO_ROOT / "work" / "spans.jsonl")))
        provider = TracerProvider(resource=SERVICE)
        provider.add_span_processor(SimpleSpanProcessor(RedactingExporter(file)))
        # BatchSpanProcessor queues spans and sends them from a background thread.
        remote = langfuse_exporter()
        if remote:  # batched: a slow network never holds up the review
            provider.add_span_processor(BatchSpanProcessor(RedactingExporter(remote)))
    else:
        # Caller-supplied exporters, each still behind the redaction wrapper.
        provider = TracerProvider(resource=SERVICE)
        for exporter in exporters:
            provider.add_span_processor(SimpleSpanProcessor(RedactingExporter(exporter)))
    # Shut the old provider down (flushing its exporters) before replacing it.
    if _provider is not None:
        _provider.shutdown()
    _provider = provider
    return provider


def flush() -> None:
    """Push out any spans still queued (the batched Langfuse exporter); no-op before set-up."""
    if _provider is not None:
        _provider.force_flush()


def clean(attrs: dict) -> dict:
    """OTel attributes must be str, bool, int, float or lists of them.

    Drops None values and turns anything else (dicts, nested lists, objects) into a JSON string.
    """
    out = {}
    for key, value in attrs.items():
        if value is None:
            continue
        # Allowed as-is: one primitive, or a flat list/tuple of primitives.
        ok = isinstance(value, (str, bool, int, float)) or (
            isinstance(value, (list, tuple)) and all(isinstance(v, (str, bool, int, float)) for v in value))
        out[key] = value if ok else json.dumps(value, default=str)
    return out


@contextlib.contextmanager
def span(name: str, attributes: dict | None = None, parent: Any = None, **attrs):
    """A span that is current inside the block. Exceptions are recorded and re-raised.

    Use as `with span("name", key=value) as s:`. `parent` is an OTel Context (e.g. from extract());
    None means "child of whatever span is current". Attributes come from the dict and keywords.
    """
    # Build the default provider on first use, so callers never have to set tracing up.
    if _provider is None:
        use_exporters()
    tracer = _provider.get_tracer("reviewer")
    # start_as_current_span makes this span "current" (stored in a contextvar) for the block,
    # so spans opened inside become its children. It ends the span when the block exits.
    with tracer.start_as_current_span(name, context=parent,
                                      attributes=clean({**(attributes or {}), **attrs})) as s:
        yield s


def set_attrs(s: Any, **attrs) -> None:
    """Add keyword attributes to span `s`, cleaned to types OTel accepts."""
    s.set_attributes(clean(attrs))


def mark_failed(s: Any) -> None:
    """Status ERROR: every trace viewer shows the span in red. No description: it could hold content."""
    s.set_status(trace.Status(trace.StatusCode.ERROR))


def current_trace_id() -> str | None:
    """The current trace's id as 32 hex digits, or None when no span is open."""
    ctx = trace.get_current_span().get_span_context()
    return f"{ctx.trace_id:032x}" if ctx.is_valid else None


# --- model calls (GenAI semantic conventions) ---------------------------------
def record_model_call(s: Any, model: str, usage: Any, stop_reason: str | None) -> None:
    """Put the model name, token counts and stop reason on a model-call span (gen_ai.* names)."""
    # getattr with a default: fake clients in tests may return usage objects without every field.
    s.set_attributes(clean({
        "gen_ai.request.model": model,
        "gen_ai.usage.input_tokens": getattr(usage, "input_tokens", 0) or 0,
        "gen_ai.usage.output_tokens": getattr(usage, "output_tokens", 0) or 0,
        "gen_ai.response.finish_reasons": [stop_reason or "unknown"]}))


def content_on() -> bool:
    """True when TRACE_CONTENT=on, i.e. prompts and outputs may be put on spans."""
    global _warned
    if os.environ.get("TRACE_CONTENT", "off").strip().lower() != "on":
        return False
    # Content on and redaction off is the dangerous combination: say so once, loudly.
    if os.environ.get("REDACT", "1").strip() == "0" and not _warned:
        _warned = True
        print("WARNING: TRACE_CONTENT=on with REDACT=0 sends prompts, code and model output to your "
              "traces UNREDACTED. Use synthetic data only.", file=sys.stderr)
    return True


def record_content(s: Any, key: str, value: Any) -> None:
    """Only with TRACE_CONTENT=on, redacted on export. gen_ai.prompt / gen_ai.completion: Langfuse's I/O.

    The value is stored as JSON text, cut to CONTENT_CHARS characters.
    """
    if content_on():
        s.set_attribute(key, json.dumps(value, default=str)[:CONTENT_CHARS])


# --- review-level attributes ----------------------------------------------------
def seed_for(commit: str) -> str | None:
    """The answer-key seed id for this commit, if the key is here (never sent to the model)."""
    key = Path(os.environ.get("SEEDS_FILE", REPO_ROOT / "work" / "seeds.json"))
    # No answer key (or a broken one) simply means no seed label on the trace.
    try:
        entries = json.loads(key.read_text())
    except (OSError, ValueError):
        return None
    # Match short and full SHAs either way round: "abc123" matches "abc123def..." and vice versa.
    return next((e["id"] for e in entries if e["sha"].startswith(commit) or commit.startswith(e["sha"])), None)


def reviewer_version() -> str:
    """This course repo's version from git (tag, commit, "-dirty" if edited), or "unknown"."""
    result = subprocess.run(["git", "-C", str(REPO_ROOT), "describe", "--tags", "--always", "--dirty"],
                            capture_output=True, text=True)
    return result.stdout.strip() or "unknown"


def prompt_hash() -> str:
    """Changes whenever any system prompt changes: compare traces across prompt versions."""
    from reviewer import checker, prompts  # imported here to avoid an import cycle at load time

    # Hash all system prompts together; 12 hex characters is plenty to tell versions apart.
    text = "\n".join([checker.CHECKER_SYSTEM, prompts.COMPLIANCE_SYSTEM, prompts.PLANNER_SYSTEM,
                      prompts.VERIFIER_SYSTEM])
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def review_attributes(commit: str) -> dict:
    """Attributes for a review's root span: commit, seed, versions, model and Langfuse trace name."""
    return {"review.commit": commit, "review.seed": seed_for(commit),
            "review.version": reviewer_version(), "review.model": os.environ.get("REVIEW_MODEL"),
            "review.prompt_hash": prompt_hash(), "langfuse.trace.name": "review"}


def record_review_result(s: Any, output: dict) -> None:
    """Copy the finished report's status, highest severity and token total onto the root span."""
    set_attrs(s, **{"review.status": output.get("status"), "review.max_severity": output.get("max_severity"),
                    "review.tokens": output.get("usage", {}).get("tokens")})


# --- Chapter 6, Topic 56: carrying the trace across Temporal -------------------
def inject() -> dict:
    """The current span as W3C trace-context headers (plain data: safe in workflow input).

    The propagator writes a "traceparent" entry (trace id, span id, flags) into the dict.
    """
    carrier: dict = {}
    TraceContextTextMapPropagator().inject(carrier)
    return carrier


def extract(carrier: dict | None) -> otel_context.Context:
    """The reverse of inject(): an OTel Context to pass as span(parent=...), so the new span
    joins the trace that the carrier came from. An empty carrier gives a fresh trace."""
    return TraceContextTextMapPropagator().extract(carrier or {})
