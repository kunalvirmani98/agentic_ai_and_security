"""Chapter 6, Topics 57-58: the few Langfuse public-API calls the course uses.

Plain HTTP with Basic auth (public key : secret key), no SDK:
- GET  /api/public/projects          the project id, for trace URLs
- GET  /api/public/v2/observations   spans read back (cost_report --from-langfuse; v1 is retired)
- POST /api/public/scores            human feedback on a trace (demos/ch6/d01_feedback)

We look traces up by the 32-hex OTel trace id from work/spans.jsonl. The
feedback demo reads the trace back by that id before scoring it, so a
mismatch would show up there rather than as a score on nothing.
"""

from __future__ import annotations

import base64
import json
import os
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

from dotenv import load_dotenv

# On import, copy LANGFUSE_* settings from a .env file (found by searching upward) into os.environ.
load_dotenv()


def configured() -> bool:
    """True when the Langfuse host and both API keys are set (and not blank)."""
    return all(os.environ.get(v, "").strip() for v in
               ("LANGFUSE_HOST", "LANGFUSE_PUBLIC_KEY", "LANGFUSE_SECRET_KEY"))


def host() -> str:
    """The Langfuse base URL from LANGFUSE_HOST, without a trailing slash."""
    return os.environ["LANGFUSE_HOST"].strip().rstrip("/")


def call(method: str, path: str, params: dict | None = None, body: object = None) -> object:
    """Send one request to the Langfuse public API and return the parsed JSON reply ({} if empty).

    `params` become the URL query string; `body` is sent as JSON. HTTP errors raise urllib.error.HTTPError.
    """
    # HTTP Basic auth: base64 of "public_key:secret_key", sent in the Authorization header.
    token = base64.b64encode(f"{os.environ['LANGFUSE_PUBLIC_KEY'].strip()}:"
                             f"{os.environ['LANGFUSE_SECRET_KEY'].strip()}".encode()).decode()
    # urlencode turns {"a": 1, "b": "x y"} into "a=1&b=x+y", escaping special characters.
    url = host() + path + ("?" + urllib.parse.urlencode(params) if params else "")
    # A Request with data set sends a body; `method` chooses GET, POST or DELETE explicitly.
    request = urllib.request.Request(url, method=method, headers={
        "Authorization": f"Basic {token}", "Content-Type": "application/json"},
        data=json.dumps(body).encode() if body is not None else None)
    with urllib.request.urlopen(request, timeout=30) as response:
        text = response.read().decode()
    return json.loads(text) if text else {}


def project_id() -> str:
    """The id of the project the API keys belong to (the first one the API lists)."""
    return call("GET", "/api/public/projects")["data"][0]["id"]


def trace_url(trace_id: str) -> str:
    """The Langfuse web UI address where a person can open this trace."""
    return f"{host()}/project/{project_id()}/traces/{trace_id}"


def observations(since: datetime, until: datetime, trace_id: str | None = None) -> list[dict]:
    """Every observation that started in [since, until), following the cursor."""
    # v2 returns only the field groups named in "fields"; ask for the ones spans_since() needs.
    params = {"fromStartTime": since.isoformat(), "toStartTime": until.isoformat(), "limit": 1000,
              "fields": "core,basic,metadata,model,usage"}
    if trace_id:
        params["traceId"] = trace_id
    # Cursor paging: each reply holds one page plus a cursor for the next; send it back to continue.
    found = []
    while True:
        page = call("GET", "/api/public/v2/observations", params)
        found += page.get("data", [])
        cursor = (page.get("meta") or {}).get("cursor")
        if not cursor:  # an empty page can still carry a cursor, so only this ends it
            return found
        params["cursor"] = cursor


def create_score(trace_id: str, name: str, value: float, comment: str, score_id: str,
                 data_type: str = "BOOLEAN", metadata: dict | None = None) -> object:
    """One score on a trace. Re-sending the same id (same day) overwrites, never duplicates."""
    return call("POST", "/api/public/scores", body=[{
        "id": score_id, "traceId": trace_id, "name": name, "value": value, "dataType": data_type,
        "comment": comment, "metadata": metadata or {}}])


def flatten(value: dict, prefix: str = "") -> dict:
    """{"specialist": {"name": "x"}} -> {"specialist.name": "x"}; flat dicts pass through."""
    out = {}
    # Recurse into nested dicts, joining keys with dots; anything else is a leaf value.
    for key, item in value.items():
        if isinstance(item, dict):
            out.update(flatten(item, f"{prefix}{key}."))
        else:
            out[f"{prefix}{key}"] = item
    return out


def spans_since(since: datetime) -> list[dict]:
    """Observations in the shape of work/spans.jsonl lines. Unmapped OTel attributes
    come back under metadata.attributes; model and token usage get their own fields."""
    spans = []
    # End the window a minute in the future, so observations that started just now are included.
    for o in observations(since, datetime.now(timezone.utc) + timedelta(minutes=1)):
        # Rebuild the dotted attribute names (e.g. "specialist.name") from Langfuse's nested metadata.
        attrs = flatten((o.get("metadata") or {}).get("attributes") or {})
        # Put model and token counts back under the OTel gen_ai.* names cost_report.py reads;
        # setdefault keeps any value that was already in the attributes.
        usage = o.get("usageDetails") or {}
        if o.get("model"):
            attrs.setdefault("gen_ai.request.model", o["model"])
            attrs.setdefault("gen_ai.usage.input_tokens", usage.get("input", 0))
            attrs.setdefault("gen_ai.usage.output_tokens", usage.get("output", 0))
        # Rename Langfuse's fields to the spans.jsonl keys; an unfinished span ends at its start.
        spans.append({"trace_id": o["traceId"], "span_id": o["id"], "parent_id": o.get("parentObservationId"),
                      "name": o.get("name") or "", "start": o["startTime"],
                      "end": o.get("endTime") or o["startTime"], "attributes": attrs})
    return spans
