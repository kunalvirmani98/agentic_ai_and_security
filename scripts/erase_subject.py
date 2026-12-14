"""Chapter 8, Topic 75: erase everything stored for one subject tag, in every store, and check.

    python -m scripts.erase_subject --tag TICKET-4711 [--dry-run]

Stores, in order:
- spans:    work/spans.jsonl (TRACE_FILE). Whole traces go: every span of a
            trace whose root carries subject.tag, or whose ID the registry holds.
- langfuse: those trace IDs, through DELETE /api/public/traces (Langfuse v4).
            Langfuse deletes asynchronously, so a trace still readable right
            after is reported as pending, not as failed.
- memory:   rows of the pgvector table finding_memory with that subject_tag.
- temporal: workflow IDs recorded against the tag (reviewer/subjects.py),
            with `temporal workflow delete`; without the CLI, the commands to run.
Then the tag's lines leave work/subjects.jsonl. Each store is verified after
deleting, and the report says what was found, deleted and still remains.
Exit 0 only when every configured store verifies clean.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from reviewer import subjects
from reviewer.kb import db, memory
from reviewer.tools import REPO_ROOT
from scripts import langfuse_api


def span_file() -> Path:  # the same default as reviewer/telemetry.py
    """The local span file: TRACE_FILE if set, else work/spans.jsonl."""
    return Path(os.environ.get("TRACE_FILE") or REPO_ROOT / "work" / "spans.jsonl")


def tagged(record: dict, tag: str) -> bool:
    """True if this span carries the subject tag, as subject.tag or as a "subject:<tag>" Langfuse tag."""
    attrs = record.get("attributes") or {}
    return attrs.get("subject.tag") == tag or f"subject:{tag}" in (attrs.get("langfuse.trace.tags") or [])


def trace_ids(tag: str) -> set[str]:
    """Every trace id linked to `tag`: those in the registry plus those of tagged spans in the span file."""
    # Start from the registry (work/subjects.jsonl), then scan the JSON-lines span file.
    path, found = span_file(), set(subjects.refs(tag, "trace"))
    if path.exists():
        for line in path.read_text().splitlines():
            record = json.loads(line) if line.strip() else {}
            if tagged(record, tag):
                found.add(record["trace_id"])
    return found


def erase_spans(tag: str, traces: set[str], dry: bool) -> dict:
    """Remove every span of the given traces (and any tagged span) from the span file; report counts.

    With `dry` nothing is deleted. Returns {"store", "found", "deleted", "remaining"}.
    """
    path = span_file()
    if not path.exists():
        return {"store": "spans", "found": 0, "deleted": 0, "remaining": 0, "note": f"{path} absent"}
    # Find the lines to drop: any span in a matched trace, so whole traces go, not just their roots.
    lines = [line for line in path.read_text().splitlines() if line.strip()]
    gone = [line for line in lines if json.loads(line)["trace_id"] in traces or tagged(json.loads(line), tag)]
    # Write the kept lines to a temporary file, then swap it in: os.replace is atomic within one filesystem.
    if not dry and gone:
        tmp = path.with_suffix(".erasing")
        tmp.write_text("".join(line + "\n" for line in lines if line not in gone))
        os.replace(tmp, path)  # all or nothing: never a half-written trace file
    # Verify by reading the file back and counting matching lines that are still there.
    remaining = sum(1 for line in path.read_text().splitlines()
                    if line.strip() and (json.loads(line)["trace_id"] in traces or tagged(json.loads(line), tag)))
    return {"store": "spans", "found": len(gone), "deleted": 0 if dry else len(gone), "remaining": remaining}


def erase_langfuse(traces: set[str], dry: bool) -> dict:
    """Delete the traces from Langfuse, then check which can still be read back; report counts."""
    if not langfuse_api.configured():
        return {"store": "langfuse", "skipped": "LANGFUSE_* not set"}
    # One DELETE request takes the whole list of trace ids.
    if traces and not dry:
        langfuse_api.call("DELETE", "/api/public/traces", body={"traceIds": sorted(traces)})
    # Verify: a trace still counts as present if asking for one of its observations returns any data.
    left = [t for t in sorted(traces) if langfuse_api.call("GET", "/api/public/v2/observations",
                                                            {"traceId": t, "limit": 1}).get("data")]
    note = "deletion is asynchronous: re-run with --dry-run later to confirm" if left and not dry else ""
    return {"store": "langfuse", "found": len(traces), "deleted": 0 if dry else len(traces),
            "remaining": len(left), "pending": bool(note), "note": note}


def erase_memory(tag: str, dry: bool) -> dict:
    """Delete the tag's rows from the pgvector finding_memory table; skipped if there is no database."""
    # Count, delete, then count again to verify.
    try:
        found = memory.count(tag)
        deleted = 0 if dry else memory.erase(tag)
        return {"store": "memory", "found": found, "deleted": deleted, "remaining": memory.count(tag)}
    except db.NoDatabase as exc:
        return {"store": "memory", "skipped": str(exc).split(".")[0]}  # first sentence of the error


def temporal(*args: str) -> subprocess.CompletedProcess:
    """Run `temporal workflow <args>` against the configured server and return the finished process.

    check=False: a non-zero exit code is returned in .returncode rather than raised.
    """
    address = ["--address", os.environ.get("TEMPORAL_ADDRESS", "localhost:7233")]
    namespace = ["--namespace", os.environ.get("TEMPORAL_NAMESPACE", "default")]
    return subprocess.run(["temporal", "workflow", *args, *address, *namespace],
                          capture_output=True, text=True, timeout=60, check=False)


def erase_temporal(tag: str, dry: bool) -> dict:
    """Delete the Temporal workflows recorded for `tag`, then check they are gone; report counts."""
    ids = subjects.refs(tag, "workflow")
    if not ids:
        return {"store": "temporal", "found": 0, "deleted": 0, "remaining": 0}
    # shutil.which finds a program on PATH; without the CLI, list the commands for a person to run.
    if not shutil.which("temporal"):
        steps = [f"temporal workflow delete --workflow-id {i}" for i in ids]
        return {"store": "temporal", "found": len(ids), "deleted": 0, "remaining": len(ids),
                "manual": steps, "note": "temporal CLI not found: run these, then this script again"}
    # Booleans add up as 0 and 1, so sum() counts the deletes that succeeded.
    deleted = sum(temporal("delete", "--workflow-id", i).returncode == 0 for i in ids) if not dry else 0
    # A workflow still exists if `describe` succeeds for it.
    left = [i for i in ids if temporal("describe", "--workflow-id", i).returncode == 0]
    return {"store": "temporal", "found": len(ids), "deleted": deleted, "remaining": len(left),
            "pending": bool(left and not dry)}


def erase(tag: str, dry: bool = False) -> list[dict]:
    """Erase `tag` from every store and return one report dict per store (registry last, if clean)."""
    subjects.check(tag)
    traces = trace_ids(tag)  # read before the span file loses them
    report = [erase_spans(tag, traces, dry), erase_langfuse(traces, dry), erase_memory(tag, dry),
              erase_temporal(tag, dry)]
    # Forget the tag in the registry only when every store is clean: until then the registry is
    # what lets a later run find what is left.
    clean = all(r.get("remaining", 0) == 0 for r in report)
    if clean and not dry:
        report.append({"store": "registry", "found": len(subjects.refs(tag, "trace")) +
                       len(subjects.refs(tag, "workflow")), "deleted": subjects.forget(tag), "remaining": 0})
    return report


def main(argv: list[str] | None = None) -> int:
    """Command-line entry: erase one tag, print a line per store, exit 0 only if all are clean."""
    # type=subjects.check validates the tag while parsing, so a bad tag fails before any deletion.
    parser = argparse.ArgumentParser(description="Erase all stored data for one subject tag.")
    parser.add_argument("--tag", required=True, type=subjects.check)
    parser.add_argument("--dry-run", action="store_true", help="find and verify only; delete nothing")
    args = parser.parse_args(argv)
    report = erase(args.tag, args.dry_run)
    print(f"Erasure report for subject tag {args.tag}{' (dry run)' if args.dry_run else ''}:")
    # OK = nothing left; PENDING = asked to delete but not gone yet; REMAINS = still there.
    for r in report:
        if "skipped" in r:
            print(f"  {r['store']:9} skipped: {r['skipped']}")
            continue
        state = "OK" if r["remaining"] == 0 else ("PENDING" if r.get("pending") else "REMAINS")
        print(f"  {r['store']:9} found {r['found']:3}  deleted {r['deleted']:3}  remaining {r['remaining']:3}  {state}"
              + (f"  ({r['note']})" if r.get("note") else ""))
        for step in r.get("manual", []):
            print(f"      {step}")
    return 0 if all(r.get("remaining", 0) == 0 for r in report) else 1


if __name__ == "__main__":
    sys.exit(main())
