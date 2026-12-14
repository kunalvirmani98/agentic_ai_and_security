"""Chapter 8, Topic 75: tag what a review stores about a data subject, so it can be erased.

If a review is known to involve one person's data (a support ticket, a
patient's complaint, a test with real records), run it with --subject TAG.
The tag goes on the review's root span (and as a Langfuse trace tag), and
the review's trace and workflow IDs are recorded against it in
work/subjects.jsonl. scripts/erase_subject.py reads that registry to find
everything stored for the tag, in every store, and delete it.

Use an opaque tag (a ticket number, a hash), never the person's name: the
tag itself is stored in all of those places.
"""

from __future__ import annotations

import datetime
import json
import os
import re
from pathlib import Path

from reviewer.tools import REPO_ROOT

TAG = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")  # safe in file names, span attributes and IDs


def registry_path() -> Path:
    """Where the subject registry lives: SUBJECTS_FILE, else work/subjects.jsonl."""
    return Path(os.environ.get("SUBJECTS_FILE") or REPO_ROOT / "work" / "subjects.jsonl")


def check(tag: str) -> str:
    """Return `tag` unchanged if it is a valid subject tag; raise ValueError if not.

    Also used as argparse's type= for --subject, so a bad tag fails at the command line.
    """
    if not isinstance(tag, str) or not TAG.match(tag):
        raise ValueError(f"Subject tags are 1-64 of A-Z a-z 0-9 _ . : - (got {tag!r})")
    return tag


def attributes(tag: str | None) -> dict:
    """Span attributes for the root span; Langfuse turns langfuse.trace.tags into trace tags."""
    return {"subject.tag": check(tag), "langfuse.trace.tags": [f"subject:{tag}"]} if tag else {}


def record(tag: str, store: str, ref: str) -> None:
    """Append one line to the registry: this tag has something in `store` (e.g. "trace") under `ref`."""
    path = registry_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as out:
        out.write(json.dumps({"tag": check(tag), "store": store, "ref": ref,
                              "at": datetime.datetime.now(datetime.timezone.utc).isoformat()}) + "\n")


def entries() -> list[dict]:
    """Every registry line as a dict; an empty list if there is no registry yet."""
    path = registry_path()
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()] if path.exists() else []


def refs(tag: str, store: str) -> list[str]:
    """The distinct refs recorded for `tag` in `store`, sorted."""
    return sorted({e["ref"] for e in entries() if e["tag"] == tag and e["store"] == store})


def forget(tag: str) -> int:
    """Drop the tag's lines from the registry itself: the last trace of it, once all else is gone."""
    # Rewrite the file without the tag's lines; returns how many were removed.
    kept = [e for e in entries() if e["tag"] != tag]
    removed = len(entries()) - len(kept)
    if removed:
        registry_path().write_text("".join(json.dumps(e) + "\n" for e in kept))
    return removed
