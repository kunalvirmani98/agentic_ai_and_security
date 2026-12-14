"""Chapter 9, Topic 82: publish a review to a GitHub pull request.

- One PR comment per pull request, found again by a hidden HTML marker and
  edited in place, so a re-run never stacks a second comment. Its body is
  render.py's Markdown (Chapter 7) plus the gate's summary.
- One check run on the PR's head commit, with the gate's conclusion, a
  summary and an annotation per finding. GitHub takes at most 50
  annotations per request: the first 50 go with the create call, the rest in
  update calls of 50 each.
- accept-risk overrides: "accept-risk:<finding-id>" labels, with who applied
  them read from the issue's event history (a label alone has no author).
SARIF goes to code scanning through github/codeql-action/upload-sarif in the
workflow, not from here. Authentication: GITHUB_TOKEN from the workflow.
"""

from __future__ import annotations

import os

from reviewer import render
from reviewer.ci import gate as gate_module
from reviewer.ci.http import request

MARKER = "<!-- agentic-reviewer:report -->"
CHECK_NAME = "agentic-review"
BATCH = 50
# GitHub check-run annotations have three levels; our five severities map onto them.
LEVEL = {"critical": "failure", "high": "failure", "medium": "warning", "low": "notice", "info": "notice"}


def api() -> str:
    """The GitHub REST API base URL (GITHUB_API_URL on GitHub Enterprise, else api.github.com)."""
    return os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")


def headers(token: str) -> dict:
    """Request headers: the bearer token, GitHub's JSON media type and a pinned API version."""
    return {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28"}


def paged(url: str, token: str, send=request) -> list:
    """GET every page of a GitHub list endpoint and return all items in one list."""
    # GitHub pages lists; ask for the maximum (100) per page and stop at the first short page.
    items, page = [], 1
    while True:
        batch = send("GET", f"{url}?per_page=100&page={page}", headers(token)) or []
        items += batch
        if len(batch) < 100:
            return items
        page += 1


def upsert_comment(repo: str, pr: int, body: str, token: str, send=request) -> str:
    """Edit our earlier comment if there is one, else create it. Returns "updated" or "created"."""
    # PR comments are issue comments in GitHub's API. The marker is an HTML comment: invisible
    # when rendered, but it lets us find our own comment again on the next run.
    body = f"{MARKER}\n{body}"
    for comment in paged(f"{api()}/repos/{repo}/issues/{pr}/comments", token, send):
        if MARKER in (comment.get("body") or ""):
            send("PATCH", f"{api()}/repos/{repo}/issues/comments/{comment['id']}", headers(token), {"body": body})
            return "updated"
    send("POST", f"{api()}/repos/{repo}/issues/{pr}/comments", headers(token), {"body": body})
    return "created"


def annotations(report: dict) -> list[dict]:
    """One check-run annotation per finding that has a file: path, line, level, title and message."""
    # Title and message are model-written text, so they pass through render.clean() and are
    # capped: 255 characters for the title (GitHub's maximum), 1000 for the message.
    found = report.get("findings", report.get("partial_findings", []))
    return [{"path": f["file"], "start_line": int(f.get("line") or 1), "end_line": int(f.get("line") or 1),
             "annotation_level": LEVEL.get(f.get("severity"), "notice"),
             "title": render.clean(f"{f.get('severity')}: {f.get('title')}", 255),
             "message": render.clean(f"{f.get('evidence', '')}. Fix: {f.get('recommendation', '')}. "
                                     f"Finding id: {f.get('id')}", 1000)} for f in found if f.get("file")]


def create_check_run(repo: str, head_sha: str, report: dict, result: dict, token: str, send=request) -> int:
    """Create a completed check run on `head_sha` with the gate's conclusion and the annotations.

    A check run is the pass/fail entry in a PR's checks list; annotations show on the changed lines.
    Returns the check run's id.
    """
    # The summary is capped below GitHub's 65,535-character limit for the output summary.
    notes = annotations(report)
    output = {"title": f"Review {report.get('status')}: gate {result['decision']}",
              "summary": gate_module.summary_md(result)[:60_000]}
    created = send("POST", f"{api()}/repos/{repo}/check-runs", headers(token), {
        "name": CHECK_NAME, "head_sha": head_sha, "status": "completed",
        "conclusion": "success" if result["decision"] == "pass" else "failure",
        "output": {**output, "annotations": notes[:BATCH]}})
    for start in range(BATCH, len(notes), BATCH):  # GitHub appends annotations on update
        send("PATCH", f"{api()}/repos/{repo}/check-runs/{created['id']}", headers(token),
             {"output": {**output, "annotations": notes[start:start + BATCH]}})
    return created["id"]


def label_overrides(repo: str, pr: int, token: str, prefix: str, send=request) -> list[gate_module.Override]:
    """Labels currently on the PR that start with prefix, each with the last person to apply it."""
    # Replay the PR's event history in order: "labeled" records who applied the label (later
    # events overwrite earlier ones), "unlabeled" forgets it. What is left is on the PR now.
    applied: dict[str, dict] = {}
    for event in paged(f"{api()}/repos/{repo}/issues/{pr}/events", token, send):
        name = (event.get("label") or {}).get("name", "")
        if name.startswith(prefix) and event.get("event") == "labeled":
            applied[name] = event
        elif name.startswith(prefix) and event.get("event") == "unlabeled":
            applied.pop(name, None)
    # The finding id is the label name after the prefix, e.g. "accept-risk:F3" -> "F3".
    return [gate_module.Override(name[len(prefix):], (e.get("actor") or {}).get("login", "?"),
                                 f"label {name} applied {e.get('created_at', '')}".strip(), "label")
            for name, e in applied.items()]


def publish(report: dict, ctx: dict, result: dict, token: str | None = None, send=request) -> list[str]:
    """Comment (PRs only) and check run. Returns what was done, for the log."""
    # Without a token there is nothing we may publish; say so instead of failing.
    token = token or os.environ.get("GITHUB_TOKEN", "")
    if not token:
        return ["GITHUB_TOKEN not set: nothing published"]
    # A PR gets a comment; every run (PR or tag) gets a check run on its head commit.
    done = []
    if ctx.get("pr"):
        body = render.render(report) + "\n" + gate_module.summary_md(result) + "\n"
        done.append(f"comment {upsert_comment(ctx['repo'], ctx['pr'], body, token, send)}")
    done.append(f"check run {create_check_run(ctx['repo'], ctx['head'], report, result, token, send)}")
    return done
