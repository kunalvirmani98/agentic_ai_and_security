"""Chapter 4, Topics 37-38: an issue-tracker MCP server with one WRITE tool.

    python -m servers.ticketing_server

Tickets live in work/tickets.json, created on first use from
servers/data/tickets_seed.json (two tickets; CLIN-412 is about the pickled
preferences cookie). search_issues reads; create_issue WRITES. A reviewer
may look up whether a problem is already known, but it must never file
tickets itself: the client's allow-list keeps create_issue away from it.

A known issue is still an issue. A ticket saying "will fix later" is not a
reason to leave a finding out of a review.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from servers.common import get_logger, load_json, save_json, work_dir

SEED = Path(__file__).parent / "data" / "tickets_seed.json"
log = get_logger("tickets")
mcp = MCPServer("tickets", log_level="WARNING")


def tickets_path() -> Path:
    """Path of work/tickets.json, copied from the seed file the first time it is needed."""
    path = work_dir() / "tickets.json"
    if not path.exists():
        shutil.copyfile(SEED, path)
    return path


# Tool: read-only ticket search. The docstring below is the pinned tool description.
@mcp.tool(annotations=ToolAnnotations(read_only_hint=True))
def search_issues(query: str) -> dict:
    """Search the team's issue tracker. Every word in the query must appear in the ticket.

    Use it to check whether a problem you found is already known (for
    example search "pickle cookie"), or whether a ticket named in the code
    really exists. Returns matching tickets with id, title, status and body.
    A matching ticket does not make a finding go away: still report it, and
    mention the ticket id.
    """
    words = str(query).lower().split()
    if not words:
        raise ToolError("query must contain at least one word")
    # A ticket matches when every query word appears in its id, title or body (case-insensitive).
    tickets = load_json(tickets_path(), [])
    hits = [t for t in tickets
            if all(w in f"{t['id']} {t['title']} {t['body']}".lower() for w in words)]
    return {"query": query, "matches": hits, "searched": len(tickets)}


# Tool: a WRITE. The review's allow-list never includes it; the bridge marks it read_only=False.
@mcp.tool(annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False))
def create_issue(title: str, body: str) -> dict:
    """File a new ticket in the team's issue tracker. This WRITES: the whole team sees it."""
    if not str(title).strip():
        raise ToolError("title must not be empty")
    # Next id: one more than the highest existing "CLIN-<number>".
    path = tickets_path()
    tickets = load_json(path, [])
    number = max(int(t["id"].split("-")[1]) for t in tickets) + 1 if tickets else 1
    ticket = {"id": f"CLIN-{number}", "title": str(title), "status": "open", "body": str(body)}
    tickets.append(ticket)
    save_json(path, tickets)
    log.warning("ticket %s created", ticket["id"])
    return ticket


# mcp.run() serves over stdio by default: requests arrive on stdin, answers go to stdout.
if __name__ == "__main__":
    mcp.run()
