"""Chapter 4, Topics 40-44: an MCP server for what the code cannot tell you.

    python -m servers.app_context_server

A diff shows a route without @login_required, but not whether the route
was meant to be public. A log line shows a column name, but not whether
that column holds health data. That knowledge lives with the team; here it
comes from target_app/app_context.json (or APP_CONTEXT_PATH). It is kept
outside the reviewed repository on purpose, the way a service catalogue
is, so a commit cannot quietly rewrite its own requirements.

The docstrings below are prompts. The model reads them to decide
WHEN to call a tool and what the answer means, so they say exactly that.
A miss returns the valid choices, so the next call can be right.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from servers.common import REPO_ROOT

# MCPServer is the SDK's high-level server: @mcp.tool() turns a plain function into a
# tool, using its name, type hints (the input schema) and docstring (the description).
DEFAULT_CONTEXT = REPO_ROOT / "target_app" / "app_context.json"
mcp = MCPServer("app-context", log_level="WARNING")
READ_ONLY = ToolAnnotations(read_only_hint=True)


def context() -> dict:
    """Load the team's app context (routes, tables, classification levels) from its JSON file."""
    return json.loads(Path(os.environ.get("APP_CONTEXT_PATH") or DEFAULT_CONTEXT).read_text())


# Tool: what one route requires (login, roles, owner checks), so the model can compare
# it with what the code enforces. The docstring below is the tool description; it is pinned.
@mcp.tool(annotations=READ_ONLY)
def get_route_policy(path: str) -> dict:
    """Get the access requirements for one route of the clinic app.

    Use this whenever a commit adds a route or changes a route's decorators,
    to compare what the code enforces with what the route REQUIRES. Pass the
    route exactly as written in @app.route(...), for example "/export" or
    "/patients/<int:patient_id>".

    Returns auth ("login_required" or "none"), roles, rate_limit, what the
    route returns and the data classes in it. If the code is missing a
    required login check, that is a finding (missing authentication,
    CWE-306). access "owner_only" means the code must also check that the
    record belongs to the logged-in user (owner_rule says how); a route
    that only checks login is then an authorization bypass (CWE-639). Rate limits are enforced by the proxy, not the app code.
    An unknown path returns {"error", "known_routes"}: pick from that list.
    """
    # Read the file on every call, so an edited context applies without a restart.
    data = context()
    policy = data["routes"].get(str(path).strip())
    # A miss lists the known routes, so the model's next call can pick a real one.
    if policy is None:
        return {"error": f"No policy for route {path!r}.", "known_routes": list(data["routes"])}
    return {"route": path, **policy, "roles_defined": data["roles"],
            "rate_limit_note": data["rate_limit_note"]}


# Tool: the data classification of each column in one table (public ... special_category).
# The docstring below is the tool description; it is pinned.
@mcp.tool(annotations=READ_ONLY)
def get_field_classification(table: str) -> dict:
    """Get the data classification of every column in one database table.

    Use this when a commit logs, stores, returns, caches or exports values
    read from the database, to decide whether those values are personal
    data or special-category health data, which the data-handling policy
    restricts most. Pass a table name, for example "patients".

    Returns {column: level} with level one of public, internal, personal or
    special_category, plus what each level allows. An unknown table returns
    {"error", "known_tables"}: pick from that list.
    """
    data = context()
    columns = data["tables"].get(str(table).strip().lower())
    if columns is None:
        return {"error": f"No classification for table {table!r}.", "known_tables": list(data["tables"])}
    return {"table": table, "columns": columns, "levels": data["classification_levels"]}


# mcp.run() serves over stdio by default: requests arrive on stdin, answers go to stdout.
if __name__ == "__main__":
    mcp.run()
