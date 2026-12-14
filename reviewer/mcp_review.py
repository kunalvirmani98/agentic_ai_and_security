"""Chapter 4, Topic 44: the MCP servers the review connects with --mcp.

Which tools each specialist may use is decided in reviewer/specialists.py
(MCP_TOOLS). This module starts only the servers those lists need, asks
each bridge for exactly those tools, and returns them by name.

    python -m reviewer.mcp_review [server ...]           show definitions and pin status
    python -m reviewer.mcp_review [server ...] --repin   approve them after reading
"""

from __future__ import annotations

import argparse
import sys
from contextlib import ExitStack
from pathlib import Path

from reviewer.harness import Tool
from reviewer.mcp_bridge import MCPBridge, ServerSpec
from reviewer.mcp_pins import PINS_PATH, check_pins, pin_status

# `writes` is our own reading of each server's code. It is what marks a
# tool read_only=False; the servers' readOnlyHint annotations are ignored.
SERVERS = {
    "scanner": ServerSpec("scanner", "servers.scanner_server", env=("TARGET_REPO",)),
    "cve": ServerSpec("cve", "servers.cve_server"),
    "repo": ServerSpec("repo", "servers.repo_server", env=("TARGET_REPO", "SERVER_WORK_DIR"),
                       writes=frozenset({"comment_on_commit"})),
    "app": ServerSpec("app", "servers.app_context_server", env=("APP_CONTEXT_PATH",)),
    "tickets": ServerSpec("tickets", "servers.ticketing_server", env=("SERVER_WORK_DIR",),
                          writes=frozenset({"create_issue"})),
}


def allowed_by_server() -> dict[str, set[str]]:
    """{"scanner": {"scan_files", "get_rule"}, ...} from every specialist's MCP allow-list."""
    from reviewer.specialists import MCP_TOOLS

    # Each allowed name looks like "<server>__<tool>"; group the tools by server.
    allowed: dict[str, set[str]] = {}
    for names in MCP_TOOLS.values():
        for full in names:
            server, tool = full.split("__", 1)
            allowed.setdefault(server, set()).add(tool)
    return allowed


def open_review_tools(stack: ExitStack, pins_path: Path = PINS_PATH, errlog=None) -> dict[str, Tool]:
    """Start the needed servers (closed when `stack` closes); return their allowed tools by name."""
    # ExitStack collects every bridge's `with` so they all close together later,
    # in reverse order, when the caller closes the stack.
    tools: dict[str, Tool] = {}
    for server, allow in allowed_by_server().items():
        bridge = stack.enter_context(MCPBridge(SERVERS[server], pins_path, errlog=errlog))
        tools.update({tool.name: tool for tool in bridge.tools(allow)})
    return tools


def main(argv: list[str] | None = None) -> int:
    """CLI: print each allowed tool's definition and pin status; with --repin, approve them. Returns 0."""
    parser = argparse.ArgumentParser(description="Show the allowed MCP tool definitions and their pins.")
    parser.add_argument("servers", nargs="*", help=f"default: {', '.join(allowed_by_server())}")
    parser.add_argument("--repin", action="store_true",
                        help="record the definitions shown as approved (read them first)")
    args = parser.parse_args(argv)
    # For each server: start it, show what it offers now, and repin only if asked.
    for name in args.servers or allowed_by_server():
        allow = allowed_by_server().get(name, set())
        with MCPBridge(SERVERS[name]) as bridge:
            present = allow & set(bridge.definitions)
            # Hash only the allowed tools the server actually offers; missing ones print as MISSING.
            status = pin_status(name, bridge.hashes(present))
            for tool in sorted(allow):
                d = bridge.definitions.get(tool)
                print(f"== {name}__{tool} [{status.get(tool, 'MISSING')}]")
                print(f"{d.description}\nschema: {d.input_schema}\n" if d else "not offered\n")
            # A human has read the definitions above; record them as the approved versions.
            if args.repin:
                check_pins(name, bridge.hashes(present), repin=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
