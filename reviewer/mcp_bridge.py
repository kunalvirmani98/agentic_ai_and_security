"""Chapter 4, Topic 38: connect an MCP server to the (synchronous) harness.

The harness is plain blocking code; the MCP client is asyncio. MCPBridge
runs one event loop on a background thread, keeps ONE stdio session open on
it for the bridge's lifetime, and offers blocking call() and tools().

Permissions are decided here, by the client, and only by the client:
- tools(allow) returns harness Tools for allowed names only, so the model
  never even sees the rest; an allowed tool the server lacks stops startup;
- allowed tool definitions are pinned (reviewer/mcp_pins.py);
- a server gets only the environment variables its spec lists.

The servers the review uses, and the pin CLI, are in reviewer/mcp_review.py.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import os
import sys
import threading
from dataclasses import dataclass
from pathlib import Path

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.types import CallToolResult, PaginatedRequestParams, TextContent

from reviewer.harness import Tool
from reviewer.mcp_pins import PINS_PATH, REPO_ROOT, BridgeError, check_pins, fingerprint, pin_status
from reviewer.tools import cap, target_repo


@dataclass(frozen=True)
class ServerSpec:
    """How to start one MCP server and what we allow it: name, module, env vars and write tools."""
    name: str                             # tool names become "<name>__<tool>"
    module: str                           # started as: python -m <module>
    env: tuple[str, ...] = ()             # the ONLY variables passed beyond the SDK's safe defaults
    writes: frozenset[str] = frozenset()  # OUR classification, from reading the server's code
    args: tuple[str, ...] = ()


def server_env(spec: ServerSpec) -> dict[str, str]:
    """Build the extra environment for a server: only the variables its spec names that are set."""
    # The SDK already starts servers with a minimal environment (PATH, HOME
    # and a few more), so no API key (Anthropic or OpenRouter) reaches one. We add only
    # what this server needs; TARGET_REPO is made absolute for its sake.
    env = {key: os.environ[key] for key in spec.env if os.environ.get(key)}
    if "TARGET_REPO" in spec.env:
        env["TARGET_REPO"] = str(target_repo())
    return env


def result_text(result) -> str:
    """Turn an MCP tool result into one capped string for the model; errors start with "ERROR: "."""
    if not isinstance(result, CallToolResult):
        return f"ERROR: unsupported MCP result type {type(result).__name__}"
    # A result is a list of content blocks. We pass text on and only name the
    # other kinds (images, resources) so nothing unexpected reaches the model.
    text = "\n".join(c.text if isinstance(c, TextContent) else f"[{c.type} content omitted]"
                     for c in result.content)
    return cap("ERROR: " + text if result.is_error else text)


class MCPBridge:
    """A blocking wrapper around one MCP stdio session: start it, list and call its tools, close it."""

    def __init__(self, spec: ServerSpec, pins_path: Path = PINS_PATH, timeout: float = 60,
                 errlog=None) -> None:
        """Store the settings only; nothing starts until start() (or `with MCPBridge(...)`)."""
        self.spec, self.pins_path, self.timeout = spec, pins_path, timeout
        self.errlog = errlog or sys.stderr  # the server's stderr (its logs) passes through
        self.definitions: dict = {}
        self._loop: asyncio.AbstractEventLoop | None = None
        # _stop is an asyncio Event awaited on the background loop: setting it ends the session.
        # _ready is a thread-safe Future the calling thread blocks on until the session is up.
        self._stop = asyncio.Event()
        self._ready: concurrent.futures.Future = concurrent.futures.Future()

    async def _main(self) -> None:
        """Runs on the background loop: start the server, list its tools, then hold the session open."""
        # stdio transport: the server is a child process ("python -m <module>");
        # protocol messages travel over its stdin and stdout.
        params = StdioServerParameters(command=sys.executable, args=["-m", self.spec.module, *self.spec.args],
                                       env=server_env(self.spec), cwd=str(REPO_ROOT))
        try:
            # The session must be opened and closed in the same task, so this
            # coroutine holds it open until close() sets _stop.
            async with stdio_client(params, errlog=self.errlog) as (read, write):
                async with ClientSession(read, write) as session:
                    # initialize() is the MCP handshake: client and server agree
                    # on a protocol version and capabilities before anything else.
                    await session.initialize()
                    # Collect every tool definition (name, description, input schema).
                    cursor = None
                    while True:  # a server may page its tool list
                        page = await session.list_tools(params=PaginatedRequestParams(cursor=cursor))
                        self.definitions.update({t.name: t for t in page.tools})
                        if not (cursor := page.next_cursor):
                            break
                    # Tell the waiting start() we are ready, then park here until close().
                    self._session = session
                    self._ready.set_result(True)
                    await self._stop.wait()
        except BaseException as exc:
            # A failure before ready must reach start(), which is blocked on _ready.
            if not self._ready.done():
                self._ready.set_exception(BridgeError(f"MCP server {self.spec.name!r} failed to start: {exc!r}"))
            raise

    def start(self) -> MCPBridge:
        """Start the server on a background event loop; block until its tools are listed. Returns self."""
        # Run a fresh event loop forever on a daemon thread, then hand it _main().
        # run_coroutine_threadsafe is how sync code schedules a coroutine on a loop
        # that runs in another thread; it returns a concurrent.futures.Future.
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
        self._thread.start()
        self._main_future = asyncio.run_coroutine_threadsafe(self._main(), self._loop)
        # Wait (with a timeout) for the handshake and tool list; clean up on any failure.
        try:
            self._ready.result(timeout=self.timeout)
        except BaseException:
            self.close()
            raise
        return self

    def call(self, tool: str, args: dict) -> str:
        """Call one server tool with `args` and block for the result text; a timeout becomes an ERROR string."""
        # call_tool is a coroutine on the background loop; we wait for it from this thread.
        future = asyncio.run_coroutine_threadsafe(self._session.call_tool(tool, args), self._loop)
        try:
            return result_text(future.result(timeout=self.timeout))
        except concurrent.futures.TimeoutError:
            future.cancel()
            return f"ERROR: MCP tool {tool} timed out after {self.timeout:.0f}s"

    def hashes(self, names) -> dict[str, str]:
        """{tool name: SHA-256 fingerprint of its current definition} for the given names."""
        return {n: fingerprint(n, self.definitions[n].description, self.definitions[n].input_schema)
                for n in sorted(names)}

    def tools(self, allow, prefix: str | None = None) -> list[Tool]:
        """Harness Tools for the allowed names only. Raises BridgeError / PinMismatch."""
        # An allowed tool the server does not offer is a setup error: stop now, loudly.
        missing = sorted(set(allow) - set(self.definitions))
        if missing:
            raise BridgeError(f"MCP server {self.spec.name!r} does not offer allowed tool(s) "
                              f"{', '.join(missing)}. It offers: {', '.join(sorted(self.definitions))}")
        # Refuse any allowed tool whose definition changed since it was approved.
        check_pins(self.spec.name, self.hashes(allow), self.pins_path)
        prefix = prefix or self.spec.name
        # read_only comes from OUR `writes` list, never from the server's
        # readOnlyHint: annotations are claims a server makes about itself,
        # and a malicious or buggy server can claim anything. A write tool is
        # marked read_only=False, so the Chapter 1 Registry refuses it even if
        # someone adds it to an allow-list by mistake.
        return [Tool(f"{prefix}__{name}", self.definitions[name].description or "",
                     self.definitions[name].input_schema, self._caller(name),
                     read_only=name not in self.spec.writes) for name in sorted(allow)]

    def _caller(self, name: str):
        """Return a function the harness can call with keyword args; it forwards them to tool `name`."""
        # A separate method (not a lambda inside the list above) so each closure keeps its own name.
        return lambda **args: self.call(name, args)

    def close(self) -> None:
        """End the session, stop the background loop and thread. Safe to call more than once."""
        if self._loop is None:
            return
        # Wake _main() so it leaves its `async with` blocks; that closes the session and the server.
        self._loop.call_soon_threadsafe(self._stop.set)
        try:
            self._main_future.result(timeout=10)
        except BaseException:  # already reported by start(), or shutting down anyway
            pass
        # Then stop the loop itself and join its thread; only a stopped loop may be closed.
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=5)
        if not self._thread.is_alive():
            self._loop.close()
        self._loop = None

    def __enter__(self) -> MCPBridge:
        """Entering `with MCPBridge(spec) as bridge:` starts the server and returns the bridge."""
        return self.start()

    def __exit__(self, *exc) -> None:
        """Leaving the `with` block closes the bridge, even after an exception."""
        self.close()
