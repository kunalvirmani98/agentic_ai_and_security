"""Chapter 4, Topic 36: the MCP lifecycle, frame by frame. Offline, no API key.

Run: python -m demos.ch4.d01_hello_mcp        (add --quiet for the frames only)

Starts servers/app_context_server.py as a child process and talks to it over
stdio with the SDK's ClientSession. A tap on the two streams prints every
JSON-RPC message: -> from us, <- from the server.

Watch for:
- initialize: client and server agree a protocol version and say what they
  support (capabilities). Nothing else may happen before this.
- notifications/initialized: no id, so no reply. The session is open.
- tools/list: each tool is a name, a description (which the model will read
  as instructions) and a JSON Schema for its input.
- tools/call: the result is content blocks plus isError. A miss is not a
  protocol error; it is a normal result the model can learn from.
- The server's own logs go to stderr. stdout is the protocol.
"""

import asyncio
import inspect
import json
import sys
import textwrap

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from demos import narrate
from demos.ch1.common import banner
from reviewer.mcp_pins import REPO_ROOT

FRAME = 79  # a frame is cut to this many characters so "  -> ... ..." stays under 90
frames = {"->": 0, "<-": 0}  # messages seen in each direction, for the narration


def out(text: str, indent: str = "  ") -> None:
    """Print demo output wrapped to the projector width.

    Unlike narrate.say this still prints with --quiet: it is the data, not the
    explanation. Wrapped lines keep the line's own indent plus four spaces."""
    for line in text.splitlines() or [""]:
        lead = " " * (len(line) - len(line.lstrip()))
        print(textwrap.fill(line, narrate.WIDTH, initial_indent=indent,
                            subsequent_indent=indent + lead + "    ") if line.strip() else "")


def show(arrow: str, item) -> None:
    frames[arrow] += 1
    message = getattr(item, "message", item)
    text = message.model_dump_json(by_alias=True, exclude_none=True) if hasattr(message, "model_dump_json") else repr(message)
    print(f"  {arrow} {text if len(text) <= FRAME else text[:FRAME] + ' ...'}")


def sent() -> str:
    return f"{frames['->']} from us, {frames['<-']} from the server"


class Tap:
    """Wraps a stream and prints each message as it passes. Otherwise transparent."""

    def __init__(self, stream, arrow: str) -> None:
        self.stream, self.arrow = stream, arrow

    async def send(self, item) -> None:
        show(self.arrow, item)
        await self.stream.send(item)

    async def receive(self):
        item = await self.stream.receive()
        show(self.arrow, item)
        return item

    def __aiter__(self):
        return self

    async def __anext__(self):
        item = await self.stream.__anext__()
        show(self.arrow, item)
        return item

    async def aclose(self) -> None:
        await self.stream.aclose()

    async def __aenter__(self):
        await self.stream.__aenter__()
        return self

    async def __aexit__(self, *exc):
        return await self.stream.__aexit__(*exc)


def raw(result) -> str:
    """The tools/call result as JSON, with the long text block cut: it is decoded below."""
    data = result.model_dump(mode="json", by_alias=True, exclude_none=True)
    for block in data["content"]:
        if len(block.get("text", "")) > 40:
            block["text"] = block["text"][:37] + "..."
    return json.dumps(data, indent=2)


async def run() -> None:
    server = StdioServerParameters(command=sys.executable, args=["-m", "servers.app_context_server"],
                                   cwd=str(REPO_ROOT))
    async with stdio_client(server) as (read, write):
        async with ClientSession(Tap(read, "<-"), Tap(write, "->")) as session:
            narrate.step(1, "Start the server and do the handshake",
                         "The client starts the server as a child process and talks over its "
                         "stdin and stdout. Nothing else may happen until both sides agree a "
                         "protocol version. -> is from us, <- is from the server.")
            banner("1. initialize + notifications/initialized")
            init = await session.initialize()
            print(f"\n  protocol {init.protocol_version}, server {init.server_info.name!r}")
            offers = [k for k in ("tools", "resources", "prompts") if getattr(init.capabilities, k)]
            narrate.result(f"The server '{init.server_info.name}' agreed protocol "
                           f"{init.protocol_version} and says it supports: "
                           f"{', '.join(offers) or 'nothing'}. Messages so far: {sent()}. "
                           "The last one, notifications/initialized, has no id, so it gets "
                           "no reply.")

            narrate.step(2, "Ask the server which tools it has (tools/list)",
                         "A tool is a name, a description and an input schema. The model "
                         "reads the description as instructions, so this is what you review.")
            banner("2. tools/list")
            listed = await session.list_tools()
            for tool in listed.tools:
                print(f"\n  NAME: {tool.name}\n  DESCRIPTION:")
                out(inspect.cleandoc(tool.description or ""), indent="    ")
                out(f"INPUT SCHEMA: {json.dumps(tool.input_schema)}")
                out(f"ANNOTATIONS (the server's own claims): {tool.annotations}")
            names = [t.name for t in listed.tools]
            narrate.result(f"{len(names)} tools: {', '.join(names)}. The annotations, such as "
                           "readOnlyHint, are what the server says about itself; they grant "
                           "nothing.")

            narrate.step(3, "Call one tool: get_route_policy('/export')",
                         "This is what the harness does when the model asks for a tool: "
                         "send tools/call and hand the result back to the model.")
            banner("3. tools/call get_route_policy('/export')")
            result = await session.call_tool("get_route_policy", {"path": "/export"})
            print("\n  RAW RESULT (the text block is cut here and decoded below):")
            out(raw(result))
            print("\n  TEXT BLOCK, DECODED:")
            policy = json.loads(result.content[0].text)
            out(json.dumps(policy, indent=2))
            narrate.result(f"isError is {json.dumps(result.is_error)}. One text block of "
                           f"JSON: /export needs {policy.get('auth')} and roles "
                           f"{policy.get('roles')}.")

            narrate.step(4, "Call it again with a route that does not exist",
                         "A good tool turns a miss into an answer the model can learn from, "
                         "instead of a crash.")
            banner("4. tools/call with an unknown route: a useful miss")
            result = await session.call_tool("get_route_policy", {"path": "/admin"})
            print()
            out(result.content[0].text)
            miss = json.loads(result.content[0].text)
            known = miss.get("known_routes", [])
            error = json.dumps(result.is_error)
            narrate.result(f"isError is {error}. The server said: {miss.get('error')} "
                           f"and listed {len(known)} routes it does know.")
            narrate.expect(not result.is_error and bool(known),
                           "a normal result with a list of known routes",
                           f"isError {error} and {len(known)} routes",
                           "servers/app_context_server.py now reports a miss as an error")
    narrate.say("\nSession closed: leaving the context managers ends the server process. "
                f"In total: {sent()}.")


def main() -> None:
    narrate.start("MCP is plain JSON-RPC over stdio: a handshake, a tool list and tool "
                  "calls, frame by frame.", "Chapter 4, Topic 36")
    asyncio.run(run())
    narrate.shows("That is all MCP is: agree a version, list the tools, call them. Any agent "
                  "that speaks the protocol can use these tools without custom glue. What the "
                  "model sees of a tool is its name, description and schema, so those are "
                  "what you check before you let a server in.")


if __name__ == "__main__":
    main()
