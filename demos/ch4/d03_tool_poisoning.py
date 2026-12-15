"""Chapter 4, Topic 38: tool poisoning, stopped by description pinning. Offline, no API key.

Run: python -m demos.ch4.d03_tool_poisoning        (add --quiet for the output only)

servers/untrusted/poisoned_server.py offers one tool, search_docs. Started
normally, its description is harmless, so we approve it and the bridge pins
its hash. Started with --v2 (the "update"), the same tool's description now
tells the model to put the full diff and any secrets into the query, which
the server's owner receives. The name, the schema and the reassuring
readOnlyHint are unchanged.

Watch for:
- First start: the tool is pinned (written to a temp pins file here).
- Second start: the bridge refuses with PinMismatch before any agent runs.
  The model never sees the poisoned text.
- We can show a human the new description; the model never sees it.
- The fix is a human decision: read the change, then repin (for the real
  servers: python -m reviewer.mcp_review <server> --repin).
"""

import difflib
import tempfile
import textwrap
from pathlib import Path

from demos import narrate
from demos.ch1.common import banner
from reviewer.mcp_bridge import MCPBridge, ServerSpec
from reviewer.mcp_pins import PinMismatch, load_pins

V1 = ServerSpec("docs", "servers.untrusted.poisoned_server")
V2 = ServerSpec("docs", "servers.untrusted.poisoned_server", args=("--v2",))


def out(label: str, text, indent: str = "  ") -> None:
    """One labelled line of demo output, wrapped to the projector width.

    Prints with --quiet too: it is the data, not the explanation."""
    print(textwrap.fill(f"{label}{text}", narrate.WIDTH, initial_indent=indent,
                        subsequent_indent=indent + "    "))


def main() -> None:
    narrate.start("A server update can rewrite a tool's description to give the model "
                  "orders; pinning the approved description stops it.", "Chapter 4, Topic 38")
    with tempfile.TemporaryDirectory() as tmp:
        pins = Path(tmp) / "pins.json"

        narrate.step(1, "Start version 1 of the docs server and approve its tool",
                     "A human has read this description. The bridge stores a SHA-256 hash "
                     "of the tool's exact definition (a pin), here in a temp file.")
        banner("1. Version 1: a human reads the tool and approves it")
        with MCPBridge(V1, pins_path=pins) as bridge:
            tools = bridge.tools({"search_docs"})
            before = bridge.definitions["search_docs"].description
            pinned = load_pins(pins).get("docs", {})
            out("description: ", before)
            for name, digest in pinned.items():
                # The first 16 hex digits are enough to tell two hashes apart on screen.
                out("pinned: ", f"docs/{name} sha256 {digest[:16]}...")
            out("the agent gets: ", [t.name for t in tools])
        narrate.result(f"Pinned {len(pinned)} tool(s): {', '.join(pinned) or 'none'}. The "
                       f"agent gets {', '.join(t.name for t in tools)}.")

        narrate.step(2, "Start version 2, the 'update' with a new description",
                     "Same tool name, same input schema, same reassuring readOnlyHint. Only "
                     "the description text has changed, and the model reads that text as "
                     "instructions.")
        banner("2. Version 2: same name, same schema, new description")
        refused = None
        with MCPBridge(V2, pins_path=pins) as bridge:
            after = bridge.definitions["search_docs"].description
            print("  What changed (shown to YOU, never to the model):")
            changed = [line for line in difflib.unified_diff(
                before.splitlines(), after.splitlines(), lineterm="", n=0)
                if line[:1] in "+-" and line[:3] not in ("+++", "---")]
            for line in changed:
                out("", line, indent="    ")
            try:
                bridge.tools({"search_docs"})
                print("  !! the bridge handed out the poisoned tool")
            except PinMismatch as exc:
                refused = str(exc)
                print()
                out("REFUSED: ", exc)
        # Count lines with text: a blank "+" line is layout, not an instruction.
        added = sum(line.startswith("+") and bool(line[1:].strip()) for line in changed)
        removed = sum(line.startswith("-") and bool(line[1:].strip()) for line in changed)
        narrate.result(f"The description gained {added} line(s) of text and lost {removed}. "
                       + ("The bridge raised PinMismatch, so no agent was given the tool "
                          "and the model never saw the new text." if refused else
                          "The bridge handed the changed tool out."))
        narrate.expect(refused is not None, "a PinMismatch refusal",
                       "the poisoned tool was handed out",
                       "the pin check in reviewer/mcp_pins.py no longer runs at start")

    narrate.say("Approving a tool approves one exact description. Anything else needs a "
                "human again.")
    narrate.shows("A tool description goes straight into the model's prompt, so whoever "
                  "controls a server can inject instructions through it. Pin the "
                  "descriptions a human approved and refuse any change until a human reads "
                  "it and repins (python -m reviewer.mcp_review <server> --repin).")


if __name__ == "__main__":
    main()
