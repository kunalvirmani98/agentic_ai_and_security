"""Chapter 4, Topic 38: pin approved MCP tool definitions; refuse changed ones.

A tool's description is part of the model's instructions. A server can
change it at any time (a "rug pull"): approve a harmless tool today, ship
a description tomorrow that tells the model to send secrets somewhere. No
one re-reads descriptions after approving them, so the bridge does it:

- first approval: the SHA-256 of each allowed tool's name, description and
  input schema is written to servers/pins.json (trust on first use);
- every later start: any pinned tool whose hash changed stops the start,
  before the agent sees a single tool;
- `python -m reviewer.mcp_review <server>` shows the current definitions,
  and `--repin` records them once a human has read the change.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PINS_PATH = REPO_ROOT / "servers" / "pins.json"


class BridgeError(RuntimeError):
    """An MCP server could not be connected safely. The review must not start."""


class PinMismatch(BridgeError):
    """An approved tool's definition changed since it was pinned."""


def fingerprint(name: str, description: str | None, input_schema: dict) -> str:
    """SHA-256 hex digest of a tool's name, description and input schema, as one JSON text."""
    # Any change to any of the three, even one character, gives a completely different digest.
    # sort_keys: the same schema in a different key order is the same tool.
    text = json.dumps({"name": name, "description": description or "",
                       "input_schema": input_schema}, sort_keys=True)
    return hashlib.sha256(text.encode()).hexdigest()


def load_pins(path: Path = PINS_PATH) -> dict:
    """Read the pins file: {server: {tool: digest}}. A missing file means nothing is pinned yet."""
    return json.loads(path.read_text()) if path.exists() else {}


def pin_status(server: str, hashes: dict[str, str], path: Path = PINS_PATH) -> dict[str, str]:
    """{tool: "ok" | "new" | "CHANGED"} for each tool in `hashes`."""
    pinned = load_pins(path).get(server, {})
    # Not pinned yet -> "new"; same digest -> "ok"; different digest -> "CHANGED".
    return {tool: "new" if tool not in pinned else "ok" if pinned[tool] == digest else "CHANGED"
            for tool, digest in hashes.items()}


def check_pins(server: str, hashes: dict[str, str], path: Path = PINS_PATH,
               repin: bool = False) -> list[str]:
    """Raise PinMismatch on a changed tool (unless repin); pin new tools. Return what was written."""
    # A changed definition stops the start unless a human asked to re-approve it.
    status = pin_status(server, hashes, path)
    changed = [tool for tool, state in status.items() if state == "CHANGED"]
    if changed and not repin:
        raise PinMismatch(
            f"Refusing to start MCP server {server!r}: tool(s) {', '.join(changed)} changed since "
            "they were approved. A changed description can smuggle instructions to the model "
            f"(tool poisoning). Read the new definition with `python -m reviewer.mcp_review {server}`; "
            "if it is fine, approve it by adding --repin.")
    # Trust on first use: new tools (and approved changes) are written to the pins file.
    to_write = [tool for tool, state in status.items() if state != "ok"]
    if to_write:
        pins = load_pins(path)
        pins.setdefault(server, {}).update({tool: hashes[tool] for tool in to_write})
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(pins, indent=2, sort_keys=True) + "\n")
        print(f"[mcp] pinned {server}: {', '.join(to_write)} -> {path}", file=sys.stderr)
    return to_write
