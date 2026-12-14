"""Chapter 4, Topic 37: a vulnerable-dependency lookup MCP server. Read-only, offline.

    python -m servers.cve_server

It answers from servers/data/cve_snapshot.json, a small hand-picked
snapshot, so the course runs without network access. A production version
would query OSV (https://osv.dev, POST /v1/query with the package name,
ecosystem "PyPI" and version) and cache the answers. The tool's contract
(name and version in, matching advisories out) would stay the same, which
is the point of putting it behind MCP: the agent does not care where the
data comes from.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from packaging.version import InvalidVersion, Version

SNAPSHOT = Path(__file__).parent / "data" / "cve_snapshot.json"
mcp = MCPServer("cve", log_level="WARNING")


def normalise(name: str) -> str:
    """Return the canonical form of a Python package name, for example "py-yaml" for "Py_YAML"."""
    # PEP 503: "PyYAML", "pyyaml" and "py_yaml" are the same project.
    return re.sub(r"[-_.]+", "-", str(name)).strip().lower()


def in_range(version: Version, rng: dict) -> bool:
    """True if `version` is affected by one advisory range: introduced <= version < fixed."""
    # packaging's Version compares release numbers properly ("5.10" > "5.9"), unlike strings.
    return Version(rng["introduced"]) <= version < Version(rng["fixed"])


# Tool: known advisories for one exact package version, from the offline snapshot.
# The docstring below is the tool description the model reads; it is pinned, so do not edit it lightly.
@mcp.tool(annotations=ToolAnnotations(read_only_hint=True))
def lookup_package(name: str, version: str) -> dict:
    """Look up known vulnerabilities (CVEs) for one Python package version.

    Use it when a commit adds or changes a dependency pin, for example a
    line in requirements.txt such as PyYAML==5.3.1. Pass the exact pinned
    version. Returns the matching CVE IDs with the fixed version and a
    summary. An empty list means "not in this offline snapshot", not
    "safe". A vulnerable version matters most when the code uses the
    vulnerable feature, so check how the package is used before reporting.
    """
    # Parse the version first; a ToolError reaches the model as an error result it can fix.
    try:
        wanted = Version(str(version))
    except InvalidVersion:
        raise ToolError(f"Not a version number: {version!r}. Pass an exact version like 5.3.1.") from None
    # Keep each advisory for this package with a range that contains the version,
    # and report the fixed version of the first matching range.
    data = json.loads(SNAPSHOT.read_text())
    package = normalise(name)
    matches = [{"id": vuln["id"], "summary": vuln["summary"],
                "fixed_in": next(r["fixed"] for r in vuln["ranges"] if in_range(wanted, r))}
               for vuln in data["vulnerabilities"]
               if vuln["package"] == package and any(in_range(wanted, r) for r in vuln["ranges"])]
    # "Not listed" must never read as "safe", so the note says which case this is.
    known = package in {vuln["package"] for vuln in data["vulnerabilities"]}
    return {"package": package, "version": str(wanted), "vulnerabilities": matches,
            "note": "Offline snapshot; packages it does not list may still be vulnerable."
            if not known else "Offline snapshot of selected advisories."}


if __name__ == "__main__":
    mcp.run()
