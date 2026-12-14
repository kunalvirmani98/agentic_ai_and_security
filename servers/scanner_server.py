"""Chapter 4, Topic 37: a static-analysis MCP server wrapping Bandit. Read-only.

    python -m servers.scanner_server        (stdio; normally the bridge starts it)

Why a scanner next to a model? Bandit is fast, deterministic and never
talked out of a finding by a code comment. The model is good at deciding
whether a hit matters here. Each covers the other's blind spot.

The files are extracted at the commit (git show <sha>:path) into a temp dir,
never read from the working tree, so the scan matches the reviewed version.
Needs TARGET_REPO.
"""

from __future__ import annotations

import json
import logging
import subprocess
import sys
import tempfile
from pathlib import Path

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from servers.common import cap, check_sha, get_logger, git, safe_path

MAX_FILES = 20
log = get_logger("scanner")
mcp = MCPServer("scanner", log_level="WARNING")
READ_ONLY = ToolAnnotations(read_only_hint=True)


def run_bandit(folder: Path) -> list[dict]:
    """Run Bandit over every file in `folder`; return its findings with paths relative to `folder`."""
    # -r recurse, -f json machine-readable output, -q quiet. Run with our own Python
    # (sys.executable) so the Bandit installed in this virtual environment is used.
    result = subprocess.run([sys.executable, "-m", "bandit", "-r", "-f", "json", "-q", str(folder)],
                            capture_output=True, text=True, timeout=120, check=False)
    # Bandit exits 1 when it finds something; only unparseable output is an error.
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError:
        raise ToolError(f"Bandit failed: {result.stderr.strip()[:500]}") from None
    # Keep only the fields the model needs from each Bandit result.
    return [{"file": Path(item["filename"]).relative_to(folder).as_posix(),
             "line": item["line_number"], "test_id": item["test_id"],
             "severity": item["issue_severity"], "confidence": item["issue_confidence"],
             "text": item["issue_text"]} for item in report.get("results", [])]


# Tool: Bandit findings for files at a commit. The docstring below is the pinned tool description.
@mcp.tool(annotations=READ_ONLY)
def scan_files(commit: str, paths: list[str]) -> dict:
    """Run the Bandit security scanner on Python files as they are at a commit.

    Use it on the .py files a commit changes, to get a second opinion that a
    code comment cannot talk out of a finding. Each finding has file, line,
    test_id (for example B301), severity, confidence and text. Scanner hits
    are leads, not verdicts: read the code before reporting one, and call
    get_rule to see what a test_id checks. Non-Python files are skipped.
    """
    # Validate every input before touching git; at most MAX_FILES files per call.
    try:
        sha = check_sha(commit)
        rel_paths = [safe_path(p) for p in paths][:MAX_FILES]
    except ValueError as exc:
        raise ToolError(str(exc)) from None
    # Write each .py file as it is at the commit into a temporary folder (deleted when the
    # `with` block ends), keeping its relative path, then scan that folder.
    skipped, missing = [], []
    with tempfile.TemporaryDirectory(prefix="scan-") as tmp:
        folder = Path(tmp)
        for rel in rel_paths:
            if not rel.endswith(".py"):
                skipped.append(rel)
                continue
            shown = git("show", f"{sha}:{rel}")
            if shown.returncode != 0:
                missing.append(rel)
                continue
            (folder / rel).parent.mkdir(parents=True, exist_ok=True)
            (folder / rel).write_text(shown.stdout)
        findings = run_bandit(folder) if any(folder.rglob("*.py")) else []
    log.info("scanned %d file(s) at %s: %d finding(s)", len(rel_paths), sha[:7], len(findings))
    return {"commit": sha, "findings": findings, "skipped_not_python": skipped,
            "missing_at_commit": missing}


# Tool: what one Bandit test checks. The docstring below is the pinned tool description.
@mcp.tool(annotations=READ_ONLY)
def get_rule(rule_id: str) -> str:
    """Explain what a Bandit test checks, by test_id (for example B301 or B608).

    Use it when a scan_files finding is unclear, before deciding whether
    the hit is a real problem in this code.
    """
    # Bandit's plugin loader logs an ERROR for optional output formats it
    # cannot load; that is noise here, so it is quietened before the import.
    for noisy in ("bandit", "stevedore"):
        logging.getLogger(noisy).setLevel(logging.CRITICAL)
    from bandit.core import extension_loader

    # Bandit has two kinds of test: plugins (each documented by its module docstring) and
    # blacklist entries (banned calls and imports, B3xx and B4xx, described by a dict).
    key = str(rule_id).strip().upper()
    manager = extension_loader.MANAGER
    if key in manager.plugins_by_id:
        plugin = manager.plugins_by_id[key].plugin
        doc = sys.modules[plugin.__module__].__doc__ or ""
        return cap(doc.strip(), 3000)
    if key in manager.blacklist_by_id:
        entry = manager.blacklist_by_id[key]
        return (f"{key} ({entry['name']}, CWE-{entry['cwe']}): "
                f"{entry['message'].replace('{name}', 'the flagged')} "
                f"Flags: {', '.join(entry['qualnames'])}")
    raise ToolError(f"Unknown Bandit test id {rule_id!r}. IDs look like B101-B703.")


# mcp.run() serves over stdio by default: requests arrive on stdin, answers go to stdout.
if __name__ == "__main__":
    mcp.run()
