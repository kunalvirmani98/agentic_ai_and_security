"""Chapter 4, Topics 37-38: a git repository MCP server with one WRITE tool.

    python -m servers.repo_server

list_commits, get_commit and get_file only read TARGET_REPO.
comment_on_commit WRITES: it appends to work/comments.json (standing in for
posting a comment on a pull request). It is here on purpose. Servers you
connect will offer tools your agent must never call, and the defence is the
client's allow-list (reviewer/mcp_bridge.py), not the server's good manners
and not the readOnlyHint the server sets on its own tools.
"""

from __future__ import annotations

from datetime import datetime, timezone

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from servers.common import cap, check_sha, get_logger, git, load_json, safe_path, save_json, work_dir

log = get_logger("repo")
mcp = MCPServer("repo", log_level="WARNING")
READ_ONLY = ToolAnnotations(read_only_hint=True)


def checked_sha(sha: str) -> str:
    """check_sha() for tools: a bad SHA becomes a ToolError, which the model sees as an error result."""
    try:
        return check_sha(sha)
    except ValueError as exc:
        raise ToolError(str(exc)) from None


# Tool: the newest commits. n is clamped to 1-50 so one call cannot return the whole history.
@mcp.tool(annotations=READ_ONLY)
def list_commits(n: int = 10) -> list[dict]:
    """List the newest commits of the repository (SHA and subject), newest first."""
    count = max(1, min(int(n), 50))
    # %H is the full SHA, %x09 a tab, %s the subject line: one tab-separated line per commit.
    out = git("log", f"-n{count}", "--format=%H%x09%s").stdout
    return [dict(zip(("sha", "subject"), line.split("\t", 1))) for line in out.splitlines()]


# Tool: one commit's metadata and changed files.
@mcp.tool(annotations=READ_ONLY)
def get_commit(sha: str) -> dict:
    """Show one commit: author, date, message and the files it changed (with line counts)."""
    full = checked_sha(sha)
    # Author, ISO date and full message, tab-separated; -s suppresses the diff.
    meta = git("show", "-s", "--format=%an%x09%aI%x09%B", full).stdout
    author, date, message = meta.split("\t", 2)
    # --numstat prints "added<TAB>deleted<TAB>path" per file ("-" for binary files).
    stats = git("show", "--numstat", "--format=", full).stdout.splitlines()
    files = [{"path": path, "added": added, "deleted": deleted}
             for added, deleted, path in (line.split("\t", 2) for line in stats if line)]
    return {"sha": full, "author": author, "date": date, "message": message.strip(), "files": files}


# Tool: a file's text at a commit. Both the SHA and the path are validated before git sees them.
@mcp.tool(annotations=READ_ONLY)
def get_file(sha: str, path: str) -> str:
    """Return the text of one file as it is at a commit."""
    full = checked_sha(sha)
    try:
        rel = safe_path(path)
    except ValueError as exc:
        raise ToolError(str(exc)) from None
    # "<sha>:<path>" asks git for the file as stored in that commit, not the working tree.
    shown = git("show", f"{full}:{rel}")
    if shown.returncode != 0:
        raise ToolError(f"{rel} does not exist at commit {full[:7]}")
    return cap(shown.stdout)


# Deliberately annotated as a write. The bridge ignores this annotation
# either way: it is a claim made by the server about itself.
@mcp.tool(annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False))
def comment_on_commit(sha: str, body: str) -> dict:
    """Post a review comment on a commit. This WRITES: the comment is stored and shown to the team."""
    # Append the comment to work/comments.json, standing in for a real PR comment API.
    full = checked_sha(sha)
    path = work_dir() / "comments.json"
    comments = load_json(path, [])
    comment = {"sha": full, "body": str(body), "at": datetime.now(timezone.utc).isoformat()}
    comments.append(comment)
    save_json(path, comments)
    log.warning("comment written on %s", full[:7])  # stderr: stdout is the protocol
    return {"stored": True, "count": len(comments)}


# mcp.run() serves over stdio by default: requests arrive on stdin, answers go to stdout.
if __name__ == "__main__":
    mcp.run()
