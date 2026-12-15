"""Chapter 4, Topic 37: small helpers shared by the prepared MCP servers.

Each server is a separate program the agent talks to over stdio, so these
helpers deliberately do NOT import the `reviewer` package: importing it
would run load_dotenv() and pull the model API key into a process that has
no business seeing it. A server knows only the environment it is given.

stdout carries the MCP protocol. Anything a server prints there corrupts
the stream, so logging goes to stderr only.
"""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")
MAX_CHARS = 6000


def get_logger(name: str) -> logging.Logger:
    """Return a logger called `name` that writes to stderr (stdout is reserved for the protocol)."""
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING,
                        format="[%(name)s] %(levelname)s %(message)s")
    return logging.getLogger(name)


def target_repo() -> Path:
    """Absolute path of the repository under review, from TARGET_REPO (default work/target)."""
    # The bridge passes TARGET_REPO as an absolute path; the default is only
    # for running a server by hand from the repo root.
    path = Path(os.environ.get("TARGET_REPO") or "work/target").expanduser()
    return path if path.is_absolute() else REPO_ROOT / path


def work_dir() -> Path:
    """Where the write tools keep their files (work/ is git-ignored)."""
    path = Path(os.environ.get("SERVER_WORK_DIR") or REPO_ROOT / "work")
    path.mkdir(parents=True, exist_ok=True)
    return path


def git(*args: str) -> subprocess.CompletedProcess:
    """Run `git -C <target repo> <args>` and return the finished process (stdout, stderr, returncode)."""
    # A list of arguments and no shell; a timeout so a stuck git cannot hang.
    return subprocess.run(["git", "-C", str(target_repo()), *args], capture_output=True,
                          text=True, timeout=20, check=False)


def check_sha(sha: str) -> str:
    """Return the full SHA of an existing commit, or raise ValueError for anything else."""
    # "--output=x" would reach git as an option. Only plain hex SHAs pass.
    if not isinstance(sha, str) or not SHA_RE.match(sha):
        raise ValueError(f"Not a commit SHA (7-40 lowercase hex characters): {sha!r}")
    # Then ask git whether it names a real commit. "<sha>^{commit}" (the f-string's doubled
    # braces print single ones) fails when the SHA names a tree or blob instead of a commit.
    result = git("rev-parse", "--verify", "--quiet", f"{sha}^{{commit}}")
    if result.returncode != 0:
        raise ValueError(f"Commit {sha} not found in the target repository")
    return result.stdout.strip()


def safe_path(path: str) -> str:
    """`path` relative to the repo root, or ValueError if it could escape."""
    # Absolute paths are refused outright. Relative ones are resolved (which follows
    # ".." and symlinks) and must still land inside the repository root.
    root = target_repo().resolve()
    if not path or Path(path).is_absolute():
        raise ValueError(f"Only relative paths inside the repo are allowed: {path!r}")
    full = (root / path).resolve()
    if not full.is_relative_to(root):
        raise ValueError(f"Path escapes the repository: {path!r}")
    return full.relative_to(root).as_posix()


def cap(text: str, max_chars: int = MAX_CHARS) -> str:
    """Cut `text` to `max_chars`, saying how much was cut, so one answer cannot flood the model."""
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + f"\n[truncated: {len(text) - max_chars} characters cut]"


def load_json(path: Path, default):
    """Parsed JSON from `path`, or `default` if the file does not exist yet."""
    return json.loads(path.read_text()) if path.exists() else default


def save_json(path: Path, data) -> None:
    """Write `data` to `path` as indented JSON, creating parent folders as needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n")
