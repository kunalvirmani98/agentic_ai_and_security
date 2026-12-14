"""Chapter 1, Topics 5, 7 and 8 (Chapter 9, Topic 81): read-only review tools bound to one commit.

Every read comes from git objects at the reviewed commit (git show <sha>:path,
git grep <sha>), never from the working tree. No checkout is needed, and the
evidence the model quotes always matches the version under review.

Chapter 9: a review can also be bound to a range, written "base...head" (a
pull request, or the commits between two tags). get_diff then shows the
combined diff from the merge base of base and head to head, the way a pull
request shows it, and every file is read at head. Everything that takes a
commit accepts a range too.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Callable

from dotenv import load_dotenv

from reviewer.harness import Tool

# This course repo's root: parents[0] is reviewer/, parents[1] the folder above it.
REPO_ROOT = Path(__file__).resolve().parents[1]
# Only lowercase hex is accepted: no branch names, no "HEAD~1", nothing git could read as an option.
COMMIT_RE = re.compile(r"^[0-9a-f]{7,40}$")
RANGE_RE = re.compile(r"^([0-9a-f]{7,40})\.\.\.([0-9a-f]{7,40})$")  # Chapter 9: "base...head"
GIT_TIMEOUT = 20  # seconds
# Topic 8: caps on one tool output, in characters and in lines per read_file call.
MAX_CHARS = 6000
MAX_LINES = 200

# Topic 8: Chapter 2's --break demo sets this to False to show what happens
# when a 6,000-line file goes straight into the context.
CAPS_ENABLED = True

POLICY_PATH = REPO_ROOT / "policies" / "policy.md"
# Chapter 2's --break loop: a miss returns only "not found", with no list of
# valid IDs, so the model has nothing to correct itself with and keeps guessing.
POLICY_BARE_MISS = False


def target_repo() -> Path:
    """The repo under review: TARGET_REPO (default work/target), resolved against REPO_ROOT."""
    load_dotenv(REPO_ROOT / ".env")
    path = Path(os.environ.get("TARGET_REPO") or "work/target").expanduser()
    return path if path.is_absolute() else REPO_ROOT / path


def git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    """Run `git -C repo <args>` and return the finished process (stdout, stderr, returncode).

    check=False: a non-zero exit does not raise; callers look at returncode themselves."""
    # Topic 7: a list of arguments and no shell, so nothing is ever parsed
    # by a shell; a timeout, so a stuck git cannot hang the agent.
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True,
                          text=True, timeout=GIT_TIMEOUT, check=False)


def check_commit(commit: str) -> str:
    """Return `commit` unchanged if it is a hex SHA or a "sha...sha" range; else raise ValueError."""
    # Topic 7: git reads "--output=x" as an option, not a revision, and that
    # one writes a file. Only plain hex SHAs (or "sha...sha" ranges) reach git.
    if not isinstance(commit, str) or not (COMMIT_RE.match(commit) or RANGE_RE.match(commit)):
        raise ValueError(f"Not a commit SHA (7-40 lowercase hex characters) or base...head range: {commit!r}")
    return commit


def range_spec(base: str, head: str) -> str:
    """Build and check the "base...head" range string for two SHAs."""
    return check_commit(f"{base}...{head}")


def split_range(commit: str) -> tuple[str | None, str]:
    """"base...head" -> (base, head); a single SHA -> (None, sha)."""
    # found[1] and found[2] are the regex's two capture groups: base and head.
    found = RANGE_RE.match(check_commit(commit))
    return (found[1], found[2]) if found else (None, commit)


def _resolve(sha: str, repo: Path) -> str:
    """Expand a (possibly short) SHA to the full 40-character SHA, or raise ValueError."""
    # "sha^{commit}" asks git for a commit object specifically (not a tree or blob);
    # the doubled braces are how an f-string writes literal { and }.
    result = git(repo, "rev-parse", "--verify", "--quiet", f"{sha}^{{commit}}")
    if result.returncode != 0:
        raise ValueError(f"Commit {sha} not found in {repo}")
    return result.stdout.strip()


def resolve_commit(commit: str, repo: Path) -> str:
    """The full SHA files are read at: the commit itself, or a range's head."""
    return _resolve(split_range(commit)[1], repo)


def merge_base(commit: str, repo: Path) -> str | None:
    """For a range, where head's branch left base (what a pull request diffs against)."""
    base, head = split_range(commit)
    if base is None:
        return None
    result = git(repo, "merge-base", _resolve(base, repo), _resolve(head, repo))
    if result.returncode != 0:
        raise ValueError(f"{base} and {head} have no common ancestor in {repo}")
    return result.stdout.strip()


def diff_text(commit: str, repo: Path, *options: str) -> str:
    """The change under review: one commit's diff, or the merge base -> head diff of a range.

    `options` are extra git flags such as "--name-only". Raises RuntimeError if git fails."""
    base = merge_base(commit, repo)
    head = resolve_commit(commit, repo)
    # A range uses `git diff base head`; one commit uses `git show` with an empty
    # --format= so only the diff is printed, not the commit header.
    # --no-ext-diff ignores any external diff tool the repo's config might set up.
    args = ["diff", "--no-color", "--no-ext-diff", *options, base, head] if base else \
        ["show", "--no-color", "--no-ext-diff", "--format=", *options, head]
    result = git(repo, *args)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip())
    return result.stdout


def changed_files(commit: str, repo: Path) -> list[str]:
    """The paths the commit (or range) changed, one per list item."""
    return diff_text(commit, repo, "--name-only").split()


def safe_path(path: str, root: Path | None = None) -> str:
    """Return `path` relative to the repo root, or raise PermissionError."""
    # resolve() follows ".." and symlinks, so the check below compares real locations.
    root = (root or target_repo()).resolve()
    if not path or Path(path).is_absolute():
        raise PermissionError(f"Only relative paths inside the repo are allowed: {path!r}")
    # Topic 7: "../../etc/passwd" resolves outside the root and is refused.
    full = (root / path).resolve()
    if not full.is_relative_to(root):
        raise PermissionError(f"Path escapes the repository: {path!r}")
    return full.relative_to(root).as_posix()


def cap(text: str, max_chars: int = MAX_CHARS, enabled: bool | None = None) -> str:
    """Return `text`, cut to `max_chars` with a note saying what was cut if it is longer.

    enabled=None follows the module switch CAPS_ENABLED."""
    # Topic 8: never truncate silently. The note tells the model that it is
    # missing something and how to ask for it.
    if enabled is None:
        enabled = CAPS_ENABLED
    if not enabled or len(text) <= max_chars:
        return text
    cut = len(text) - max_chars
    return (text[:max_chars] + f"\n[truncated: {cut} of {len(text)} characters cut. Ask for a "
            "narrower range: read_file with start_line/end_line, or a more specific search_code pattern.]")


def make_reader(commit: str, repo: Path | None = None) -> Callable[[str], str | None]:
    """read_at_commit(path) -> file text at the commit, or None if missing/unsafe.

    The validator uses it to check findings against the same commit the tools read."""
    # Resolve the SHA once, here; the inner function remembers `repo` and `sha` (a closure).
    repo = Path(repo) if repo else target_repo()
    sha = resolve_commit(commit, repo)

    def read_at_commit(path: str) -> str | None:
        """The raw text of `path` at the commit, or None if it is missing or outside the repo."""
        try:
            rel = safe_path(path, repo)
        except PermissionError:
            return None
        # "git show <sha>:<path>" prints the file as stored in that commit.
        result = git(repo, "show", f"{sha}:{rel}")
        return result.stdout if result.returncode == 0 else None

    return read_at_commit


def make_tools(commit: str, repo: Path | None = None, caps: bool | None = None) -> list[Tool]:
    """The reviewer's three tools, all bound to one commit.

    `caps`=False turns output caps off (Chapter 2's demo); None follows CAPS_ENABLED.
    Each tool function is a closure over `repo`, `sha` and `commit`, so the model
    cannot choose a different commit: it can only pass a path or a pattern."""
    repo = Path(repo) if repo else target_repo()
    sha = resolve_commit(commit, repo)

    def get_diff() -> str:
        """The commit's full SHA, subject line and diff (capped). For a range: head SHA,
        a summary line, up to 20 commit subjects, then the combined diff."""
        # A single commit: --format=%H%n%s prints the full SHA, a newline, the subject.
        base = merge_base(commit, repo)
        if base is None:
            result = git(repo, "show", "--no-color", "--no-ext-diff", "--format=%H%n%s", sha)
            if result.returncode != 0:
                raise RuntimeError(result.stderr.strip())
            return cap(result.stdout, enabled=caps)
        # Chapter 9: a range. The first two lines keep their meaning: head SHA, then a subject.
        # "base..head" (two dots) in git log lists the commits reachable from head but not base.
        subjects = git(repo, "log", "--format=%s", f"{base}..{sha}").stdout.splitlines()
        header = f"{sha}\nChanges from {base[:12]} (merge base) to {sha[:12]}: {len(subjects)} commit(s)\n"
        listing = "".join(f"  - {s}\n" for s in subjects[:20])
        return cap(header + listing + "\n" + diff_text(commit, repo), enabled=caps)

    def read_file(path: str, start_line: int = 1, end_line: int = MAX_LINES) -> str:
        """Lines start_line..end_line of `path` at the commit, numbered, with a header line.

        At most MAX_LINES lines per call; a footer says how to ask for the rest."""
        # Read the whole file from git; a missing file becomes an error the model can read.
        rel = safe_path(path, repo)
        result = git(repo, "show", f"{sha}:{rel}")
        if result.returncode != 0:
            raise FileNotFoundError(f"{rel} does not exist at commit {sha[:7]}")
        # Check the requested range. int() accepts numbers the model sent as strings.
        lines = result.stdout.splitlines()
        start, end = int(start_line), int(end_line)
        if start < 1 or end < start:
            raise ValueError("Need 1 <= start_line <= end_line")
        if start > len(lines):
            return f"{rel} has only {len(lines)} lines"
        # Clamp the end: no more than MAX_LINES lines, and not past the end of the file.
        end = min(end, start + MAX_LINES - 1, len(lines))
        # Number each line, right-aligned to 4 characters ({n:>4}), like an editor gutter.
        body = "\n".join(f"{n:>4}  {lines[n - 1]}" for n in range(start, end + 1))
        # Topic 8: tell the model there is more and exactly how to get it.
        more = f"\n[{len(lines) - end} more lines: call read_file with start_line={end + 1}]" \
            if end < len(lines) else ""
        return cap(f"{rel} lines {start}-{end} of {len(lines)}\n{body}{more}", enabled=caps)

    def search_code(pattern: str) -> str:
        """Every line matching `pattern` at the commit, as "file:line:text" (capped)."""
        if not pattern:
            raise ValueError("pattern must not be empty")
        # git grep searches the commit's files, not the working tree. -n adds line numbers,
        # -I skips binary files; "--" with no paths after it means "search every file".
        # "-e" marks the pattern as a pattern even if it starts with "-".
        result = git(repo, "grep", "-n", "-I", "-e", pattern, sha, "--")
        # git grep exits 1 for "no matches", which is an answer, not an error.
        if result.returncode == 1:
            return f"No matches for {pattern!r} at {sha[:7]}"
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip())
        # git grep prefixes each hit with "<sha>:"; drop it so lines read "file:line:text".
        lines = [line.removeprefix(f"{sha}:") for line in result.stdout.splitlines()]
        return cap("\n".join(lines), enabled=caps)

    # The tool list. Each description and schema is all the model knows about the tool
    # (Topic 5), so they say when to use it and what limits apply.
    return [
        Tool("get_diff", "Show the reviewed commit: its SHA, subject line and full diff. "
             "Start here.", {"type": "object", "properties": {}}, get_diff),
        Tool("read_file", f"Read a file as it is at the reviewed commit, with line numbers. "
             f"At most {MAX_LINES} lines per call; use start_line/end_line for more.",
             {"type": "object", "properties": {
                 "path": {"type": "string", "description": "Path relative to the repo root"},
                 "start_line": {"type": "integer", "minimum": 1},
                 "end_line": {"type": "integer", "minimum": 1}},
              "required": ["path"]}, read_file),
        Tool("search_code", "Search all files at the reviewed commit (git grep, basic regex). "
             "Returns file:line:text.",
             {"type": "object", "properties": {"pattern": {"type": "string"}},
              "required": ["pattern"]}, search_code),
    ]


def policy_sections(path: Path = POLICY_PATH) -> dict[str, str]:
    """{"LOG-1": "## LOG-1: ...text...", ...} from the "## ID: title" headings."""
    # Walk the file line by line. A "## ID" heading starts a new section; every line
    # until the next heading (the heading included) is added to the current one.
    sections: dict[str, str] = {}
    current = None
    for line in path.read_text().splitlines():
        # IDs look like "LOG-1": capital letters, a hyphen, digits. \b stops at the word's end.
        match = re.match(r"^## ([A-Z]+-\d+)\b", line)
        if match:
            current = match.group(1)
            sections[current] = ""
        if current:
            sections[current] += line + "\n"
    return {key: text.strip() for key, text in sections.items()}


def get_policy(section: str, bare_miss: bool | None = None) -> str:
    """The text of one policy section, looked up by ID ("log-1" works too).

    On a miss: the list of valid IDs, or just "not found" when bare_miss is on."""
    # Normalise the ID the model sent: spaces and case should not cause a miss.
    sections = policy_sections()
    key = str(section).strip().upper()
    if key in sections:
        return sections[key]
    # Reads as: use bare_miss if given, otherwise the module switch POLICY_BARE_MISS.
    if POLICY_BARE_MISS if bare_miss is None else bare_miss:
        return "not found"
    # A useful miss names the valid choices, so the next call can be right.
    return f"No policy section {section!r}. Valid section IDs: {', '.join(sections)}"


def make_policy_tool(bare_miss: bool | None = None) -> Tool:
    """The get_policy tool. The lambda passes the model's `section` through and fixes bare_miss."""
    return Tool("get_policy", "Return the text of one section of the data-handling policy, by "
                "section ID (for example LOG-1). Cite the ID in compliance findings.",
                {"type": "object", "properties": {"section": {"type": "string"}},
                 "required": ["section"]},
                lambda section: get_policy(section, bare_miss))
