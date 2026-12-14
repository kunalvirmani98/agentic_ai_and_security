"""Chapter 5, Topic 51: scanner signals for the changed files at a commit.

Scanners are fast, repeatable and immune to "this was audited" comments,
but they know nothing about reachability or intent. Their hits go to the
checker as hints, and afterwards serve as a cross-check: a high-severity
hit that no reviewer finding explains goes to a human (Topic 51d).

Bandit always runs. Semgrep runs only if it is installed, and only with the
local rules in semgrep_rules/: never a registry config, never the network.
Both see the files as they are at the commit, extracted to a temp dir, and
only hits on lines the commit touched are kept.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from reviewer.context import changed_lines, enclosing_function, functions
from reviewer.tools import REPO_ROOT, changed_files, git, resolve_commit, safe_path, target_repo

RULES_DIR = REPO_ROOT / "semgrep_rules"
CROSS_CHECK_WINDOW = 3
# Each scanner's own severity words, mapped onto the review's severities.
BANDIT_SEVERITY = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
SEMGREP_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}


def extract(sha: str, repo: Path, files: list[str], folder: Path) -> list[str]:
    """Write each file as it is at `sha` into `folder`, keeping its path. Returns the files written."""
    written = []
    for file in files:
        shown = git(repo, "show", f"{sha}:{safe_path(file, repo)}")
        if shown.returncode == 0:  # deleted files have nothing to scan
            (folder / file).parent.mkdir(parents=True, exist_ok=True)
            (folder / file).write_text(shown.stdout)
            written.append(file)
    return written


def run_bandit(folder: Path) -> list[dict]:
    """Run Bandit over `folder`; return its hits as signal dicts with repo-relative paths."""
    # sys.executable -m bandit: the Bandit installed in this same Python environment.
    # -r recurse, -q quiet, -f json machine-readable output; check=False because
    # Bandit exits non-zero whenever it finds something.
    result = subprocess.run([sys.executable, "-m", "bandit", "-r", "-q", "-f", "json", str(folder)],
                            capture_output=True, text=True, timeout=120, check=False)
    # Bandit's JSON: {"results": [{"test_id": "B608", "filename", "line_number",
    # "issue_severity": "MEDIUM", "issue_confidence", "issue_text", ...}], ...}.
    items = json.loads(result.stdout or "{}").get("results", [])
    return [{"tool": "bandit", "rule_id": i["test_id"],
             "file": Path(i["filename"]).relative_to(folder).as_posix(), "line": i["line_number"],
             "severity": BANDIT_SEVERITY.get(i["issue_severity"], "low"),
             "message": f"{i['issue_text']} (confidence {i['issue_confidence'].lower()})"} for i in items]


def run_semgrep(folder: Path) -> list[dict]:
    """Run Semgrep with the local rules over `folder`; [] if Semgrep or the rules are missing."""
    if shutil.which("semgrep") is None or not RULES_DIR.is_dir():
        return []  # optional: skip cleanly
    # Switch off metrics and the version check (both by flag and by environment),
    # so Semgrep makes no network calls.
    env = {**os.environ, "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"}
    result = subprocess.run(["semgrep", "scan", "--config", str(RULES_DIR), "--json", "--quiet",
                             "--metrics=off", "--disable-version-check", str(folder)],
                            capture_output=True, text=True, timeout=300, check=False, env=env)
    try:
        items = json.loads(result.stdout).get("results", [])
    except json.JSONDecodeError:
        return []
    # Semgrep's JSON: {"results": [{"check_id": "<dotted rule path>", "path",
    # "start": {"line", "col"}, "extra": {"severity": "ERROR", "message"}}, ...]}.
    # The rule ID is the last dotted part of check_id. resolve() on both paths makes
    # relative_to() work even if one goes through a symlink (on macOS, /var is one).
    return [{"tool": "semgrep", "rule_id": i["check_id"].rsplit(".", 1)[-1],
             "file": Path(i["path"]).resolve().relative_to(folder.resolve()).as_posix(),
             "line": i["start"]["line"], "severity": SEMGREP_SEVERITY.get(i["extra"]["severity"], "low"),
             "message": i["extra"]["message"]} for i in items]


def touched_lines(sha: str, repo: Path) -> dict[str, set[int]]:
    """Lines the commit changed, plus every line of a function it changed.

    Scanning a whole file reports every old problem in it again on every
    commit; those were not introduced here and would drown the new ones.
    """
    touched: dict[str, set[int]] = {}
    head = resolve_commit(sha, repo)  # Chapter 9: sha may be a base...head range
    for file, change in changed_lines(sha, repo).items():
        lines = set(change["added"])
        # In Python files, widen each change (added or removed line) to its whole enclosing function.
        if file.endswith(".py"):
            source = git(repo, "show", f"{head}:{file}").stdout
            parsed = functions(source)
            for position in change["added"] | {pos for pos, _ in change["removed"]}:
                func = enclosing_function(source, position, parsed)
                if func:
                    lines.update(range(func["start"], func["end"] + 1))
        touched[file] = lines
    return touched


def collect_signals(commit: str, repo: Path | None = None) -> list[dict]:
    """[{tool, rule_id, file, line, severity, message}] on the lines this commit touched."""
    repo = Path(repo) if repo else target_repo()
    sha = resolve_commit(commit, repo)
    # Scan a temporary copy of the changed files at the commit. The `with`
    # block deletes the folder afterwards, so the scans must run inside it.
    with tempfile.TemporaryDirectory(prefix="signals-") as tmp:
        folder = Path(tmp)
        if not extract(sha, repo, changed_files(commit, repo), folder):
            return []
        found = run_bandit(folder) + run_semgrep(folder)
    # Keep only hits on touched lines, in a stable order.
    touched = touched_lines(commit, repo)
    found = [s for s in found if s["line"] in touched.get(s["file"], set())]
    return sorted(found, key=lambda s: (s["file"], s["line"], s["tool"], s["rule_id"]))


def format_signals(signals: list[dict]) -> str:
    """The signals as a text block for the checker's first message, one hit per line."""
    if not signals:
        return "Scanner signals: none for the changed files."
    lines = [f"- {s['tool']} {s['rule_id']} {s['file']}:{s['line']} [{s['severity']}] {s['message']}"
             for s in signals]
    return "Scanner signals (hints, not verdicts):\n" + "\n".join(lines)


def near(a: dict, b: dict, window: int = CROSS_CHECK_WINDOW) -> bool:
    """True if two items (signals or findings) are in the same file within `window` lines."""
    return a.get("file") == b.get("file") and abs(a.get("line", 0) - b.get("line", 0)) <= window


def cross_check(signals: list[dict], kept: list[dict]) -> list[dict]:
    """Topic 51d: high/critical signals no kept finding explains become needs-human items."""
    flagged = []
    for s in signals:
        if s["severity"] in ("high", "critical") and not any(near(s, f) for f in kept):
            # Shaped like a finding, so it merges and reports like one. The
            # "uncertain" verification says no model has judged it.
            flagged.append({
                "file": s["file"], "line": s["line"], "severity": s["severity"], "category": "security",
                "title": f"{s['tool']} {s['rule_id']}: {s['message']}"[:120], "evidence": "",
                "recommendation": "A scanner flagged this and no confirmed finding covers it. "
                                  "A human should decide whether it is real.",
                "confidence": 0.0, "cwe": None, "source": s["tool"], "signals": [s["rule_id"]],
                "verification": {"verdict": "uncertain", "reason": "scanner disagreement",
                                 "confidence": 0.0, "tokens": 0}})
    return flagged
