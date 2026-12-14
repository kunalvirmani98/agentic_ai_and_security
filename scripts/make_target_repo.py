"""Chapter 0 (course setup): build the target repo and its answer key.

Creates TARGET_REPO (default work/target) from scratch as its own git repo:
one commit for the clean base app in target_app/, then one commit per seed
in scripts/seeds.py. Writes the answer key to work/seeds.json.

    python scripts/make_target_repo.py      (or: python -m scripts.make_target_repo)
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

if __package__ in (None, ""):  # run as a file: make `scripts` importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from dotenv import load_dotenv  # noqa: E402

from scripts.seeds import SEEDS  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = REPO_ROOT / "target_app"
DEFAULT_KEY = REPO_ROOT / "work" / "seeds.json"
BASE_MESSAGE = "Initial clinic app"

# Fixed author, fixed dates and no user git config: every participant builds
# byte-identical commits, so SHAs in lab notes match on every machine.
# GIT_CONFIG_GLOBAL=/dev/null and GIT_CONFIG_NOSYSTEM=1 make git ignore ~/.gitconfig and the
# system config, so personal settings such as commit signing cannot change the commits.
GIT_ENV = {
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "Dana Okafor",
    "GIT_AUTHOR_EMAIL": "dana@clinic.example",
    "GIT_COMMITTER_NAME": "Dana Okafor",
    "GIT_COMMITTER_EMAIL": "dana@clinic.example",
}
FIRST_COMMIT_TIME = 1767603600  # 2026-01-05 09:00 UTC; one day per commit after


def target_path() -> Path:
    """Return the absolute path of the target repo: TARGET_REPO from .env, else work/target."""
    load_dotenv(REPO_ROOT / ".env")
    # expanduser() turns "~/x" into a home-directory path; a relative path is taken from the repo root.
    path = Path(os.environ.get("TARGET_REPO") or "work/target").expanduser()
    return path if path.is_absolute() else REPO_ROOT / path


def git(repo: Path, *args: str, when: int | None = None) -> str:
    """Run `git <args>` inside `repo` with the fixed identity; return its stdout, stripped.

    `when` (Unix seconds) pins the author and committer dates. A failing command raises
    subprocess.CalledProcessError.
    """
    # Start from the current environment and override only the git identity and config.
    env = {**os.environ, **GIT_ENV}
    if when is not None:
        env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = f"{when} +0000"
    # check=True raises on a non-zero exit; capture_output + text return stdout as a str.
    result = subprocess.run(["git", *args], cwd=repo, env=env,
                            check=True, capture_output=True, text=True)
    return result.stdout.strip()


def reset_dir(target: Path) -> None:
    """Delete a previous build, refusing anything that looks like a mistake."""
    target = target.resolve()
    # Never delete this course repo, any folder above it, or the home folder.
    if target == REPO_ROOT or target in REPO_ROOT.parents or target == Path.home():
        raise SystemExit(f"Refusing to delete {target}: check TARGET_REPO.")
    # Only delete an empty folder or an earlier git build, never some other folder full of files.
    if target.exists():
        if any(target.iterdir()) and not (target / ".git").is_dir():
            raise SystemExit(f"Refusing to delete {target}: not empty and not a git repo.")
        shutil.rmtree(target)
    target.mkdir(parents=True)


def commit(repo: Path, message: str, index: int) -> str:
    """Stage every change and commit it dated `index` days after the first commit; return the SHA."""
    # "add -A" stages new, changed and deleted files alike.
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", message, when=FIRST_COMMIT_TIME + index * 86400)
    # rev-parse HEAD prints the full 40-character SHA of the commit just made.
    return git(repo, "rev-parse", "HEAD")


def find_line(repo: Path, sha: str, file: str, pattern: str) -> int:
    """1-based line of the first line containing `pattern` in `file` at `sha`."""
    # "git show <sha>:<file>" prints the file as it was at that commit, whatever is checked out.
    for number, line in enumerate(git(repo, "show", f"{sha}:{file}").splitlines(), 1):
        if pattern in line:
            return number
    raise RuntimeError(f"Pattern {pattern!r} not found in {file} at {sha[:7]}")


def build(target: Path | None = None, key_path: Path = DEFAULT_KEY) -> dict:
    """Build the repo and answer key; return {"target", "base", "seeds"}."""
    target = target or target_path()
    reset_dir(target)
    # app_context.json is served by the Chapter 4 app-context MCP server and
    # stays out of the reviewed repo, so a commit cannot rewrite its own rules.
    shutil.copytree(TEMPLATE, target, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.db",
                                                  "app_context.json"))
    # A new repo on branch main, with the clean base app as its first commit.
    git(target, "init", "-q", "-b", "main")
    base = commit(target, BASE_MESSAGE, 0)

    # Apply each seed in order and commit it; seeds build on one another.
    entries = []
    for index, seed in enumerate(SEEDS, 1):
        seed.apply(target)
        sha = commit(target, seed.message, index)
        # diff-tree lists the files this one commit touched (-r recurses into folders).
        files = git(target, "diff-tree", "--no-commit-id", "--name-only", "-r", sha)
        # Turn each Expected into a dict and add the line number the pattern is on at this commit.
        expected = []
        for item in seed.expected:
            fields = asdict(item)
            line = find_line(target, sha, item.file, item.pattern)
            expected.append({"file": item.file, "line": line, **fields})
        entries.append({"id": seed.id, "sha": sha, "message": seed.message,
                        "files": files.splitlines(), "expected": expected,
                        "purpose": seed.purpose})

    # Save the answer key that sha.py and score.py read.
    key_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.write_text(json.dumps(entries, indent=2) + "\n")
    return {"target": target, "base": base, "seeds": entries}


def main() -> None:
    """Command-line entry: build the target repo and print a table of seeds, SHAs and what each plants."""
    result = build()
    summaries = {seed.id: seed.summary for seed in SEEDS}
    print(f"Built {result['target']} (base {result['base'][:7]})")
    print(f"Answer key: {DEFAULT_KEY}\n")
    # {value:<18} left-aligns the value in an 18-character column.
    print(f"{'id':<18} {'sha':<8} plants")
    for entry in result["seeds"]:
        print(f"{entry['id']:<18} {entry['sha'][:7]:<8} {summaries[entry['id']]}")


if __name__ == "__main__":
    main()
