"""Chapter 9, Topic 90: publish the target repo to GitHub and/or Bitbucket, one seed per branch.

    python -m scripts.publish_target --github OWNER/REPO --bitbucket WORKSPACE/REPO [--https] [--dry-run]

Builds work/publish from work/target (run scripts/make_target_repo.py first):
- main         = the initial clinic app + the CI files and pre-commit config
                 (ci/github/review.yml, ci/bitbucket/bitbucket-pipelines.yml,
                 ci/pre-commit/.pre-commit-config.yaml);
- seed/<id>    = main + that seed's change alone (cherry-picked, or the seed
                 function re-applied when the pick does not apply cleanly), so
                 each pull request isolates one seed.
Then pushes main and every seed branch with YOUR git credentials (SSH by
default). Each remote must already exist and be empty: nothing is forced.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

from scripts.make_target_repo import DEFAULT_KEY, FIRST_COMMIT_TIME, git, reset_dir, target_path
from scripts.seed_tools import SeedError
from scripts.seeds import SEEDS

REPO_ROOT = Path(__file__).resolve().parents[1]
# Course file -> where it goes in the published repo.
CI_FILES = {"ci/github/review.yml": ".github/workflows/review.yml",
            "ci/bitbucket/bitbucket-pipelines.yml": "bitbucket-pipelines.yml",
            "ci/pre-commit/.pre-commit-config.yaml": ".pre-commit-config.yaml"}
CI_MESSAGE = "Add CI security review and pre-commit checks"


def commit_all(repo: Path, message: str, index: int) -> str:
    """Stage every change and commit it with a fixed date (`index` days in); return the new SHA."""
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", message, when=FIRST_COMMIT_TIME + index * 86400)
    return git(repo, "rev-parse", "HEAD")


def seed_branch(repo: Path, seed, sha: str, index: int) -> str:
    """seed/<id> from main with only this seed's change. Returns how it was made."""
    # "checkout -B" creates the branch at main, or resets it there if it already exists.
    git(repo, "checkout", "-q", "-B", f"seed/{seed.id}", "main")
    # First try: copy the seed's original commit onto main (--allow-empty also accepts a commit
    # that was empty to begin with). A conflict makes git fail, so undo the half-done pick.
    try:
        git(repo, "cherry-pick", "--allow-empty", sha)
        return "cherry-pick"
    except subprocess.CalledProcessError:
        git(repo, "cherry-pick", "--abort")
    seed.apply(repo)  # the seed was written against earlier seeds' text: apply it to main's
    commit_all(repo, seed.message, index)
    return "re-applied"


def build(target: Path, out: Path, key_path: Path = DEFAULT_KEY) -> dict:
    """Make the publishable repo at `out` from the built target repo: main plus one branch per seed.

    Returns {"repo", "main", "branches": {branch: how it was made}, "skipped": {seed id: why}}.
    """
    # The answer key gives each seed's commit SHA in work/target.
    key = {entry["id"]: entry for entry in json.loads(key_path.read_text())}
    reset_dir(out)
    out.rmdir()  # git clone wants to create it
    # --no-hardlinks copies the object files instead of sharing them with work/target.
    git(REPO_ROOT, "clone", "-q", "--no-hardlinks", str(target), str(out))
    # main = the root commit (the one with no parents: the clean app) plus the CI files.
    base = git(out, "rev-list", "--max-parents=0", "HEAD").split()[-1]
    git(out, "checkout", "-q", "-B", "main", base)
    for source, dest in CI_FILES.items():
        (out / dest).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO_ROOT / source, out / dest)
    main = commit_all(out, CI_MESSAGE, 1)
    # One branch per seed; a seed that cannot be applied on its own is skipped, not fatal.
    branches, skipped = {}, {}
    for index, seed in enumerate(SEEDS, 2):
        try:
            branches[f"seed/{seed.id}"] = seed_branch(out, seed, key[seed.id]["sha"], index)
        except (SeedError, subprocess.CalledProcessError, KeyError) as exc:
            git(out, "reset", "-q", "--hard")  # throw away a half-applied seed
            skipped[seed.id] = f"{type(exc).__name__}: {exc}"
    # Tidy up: keep only main and the seed branches, and drop the remote the clone came from.
    git(out, "checkout", "-q", "main")
    for name in git(out, "branch", "--format=%(refname:short)").split():
        if name != "main" and name not in branches:
            git(out, "branch", "-q", "-D", name)  # e.g. the clone's old default branch
    git(out, "remote", "remove", "origin")  # the clone's origin is work/target, never a push target
    return {"repo": out, "main": main, "branches": branches, "skipped": skipped}


def remote_url(host: str, path: str, https: bool) -> str:
    """Build the push URL for OWNER/REPO on `host`, as SSH (git@host:...) or HTTPS."""
    # Exactly one "/", and no leading "-" that git could read as a command-line option.
    if not path.count("/") == 1 or path.startswith("-"):
        raise SystemExit(f"Expected OWNER/REPO, got {path!r}")
    return f"https://{host}/{path}.git" if https else f"git@{host}:{path}.git"


def push(repo: Path, url: str, branches: list[str]) -> None:
    """Plain git (your config and credentials); refuses a remote that already has refs."""
    # "ls-remote" lists the refs (branches, tags) a remote has; a new empty repo prints nothing.
    existing = subprocess.run(["git", "ls-remote", url], cwd=repo, capture_output=True, text=True)
    if existing.returncode != 0:
        raise SystemExit(f"Cannot reach {url}: {existing.stderr.strip()}")
    if existing.stdout.strip():
        raise SystemExit(f"{url} is not empty; create an empty repository and try again.")
    # Push main and every seed branch in one go; check=True raises if the push fails.
    subprocess.run(["git", "push", "--quiet", url, "main", *branches], cwd=repo, check=True)


# Printed after a push: the settings this script cannot make for you.
NEXT_STEPS = """
Next, by hand:
GitHub ({github}):
  1. Settings > Secrets and variables > Actions: secret ANTHROPIC_API_KEY; variables REVIEW_MODEL,
     PLANNER_MODEL, VERIFIER_MODEL. (OpenRouter instead: variable LLM_PROVIDER=openrouter and
     secret OPENROUTER_API_KEY.)
  2. Settings > Branches: protect main, require the status check "agentic-review" (and the
     "review" job) to pass before merging; require a pull request.
  3. Edit config/gate.yaml in the course repo (overrides.allowed_users) to name who may accept risk.
  4. Open pull requests from seed/pickle (expect a FAIL) and seed/safe_refactor (expect a PASS).
Bitbucket ({bitbucket}):
  1. Repository settings > Pipelines: enable Pipelines; repository variables ANTHROPIC_API_KEY
     (secured; or LLM_PROVIDER=openrouter and OPENROUTER_API_KEY), REVIEW_MODEL, PLANNER_MODEL,
     VERIFIER_MODEL; optional BITBUCKET_ACCESS_TOKEN
     (secured, a repository access token with pull request write) for the PR comment.
  2. Repository settings > Branch restrictions: on main, require passing builds and a pull request.
  3. Open pull requests from seed/pickle and seed/safe_refactor.
"""


def main(argv: list[str] | None = None) -> int:
    """Command-line entry: build work/publish, push it to the named hosts, print the next steps."""
    parser = argparse.ArgumentParser(description="Publish work/target with one branch per seed.")
    parser.add_argument("--github", metavar="OWNER/REPO")
    parser.add_argument("--bitbucket", metavar="WORKSPACE/REPO")
    parser.add_argument("--https", action="store_true", help="push over HTTPS instead of SSH")
    parser.add_argument("--dry-run", action="store_true", help="build work/publish, push nothing")
    parser.add_argument("--out", type=Path, default=REPO_ROOT / "work" / "publish")
    args = parser.parse_args(argv)
    if not (args.github or args.bitbucket or args.dry_run):
        parser.error("give --github and/or --bitbucket (or --dry-run)")
    # Build and report what was made; skipped seeds go to stderr.
    result = build(target_path(), args.out)
    print(f"Built {result['repo']}: main + {len(result['branches'])} seed branches")
    for branch, how in result["branches"].items():
        print(f"  {branch:28} {how}")
    for seed_id, why in result["skipped"].items():
        print(f"  SKIPPED seed/{seed_id}: {why}", file=sys.stderr)
    if args.dry_run:
        return 0
    # Push to each host that was named on the command line.
    for host, path in (("github.com", args.github), ("bitbucket.org", args.bitbucket)):
        if path:
            url = remote_url(host, path, args.https)
            push(result["repo"], url, list(result["branches"]))
            print(f"Pushed main and {len(result['branches'])} branches to {url}")
    print(NEXT_STEPS.format(github=args.github or "not used", bitbucket=args.bitbucket or "not used"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
