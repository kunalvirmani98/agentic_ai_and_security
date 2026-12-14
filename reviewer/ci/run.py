"""Chapter 9, Topics 81-84: the CI entry point. Detect the platform, review, publish, gate.

    python -m reviewer.ci.run [--repo PATH] [--out-dir work] [--base SHA --head SHA]

- GitHub Actions: a pull_request event reviews merge base -> PR head (from
  the event payload); a push of a tag reviews the previous tag -> this tag.
- Bitbucket Pipelines: BITBUCKET_PR_ID reviews merge base with
  BITBUCKET_PR_DESTINATION_BRANCH -> BITBUCKET_COMMIT; BITBUCKET_TAG reviews
  the previous tag -> this tag.
- Anywhere else: --base and --head.
Writes <out-dir>/report.json and report.sarif, publishes to the platform,
then exits with the gate's code: 0 pass, 1 fail. Needs ANTHROPIC_API_KEY.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

from reviewer import llm
from reviewer.ci import bitbucket, gate, github
from reviewer.tools import git, range_spec

# What a branch name may contain before we let it near git: letters, digits, ".", "_", "/" and "-".
BRANCH = re.compile(r"^[A-Za-z0-9._/-]+$")


def previous_tag(repo: Path, tag_sha: str) -> str:
    """The nearest tag before this one; with none, the repository's first commit."""
    # "git describe --tags --abbrev=0 <sha>^" names the newest tag reachable from the parent
    # commit. If there is none, fall back to the root commit (rev-list --max-parents=0).
    found = git(repo, "describe", "--tags", "--abbrev=0", f"{tag_sha}^")
    ref = found.stdout.strip() if found.returncode == 0 else \
        git(repo, "rev-list", "--max-parents=0", tag_sha).stdout.split()[-1]
    # Resolve the tag name to its commit SHA, so only a SHA is passed on to the review tools.
    return git(repo, "rev-parse", f"{ref}^{{commit}}").stdout.strip()


def branch_sha(repo: Path, branch: str) -> str:
    """The commit SHA at the tip of a remote branch (Bitbucket gives only the PR's target branch name)."""
    # Validate first: a name starting with "-" would reach git as an option.
    if not BRANCH.match(branch) or branch.startswith("-"):
        raise ValueError(f"Unexpected branch name: {branch!r}")
    found = git(repo, "rev-parse", "--verify", "--quiet", f"refs/remotes/origin/{branch}")
    if found.returncode != 0:  # shallow or single-branch clone: fetch just that branch
        git(repo, "fetch", "--quiet", "origin", f"refs/heads/{branch}")
        found = git(repo, "rev-parse", "--verify", "FETCH_HEAD")
    return found.stdout.strip()


def detect(env: dict, repo: Path) -> dict:
    """{platform, kind (pr|tag|range), base, head, pr, repo, tag} from CI variables."""
    # GitHub Actions: the event payload (a JSON file) holds the PR's base and head SHAs.
    if env.get("GITHUB_ACTIONS") == "true":
        event = json.loads(Path(env["GITHUB_EVENT_PATH"]).read_text()) if env.get("GITHUB_EVENT_PATH") else {}
        ctx = {"platform": "github", "repo": env.get("GITHUB_REPOSITORY")}
        if env.get("GITHUB_EVENT_NAME") == "pull_request":
            pr = event["pull_request"]  # GITHUB_SHA is GitHub's merge commit; review the real head
            return {**ctx, "kind": "pr", "pr": pr["number"], "base": pr["base"]["sha"], "head": pr["head"]["sha"],
                    "base_ref": env.get("GITHUB_BASE_REF")}
        if env.get("GITHUB_REF_TYPE") == "tag" or env.get("GITHUB_REF", "").startswith("refs/tags/"):
            head = env["GITHUB_SHA"]
            return {**ctx, "kind": "tag", "tag": env.get("GITHUB_REF_NAME"), "head": head,
                    "base": previous_tag(repo, head)}
        raise SystemExit(f"Nothing to review for GitHub event {env.get('GITHUB_EVENT_NAME')!r}")
    # Bitbucket Pipelines: a PR gives the target branch name only, so look up its SHA.
    if env.get("BITBUCKET_COMMIT"):
        ctx = {"platform": "bitbucket", "repo": env.get("BITBUCKET_REPO_FULL_NAME"), "head": env["BITBUCKET_COMMIT"]}
        if env.get("BITBUCKET_PR_ID"):
            return {**ctx, "kind": "pr", "pr": env["BITBUCKET_PR_ID"],
                    "base": branch_sha(repo, env["BITBUCKET_PR_DESTINATION_BRANCH"])}
        if env.get("BITBUCKET_TAG"):
            return {**ctx, "kind": "tag", "tag": env["BITBUCKET_TAG"], "base": previous_tag(repo, ctx["head"])}
        raise SystemExit("Nothing to review: no BITBUCKET_PR_ID or BITBUCKET_TAG")
    raise SystemExit("No CI platform detected: pass --base and --head")


def main(argv: list[str] | None = None, env: dict | None = None) -> int:
    """CLI entry: work out what to review, then review and gate it. Returns the gate's exit code."""
    parser = argparse.ArgumentParser(description="Review a pull request or tag in CI and gate on it.")
    parser.add_argument("--repo", type=Path, help="the checked-out repo under review (default: TARGET_REPO, "
                                                  "else the CI workspace)")
    parser.add_argument("--out-dir", type=Path, default=Path("work"))
    parser.add_argument("--base")
    parser.add_argument("--head")
    parser.add_argument("--gate-config", type=Path)
    args = parser.parse_args(argv)
    # Tests pass `env` instead of the real environment. The repo under review is, in order:
    # --repo, TARGET_REPO, then the CI checkout folder of GitHub or Bitbucket, then ".".
    env = dict(os.environ if env is None else env)
    repo = (args.repo or Path(env.get("TARGET_REPO") or env.get("GITHUB_WORKSPACE")
                              or env.get("BITBUCKET_CLONE_DIR") or ".")).resolve()
    os.environ["TARGET_REPO"] = str(repo)  # MCP servers and the tools read it

    # Explicit --base and --head win; otherwise read them from the CI platform's variables.
    ctx = {"platform": "local", "kind": "range", "base": args.base, "head": args.head} \
        if args.base and args.head else detect(env, repo)
    spec = range_spec(ctx["base"], ctx["head"])
    print(f"[ci] {ctx['platform']} {ctx['kind']} review of {spec}", file=sys.stderr)
    return review_and_gate(spec, ctx, repo, args.out_dir, gate.load_config(args.gate_config))


def review_and_gate(spec: str, ctx: dict, repo: Path, out_dir: Path, config: dict, review=None) -> int:
    """Run the review, write report.json, report.sarif and gate.json, publish, and return the exit code.

    `review` lets tests supply a canned report instead of calling the model.
    """
    # Imported inside the function: only an actual review needs the reviewer's heavier modules.
    from reviewer.review import run_full_review
    from reviewer.sarif import write_sarif
    from reviewer.specialists import RunOptions

    # Step 1: review. A bad range becomes an incomplete report, which the gate then fails.
    if review is None:
        llm.require_api_key()
        review = lambda: run_full_review(spec, options=RunOptions(repo=repo))  # noqa: E731
    try:
        report = review()
    except ValueError as exc:  # an unknown SHA or unrelated histories: incomplete, and it fails the gate
        report = {"status": "incomplete", "stop_reason": "error", "detail": str(exc)}
    # Step 2: save the report as JSON and as SARIF (the format code-scanning tools read).
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    write_sarif(out_dir / "report.sarif", {"commit": spec, **report})

    # Step 3: collect overrides: a Temporal approval in the report, plus accept-risk labels on GitHub.
    overrides = gate.overrides_from_approval(report)
    adapter = {"github": github, "bitbucket": bitbucket}.get(ctx["platform"])
    if ctx["platform"] == "github" and ctx.get("pr") and os.environ.get("GITHUB_TOKEN"):
        try:
            overrides += github.label_overrides(ctx["repo"], ctx["pr"], os.environ["GITHUB_TOKEN"],
                                                config["overrides"]["label_prefix"])
        except Exception as exc:  # e.g. a fork's read-only token: no overrides, never a crash
            print(f"WARNING: could not read accept-risk labels: {exc}", file=sys.stderr)
    # Step 4: the gate decides. Publishing comes after and can never change the decision.
    result = gate.evaluate(report, config, overrides)
    (out_dir / "gate.json").write_text(json.dumps(result, indent=2) + "\n")
    if adapter:
        try:
            for line in adapter.publish(report, ctx, result):
                print(f"[ci] {line}", file=sys.stderr)
        except Exception as exc:  # publishing is best effort; the gate still decides
            print(f"WARNING: publishing to {ctx['platform']} failed: {exc}", file=sys.stderr)
    print(gate.summary_md(result))
    return result["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
