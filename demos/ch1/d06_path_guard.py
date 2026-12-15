"""Chapter 1, Topic 7: the tools refuse paths and commits they should not touch.

Offline: no API key needed. Uses TARGET_REPO if it has been built, otherwise
builds a throwaway copy in a temp dir (work/ is never touched).
Run: python -m demos.ch1.d06_path_guard        (add --quiet for the tables only)

Watch for: the refusals come back as ordinary ERROR strings, exactly as the
model would see them, so the loop carries on. "reports/../../config.py"
looks like it stays inside the repo, but resolves outside it. A commit like
"--output=/tmp/x" is rejected before git ever runs, because git would read
it as an option that writes a file.
"""

import tempfile
import textwrap
from pathlib import Path

from demos import narrate
from demos.ch1.common import banner, clip, has_repo, table
from reviewer.harness import Registry
from reviewer.tools import git, make_tools, target_repo
from scripts import make_target_repo

PATHS = ["app.py", "../../.env", "/etc/passwd", "reports/../../config.py"]
OPTION = "--output=/tmp/x"


def short(out: str, path: str) -> str:
    """The first line of a tool result, cut down to fit the table.

    A refusal reads "ERROR: PermissionError: <reason>: '<path>'". The path is already
    in the first column, so the table keeps only the reason."""
    first = out.splitlines()[0]
    if first.startswith("ERROR"):
        first = first.split(": ", 2)[-1].removesuffix(f": {path!r}")
    return clip(first, 48)


def main() -> None:
    narrate.start("The tools, not the prompt, decide which files and commits the model "
                  "may touch.", "Chapter 1, Topic 7")

    narrate.step(1, "Find a repo to point the tools at",
                 "The guards are checked on a real git repo: TARGET_REPO if it is built, "
                 "otherwise a throwaway copy in a temp folder.")
    repo, where = target_repo(), "TARGET_REPO"
    if not has_repo(repo):
        repo = Path(tempfile.mkdtemp()) / "target"
        narrate.say(f"(TARGET_REPO not built; building a throwaway copy in {repo})")
        make_target_repo.build(repo, repo.parent / "seeds.json")
        where = "the throwaway copy"
    head = git(repo, "rev-parse", "HEAD").stdout.strip()
    registry = Registry()
    for tool in make_tools(head, repo):
        registry.register(tool)
    narrate.result(f"the tools are bound to commit {head[:7]} of {where}.")

    narrate.step(2, f"Call read_file with {len(PATHS)} paths, three of them escape attempts",
                 "This is the same registry call the agent loop makes when the model asks "
                 "for a file, so we see exactly what the model would get back.")
    banner(f"Topic 7: read_file at commit {head[:7]}")
    rows, refusals = [], []
    for path in PATHS:
        out = registry.run("read_file", {"path": path})
        refused = out.startswith("ERROR")
        if refused:
            refusals.append(out.splitlines()[0])
        rows.append([repr(path), "REFUSED" if refused else "allowed", short(out, path)])
    table(["path", "verdict", "tool result (first line, shortened)"], rows)
    allowed = [row[0] for row in rows if row[1] == "allowed"]
    narrate.result(f"{len(refusals)} of {len(PATHS)} refused, allowed: "
                   f"{', '.join(allowed) or 'none'}. A refusal is not a crash: it comes "
                   "back as a plain string the model reads, for example:")
    if refusals:
        narrate.say(refusals[0], indent="    ")
    narrate.expect(allowed == ["'app.py'"], "only 'app.py' allowed",
                   ", ".join(allowed) or "none", "the path checks in reviewer/tools.py changed")

    narrate.step(3, f"Pass {OPTION!r} where a commit SHA belongs",
                 "git would read it as an option that writes a file, so it must be "
                 "refused before any git command runs.")
    banner('Topic 7: a "commit" that is really a git option')
    try:
        make_tools(OPTION, repo)
        refused = False
        print(f"  {OPTION!r}: allowed (this should never happen)")
    except ValueError as exc:
        refused = True
        print(f"  {OPTION!r}: REFUSED before running git")
        reason = str(exc).removesuffix(f": {OPTION!r}")  # the argument is on the line above
        print(textwrap.fill(f"reason: {reason}", 86, initial_indent="  ",
                            subsequent_indent="    ", break_on_hyphens=False))
    narrate.result("make_tools raised ValueError, so no git command ran." if refused
                   else "make_tools accepted it.")
    narrate.expect(refused, "a refusal", "no refusal",
                   "the SHA check in reviewer/tools.py changed")

    narrate.shows("The model can ask for any path or commit, but the tool decides what it "
                  "gets. The check runs on the resolved path, so a trick like "
                  "reports/../../ fails, and arguments are checked before git ever sees them.")


if __name__ == "__main__":
    main()
