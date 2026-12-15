"""Chapter 5, Topic 45: what a diff hunk hides, and what the context pack adds. Offline.

Run: python -m demos.ch5.d01_ast_context        (add --quiet for the output only)

Left: the raw diff hunk for the sqli seed (git's usual 3 lines of context),
which is all a diff-only reviewer sees. Right: the context pack that
reviewer/context.py builds with tree-sitter.

Watch for:
- Here the 3 context lines happen to include `term = request.args...` and
  @login_required. That is luck of distance: the list at the end is worked
  out from the changed lines alone (git diff -U0). The pack never depends
  on luck; it always has the whole function with its decorators.
- The route path, what db.get_db() is, and who calls search() are outside
  any hunk. Reachability changes severity.
- Callee signatures and call sites come from the syntax tree at the commit,
  not from the working tree and not from a guess.
"""

import re
import textwrap

from demos import narrate
from demos.ch1.common import banner, target_and_key
from reviewer.context import (PACK_LIMIT, build_pack, callees, enclosing_function, find_callers,
                              short_name, signature)
from reviewer.tools import git

WIDTH = 41  # two columns plus " | " and the indent stay under 90 characters on a projector


def column(text: str) -> list[str]:
    """Wrap each line to the column width; continuation lines are indented, so nothing
    is cut off and a reader can still tell where a source line really ends."""
    lines = []
    for line in text.splitlines():
        lines += textwrap.wrap(line, WIDTH, subsequent_indent="      ",
                               drop_whitespace=False) or [""]
    return lines


def side_by_side(left: str, right: str) -> None:
    a, b = column(left), column(right)
    print(f"  {'RAW DIFF HUNK':<{WIDTH}} | CONTEXT PACK\n  {'-' * WIDTH}-+-{'-' * WIDTH}")
    for i in range(max(len(a), len(b))):
        x = a[i] if i < len(a) else ""
        y = b[i] if i < len(b) else ""
        print(f"  {x:<{WIDTH}} | {y}".rstrip())


def unknowns(hunk: str, source: str, line: int, sha: str, repo) -> list[str]:
    func = enclosing_function(source, line)
    added = [l[1:] for l in hunk.splitlines() if l.startswith("+") and not l.startswith("+++")]
    out = []
    for deco in (l.strip() for l in func["text"].splitlines() if l.strip().startswith("@")):
        if deco not in hunk:
            out.append(f"Decorator {deco}: not in the hunk. It decides who can reach this code.")
    for name in sorted(set(re.findall(r"\{(\w+)\}", " ".join(added)))):
        assigned = [l.strip() for l in func["text"].splitlines() if re.match(rf"\s*{name}\s*=", l)]
        if assigned and assigned[0] not in hunk:
            out.append(f"Where does `{name}` come from? Not in the hunk. The pack shows: {assigned[0]}")
    for called in callees(func["node"]):
        where = signature(sha, repo, short_name(called))
        if where and f"def {short_name(called)}(" not in hunk:
            out.append(f"What is {called}()? Not in the hunk. The pack shows: {where}")
    callers = find_callers(sha, func["name"], repo=repo)
    out.append(f"Who calls {func['name']}()? Not in the hunk. The pack shows: "
               + (", ".join(f"{c['file']}:{c['line']}" for c in callers) or
                  "no Python caller; Flask calls it for its @app.route"))
    return out


def main() -> None:
    narrate.start("A diff hunk hides who can reach the changed code; the context pack "
                  "adds the whole function, what it calls and who calls it.",
                  "Chapter 5, Topic 45")
    repo, key = target_and_key()
    entry = next(e for e in key if e["id"] == "sqli")
    sha, line = entry["sha"], entry["expected"][0]["line"]

    narrate.step(1, f"Put the sqli seed's diff hunk next to its context pack ({sha[:7]})",
                 "Left is all a diff-only reviewer sees: the changed lines plus git's 3 "
                 "lines of context. Right is what reviewer/context.py builds from the "
                 "syntax tree at the commit. Long lines wrap onto an indented next line.")
    hunk = git(repo, "show", "--no-color", "--format=", "-U3", sha, "--", "app.py").stdout
    hunk = hunk[hunk.index("@@"):]
    pack = build_pack(sha, repo)
    banner("sqli: the hunk versus the context pack")
    side_by_side(hunk, pack)
    narrate.result(f"The hunk is {len(hunk.splitlines())} lines. The pack is "
                   f"{len(pack.splitlines())} lines ({len(pack):,} characters; the cap is "
                   f"{PACK_LIMIT:,}). The route decorator is "
                   f"{'in' if '@app.route' in hunk else 'missing from'} the hunk and "
                   f"{'in' if '@app.route' in pack else 'missing from'} the pack.")

    # Decorators that git's 3 context lines happened to include: luck of distance.
    lucky = [l[1:].strip() for l in hunk.splitlines()
             if l[1:].strip().startswith("@") and not l.startswith("@@")]
    narrate.step(2, "List what the changed lines alone (git diff -U0) leave unknown",
                 (f"Git's 3 context lines happened to show {', '.join(lucky)}. That is luck "
                  if lucky else "Git's 3 context lines showed no decorator. Either way, "
                  "what the hunk shows is luck ") +
                 "of distance, so we drop the context and ask what is still missing.")
    banner("What the changed lines alone (git diff -U0) leave unknown")
    source = git(repo, "show", f"{sha}:app.py").stdout
    bare = git(repo, "show", "--no-color", "--format=", "-U0", sha, "--", "app.py").stdout
    items = unknowns(bare[bare.index("@@"):], source, line, sha, repo)
    for item in items:
        print(textwrap.fill(item, narrate.WIDTH, initial_indent="  - ", subsequent_indent="    "))
    decorators = sum(item.startswith("Decorator") for item in items)
    narrate.result(f"{len(items)} questions the changed lines cannot answer, "
                   f"{decorators} of them about decorators that decide who can reach the "
                   "code. The pack answers every one.")
    narrate.expect(decorators > 0, "at least one decorator outside the changed lines",
                   f"{decorators}", "the sqli seed in scripts/seeds.py changed shape")
    narrate.say("A reviewer that sees only the hunk has to guess all of this, or spend tool "
                "calls on it.")
    narrate.shows("Whether a bug is exploitable depends on code the diff does not show: "
                  "the route, the login check, where the input comes from. Building that "
                  "context with a parser, before the model starts, gives it the facts "
                  "instead of leaving it to guess or to spend tool calls looking.")


if __name__ == "__main__":
    main()
