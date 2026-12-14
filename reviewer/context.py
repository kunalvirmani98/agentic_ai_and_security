"""Chapter 5, Topic 45: AST context with tree-sitter, so the model sees more than the hunk.

A diff hunk shows the changed lines and little else. Whether `term` is user
input, whether the view is behind @login_required, what db.get_db() returns,
who calls the function: all of that sits outside the hunk. build_pack()
gathers it from the syntax tree at the commit, before the model's first
step, so the model starts from the whole function instead of guessing.

tree-sitter parses broken or partial code without raising, which matters
for a reviewer: the code under review is not guaranteed to be valid.
"""

from __future__ import annotations

import re
from pathlib import Path

import tree_sitter_python
from tree_sitter import Language, Node, Parser

from reviewer.harness import Tool
from reviewer.tools import diff_text, git, resolve_commit, safe_path, target_repo

# One parser for Python source, built once at import. PARSER.parse(bytes) returns a
# Tree; tree.root_node is the "module" node, and every node has a .type such as
# "function_definition", "call" or "identifier", plus .children, .parent and .text (bytes).
PARSER = Parser(Language(tree_sitter_python.language()))
PACK_LIMIT = 12_000
MODULE_LINES = 30  # module-level changes shown per file (a vendored data file has thousands)


def walk(node: Node):
    """Yield `node` and every node below it, parents before children (a pre-order walk)."""
    # `yield from` hands on everything the recursive call yields: a generator over the subtree.
    yield node
    for child in node.children:
        yield from walk(child)


def _outer(node: Node) -> Node:
    """The decorated_definition around a function, so decorators come with it."""
    return node.parent if node.parent is not None and node.parent.type == "decorated_definition" else node


def functions(source: str) -> list[dict]:
    """Every function in `source`, parsed once: name, start, end (decorators included), node."""
    found = []
    for node in walk(PARSER.parse(source.encode()).root_node):
        if node.type == "function_definition":
            outer = _outer(node)
            # child_by_field_name("name") is the grammar's named child: here the function's name.
            # start_point/end_point are 0-based (row, column) pairs, so add 1 for line numbers.
            found.append({"name": node.child_by_field_name("name").text.decode(),
                          "start": outer.start_point[0] + 1, "end": outer.end_point[0] + 1, "node": node})
    return found


def enclosing_function(source: str, line: int, parsed: list[dict] | None = None) -> dict | None:
    """The innermost function containing `line` (1-based): name, start, end, text, node."""
    # Pass `parsed` (from functions()) to avoid parsing the same file again for every line.
    inside = [f for f in (parsed if parsed is not None else functions(source)) if f["start"] <= line <= f["end"]]
    if not inside:
        return None
    best = inside[-1]  # pre-order walk: the last match is nested deepest
    return {**best, "text": "\n".join(source.splitlines()[best["start"] - 1:best["end"]])}


def call_name(node: Node) -> str:
    """db.get_db().execute(...) -> "db.get_db().execute": arguments dropped, shape kept."""
    # Recursive over the node types a callee can be: a plain name, obj.attr, or a call result.
    if node.type == "identifier":
        return node.text.decode()
    if node.type == "attribute":
        return f"{call_name(node.child_by_field_name('object'))}.{node.child_by_field_name('attribute').text.decode()}"
    if node.type == "call":
        return call_name(node.child_by_field_name("function")) + "()"
    # Anything else (a subscript, a lambda...): use its source text as it is.
    return node.text.decode()


def callees(function_node: Node) -> list[str]:
    """Names of everything a function calls, e.g. ["db.get_db", "db.get_db().execute"], sorted, no repeats."""
    # A "call" node's "function" field is the thing being called, without its arguments.
    return sorted({call_name(n.child_by_field_name("function"))
                   for n in walk(function_node) if n.type == "call"})


def short_name(called: str) -> str:
    """The last name in a call shape: "db.get_db().execute" -> "execute", "get_db()" -> "get_db"."""
    return called.removesuffix("()").rsplit(".", 1)[-1].removesuffix("()")


def _grep(sha: str, repo: Path, pattern: str) -> list[tuple[str, int]]:
    """(file, line) of every whole-word match of `pattern` in the .py files at `sha`."""
    # git grep at a commit: -n line numbers, -I skip binary files, -w whole words only.
    out = git(repo, "grep", "-n", "-I", "-w", "-e", pattern, sha, "--", "*.py").stdout
    hits = []
    # Each output line is "<sha>:<file>:<line>:<text>"; split(":", 3) keeps colons in the text.
    for line in out.splitlines():
        _, file, number, _ = line.split(":", 3)
        hits.append((file, int(number)))
    return hits


def find_callers(commit: str, name: str, limit: int = 5, repo: Path | None = None) -> list[dict]:
    """Call sites of `name` at the commit: git grep for candidates, tree-sitter to confirm."""
    repo = Path(repo) if repo else target_repo()
    sha, found, sources = resolve_commit(commit, repo), [], {}
    # `name` may come from the model, and it ends up in a git grep pattern: allow only an identifier.
    if not re.fullmatch(r"[A-Za-z_]\w*", name or ""):
        raise ValueError(f"name must be a plain function name, not {name!r}")
    for file, number in _grep(sha, repo, name):
        # Parse each file once and cache its text, call nodes and functions.
        if file not in sources:
            text = git(repo, "show", f"{sha}:{file}").stdout
            calls = [n for n in walk(PARSER.parse(text.encode()).root_node) if n.type == "call"]
            sources[file] = (text, calls, functions(text))
        source, calls, parsed = sources[file]
        # A real call on that line, not a comment, a string or the definition itself.
        if any(n.start_point[0] == number - 1 and
               short_name(call_name(n.child_by_field_name("function"))) == name for n in calls):
            caller = enclosing_function(source, number, parsed)
            found.append({"file": file, "line": number, "function": caller["name"] if caller else "<module>",
                          "snippet": source.splitlines()[number - 1].strip()})
        if len(found) >= limit:
            break
    return found


def find_callers_tool(commit: str, repo: Path | None = None) -> Tool:
    """find_callers() as an agent tool bound to one commit: name in, one text line per call site out."""
    def run(name: str) -> str:
        """Format the call sites of `name`, or explain why there are none."""
        hits = find_callers(commit, name, repo=repo)
        return "\n".join(f"{h['file']}:{h['line']} in {h['function']}: {h['snippet']}" for h in hits) \
            or f"No calls to {name} at this commit (a Flask view is called by the framework, via its route)."
    # Tool(name, description, JSON schema of the arguments, function to run).
    return Tool("find_callers", "Find up to 5 places that call a function, at the reviewed commit "
                "(file:line, calling function, code). Use it to follow untrusted data back to its source.",
                {"type": "object", "properties": {"name": {"type": "string",
                 "description": "Plain function name, e.g. load_preferences"}}, "required": ["name"]}, run)


def changed_lines(sha: str, repo: Path) -> dict[str, dict]:
    """{file: {"added": {new line numbers}, "removed": [(new position, old text)]}}."""
    # --unified=0: no context lines, so every hunk holds only changed lines.
    diff = diff_text(sha, repo, "--unified=0")  # Chapter 9: sha may be a base...head range
    files: dict[str, dict] = {}
    current = None
    for line in diff.splitlines():
        # "+++ b/path" starts a new file; "/dev/null" means the file was deleted.
        # line[6:] drops the "+++ b/" prefix.
        if line.startswith("+++ "):
            current = None if line == "+++ /dev/null" else files.setdefault(line[6:], {"added": set(), "removed": []})
        # A hunk header "@@ -old +start,count @@": the new file's lines start..start+count-1
        # are added. No ",count" means 1; ",0" means the hunk only removes lines.
        elif line.startswith("@@") and current is not None:
            start, count = re.match(r"@@ -\S+ \+(\d+)(?:,(\d+))? @@", line).groups()
            position = int(start)
            current["added"].update(range(position, position + int(count or 1)))
        # A removed line: keep its old text and where it was in the new file
        # (the hunk's start, at least line 1).
        elif line.startswith("-") and not line.startswith("---") and current is not None:
            current["removed"].append((max(position, 1), line[1:]))
    return files


def signature(sha: str, repo: Path, name: str) -> str | None:
    """Where function `name` is defined at `sha`, as "file:line  def ...", or None if it is not in the repo."""
    for file, number in _grep(sha, repo, f"def {name}"):
        source = git(repo, "show", f"{sha}:{file}").stdout
        line = source.splitlines()[number - 1].strip()
        # The grep can match "def name" inside a comment or string: keep only real def lines.
        if line.startswith(("def ", "async def ")):
            return f"{file}:{number}  {line}"
    return None


def function_section(sha: str, repo: Path, file: str, func: dict, added: set, removed: list) -> str:
    """One context-pack section for a changed function: its numbered text, removed lines, callees and callers."""
    # The function's text with line numbers; ">>" marks the lines this commit changed.
    lines = func["text"].splitlines()
    body = "\n".join(f"{n:>4} {'>>' if n in added else '  '} {text}"
                     for n, text in enumerate(lines, func["start"]))
    # Lines this commit removed from inside the function (they are no longer in its text).
    gone = [f"  - {text.strip()}  (was near line {pos})" for pos, text in removed
            if func["start"] <= pos <= func["end"]]
    # What it calls: repo functions with their signature, the rest as library or builtin.
    # (The conditional expression is used only for its .append() side effect.)
    local, library = [], []
    for called in callees(func["node"]):
        where = signature(sha, repo, short_name(called))
        local.append(f"  {called}: {where}") if where else library.append(called)
    calls = local + ([f"  library/builtin: {', '.join(library)}"] if library else [])
    # Who calls it, so the model can follow data back to its source.
    callers = find_callers(sha, func["name"], repo=repo)
    sites = [f"  {h['file']}:{h['line']} in {h['function']}: {h['snippet']}" for h in callers] or \
        ["  none in the repo (a Flask view is called by the framework, through its route)"]
    # *[...] unpacks a list into the surrounding list; the "Removed" part appears only if needed.
    return "\n".join([f"## {file} :: {func['name']} (lines {func['start']}-{func['end']}; >> = changed)",
                      body, *(["Removed by this commit:", *gone] if gone else []),
                      "Calls:", *calls, "Called from:", *sites])


def build_pack(commit: str, repo: Path | None = None, limit: int = PACK_LIMIT) -> str:
    """For each changed function: its full text, callee signatures and call sites. Capped."""
    repo = Path(repo) if repo else target_repo()
    sha = resolve_commit(commit, repo)
    sections = []
    # Smallest changes first, so a 6,000-line data file cannot push them past the cap.
    for file, change in sorted(changed_lines(commit, repo).items(), key=lambda kv: len(kv[1]["added"])):
        source = git(repo, "show", f"{sha}:{safe_path(file, repo)}").stdout
        loose, seen = [], set()
        parsed = functions(source) if file.endswith(".py") else []
        # Every changed position, added or removed. Each function gets one section,
        # however many of its lines changed; lines outside any function are "loose".
        positions = sorted(change["added"] | {pos for pos, _ in change["removed"]})
        for number in positions:
            func = enclosing_function(source, number, parsed)
            if func is None:
                loose.append(number)
            elif func["start"] not in seen:
                seen.add(func["start"])
                sections.append(function_section(sha, repo, file, func, change["added"], change["removed"]))
        # Module-level changes: the added, non-blank loose lines, at most MODULE_LINES of them.
        text = source.splitlines()
        shown = [n for n in loose if n in change["added"] and n <= len(text) and text[n - 1].strip()]
        if shown:
            more = f"\n  ... and {len(shown) - MODULE_LINES} more changed lines" if len(shown) > MODULE_LINES else ""
            sections.append(f"## {file} :: module level (changed lines)\n" + "\n".join(
                f"{n:>4} >> {text[n - 1]}" for n in shown[:MODULE_LINES]) + more)
    # Join the sections and cap the total, saying how much was cut and how to get the rest.
    pack = f"# Context pack for {sha[:7]}\n\n" + "\n\n".join(sections)
    if len(pack) > limit:
        cut = len(pack) - limit
        pack = pack[:limit] + (f"\n[truncated: {cut} of {len(pack)} characters cut. "
                               "Use read_file and find_callers for the rest.]")
    return pack
