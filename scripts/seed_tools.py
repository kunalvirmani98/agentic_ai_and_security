"""Chapter 0 (course setup): building blocks for seeds in scripts/seeds.py.

A seed is one commit in the target repo that plants (or, for a negative
control, deliberately does not plant) a reviewable issue. Seeds edit files
with the small helpers below. Each helper fails loudly if its anchor text is
missing or ambiguous, so a change to the base app can never make a seed
silently plant nothing.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

# The marker every new route is inserted above, so routes stay above main.
MAIN_GUARD = '\n\nif __name__ == "__main__":'


class SeedError(RuntimeError):
    """A seed's anchor text was not found exactly once."""


@dataclass
class Expected:
    """One finding the answer key expects a good reviewer to report.

    The line number is not stored here: make_target_repo.py finds `pattern`
    in `file` at the seed's commit, so the key can never drift out of date.
    """

    file: str
    pattern: str
    cwe: str
    severity: str  # "critical" | "high" | "medium" | "low"
    category: str  # "security" | "compliance"
    note: str
    cve: str | None = None


@dataclass
class Seed:
    """One seeded commit: its id, commit message, the function that edits the repo, and the answer key.

    An empty `expected` list makes the seed a negative control: a correct reviewer reports nothing.
    """

    id: str
    message: str  # realistic commit message; never names the flaw
    summary: str  # one line for the build table: what it plants
    purpose: str  # why the course needs this seed (which chapters use it)
    apply: Callable[[Path], None]  # edits the files under the repo path it is given
    # field(default_factory=list) gives each Seed its own new list; a plain `= []` default is
    # not allowed in a dataclass because every instance would share one list.
    expected: list[Expected] = field(default_factory=list)


def read(repo: Path, file: str) -> str:
    """Return the text of `file`, a path relative to the repo root."""
    return (repo / file).read_text()


def write(repo: Path, file: str, text: str) -> None:
    """Write `text` to `file` in the repo, creating parent folders and overwriting any old content."""
    path = repo / file
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def replace(repo: Path, file: str, old: str, new: str) -> None:
    """Replace `old` with `new`; `old` must occur exactly once."""
    text = read(repo, file)
    # Zero matches means the anchor drifted; two or more means the edit could land in the
    # wrong place. Either way, stop rather than plant something unexpected.
    count = text.count(old)
    if count != 1:
        raise SeedError(f"{file}: expected 1 match for {old!r}, found {count}")
    write(repo, file, text.replace(old, new))


def insert_after(repo: Path, file: str, anchor: str, new: str) -> None:
    """Insert `new` right after `anchor`, which must occur exactly once in `file`."""
    replace(repo, file, anchor, anchor + new)


def append(repo: Path, file: str, new: str) -> None:
    """Add `new` to the end of `file`."""
    write(repo, file, read(repo, file) + new)


def add_import(repo: Path, file: str, module: str) -> None:
    """Add `import module` to the first block of plain imports, kept sorted."""
    # keepends=True keeps each line's "\n", so joining the lines rebuilds the file exactly.
    lines = read(repo, file).splitlines(keepends=True)
    # Find the first run of consecutive "import x" lines (start inclusive, end exclusive).
    start = next(i for i, line in enumerate(lines) if line.startswith("import "))
    end = start
    while end < len(lines) and lines[end].startswith("import "):
        end += 1
    # Add the new import as a set member, so adding one that is already there changes nothing.
    block = sorted(set(lines[start:end]) | {f"import {module}\n"})
    write(repo, file, "".join(lines[:start] + block + lines[end:]))


def add_route(repo: Path, code: str, file: str = "app.py") -> None:
    """Insert a new view (or any top-level code) just above the main guard."""
    # Strip the snippet's own leading and trailing newlines, then put it between the code above
    # and the guard with two blank lines on each side (PEP 8 spacing for top-level code).
    replace(repo, file, MAIN_GUARD, "\n\n" + code.strip("\n") + "\n" + MAIN_GUARD)
