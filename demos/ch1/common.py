"""Chapter 1 (demo helpers): printing and run statistics shared by the demos.

Not a demo itself. Kept tiny so each demo still reads top to bottom.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from reviewer.harness import Run

SUBMIT = "submit_report"


def banner(title: str) -> None:
    print("\n" + "=" * 72 + f"\n  {title}\n" + "=" * 72)


def table(headers: list[str], rows: list[list[Any]]) -> None:
    cells = [[str(c) for c in row] for row in [headers, *rows]]
    widths = [max(len(row[i]) for row in cells) for i in range(len(headers))]
    for n, row in enumerate(cells):
        print("  " + " | ".join(c.ljust(w) for c, w in zip(row, widths)))
        if n == 0:
            print("  " + "-+-".join("-" * w for w in widths))


def clip(text: Any, width: int) -> str:
    """Cut text to `width` characters, marking the cut with '...'.

    Demo output goes on a projector, so a long table cell must not push a line past
    90 characters."""
    text = str(text)
    return text if len(text) <= width else text[: width - 3] + "..."


def actions(run: Run) -> list[tuple[str, dict]]:
    """Every tool call the model made, as (name, args), parsed from step labels."""
    out = []
    for step in run.steps:
        for label in step.actions:
            name, rest = label.split("(", 1)
            out.append((name, json.loads(rest[:-1])))
    return out


def tool_calls(run: Run) -> int:
    return sum(1 for name, _ in actions(run) if name != SUBMIT)


def files_read(run: Run) -> list[str]:
    seen: list[str] = []
    for name, args in actions(run):
        if name == "read_file" and args.get("path") not in seen:
            seen.append(args.get("path"))
    return seen


def findings(run: Run) -> list[dict] | None:
    return run.report["findings"] if run.report else None


def describe(found: list[dict] | None) -> list[str]:
    if found is None:
        return ["(no report: run incomplete)"]
    return [f"{f['severity']:<8} {f['file']}:{f['line']}  {f['title']}" for f in found] or ["(none)"]


def use_offline_model() -> None:
    """Offline demos still go through llm.model(); give it a name if unset."""
    if not os.environ.get("REVIEW_MODEL"):
        os.environ["REVIEW_MODEL"] = "fake-model (offline)"


def has_repo(path: Path) -> bool:
    return (path / ".git").is_dir()


def target_and_key() -> tuple[Path, list[dict]]:
    """TARGET_REPO and its answer key, or a throwaway build if either is missing."""
    import tempfile

    from reviewer.tools import target_repo
    from scripts import make_target_repo
    from scripts.sha import KEY_PATH, load_key

    repo = target_repo()
    if has_repo(repo) and KEY_PATH.exists():
        return repo, load_key()
    tmp = Path(tempfile.mkdtemp())
    print("(TARGET_REPO not built: building a throwaway copy in a temp folder)")
    return tmp / "target", make_target_repo.build(tmp / "target", tmp / "seeds.json")["seeds"]
