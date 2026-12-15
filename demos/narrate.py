"""Chapters 1-9 (demo helpers): step-by-step narration for the demos, and --quiet.

Every demo explains itself as it runs, for a room of developers new to agents:
what it shows, each step and why, what actually happened (real values from
this run, never a hard-coded "expected" answer), and what it all means.

--quiet prints only the tables (and their banners): tests use it, and so can a
trainer who has already explained the demo. Plain text, lines under 90
characters, because it goes on a projector.

    from demos import narrate
    narrate.start("Only 'submitted' counts as a finished review.", "Chapter 1, Topic 4")
    narrate.step(1, "Run six scripted agents", "Each one ends a different way.")
    narrate.result(f"{len(rows)} runs, {complete} complete")
    narrate.expect(complete == 1, "1 complete run", f"{complete}", "the validator changed")
    narrate.shows("A run that gives up must never look like a clean review. ...")
"""

from __future__ import annotations

import sys
import textwrap

WIDTH = 88  # projector-safe: every narration line stays under 90 characters
BAR = "=" * 72  # the same banner rule demos/ch1/common.banner prints

_quiet = False


def is_quiet() -> bool:
    """True when the demo was started with --quiet."""
    return _quiet


def args() -> list[str]:
    """The command-line arguments with --quiet removed, for demos that read sys.argv."""
    return [a for a in sys.argv[1:] if a != "--quiet"]


def start(shows: str, topic: str, quiet: bool | None = None) -> None:
    """Open the demo: one sentence on what it shows, then its topic number.

    quiet=None reads --quiet from the command line; argparse demos pass args.quiet."""
    global _quiet
    _quiet = "--quiet" in sys.argv[1:] if quiet is None else quiet
    say(f"What this demo shows: {shows}", indent="")
    say(f"Topic: {topic}", indent="")


def say(text: str, indent: str = "  ") -> None:
    """Narration prose, wrapped to the projector width. Silent with --quiet."""
    if _quiet:
        return
    for para in text.strip("\n").split("\n"):
        print(textwrap.fill(para, WIDTH, initial_indent=indent, subsequent_indent=indent)
              if para.strip() else "")


def step(n: int, doing: str, why: str) -> None:
    """Before a step: "Step N: <what we are about to do>" and one sentence on why."""
    if _quiet:
        return
    print(f"\n{BAR}\n  Step {n}: {doing}\n{BAR}")
    say(why)


def result(text: str) -> None:
    """After a step: what actually happened, in plain words with this run's real values."""
    say(f"Result: {text}")


def expect(ok: bool, expected: str, got: str, reason: str) -> bool:
    """If the run did not show what the demo is meant to show, say so plainly.

    Prints "Expected X, got Y." and one likely reason; prints nothing when ok."""
    if not ok:
        say(f"Expected {expected}, got {got}. Likely reason: {reason}")
    return ok


def shows(text: str) -> None:
    """Close the demo: "What this shows:" in 2-3 plain sentences."""
    if _quiet:
        return
    print("\nWhat this shows:")
    say(text)


def trainer(instruction: str) -> None:
    """A step the trainer must do by hand: print exactly what to do, wait for Enter.

    Skipped with --quiet; with no terminal attached (stdin closed) it just goes on."""
    if _quiet:
        return
    print()
    say(f"TRAINER: {instruction}", indent="")
    try:
        input("  Press Enter when done... ")
    except EOFError:
        print()
