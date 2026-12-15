"""Chapter 6, Topic 59: BREAK=mystery, one hidden fault to find from the traces alone.

    BREAK=mystery [MYSTERY_SEED=7] python -m reviewer.review <sha>

A seeded random choice picks one of five faults. Nothing is printed and no
span names it: the participant has to work it out from what the traces
show (tool descriptions, output sizes, verdicts, the plan, input tokens per
step). The answer goes to work/mystery_answer.txt for the trainer.

Each fault patches the running process only. Nothing on disk changes.
"""

from __future__ import annotations

import os
import random
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from reviewer import harness, planner, specialists, tools, verifier

ANSWER_PATH = Path(__file__).resolve().parents[1] / "work" / "mystery_answer.txt"
# A patch function is called as patch(object, attribute_name, new_value).
Patch = Callable[[object, str, object], None]  # setattr, or pytest's monkeypatch.setattr


def vague_tool_descriptions(patch: Patch) -> None:
    """Fault: every tool the model sees is described only as "Tool.", so it must guess what each does."""
    # Replaces the Registry.specs method on the class, so every registry is affected.
    def specs(self) -> list[dict]:
        """The tool specs sent to the model, with every description blanked to "Tool."."""
        return [{"name": t.name, "description": "Tool.", "input_schema": t.input_schema}
                for t in self.tools.values()]
    patch(harness.Registry, "specs", specs)


def read_file_uncapped(patch: Patch) -> None:
    """Fault: the specialists' read_file has no output cap and reads whole files by default."""
    original = tools.make_tools

    def make_tools(commit, repo=None, caps=None):
        """The normal tools, with read_file swapped for one built with caps off."""
        built = original(commit, repo, caps)
        uncapped = {t.name: t for t in original(commit, repo, caps=False)}
        return [uncapped["read_file"] if t.name == "read_file" else t for t in built]
    patch(tools, "MAX_LINES", 1_000_000)  # read_file's default end_line is the whole file
    # Patch the name specialists.py imported, which is the one it calls.
    patch(specialists, "make_tools", make_tools)


def verifier_rejects_everything(patch: Patch) -> None:
    """Fault: the verifier still runs, but every verdict is overwritten with "rejected"."""
    original = verifier.ask_verifier

    def ask_verifier(claim, code, reasoning=None):
        """Call the real verifier, keep its reason and confidence, but force the verdict to "rejected"."""
        return {**original(claim, code, reasoning), "verdict": "rejected"}
    patch(verifier, "ask_verifier", ask_verifier)


def planner_never_sends_compliance(patch: Patch) -> None:
    """Fault: the planner forgets "compliance" exists, and the routing rules no longer add it."""
    original = planner.routing_rules
    patch(planner, "SPECIALISTS", {k: v for k, v in specialists.SPECIALISTS.items() if k != "compliance"})
    patch(planner, "routing_rules", lambda diff: [n for n in original(diff) if n != "compliance"])


def trimming_disabled(patch: Patch) -> None:
    """Fault: trim_context does nothing, so old tool output stays in the context and input tokens grow."""
    patch(harness, "trim_context", lambda messages, labels, keep=4, pinned=(): None)


# Fault name -> function, e.g. {"trimming_disabled": trimming_disabled, ...}.
FAULTS = {f.__name__: f for f in (vague_tool_descriptions, read_file_uncapped, verifier_rejects_everything,
                                  planner_never_sends_compliance, trimming_disabled)}


def choose(seed: str) -> str:
    """Pick one fault name from `seed`. The same seed always picks the same fault."""
    # random.Random(seed) is a private generator: same seed, same choice, and the
    # global random state is left alone. sorted() fixes the order it chooses from.
    return random.Random(seed).choice(sorted(FAULTS))


def apply(name: str, patch: Patch = setattr, answer: Path = ANSWER_PATH, seed: str = "") -> None:
    """Switch on fault `name` and write which one it was to the trainer's answer file."""
    FAULTS[name](patch)
    answer.parent.mkdir(parents=True, exist_ok=True)
    answer.write_text(f"fault: {name}\nseed: {seed}\n"
                      f"applied: {datetime.now(timezone.utc).isoformat()} (pid {os.getpid()})\n")


def from_env(patch: Patch = setattr, answer: Path = ANSWER_PATH) -> None:
    """Call once at the start of an entry point. Silent on purpose.

    Does nothing unless BREAK=mystery; then applies the fault MYSTERY_SEED picks (seed "0" by default)."""
    if os.environ.get("BREAK", "").strip().lower() != "mystery":
        return
    seed = os.environ.get("MYSTERY_SEED", "0")
    apply(choose(seed), patch, answer, seed)
