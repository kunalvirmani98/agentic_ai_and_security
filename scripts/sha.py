"""Chapter 0 (course setup): print the full commit SHA for a seed.

    python scripts/sha.py sqli
    python -m reviewer.run_review $(python scripts/sha.py sqli)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

# The answer key written by make_target_repo.py: one entry per seed, with its commit SHA.
KEY_PATH = Path(__file__).resolve().parents[1] / "work" / "seeds.json"


def load_key(path: Path = KEY_PATH) -> list[dict]:
    """Read the answer key (work/seeds.json) and return its list of seed entries.

    Exits with a hint to build the target repo first if the key does not exist yet.
    """
    # sys.exit with a string prints it to stderr and exits with status 1.
    if not path.exists():
        sys.exit(f"{path} not found. Run: python scripts/make_target_repo.py")
    return json.loads(path.read_text())


def sha_for(seed_id: str, key: list[dict]) -> str:
    """Return the commit SHA of the seed called `seed_id`; exit listing known ids if none matches."""
    for entry in key:
        if entry["id"] == seed_id:
            return entry["sha"]
    known = ", ".join(entry["id"] for entry in key)
    sys.exit(f"Unknown seed {seed_id!r}. Known seeds: {known}")


def main(argv: list[str]) -> None:
    """Command-line entry: take one seed id from `argv` and print its SHA."""
    # argv[0] is the script name, so exactly one real argument means len(argv) == 2.
    if len(argv) != 2:
        sys.exit("usage: python scripts/sha.py <seed-id>")
    # Only the SHA goes to stdout so $(...) substitution stays clean.
    print(sha_for(argv[1], load_key()))


if __name__ == "__main__":
    main(sys.argv)
