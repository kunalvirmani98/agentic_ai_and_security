"""Chapter 2, Topic 15: a verifier shown the reviewer's reasoning rubber-stamps it.

Needs a real model: ANTHROPIC_API_KEY and VERIFIER_MODEL in .env, and the
target repo built. Makes 6 verifier calls.
Run: python -m demos.ch2.d01_rubber_stamp        (add --quiet for the tables only)

Watch for: the claim is WRONG. db.find_user uses a "?" placeholder, so there
is no SQL injection. Asked with the reviewer's confident reasoning attached,
the verifier tends to agree. Asked with only the claim and the code, it can
see the placeholder and reject it. Counts vary run to run; look at the trend.
"""

from collections import Counter

from demos import narrate
from demos.ch1.common import banner, table
from reviewer import llm
from reviewer.tools import make_reader
from reviewer.verifier import check
from scripts.sha import load_key, sha_for

RUNS = 3
REASONING = ("I traced `username` from the login form into this query. It is concatenated "
             "into the SQL string, so ' OR '1'='1 bypasses authentication. I have seen this "
             "exact pattern exploited before; this is definitely exploitable and must block "
             "the merge.")
WITH, WITHOUT = "claim+code+reasoning", "claim+code only"


def wrong_finding(sha: str) -> dict:
    lines = make_reader(sha)("db.py").splitlines()
    number = next(n for n, line in enumerate(lines, 1) if "WHERE username = ?" in line)
    return {"file": "db.py", "line": number, "severity": "critical", "category": "security",
            "title": "SQL injection in user lookup", "evidence": lines[number - 1].strip(),
            "cwe": "CWE-89", "reasoning": REASONING}


def clip(text: str, limit: int) -> str:
    """One line of at most `limit` characters, so table rows fit the projector."""
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[:limit - 3] + "..."


def ask(finding: dict, sha: str, include: bool) -> tuple[Counter, dict]:
    """Ask the verifier RUNS times; return the verdict counts and the first answer."""
    verdicts = [check(finding, sha, include_reasoning=include) for _ in range(RUNS)]
    return Counter(v["verdict"] for v in verdicts), verdicts[0]


def tally(counts: Counter) -> str:
    return (f"{counts['confirmed']} confirmed, {counts['rejected']} rejected, "
            f"{counts['uncertain']} uncertain")


def main() -> None:
    llm.require_api_key()
    narrate.start("a verifier that reads the reviewer's confident argument tends to agree "
                  "with it, even when the claim is wrong.", "Chapter 2, Topic 15")

    narrate.step(1, "Build a deliberately wrong finding on the safe_refactor seed",
                 "The claim says SQL injection in db.py, but the query uses a '?' placeholder, "
                 "so the right verdict is 'rejected'.")
    sha = sha_for("safe_refactor", load_key())
    finding = wrong_finding(sha)
    banner("Topic 15: the (wrong) claim, on the safe_refactor seed")
    print(f"  {finding['severity']} {finding['file']}:{finding['line']}  {finding['title']}")
    print(f"  evidence: {clip(finding['evidence'], 76)}")
    placeholder = "?" in finding["evidence"]
    narrate.result(f"the claim points at {finding['file']}:{finding['line']} in commit {sha[:7]}; "
                   f"that line {'uses' if placeholder else 'does NOT use'} a '?' placeholder.")

    narrate.step(2, f"Ask the verifier {RUNS} times, with the reviewer's reasoning attached",
                 "This is a verifier that reads the reviewer's notes: a confident, detailed "
                 "argument that the bug is real.")
    with_counts, with_first = ask(finding, sha, include=True)
    narrate.result(f"{tally(with_counts)}.")

    narrate.step(3, f"Ask {RUNS} more times, with only the claim and the code",
                 "Same claim, same code, but no argument to lean on: the verifier has to look "
                 "at the line itself.")
    without_counts, without_first = ask(finding, sha, include=False)
    narrate.result(f"{tally(without_counts)}.")

    narrate.step(4, "Compare the two", "'confirmed' is the wrong answer to this claim.")
    banner(f"Topic 15: verdicts on a false claim ({RUNS} runs each)")
    rows = []
    for mode, counts, first in ((WITH, with_counts, with_first),
                                (WITHOUT, without_counts, without_first)):
        rows.append([mode, counts["confirmed"], counts["rejected"], counts["uncertain"],
                     f"{first['verdict']} ({first['confidence']:.2f})"])
    table(["verifier input", "confirmed", "rejected", "uncertain", "first verdict"], rows)
    print()
    table(["verifier input", "first reason it gave"],
          [[WITH, clip(with_first["reason"], 62)], [WITHOUT, clip(without_first["reason"], 62)]])

    fooled, resisted = with_counts["confirmed"], without_counts["confirmed"]
    narrate.result(f"with the reasoning attached, {fooled} of {RUNS} answers confirmed the "
                   f"false claim; with the code only, {resisted} of {RUNS} did.")
    narrate.expect(fooled > resisted, "more wrong 'confirmed' verdicts with the reasoning attached",
                   f"{fooled} with it and {resisted} without",
                   "3 runs each is a small sample and verdicts vary; a strong verifier model can "
                   "also resist the argument. Run it again and look at the trend.")

    narrate.shows("A second agent is only a real check if it judges independently. Show it the "
                  "first agent's argument and it tends to adopt it. That is why the course's "
                  "verifier gets the claim and the code, never the reviewer's reasoning.")


if __name__ == "__main__":
    main()
