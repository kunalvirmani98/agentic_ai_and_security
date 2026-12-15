"""Chapter 5, Topics 46-51: Bandit alone vs the checker, without and with signals.

NEEDS A REAL MODEL: ANTHROPIC_API_KEY and REVIEW_MODEL. Runs the checker
twice per seed (about 26 runs), so it costs real tokens. Narrow it with
  python -m demos.ch5.d02_scanner_vs_llm sqli,booking_race,idor

Run: python -m demos.ch5.d02_scanner_vs_llm        (add --quiet for the table only)

For every seed, three reviewers, scored against the answer key's security
findings (found / missed / false positives):
- Bandit alone: every Bandit hit on the lines the commit touched;
- the checker without scanner signals (context pack only);
- the checker with signals.

Watch for:
- Bandit finds what has a syntactic shape (pickle.loads, shell=True,
  f-string SQL) and nothing that needs meaning: the races, the IDOR, the
  removed login check.
- Bandit also reports hits that are not problems here (false positives).
- Signals help the checker most where the shape is obvious; they cannot
  help where no scanner has a rule. That is the checker's own job.
"""

import sys

from demos import narrate
from demos.ch1.common import banner, table, target_and_key
from reviewer import llm
from reviewer.signals import collect_signals
from reviewer.specialists import RunOptions, run_specialist
from scripts.score import score

REVIEWERS = ["Bandit alone", "checker, no signals", "checker + signals"]


def counts(findings: list[dict], expected: list[dict]) -> tuple[str, list[int]]:
    result = score(findings, expected)
    numbers = [len(result["found"]), len(result["missed"]), len(result["unexpected"])]
    return "{}/{}/{}".format(*numbers), numbers


def checker_findings(sha: str, repo, signals: bool) -> list[dict]:
    result = run_specialist("security", sha, "", options=RunOptions(repo=repo, signals=signals))
    return result["report"]["findings"] if result["report"] else []


def main() -> None:
    narrate.start("A scanner finds flaws with an obvious shape; flaws that need meaning "
                  "need the LLM checker.", "Chapter 5, Topics 46-51")
    llm.require_api_key()
    repo, key = target_and_key()
    # narrate.args(), not sys.argv: "--quiet" must not be read as a seed list.
    argv = narrate.args()
    wanted = set(argv[0].split(",")) if argv else None
    entries = [e for e in key if not wanted or e["id"] in wanted]

    narrate.step(1, f"Review {len(entries)} seed(s) three ways and score each against the "
                 "answer key", "Bandit alone, then the checker without and with scanner "
                 "signals. Only security findings count. Each checker run is a real model "
                 "call, so this takes a while; progress goes to stderr.")
    rows, totals = [], [[0, 0, 0] for _ in REVIEWERS]
    bandit_blind = []  # seeds with real flaws that Bandit found none of
    for entry in entries:
        print(f"  checking {entry['id']} ...", file=sys.stderr)
        expected = [e for e in entry["expected"] if e["category"] == "security"]
        bandit = [s for s in collect_signals(entry["sha"], repo) if s["tool"] == "bandit"]
        cells = []
        for i, found in enumerate([bandit, checker_findings(entry["sha"], repo, False),
                                   checker_findings(entry["sha"], repo, True)]):
            text, numbers = counts(found, expected)
            totals[i] = [a + b for a, b in zip(totals[i], numbers)]
            cells.append(text)
            if i == 0 and expected and numbers[0] == 0:
                bandit_blind.append(entry["id"])
        rows.append([entry["id"], len(expected), *cells])
    rows.append(["TOTAL", sum(r[1] for r in rows), *("{}/{}/{}".format(*t) for t in totals)])

    banner("found / missed / false positives, per seed (security findings only)")
    table(["seed", "expected", *REVIEWERS], rows)

    bandit_found, plain_found, signals_found = (t[0] for t in totals)
    narrate.result(f"{len(entries)} seed(s), {rows[-1][1]} real security flaws. Bandit "
                   "found none of the real flaws in: "
                   f"{', '.join(bandit_blind) or 'no seed'}. Bandit raised {totals[0][2]} "
                   f"false positive(s). Signals changed the checker's found count from "
                   f"{plain_found} to {signals_found}.")
    narrate.expect(signals_found >= bandit_found,
                   "the checker with signals to find at least what Bandit finds",
                   f"{signals_found} found vs Bandit's {bandit_found}",
                   "the model ignored or misread the signals this run; results vary")
    narrate.shows("A scanner only matches shapes: pickle.loads, shell=True, f-string SQL. "
                  "Races, an IDOR or a removed login check have no shape, so the model must "
                  "reason about them. Signals help the checker where a rule exists and "
                  "cannot help where none does.")


if __name__ == "__main__":
    main()
