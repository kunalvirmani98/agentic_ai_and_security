"""Chapter 8, Topic 68: fixed-size chunks against one-control-per-chunk.

Offline (local embedding model), but needs the pgvector container and
DATABASE_URL (deploy/pgvector/README.md). The first run downloads the
embedding model once.
Run: python -m demos.ch8.d01_chunking [--quiet]

Ingests kb/sources twice, into two demo tables: once cut every 800
characters, once with reviewer/kb/chunk.py's per-control chunks. Then runs
five queries against both and checks whether the top result carries the
control ID a reviewer would need to cite.

Watch for: a fixed chunk often starts mid-article, so even when it holds the
right words it does not say which article they belong to. A per-control
chunk always carries its ID, on every piece.
"""

import sys
import textwrap

from demos import narrate
from demos.ch1.common import banner, table
from reviewer.kb import chunk, db, ingest, retrieve
from reviewer.tools import REPO_ROOT

SOURCES = REPO_ROOT / "kb" / "sources"
FIXED, CONTROLS = "kb_demo_fixed", "kb_demo_controls"
# query, expected framework, expected control ID, how that ID is written in the source text
QUERIES = [
    ("patient diagnosis written to application logs", "INTERNAL", "LOG-1", "LOG-1"),
    ("the processor acts only on documented instructions from the controller", "GDPR", "Art. 28", "Article 28"),
    ("the breach notification must describe the categories and approximate number of data subjects",
     "GDPR", "Art. 33", "Article 33"),
    ("the impact assessment must contain a systematic description of the processing", "GDPR", "Art. 35",
     "Article 35"),
    ("store backend secrets in a key vault, not in code", "OWASP-ASVS", "V13.3.1", "V13.3.1"),
]


def main() -> int:
    narrate.start("How you cut sources into chunks decides whether a search hit can name "
                  "the control a reviewer must cite.", "Chapter 8, Topic 68")
    if not db.available():
        print("Needs the pgvector container and DATABASE_URL: see deploy/pgvector/README.md.", file=sys.stderr)
        return 1

    narrate.step(1, "Cut kb/sources two ways and store both",
                 "A search returns chunks, not documents, so a chunk is all the reviewer "
                 "sees of a source. We compare blind 800-character cuts with one chunk per control.")
    fixed, controls = chunk.fixed_chunks(SOURCES, 800), chunk.chunk_sources(SOURCES)
    banner(f"Ingesting: {len(fixed)} fixed 800-char chunks, {len(controls)} per-control chunks")
    ingest.ingest(fixed, FIXED)
    ingest.ingest(controls, CONTROLS)
    narrate.result(f"{len(fixed)} fixed chunks stored in {FIXED}, {len(controls)} per-control "
                   f"chunks in {CONTROLS}, embedded locally.")

    narrate.step(2, f"Run {len(QUERIES)} queries against both tables",
                 "A finding must cite a control ID (Topic 70). The right words without the "
                 "ID still leave the reviewer unable to cite them.")
    banner("Queries")
    for n, (query, *_rest) in enumerate(QUERIES, 1):
        print(textwrap.fill(f"  {n}. {query}", 88, subsequent_indent="     "))
    rows, wins = [], {"fixed": 0, "control": 0}
    for n, (query, framework, control_id, marker) in enumerate(QUERIES, 1):
        top_fixed = retrieve.search_controls(query, k=1, table=FIXED)[0]
        top_control = retrieve.search_controls(query, k=1, table=CONTROLS)[0]
        # A fixed chunk "carries" the ID only if its own text happens to contain it
        # (sometimes only as a cross-reference such as "referred to in Article 28").
        fixed_ok = marker in top_fixed["text"]
        control_ok = (top_control["framework"], top_control["id"]) == (framework, control_id)
        wins["fixed"] += fixed_ok
        wins["control"] += control_ok
        # The per-control cell names the wrong hit only when there is one: keeps lines short.
        rows.append([n, f"{framework} {control_id}", "yes" if fixed_ok else "NO",
                     "yes" if control_ok else f"NO: {top_control['framework']} {top_control['id']}"[:22],
                     repr(top_fixed["text"][:22])])

    banner("Does the top result carry the expected control ID?")
    table(["#", "expected", "fixed 800", "per-control", "fixed hit starts"], rows)
    print(f"\n  fixed: {wins['fixed']}/{len(QUERIES)}   per-control: {wins['control']}/{len(QUERIES)}")
    narrate.result(f"The per-control top hit named the right control in {wins['control']} of "
                   f"{len(QUERIES)} queries; the fixed chunk contained the ID in {wins['fixed']}.")
    narrate.expect(wins["control"] == len(QUERIES) and wins["fixed"] < wins["control"],
                   f"per-control {len(QUERIES)}/{len(QUERIES)}, fixed fewer",
                   f"per-control {wins['control']}, fixed {wins['fixed']}",
                   "kb/sources changed, or the embedding model ranks another chunk first")
    narrate.say(f"Demo tables {FIXED} and {CONTROLS} stay in the database; drop them when done.")

    narrate.shows("Retrieval quality starts before the search: a chunk should be one whole "
                  "unit that carries its own name. Then every hit is something the agent can "
                  "quote and cite, not a slice that starts mid-sentence.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
