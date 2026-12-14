"""Chapter 8, Topic 70: search the knowledge base, as a function, a CLI and a harness tool.

    python -m reviewer.kb.retrieve "patient diagnosis written to application logs"
    python -m reviewer.kb.retrieve "encrypt data in transit" --framework HIPAA

search_controls embeds the query locally and asks pgvector for the nearest
chunks by cosine distance (the HNSW index), keeping the best chunk per
control. The harness tool also writes every control it returns into the
run's `retrieved` set: Chapter 8's citation check accepts only controls the
model was actually shown in this run.

Tests install an in-memory backend with set_backend(), as llm.set_client()
does for the model, so they never need a database.
"""

from __future__ import annotations

import argparse
import sys

from psycopg import sql

from reviewer.harness import Tool
from reviewer.kb import db, embed

TABLE = "kb_chunks"
FRAMEWORKS = ["INTERNAL", "GDPR", "HIPAA", "OWASP-ASVS", "SOC2"]
_backend = None


def set_backend(backend) -> None:
    """backend: an object with search(query, framework, k) and known() (see tests/fakes.FakeKB)."""
    global _backend
    _backend = backend


def key(framework: str, control_id: str) -> tuple[str, str]:
    """How a control is compared everywhere: framework upper-case, ID without spaces."""
    return str(framework).strip().upper(), "".join(str(control_id).split()).upper()


def search_controls(query: str, framework: str | None = None, k: int = 5, table: str = TABLE) -> list[dict]:
    """The k controls closest in meaning to `query`, optionally in one framework.

    Each result is {framework, id, title, text (first 300 chars), distance}; smaller distance is closer.
    """
    # Tests replace the database with an in-memory backend.
    if _backend is not None:
        return _backend.search(query, framework, k)
    # Embed the query locally and send it as a pgvector literal. <=> is pgvector's cosine
    # distance operator; ORDER BY it with LIMIT lets Postgres use the HNSW index.
    vector = embed.literal(embed.embed([query])[0])
    where = sql.SQL("WHERE framework = %s") if framework else sql.SQL("")
    query_sql = sql.SQL("""SELECT framework, control_id, title, text, embedding <=> %s::vector AS distance
        FROM {} {} ORDER BY embedding <=> %s::vector LIMIT %s""").format(sql.Identifier(table), where)
    # Fetch 4x k chunks, because several may belong to the same control and are merged below.
    params = [vector] + ([framework.upper()] if framework else []) + [vector, max(k, 1) * 4]
    with db.connect() as conn:
        rows = conn.execute(query_sql, params).fetchall()
    best: dict[tuple, dict] = {}
    for fw, control_id, title, text, distance in rows:  # nearest first: keep each control's best chunk
        best.setdefault((fw, control_id), {"framework": fw, "id": control_id, "title": title,
                                           "text": " ".join(text.split())[:300], "distance": round(distance, 4)})
    return list(best.values())[:k]


def known_controls(table: str = TABLE) -> set[tuple[str, str]]:
    """Every (framework, control id) key in the knowledge base, normalised with key()."""
    if _backend is not None:
        return {key(*c) for c in _backend.known()}
    with db.connect() as conn:
        rows = conn.execute(sql.SQL("SELECT DISTINCT framework, control_id FROM {}")
                            .format(sql.Identifier(table))).fetchall()
    return {key(fw, cid) for fw, cid in rows}


def format_results(results: list[dict]) -> str:
    """Render search results as plain text for the model or the terminal."""
    if not results:
        return "No matching controls."
    return "\n".join(f"[{r['framework']} {r['id']}] {r['title']} (distance {r['distance']})\n  {r['text']}"
                     for r in results)


def make_search_tool(retrieved: set) -> Tool:
    """Build the search_controls harness Tool; every control it returns is added to `retrieved`."""
    def run(query: str, framework: str | None = None, k: int = 5) -> str:
        """Tool body: validate the framework, search (at most 10 results), record and format them."""
        if framework and framework.upper() not in FRAMEWORKS:
            return f"ERROR: unknown framework {framework!r}. Use one of: {', '.join(FRAMEWORKS)}"
        results = search_controls(query, framework, min(int(k), 10))
        # Record what the model was shown: cite.py accepts only controls in this set.
        retrieved.update(key(r["framework"], r["id"]) for r in results)
        return format_results(results)

    # Tool(name, description, JSON schema of the input, function); a local tool, so no MCP pin.
    return Tool("search_controls",
                "Search the compliance knowledge base (internal policy, GDPR, HIPAA Security Rule, OWASP "
                "ASVS, SOC 2 IDs) by meaning. Describe the behaviour in the code, e.g. 'patient diagnosis "
                "written to logs'. Returns control IDs, titles and text; cite them in each compliance "
                "finding's controls list exactly as returned.",
                {"type": "object", "properties": {
                    "query": {"type": "string"},
                    "framework": {"type": "string", "enum": FRAMEWORKS,
                                  "description": "Optional: search only this framework"},
                    "k": {"type": "integer", "minimum": 1, "maximum": 10, "default": 5}},
                 "required": ["query"]}, run)


def main(argv: list[str] | None = None) -> int:
    """CLI: run one search and print the results. Returns an exit code."""
    parser = argparse.ArgumentParser(description="Search the compliance knowledge base.")
    parser.add_argument("query")
    parser.add_argument("--framework", choices=FRAMEWORKS)
    parser.add_argument("-k", type=int, default=5)
    args = parser.parse_args(argv)
    try:
        print(format_results(search_controls(args.query, args.framework, args.k)))
    except db.NoDatabase as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
