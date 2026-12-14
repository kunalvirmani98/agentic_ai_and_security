"""Chapter 8, Topics 69-70: load the chunked sources into pgvector.

    python -m reviewer.kb.ingest kb/sources

Creates the vector extension, the kb_chunks table and an HNSW index for
cosine distance, then upserts every chunk by ID. Running it twice changes
nothing; re-running after a source changes updates those chunks and deletes
chunks that no longer exist for the frameworks it loaded.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from psycopg import sql

from reviewer.kb import chunk, db, embed

TABLE = "kb_chunks"


def create(conn, dim: int, table: str = TABLE) -> None:
    """Create the pgvector extension, the chunks table and its indexes if missing; check the dimension."""
    # sql.Identifier quotes a table name safely; values go as %s parameters. Never build SQL
    # with f-strings. The doubled braces in '{{}}' are an empty JSON object after .format().
    name = sql.Identifier(table)
    conn.execute("CREATE EXTENSION IF NOT EXISTS vector")
    conn.execute(sql.SQL("""CREATE TABLE IF NOT EXISTS {} (
        id text PRIMARY KEY, framework text NOT NULL, control_id text NOT NULL, title text,
        text text NOT NULL, version text, metadata jsonb NOT NULL DEFAULT '{{}}',
        embedding vector({}) NOT NULL)""").format(name, sql.Literal(dim)))
    # An existing table may have been made for another model. For a vector(n) column,
    # Postgres stores n as the column's type modifier (atttypmod), so we compare that.
    have = conn.execute("SELECT atttypmod FROM pg_attribute WHERE attrelid = %s::regclass "
                        "AND attname = 'embedding'", (table,)).fetchone()[0]
    if have != dim:  # a different EMBED_MODEL: the old vectors are useless for it
        raise SystemExit(f"{table} holds {have}-dimension vectors but {embed.model_name()} makes {dim}. "
                         f"Drop the table (DROP TABLE {table}) and ingest again.")
    # HNSW: approximate nearest neighbours, fast at query time, no training step.
    conn.execute(sql.SQL("CREATE INDEX IF NOT EXISTS {} ON {} USING hnsw (embedding vector_cosine_ops)")
                 .format(sql.Identifier(f"{table}_embedding_hnsw"), name))
    # A plain B-tree index for lookups and filters by framework and control ID.
    conn.execute(sql.SQL("CREATE INDEX IF NOT EXISTS {} ON {} (framework, control_id)")
                 .format(sql.Identifier(f"{table}_control"), name))


def upsert(conn, chunks: list[chunk.Chunk], table: str = TABLE) -> int:
    """Insert or update every chunk by ID, then delete stale rows of its frameworks. Returns rows deleted."""
    # Upsert: INSERT ... ON CONFLICT (id) DO UPDATE replaces a row that already has this ID.
    # EXCLUDED is the row we tried to insert. The vector goes as text, cast with ::vector.
    vectors = embed.embed([c.embed_text for c in chunks])
    query = sql.SQL("""INSERT INTO {} (id, framework, control_id, title, text, version, metadata, embedding)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s::vector)
        ON CONFLICT (id) DO UPDATE SET framework = EXCLUDED.framework, control_id = EXCLUDED.control_id,
            title = EXCLUDED.title, text = EXCLUDED.text, version = EXCLUDED.version,
            metadata = EXCLUDED.metadata, embedding = EXCLUDED.embedding""").format(sql.Identifier(table))
    with conn.cursor() as cur:
        cur.executemany(query, [(c.id, c.framework, c.control_id, c.title, c.text, c.version,
                                 json.dumps(c.metadata), embed.literal(v)) for c, v in zip(chunks, vectors)])
    # Remove rows of the frameworks just loaded whose IDs this run did not produce (e.g. a
    # deleted article). "= ANY(%s)" tests membership in a Python list passed as an array.
    frameworks = sorted({c.framework for c in chunks})
    stale = conn.execute(sql.SQL("DELETE FROM {} WHERE framework = ANY(%s) AND NOT (id = ANY(%s))")
                         .format(sql.Identifier(table)), (frameworks, [c.id for c in chunks]))
    return stale.rowcount


def ingest(chunks: list[chunk.Chunk], table: str = TABLE) -> dict:
    """Create the table if needed and upsert `chunks`; return counts: upserted, removed and total rows."""
    # psycopg's `with connection` commits when the block ends normally (rolls back on an error).
    with db.connect() as conn:
        create(conn, embed.dimension(), table)
        removed = upsert(conn, chunks, table)
        total = conn.execute(sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(table))).fetchone()[0]
    return {"upserted": len(chunks), "removed": removed, "rows": total}


def main(argv: list[str] | None = None) -> int:
    """CLI: chunk every source under the given folder and load it into pgvector. Returns an exit code."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("sources", type=Path, help="e.g. kb/sources")
    args = parser.parse_args(argv)
    chunks = chunk.chunk_sources(args.sources)
    if not chunks:
        print(f"No sources found under {args.sources}. Run: python -m scripts.fetch_sources", file=sys.stderr)
        return 1
    try:
        result = ingest(chunks)
    except db.NoDatabase as exc:
        print(exc, file=sys.stderr)
        return 1
    # Report how many chunks each framework produced.
    counts: dict[str, int] = {}
    for c in chunks:
        counts[c.framework] = counts.get(c.framework, 0) + 1
    print(f"{result['upserted']} chunks upserted ({', '.join(f'{k} {v}' for k, v in sorted(counts.items()))}); "
          f"{result['removed']} stale removed; {TABLE} now has {result['rows']} rows.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
