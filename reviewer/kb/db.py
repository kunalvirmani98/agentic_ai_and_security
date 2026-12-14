"""Chapter 8, Topics 69-70: the Postgres connection for the knowledge base.

DATABASE_URL comes from .env (deploy/pgvector/README.md). Nothing else in the
reviewer needs a database, so this is imported only by reviewer/kb/.
"""

from __future__ import annotations

import os

from dotenv import load_dotenv

from reviewer.tools import REPO_ROOT


class NoDatabase(RuntimeError):
    """No usable database: DATABASE_URL is unset or Postgres cannot be reached. Callers degrade or skip."""
    pass


def url() -> str:
    """DATABASE_URL from the environment or .env; raises NoDatabase if it is unset or still a placeholder."""
    load_dotenv(REPO_ROOT / ".env")
    value = os.environ.get("DATABASE_URL", "")
    if not value or "CHANGE_ME" in value:
        raise NoDatabase("DATABASE_URL is not set. Start deploy/pgvector (see its README.md) "
                         "and put its URL in .env.")
    return value


def connect():
    """Open a psycopg (Postgres driver) connection; raises NoDatabase if the server cannot be reached."""
    # Imported here, not at the top, so code that never touches the database does not need psycopg.
    # A short connect_timeout makes a missing container fail in seconds rather than hang.
    import psycopg

    try:
        return psycopg.connect(url(), connect_timeout=3)
    except psycopg.OperationalError as exc:
        raise NoDatabase(f"Cannot reach Postgres at DATABASE_URL: {str(exc).splitlines()[0]}. "
                         "Is the deploy/pgvector container running?") from exc


def available() -> bool:
    """For tests and demos: is a pgvector database reachable right now?"""
    try:
        # psycopg's `with connection` closes it at the end of the block.
        with connect() as conn:
            conn.execute("SELECT 1")
        return True
    except NoDatabase:
        return False
