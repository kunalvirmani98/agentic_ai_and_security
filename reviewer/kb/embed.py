"""Chapter 8, Topic 69: local embeddings with sentence-transformers.

The knowledge base is embedded on this machine: no control text and no
query leaves it. The model (EMBED_MODEL, default all-MiniLM-L6-v2, 384
dimensions) is downloaded from Hugging Face once, on first use; after that it
loads with local_files_only=True, so a query makes no network call at all.

Vectors are normalised, so cosine distance in pgvector ranks them the same
way a dot product would.
"""

from __future__ import annotations

import os
import sys

DEFAULT_MODEL = "sentence-transformers/all-MiniLM-L6-v2"
_model = None
_name = None


def model_name() -> str:
    """The sentence-transformers model to use: EMBED_MODEL, or the small default."""
    return os.environ.get("EMBED_MODEL") or DEFAULT_MODEL


def model():
    """The loaded SentenceTransformer, cached in this module; reloaded only if EMBED_MODEL changes."""
    global _model, _name
    if _model is None or _name != model_name():
        os.environ.setdefault("HF_HUB_DISABLE_TELEMETRY", "1")
        from sentence_transformers import SentenceTransformer

        # Try the local cache first (no network); if the model was never downloaded, the
        # library raises, and only then do we download it once.
        _name = model_name()
        try:
            _model = SentenceTransformer(_name, local_files_only=True)
        except (OSError, ValueError):
            print(f"Downloading embedding model {_name} (once; later runs are offline).", file=sys.stderr)
            _model = SentenceTransformer(_name)
    return _model


def dimension() -> int:
    """How many numbers each vector has (384 for the default model); the table's vector(n) must match."""
    m = model()  # renamed in sentence-transformers 5
    return (getattr(m, "get_embedding_dimension", None) or m.get_sentence_embedding_dimension)()


def embed(texts: list[str]) -> list[list[float]]:
    """Embed each text into one normalised vector (a list of floats), in the same order."""
    # encode() returns numpy arrays; normalize_embeddings=True scales each vector to length 1,
    # so cosine distance and dot product give the same ranking.
    vectors = model().encode(texts, normalize_embeddings=True, batch_size=32, show_progress_bar=False)
    return [v.tolist() for v in vectors]


def literal(vector: list[float]) -> str:
    """pgvector's text form, '[0.1,0.2,...]', so psycopg needs no extra adapter."""
    return "[" + ",".join(f"{x:.7f}" for x in vector) + "]"
