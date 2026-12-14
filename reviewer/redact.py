"""Chapter 7, Topics 61-62: redact personal data and secrets before anything leaves the process.

One Redactor per review. Each distinct value becomes a placeholder such as
<PERSON_3fa21c> or <SECRET_9b0e44>: an HMAC of the value under a random
per-review key. So placeholders are stable within a review (the model can
still see that two lines name the same patient), differ across reviews
(traces from two reviews cannot be joined on them), and agree across
Temporal activities that share the key. Nothing maps placeholders back:
the original values are never logged, traced or returned.

Detectors (merged, the longer span wins an overlap):
- Presidio with spaCy (en_core_web_md, or PRESIDIO_SPACY_MODEL; the engine is
  built with NlpEngineProvider in redact_detectors.analyzer()): PERSON,
  EMAIL_ADDRESS, PHONE_NUMBER and other defaults; plus this module's
  recognisers for the clinic's patient references (CLN-123456), API keys
  (known prefixes such as sk_live_, and a high-entropy check), and e-mail
  addresses on reserved test domains (.test, .example), which Presidio's
  own e-mail recogniser rejects because it validates the TLD.
- A record rule: a quoted "First Last" on the same line as an e-mail,
  phone or patient reference is a PERSON (NER misses names in data tuples).
- OpenMed (REDACT_OPENMED=1, optional, local inference): openmed.extract_pii
  on free text. Installed API (openmed 4.0): extract_pii(text, model_name=...,
  loader=ModelLoader()) -> PredictionResult with .entities (label, start,
  end, confidence); labels are lower-case (first_name, email, ...), mapped
  below. It needs `pip install "openmed[hf]"`; the first run downloads the
  model from Hugging Face, after which HF_HUB_OFFLINE=1 keeps it local.

Python source is redacted only inside STRING and COMMENT tokens, so it still
parses. Those tokens are also checked on their own, because the code around
a string can hide a name from NER (db.find(name="Maria Ortega") did). REDACT=1 by default; REDACT=0 switches redaction off. Choke points:
llm.py (every request), telemetry.py (every exporter), redact_logging.py
(every log record) and review.py (the report).

    pip install -r requirements.txt     # presidio-analyzer, presidio-anonymizer, en_core_web_md
"""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import hmac
import io
import os
import re
import secrets
import tokenize
from typing import Any

from reviewer import redact_detectors as detectors

Span = tuple[int, int, str, float]  # start, end, placeholder kind, score
# The header line of read_file output: "<file> lines A-B of N", then numbered lines.
LISTING = re.compile(r"^(?P<file>\S+) lines \d+-\d+ of \d+\n")
WRAPPED = re.compile(r"^(<untrusted [^\n]*>\n)(.*)(\n</untrusted [^\n]*>)$", re.S)  # injection.delimit()
_anonymizer = None  # presidio_anonymizer.AnonymizerEngine, built on first use
# The tokenize token types we may redact inside. Python 3.12+ splits f-strings into
# parts; FSTRING_MIDDLE is the literal text between the {} fields (absent on 3.11).
CODE_TOKENS = {tokenize.STRING, tokenize.COMMENT} | (
    {tokenize.FSTRING_MIDDLE} if hasattr(tokenize, "FSTRING_MIDDLE") else set())
OPENING = re.compile(r"""[rRbBuUfF]{0,2}("{3}|'{3}|"|')""")  # a string token's prefix and quote


def token_wrapping(token: str) -> tuple[int, int]:
    """How many characters open ("#", or prefix and quote) and close a string or comment token.

    Returns (leading, trailing) counts, e.g. 2 and 1 for f"..."; 0 and 0 for bare text.
    """
    # A comment: "#" plus any spaces after it open the token; nothing closes it.
    if token.startswith("#"):
        return len(token) - len(token[1:].lstrip()), 0
    opening = OPENING.match(token)
    if not opening:  # an f-string's middle part: already bare text
        return 0, 0
    # A string: prefix and opening quote lead; the same quote closes it, unless the
    # token is cut short (a window of a file can end inside a string).
    quote = opening[1]
    return opening.end(), len(quote) if token.endswith(quote) and len(token) >= opening.end() + len(quote) else 0


def enabled() -> bool:
    """True unless REDACT=0 switches redaction off."""
    return os.environ.get("REDACT", "1").strip() != "0"


def merge(spans: list[Span]) -> list[Span]:
    """Non-overlapping spans; on overlap the longer one (then the higher score) wins."""
    kept: list[Span] = []
    # Greedy: visit spans longest first (ties: higher score, then earlier start) and keep
    # each one that does not overlap anything already kept.
    for span in sorted(spans, key=lambda s: (-(s[1] - s[0]), -s[3], s[0])):
        if all(span[1] <= k[0] or span[0] >= k[1] for k in kept):
            kept.append(span)
    return sorted(kept)  # back in text order


class Redactor:
    """Finds personal data and secrets in text and swaps each for a keyed placeholder.

    One instance per review: its HMAC key decides the placeholders, and it caches results.
    """

    def __init__(self, key: str | None = None, use_openmed: bool | None = None) -> None:
        """`key`: the review's shared secret (Temporal activities pass it in); None makes a random one.
        `use_openmed`: None means "follow REDACT_OPENMED"."""
        self._key = (key or secrets.token_hex(16)).encode()
        self.on = enabled()
        self.use_openmed = os.environ.get("REDACT_OPENMED") == "1" if use_openmed is None else use_openmed
        self._cache: dict[tuple[str, str], str] = {}  # (kind, original text) -> redacted text

    def placeholder(self, kind: str, value: str) -> str:
        """The placeholder for `value`, e.g. <EMAIL_1a2b3c>.

        HMAC is a keyed hash: without the key, nobody can recompute the tag from a guessed value,
        so the placeholder cannot be reversed by trying likely names. Six hex characters suffice
        to tell the values of one review apart.
        """
        tag = hmac.new(self._key, f"{kind}:{value}".encode(), hashlib.sha256).hexdigest()[:6]
        return f"<{kind}_{tag}>"

    def detect(self, text: str) -> list[Span]:
        """Every detector's spans over `text`, merged so that none overlap."""
        spans = detectors.presidio(text) + detectors.record_names(text)
        if self.use_openmed:
            spans += detectors.openmed(text)
        return merge(spans)

    def _apply(self, text: str, spans: list[Span]) -> str:
        """Presidio's AnonymizerEngine swaps each span for this review's placeholder."""
        if not spans:
            return text
        from presidio_anonymizer import AnonymizerEngine
        from presidio_anonymizer.entities import OperatorConfig, RecognizerResult

        # Build the anonymizer once per process; it is reused by every Redactor.
        global _anonymizer
        _anonymizer = _anonymizer or AnonymizerEngine()
        # One "custom" operator per kind: Presidio calls the lambda with the matched text and
        # puts its return value in place. k=k binds the current kind (a lambda in a loop would
        # otherwise see only the last one).
        kinds = {kind for _, _, kind, _ in spans}
        operators = {k: OperatorConfig("custom", {"lambda": lambda value, k=k: self.placeholder(k, value)})
                     for k in kinds}
        # Our spans in the form Presidio expects, then one anonymize() pass over the text.
        results = [RecognizerResult(kind, start, end, score) for start, end, kind, score in spans]
        return _anonymizer.anonymize(text=text, analyzer_results=results, operators=operators).text

    def redact_text(self, text: str) -> str:
        """Redact `text` as prose: every detected span is replaced."""
        return self._apply(text, self.detect(text))

    def redact_python(self, source: str) -> str:
        """Only inside strings and comments. Code after a tokenize error (a partial
        window of a file) is treated as plain text."""
        # Character offset at which each line starts, to turn tokenize's (row, col) into an index.
        starts = [0] + [m.end() for m in re.finditer("\n", source)]
        # Walk the tokens: record the regions of strings and comments. `covered` ends up as
        # the end of the last token tokenize managed to read.
        allowed, covered = [], 0
        try:
            for tok in tokenize.generate_tokens(io.StringIO(source).readline):
                begin, covered = offset(starts, tok.start, len(source)), offset(starts, tok.end, len(source))
                if tok.type in CODE_TOKENS:
                    allowed.append((begin, covered))
        except (tokenize.TokenError, IndentationError, SyntaxError):
            pass  # a cut-off window of a file: keep what was read, the rest counts as text
        # Keep a detection only if it lies wholly inside a string or comment, or after the
        # point where tokenizing failed. Then add what the strings and comments show alone.
        spans = [s for s in self.detect(source)
                 if s[0] >= covered or any(a <= s[0] and s[1] <= b for a, b in allowed)]
        return self._apply(source, merge(spans + self._detect_alone(source, allowed)))

    def _detect_alone(self, source: str, regions: list[tuple[int, int]]) -> list[Span]:
        """Strings and comments again, each as its own paragraph with no code around it.

        NER judges a name by its neighbours: "Maria Ortega" alone is a PERSON,
        inside db.find(name="Maria Ortega") it is not. Quotes and "#" are left
        out and a blank line separates pieces, so each starts with fresh context.
        One extra detection pass per file."""
        # Trim each region to its body (no quotes or "#"); drop regions that are empty inside.
        bodies = [(a + lead, b - trail) for a, b in regions
                  for lead, trail in [token_wrapping(source[a:b])] if a + lead < b - trail]
        # Where each body starts in the joined text, so hits can be mapped back to the source.
        pieces = [source[a:b] for a, b in bodies]
        starts = [sum(len(p) + 2 for p in pieces[:n]) for n in range(len(pieces))]  # joined by "\n\n"
        # Detect once over all pieces, then move each hit back to its offset in `source`.
        # A hit that straddles two pieces (across the "\n\n") is dropped.
        found = []
        for start, end, kind, score in self.detect("\n\n".join(pieces)):
            for (a, b), joined_at in zip(bodies, starts):
                if joined_at <= start and end <= joined_at + (b - a):
                    found.append((a + start - joined_at, a + end - joined_at, kind, score))
                    break
        return found

    def redact(self, text: str, kind: str = "auto") -> str:
        """kind: "python", "text", or "auto" (read_file listings and parseable Python are code).

        The main entry point. Returns the redacted text (the same text if redaction is off).
        """
        if not self.on or not text or not text.strip():
            return text
        # Cache per review: the same diff or file is redacted many times (prompts, spans, report).
        key = (kind, text)
        if key not in self._cache:
            self._cache[key] = self._redact(text, kind)
        return self._cache[key]

    def _redact(self, text: str, kind: str) -> str:
        """Choose how to redact `text`, then do it (uncached)."""
        # An <untrusted> block from injection.delimit(): keep the tags, redact what is inside.
        wrapped = WRAPPED.match(text) if kind == "auto" else None
        if wrapped:
            return wrapped[1] + self._redact(wrapped[2], "auto") + wrapped[3]
        # A read_file listing of a .py file: redact the code but keep the line numbers.
        listing = LISTING.match(text) if kind == "auto" else None
        if listing and listing["file"].endswith(".py"):
            return self._redact_listing(text, listing.end())
        # Python source: only inside strings and comments. Anything else: as prose.
        if kind == "python" or (kind == "auto" and looks_like_python(text)):
            return self.redact_python(text)
        return self.redact_text(text)

    def _redact_listing(self, text: str, header_end: int) -> str:
        """read_file output: "   12  code" lines. Redact the code as Python, keep the numbers."""
        # Split each row into its number prefix (group 1) and its code (group 2).
        rows = text[header_end:].split("\n")
        numbered = [re.match(r"^(\s*\d+  )(.*)$", r) for r in rows]
        if not all(numbered[:-1]) or not numbered:  # trailing "[N more lines ...]" may not match
            return self.redact_text(text)
        # Rebuild the bare source, redact it as Python, then put the numbers back on each line.
        body = "\n".join(m[2] if m else r for m, r in zip(numbered, rows))
        clean = self.redact_python(body).split("\n")
        return text[:header_end] + "\n".join((m[1] if m else "") + line
                                             for m, line in zip(numbered, clean))

    def redact_obj(self, obj: Any) -> Any:
        """Every string in a JSON-like structure (the final report).

        Walks lists and dicts recursively; strings are redacted as text, other values kept.
        """
        if isinstance(obj, str):
            return self.redact(obj, "text")
        if isinstance(obj, list):
            return [self.redact_obj(v) for v in obj]
        if isinstance(obj, dict):
            return {k: self.redact_obj(v) for k, v in obj.items()}
        return obj


def offset(starts: list[int], position: tuple[int, int], size: int) -> int:
    """tokenize's (row, col) as a string index; the end marker sits past the last line."""
    row, col = position  # tokenize rows count from 1, columns from 0
    return starts[row - 1] + col if row <= len(starts) else size


def views(path: str, text: str) -> list[str]:
    """What the model may have seen of a file: the raw text if redaction is off, else
    the file redacted as code (read_file) and as plain text (the diff), same Redactor."""
    r = current()
    if not r.on:
        return [text]
    # `[x] * True` is [x] and `[x] * False` is []: the code view only for .py files.
    # The raw text is always in the list too.
    return [r.redact(text, "python")] * path.endswith(".py") + [r.redact(text, "text"), text]


def looks_like_python(text: str) -> bool:
    """True if `text` parses as Python and has more than one line."""
    import ast

    try:
        ast.parse(text)
    except (SyntaxError, ValueError):  # ValueError: e.g. a NUL character in the text
        return False
    return "\n" in text.strip()  # one line of prose also parses as an expression; not code


# --- one Redactor per review ----------------------------------------------------
# A ContextVar holds a value per thread and per asyncio task, so two reviews running
# side by side (e.g. Temporal activities on different threads) each see their own Redactor.
_current: contextvars.ContextVar[Redactor | None] = contextvars.ContextVar("redactor", default=None)
_fallback: Redactor | None = None


def current() -> Redactor:
    """The review's Redactor; outside a review, one per process."""
    global _fallback
    found = _current.get()
    # Outside any `with review():` block: one shared Redactor, created on first use.
    if found is None:
        _fallback = _fallback or Redactor()
        found = _fallback
    return found


@contextlib.contextmanager
def review(key: str | None = None):
    """`with review(key) as r:` makes a fresh Redactor current for the block, then restores the old one.

    Pass the review's key so separate processes (Temporal activities) make the same placeholders.
    """
    # set() returns a token that reset() uses to put back exactly the previous value.
    token = _current.set(Redactor(key))
    try:
        yield _current.get()
    finally:
        _current.reset(token)
