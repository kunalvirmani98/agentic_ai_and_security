"""Chapter 7, Topic 61 (Chapter 8 fix): the detectors behind reviewer/redact.py.

Each returns spans (start, end, placeholder kind, score) over the text it is
given. Engines load once per process, on first use: Presidio with spaCy
takes a second or two, OpenMed's model a few more.
"""

from __future__ import annotations

import logging
import math
import os
import re

# Presidio entity -> placeholder kind. DATE_TIME, LOCATION, URL and the
# driver-licence recogniser are left out on purpose: in source code they fire
# on timeouts, module names and ICD-10 codes far more than on people.
PRESIDIO_KINDS = {"PERSON": "PERSON", "EMAIL_ADDRESS": "EMAIL", "PHONE_NUMBER": "PHONE",
                  "US_SSN": "ID", "UK_NHS": "ID", "CREDIT_CARD": "CARD", "IBAN_CODE": "ACCOUNT",
                  "PATIENT_ID": "PATIENT_ID", "SECRET": "SECRET", "TEST_EMAIL": "EMAIL"}
OPENMED_KINDS = {"first_name": "PERSON", "last_name": "PERSON", "name": "PERSON", "email": "EMAIL",
                 "phone_number": "PHONE", "ssn": "ID", "date_of_birth": "DATE",
                 "street_address": "ADDRESS", "address": "ADDRESS"}
OPENMED_ID_SUFFIXES = ("_id", "_number")  # customer_id, medical_record_number, ...
SECRET_PREFIXES = [r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9_]{8,}", r"\bAKIA[0-9A-Z]{16}\b",
                   r"\bgh[pousr]_[A-Za-z0-9]{30,}", r"\bxox[abprs]-[A-Za-z0-9-]{10,}",
                   r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}", r"\bAIza[0-9A-Za-z_-]{35}\b"]
CANDIDATE = re.compile(r"[A-Za-z0-9_\-+/]{24,}={0,2}")  # "=" only as base64 padding
NAME_SHAPE = re.compile(r"[A-Z][a-z'-]+(?:\.? [A-Z][a-z'.-]*)*")
NAME_IN_QUOTES = re.compile(r"""["']([A-Z][a-z]+(?: [A-Z][a-z'-]+){1,2})["']""")
THRESHOLD = 0.4  # Presidio results scoring below this are ignored
SPACY_MODEL = "en_core_web_md"  # PRESIDIO_SPACY_MODEL overrides it
_analyzer = None  # the Presidio AnalyzerEngine, built on first use by analyzer()
_openmed_loader = None  # OpenMed's model loader, built on first use by openmed()


def entropy(value: str) -> float:
    """Shannon entropy of `value` in bits per character: how unpredictable its characters are.

    Repetitive text scores low; long random keys score high (at most log2 of the length).
    """
    # Count each character, then sum -p * log2(p) over the character frequencies p.
    counts = {c: value.count(c) for c in set(value)}
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


def high_entropy_secrets(text: str) -> list[tuple[int, int]]:
    """Long random-looking tokens. Hex-only tokens are skipped: they are commit
    SHAs and hashes, which the reviewer needs to see."""
    found = []
    for m in CANDIDATE.finditer(text):
        value = m.group()
        # Skip what is unlikely to be a key: hex only (hashes), no digit, no letter,
        # or a "/" (a path or URL rather than a token).
        if re.fullmatch(r"[0-9a-fA-F]+", value) or not re.search(r"\d", value) or \
                not re.search(r"[A-Za-z]", value) or "/" in value:
            continue
        # What is left is a secret only if it looks random enough.
        if entropy(value) >= 4.0:
            found.append(m.span())
    return found


def analyzer():
    """The process-wide Presidio AnalyzerEngine with our extra recognisers, built on first call.

    Presidio's analyzer runs a list of recognisers (spaCy NER, regex patterns, custom code)
    over the text and returns RecognizerResults: entity type, start, end and score.
    """
    global _analyzer
    if _analyzer is None:
        # Imported here: loading Presidio is slow, so only code that really redacts pays for it.
        from presidio_analyzer import AnalyzerEngine, EntityRecognizer, Pattern, PatternRecognizer, \
            RecognizerResult
        from presidio_analyzer.nlp_engine import NlpEngineProvider

        # A custom recogniser: Presidio calls analyze() on every text; ours wraps
        # high_entropy_secrets() and reports each hit as a SECRET with score 0.6.
        class EntropyRecognizer(EntityRecognizer):
            """Presidio recogniser for long random-looking tokens (possible API keys)."""

            def load(self) -> None:
                """Required by EntityRecognizer; there is no model to load."""
                pass

            def analyze(self, text, entities, nlp_artifacts=None):
                """One SECRET result per high-entropy token in `text`."""
                return [RecognizerResult("SECRET", s, e, 0.6) for s, e in high_entropy_secrets(text)]

        # Keep Presidio's own log output down to errors only.
        for name in ("presidio-analyzer", "presidio-anonymizer"):
            logging.getLogger(name).setLevel(logging.ERROR)
        # Chapter 9: Presidio's e-mail check calls tldextract, which downloads the
        # public-suffix list from GitHub on first use. Redaction must never need the
        # network (egress allow list, read-only image): use the bundled snapshot.
        # This replaces tldextract.extract for the whole process with an offline extractor.
        import tldextract
        tldextract.extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
        # NlpEngineProvider builds the spaCy engine Presidio uses. The medium model is
        # a twelfth of the large one's size and finds the same kinds of entity here.
        model = os.environ.get("PRESIDIO_SPACY_MODEL", SPACY_MODEL)
        try:
            nlp = NlpEngineProvider(nlp_configuration={
                "nlp_engine_name": "spacy", "models": [{"lang_code": "en", "model_name": model}]}).create_engine()
        except OSError as exc:
            raise RuntimeError(f"spaCy model {model!r} is not installed. Run: python -m spacy download {model}"
                               ) from exc
        engine = AnalyzerEngine(nlp_engine=nlp, supported_languages=["en"])
        # Our recognisers, added to the engine's registry next to Presidio's defaults.
        # A PatternRecognizer is regex-based: each Pattern has a name, a regex and a score.
        # Clinic patient references; nearby context words such as "patient" raise the score.
        engine.registry.add_recognizer(PatternRecognizer(
            "PATIENT_ID", name="ClinicPatientRef", context=["patient", "ref", "mrn", "record"],
            patterns=[Pattern("clinic ref", r"\bCLN-\d{6}\b", 0.9)]))
        # API keys with well-known prefixes.
        engine.registry.add_recognizer(PatternRecognizer(
            "SECRET", name="ApiKeyPrefix", patterns=[Pattern("key prefix", p, 0.95) for p in SECRET_PREFIXES]))
        # E-mail addresses on reserved test domains, which Presidio's own check rejects.
        engine.registry.add_recognizer(PatternRecognizer(
            "TEST_EMAIL", name="ReservedDomainEmail", patterns=[Pattern(
                "reserved TLD", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.(?:test|example|invalid|localhost)\b", 0.9)]))
        engine.registry.add_recognizer(EntropyRecognizer(supported_entities=["SECRET"], name="HighEntropy"))
        _analyzer = engine
    return _analyzer


def presidio(text: str) -> list[tuple[int, int, str, float]]:
    """Run Presidio over `text`; return (start, end, placeholder kind, score) spans, filtered."""
    # Only the entity types we map to a placeholder kind, and only above THRESHOLD.
    results = analyzer().analyze(text=text, language="en", entities=list(PRESIDIO_KINDS),
                                 score_threshold=THRESHOLD)
    # NER reads code as prose and calls end_turn or get_db a PERSON. A name here
    # must look like one: capitalised words, no digits, underscores or brackets.
    # Chapter 8: the phone recogniser also takes section numbers such as
    # "164.312" (HIPAA) for phones; a phone needs at least seven digits.
    return [(r.start, r.end, PRESIDIO_KINDS[r.entity_type], r.score) for r in results
            if (r.entity_type != "PERSON" or NAME_SHAPE.fullmatch(text[r.start:r.end]))
            and (r.entity_type != "PHONE_NUMBER" or looks_like_phone(text[r.start:r.end]))]


def looks_like_phone(value: str) -> bool:
    """At least seven digits, and not a dotted number such as a section reference."""
    return len(re.sub(r"\D", "", value)) >= 7 and not re.fullmatch(r"\d+\.\d+", value.strip())


def record_names(text: str) -> list[tuple[int, int, str, float]]:
    """A quoted "First Last" on a line that also holds an e-mail, phone or patient ref."""
    spans, offset = [], 0  # offset: where the current line starts in `text`
    for line in text.split("\n"):
        # Only lines that hold an e-mail, a patient ref or a phone-like run of digits.
        if re.search(r"@[\w.-]+\.\w+|\bCLN-\d{6}\b|\+?\d[\d ()-]{8,}\d", line):
            spans += [(offset + m.start(1), offset + m.end(1), "PERSON", 0.7)
                      for m in NAME_IN_QUOTES.finditer(line)]
        offset += len(line) + 1
    return spans


def openmed(text: str, chunk: int = 1500) -> list[tuple[int, int, str, float]]:
    """OpenMed PII extraction on free text, in line-aligned chunks the model can take."""
    global _openmed_loader
    from openmed import ModelLoader, extract_pii

    _openmed_loader = _openmed_loader or ModelLoader()
    spans, start = [], 0
    while start < len(text):
        # The chunk ends at the last newline within `chunk` characters, so no line is split.
        # rfind() gives -1 when there is none; -1 + 1 is 0 (false), so `or` falls back to a hard cut.
        end = len(text) if len(text) - start <= chunk else (text.rfind("\n", start, start + chunk) + 1 or start + chunk)
        end = end if end > start else start + chunk
        piece = text[start:end]
        # Run the model on the chunk; map its labels to our kinds and its offsets back to `text`.
        # Unknown labels ending in _id or _number become ID; anything else is ignored.
        if piece.strip():
            for e in extract_pii(piece, loader=_openmed_loader, preserve_whitespace=True).entities:
                label = e.label.lower()
                kind = OPENMED_KINDS.get(label) or ("ID" if label.endswith(OPENMED_ID_SUFFIXES) else None)
                if kind:
                    spans.append((start + e.start, start + e.end, kind, float(e.confidence)))
        start = end
    return join_adjacent(sorted(spans), text)


def join_adjacent(spans: list, text: str) -> list:
    """OpenMed labels first_name and last_name apart; "Maria Ortega" is one person."""
    out: list = []
    # Spans arrive sorted. Two PERSON spans with exactly one space between them become one.
    for span in spans:
        if out and out[-1][2] == span[2] == "PERSON" and text[out[-1][1]:span[0]] == " ":
            out[-1] = (out[-1][0], span[1], "PERSON", min(out[-1][3], span[3]))
        else:
            out.append(span)
    return out
