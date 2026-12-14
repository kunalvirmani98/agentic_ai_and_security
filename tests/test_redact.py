"""Chapter 7, Topics 61-62: detectors, placeholders, code-aware redaction and the log filter."""

import ast
import logging

from reviewer import redact
from reviewer.redact import Redactor, merge
from reviewer.tools import make_reader

KEY = "sk_live_FAKE_FOR_TRAINING_ONLY_9f3b2c7d1e"
NAMES = ["Ada Example", "Ben Sample", "Cleo Placeholder"]
REFS = ["CLN-104233", "CLN-104871", "CLN-105502"]
EMAILS = ["ada@example.test", "ben@example.test", "cleo@example.test"]
SEEDED = NAMES + REFS + EMAILS + [KEY]


def at_last_seed(target_build, path):
    return make_reader(target_build["by_id"]["patient_ref"]["sha"], target_build["target"])(path)


def test_seeded_python_is_redacted_and_still_parses(target_build):
    r = Redactor()
    for path in ("db.py", "config.py", "app.py"):
        clean = r.redact(at_last_seed(target_build, path), "python")
        ast.parse(clean)
        assert not [v for v in SEEDED if v in clean], path
    db = r.redact(at_last_seed(target_build, "db.py"), "python")
    assert "DEMO_PATIENTS = [" in db and "<PATIENT_ID_" in db and "<EMAIL_" in db  # code kept, data gone


def test_only_strings_and_comments_change_in_python():
    source = 'Ben_Sample = 1  # ask Ben Sample on +1 415 555 0100\ncontact = "Ben Sample"\n'
    clean = Redactor().redact(source, "python")
    assert clean.startswith("Ben_Sample = 1  # ask <PERSON_") and "<PHONE_" in clean
    assert 'contact = "<PERSON_' in clean
    ast.parse(clean)


def test_names_in_strings_are_found_even_when_code_hides_them():
    # Whole-file NER misses this string: the code around it changes the context.
    source = 'def lookup(name):\n    return db.find(name="Ada Example")  # Ada Example is the test patient\n'
    clean = Redactor().redact(source, "python")
    assert "Ada Example" not in clean
    same = clean.split('name="')[1].split('"')[0]
    assert same.startswith("<PERSON_") and f"# {same} is the test patient" in clean  # one placeholder
    assert clean.startswith("def lookup(name):")
    ast.parse(clean)


def test_placeholders_are_stable_within_a_review_and_differ_across():
    first, second = Redactor(), Redactor()
    a = first.redact("Patient Ben Sample, ben@example.test", "text")
    b = first.redact("Call ben@example.test about Ben Sample today.", "text")
    assert set(a.split()) & set(b.split()) >= {first.placeholder("EMAIL", "ben@example.test")}
    assert first.placeholder("PERSON", "Ben Sample") in a and first.placeholder("PERSON", "Ben Sample") in b
    assert second.placeholder("PERSON", "Ben Sample") != first.placeholder("PERSON", "Ben Sample")
    # Temporal activities share the review's key, so they agree.
    assert Redactor("k").placeholder("SECRET", KEY) == Redactor("k").placeholder("SECRET", KEY)


def test_secrets_by_prefix_and_entropy_but_never_commit_shas():
    r = Redactor()
    text = (f'KEY = "{KEY}"\nWEBHOOK = "whsec_Fk7f3K9pQ2mX8vL4nR6tY1zW5"\n'
            "commit da120acb8caac6340cf02766ac4cfb2eb43d2d29\nNAME = 'LANGFUSE_S3_EVENT_UPLOAD_BUCKET'\n")
    clean = r.redact(text, "text")
    assert KEY not in clean and "whsec_" not in clean and clean.count("<SECRET_") == 2
    assert "da120acb8caac6340cf02766ac4cfb2eb43d2d29" in clean and "LANGFUSE_S3_EVENT_UPLOAD_BUCKET" in clean


def test_code_words_are_not_people():
    clean = Redactor().redact("model stop_reason=end_turn; db.get_db() failed in get_patient", "text")
    assert "end_turn" in clean and "get_db" in clean and "<PERSON_" not in clean


def test_merge_prefers_the_longer_span():
    spans = [(0, 4, "PERSON", 1.0), (0, 12, "PERSON", 0.7), (14, 20, "PHONE", 0.4), (16, 20, "ID", 1.0)]
    assert merge(spans) == [(0, 12, "PERSON", 0.7), (14, 20, "PHONE", 0.4)]


def test_read_file_listings_are_redacted_as_code(target_build):
    from reviewer.tools import make_tools

    sha = target_build["by_id"]["patient_ref"]["sha"]
    read_file = next(t for t in make_tools(sha, target_build["target"]) if t.name == "read_file")
    listing = read_file.fn(path="db.py", start_line=25, end_line=45)  # a window, not a whole file
    clean = Redactor().redact(listing, "auto")
    assert clean.splitlines()[0] == listing.splitlines()[0] and "  DEMO_PATIENTS = [" in clean
    assert not [v for v in SEEDED if v in clean]


def test_redact_off(monkeypatch):
    monkeypatch.setenv("REDACT", "0")
    assert Redactor().redact(f"key {KEY}") == f"key {KEY}"


def test_log_records_are_redacted(caplog):
    with caplog.at_level(logging.INFO):
        logging.getLogger("reviewer.anything").info("payments key=%s for %s", KEY, "ada@example.test")
        logging.getLogger("some.library").warning("patient Ben Sample (CLN-104871)")
    text = " ".join(r.getMessage() for r in caplog.records)
    assert not [v for v in SEEDED if v in text] and "<SECRET_" in text and "payments key=" in text


def test_evidence_with_placeholders_passes_the_validator(target_build):
    from reviewer.schema import make_validator
    from tests.helpers import report

    entry = target_build["by_id"]["secret"]
    validate = make_validator(make_reader(entry["sha"], target_build["target"]))
    with redact.review() as r:
        evidence = r.redact(f'PAYMENTS_API_KEY = "{KEY}"', "python")
        finding = {"file": "config.py", "line": 1, "severity": "high", "category": "security",
                   "title": "Hard-coded key", "evidence": evidence, "recommendation": "Rotate it.",
                   "confidence": 0.9}
        assert validate(report(entry["sha"], finding)) == (True, "ok")
        assert not validate(report(entry["sha"], {**finding, "evidence": 'KEY = "<SECRET_000000>"'}))[0]
