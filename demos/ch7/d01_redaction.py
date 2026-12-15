"""Chapter 7, Topics 61-62: what each detector finds in a diff, and what the model gets. Offline.

Run: python -m demos.ch7.d01_redaction [--quiet]

The diff adds a test fixture holding a (fake) patient record and a settings
file holding (fake) API keys: exactly what a reviewer must read and a model
provider must never receive. Shown in turn: the raw diff, Presidio's spans,
OpenMed's spans (only if openmed[hf] is installed; REDACT_OPENMED=0 skips
it), the merged result with placeholders, and the fixture redacted as
Python, which still parses.

Watch for:
- Detectors overlap and disagree: Presidio's phone and its NHS-number check
  both fire on one number, OpenMed sees the date of birth Presidio skips.
  Merging keeps the longer span, so each value gets one placeholder.
- spaCy's NER is context-dependent: a name it finds in a sentence it can
  miss in a bare data tuple. The record rule (a quoted name next to an
  e-mail, phone or patient ref) is the backstop.
- The same person gets the same placeholder everywhere in this run, and a
  different one next run: placeholders are keyed per review.
- In the Python view only strings and comments change; names in code
  (PATIENTS, settings keys) stay, so the reviewer can still follow the code.
"""

import ast
import difflib
import importlib.util
import os
import re

from demos import narrate
from demos.ch1.common import banner
from reviewer import redact_detectors as detectors
from reviewer.redact import Redactor

# Lines kept short so the diff, and its redacted copy, fit on a projector.
FIXTURE = '''# Fixture for the export tests. Owner: Dana Whitfield (dana.whitfield@example.test)
PATIENTS = [
    ("Maria Ortega", "CLN-208311", "1979-02-14",
     "maria.ortega@example.test", "+1 415 555 0199"),
]
NOTE = ("Maria Ortega reports chest pain; "
        "follow up with Dr. Samuel Price on 415-555-0142.")
'''
SETTINGS = '''PAYMENTS_KEY = "sk_live_FAKE_DEMO_ONLY_4c9e1a7b"
WEBHOOK_SECRET = "whsec_Fk7f3K9pQ2mX8vL4nR6tY1zW5"
TIMEOUT_SECONDS = 30
'''
# Planted values that must never reach the provider, by what they are (named, not printed).
PLANTED = {"patient name": "Maria Ortega", "owner name": "Dana Whitfield",
           "doctor name": "Samuel Price", "patient ref": "CLN-208311",
           "patient e-mail": "maria.ortega@example.test", "owner e-mail": "dana.whitfield@example.test",
           "patient phone": "415 555 0199", "doctor phone": "415-555-0142",
           "payments key": "sk_live_FAKE_DEMO_ONLY_4c9e1a7b", "webhook secret": "whsec_Fk7f3K9pQ2mX8vL4nR6tY1zW5"}
DATE_OF_BIRTH = "1979-02-14"
PLACEHOLDER = re.compile(r"<[A-Z_]+_[0-9a-f]{6}>")


def diff_of(path: str, text: str) -> str:
    return "".join(difflib.unified_diff([], text.splitlines(True), "/dev/null", f"b/{path}"))


def show(spans, text) -> None:
    for start, end, kind, score in spans:
        print(f"  {kind:<11} {score:4.2f}  {text[start:end]!r}")
    if not spans:
        print("  (nothing)")


def overlaps(spans) -> int:
    """How many pairs of spans cover some of the same characters."""
    spans = sorted(spans)
    return sum(1 for i, a in enumerate(spans) for b in spans[i + 1:] if b[0] < a[1])


def openmed_available() -> bool:
    if os.environ.get("REDACT_OPENMED") == "0":
        return False
    return bool(importlib.util.find_spec("openmed") and importlib.util.find_spec("transformers"))


def main() -> None:
    narrate.start("Personal data and secrets in a diff are swapped for placeholders "
                  "before any of it is sent to a model.", "Chapter 7, Topics 61-62")
    diff = diff_of("tests/fixtures/patients.py", FIXTURE) + diff_of("settings.py", SETTINGS)

    narrate.step(1, "Show the raw diff",
                 "A reviewer must read this code, but the names, contact details and keys "
                 "in it must never leave the machine.")
    banner("1. The raw diff (what must never reach the model provider)")
    print(diff)
    added = [line for line in diff.splitlines() if line.startswith("+") and not line.startswith("+++")]
    narrate.result(f"{len(added)} added lines in 2 files, holding {len(PLANTED)} planted values "
                   "(fake names, e-mails, phones, a patient ref, two keys) and a date of birth.")

    narrate.step(2, "Run Presidio and the record rule over the diff",
                 "Presidio finds names, e-mails, phones and our own patterns. The record "
                 "rule catches quoted names in data rows, where name detection is weakest.")
    banner("2. Presidio, with the course's recognisers (patient refs, API keys, test e-mails)")
    presidio = sorted(detectors.presidio(diff))
    show(presidio, diff)
    print("\n  Record rule (quoted names next to an e-mail, phone or patient ref):")
    records = detectors.record_names(diff)
    show(records, diff)
    found = {kind for _, _, kind, _ in presidio + records}
    narrate.result(f"Presidio found {len(presidio)} span(s) ({', '.join(sorted(found))}); the "
                   f"record rule found {len(records)} name(s). {overlaps(presidio + records)} "
                   "pair(s) of spans overlap, which the merge must resolve.")

    use_openmed = openmed_available()
    narrate.step(3, "Run OpenMed, a local medical-text model",
                 "A second detector catches what the first misses, such as dates of birth. "
                 "It runs on this machine, so the text still never leaves.")
    banner("3. OpenMed (local model)")
    if use_openmed:
        medical = sorted(detectors.openmed(diff))
        show(medical, diff)
        narrate.result(f"OpenMed found {len(medical)} span(s).")
    else:
        print('  Skipped: pip install "openmed[hf]" to run it (first run downloads the model).')
        narrate.result("Skipped on this machine (not installed, or REDACT_OPENMED=0).")

    narrate.step(4, "Merge every detector's spans and redact the diff",
                 "This is the text the model provider actually receives. Overlaps collapse "
                 "to one span, and each value gets one placeholder.")
    banner("4. Merged and redacted: what the model actually receives")
    redactor = Redactor(use_openmed=use_openmed)
    clean_diff = redactor.redact(diff, "text")
    print(clean_diff)
    leaked = [what for what, value in PLANTED.items() if value in clean_diff]
    marks = PLACEHOLDER.findall(clean_diff)
    dob = "removed" if DATE_OF_BIRTH not in clean_diff else (
        "still there (Presidio skips it, OpenMed did not run)" if not use_openmed else "still there")
    narrate.result(f"{len(marks)} placeholder(s), {len(set(marks))} distinct, so "
                   f"{len(marks) - len(set(marks))} repeated value(s) reused one placeholder. "
                   f"{len(PLANTED) - len(leaked)} of {len(PLANTED)} planted values removed. "
                   f"Date of birth: {dob}.")
    narrate.expect(not leaked, "every planted value removed", "still there: " + ", ".join(leaked),
                   "a detector or recogniser changed, or redaction is turned off in .env")

    narrate.step(5, "Redact the fixture as Python instead of plain text",
                 "Only strings and comments should change, so the code still parses and a "
                 "reviewer can still follow names such as PATIENTS.")
    banner("5. The fixture redacted as Python: only strings and comments change")
    clean = redactor.redact(FIXTURE, "python")
    print(clean)
    try:
        ast.parse(clean)
        parses = True
    except SyntaxError:
        parses = False
    print(f"  still parses: {'yes' if parses else 'NO'}")
    kept = [name for name in ("PATIENTS", "NOTE") if name in clean]
    narrate.result(f"The redacted file {'parses' if parses else 'does NOT parse'}; code names "
                   f"kept: {', '.join(kept) or 'none'}.")
    narrate.expect(parses and len(kept) == 2, "valid Python with PATIENTS and NOTE kept",
                   f"parses={parses}, kept={kept}", "redact_python touched code, not only strings")

    narrate.shows("Redaction runs before every model call, not after. Several detectors are "
                  "needed because each one misses things, and placeholders keep the code "
                  "readable: the model can still say 'this name is logged' without ever "
                  "seeing the name.")


if __name__ == "__main__":
    main()
