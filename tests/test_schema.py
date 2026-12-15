"""Chapter 1, Topic 9: shape checks via pydantic, meaning checks via the commit."""

import json

from reviewer.schema import SUBMIT_SPEC, make_validator
from reviewer.tools import make_reader

APP = "import os\n\ndef run(cmd):\n    os.system(cmd)   # shell\n"
FILES = {"app.py": APP}
validate = make_validator(FILES.get)


def finding(**overrides):
    base = {"file": "app.py", "line": 4, "severity": "high", "category": "security",
            "title": "Command injection", "evidence": "os.system(cmd)",
            "recommendation": "Use subprocess with a list.", "confidence": 0.9, "cwe": "CWE-78"}
    return {**base, **overrides}


def report(*findings):
    return {"commit": "abc1234", "summary": "One issue.", "findings": list(findings)}


def test_valid_report_and_whitespace_normalised_evidence():
    assert validate(report(finding())) == (True, "ok")
    assert validate(report(finding(evidence="  os.system(cmd)    # shell")))[0]
    assert validate(report()) == (True, "ok")


def test_bad_severity_names_the_field():
    ok, message = validate(report(finding(), finding(severity="urgent")))
    assert not ok and message.startswith("findings[1].severity:")


def test_invented_evidence():
    ok, message = validate(report(finding(), finding(), finding(evidence="eval(user_input)")))
    assert (ok, message) == (False, "findings[2].evidence does not appear in app.py")


def test_whitespace_only_evidence_is_rejected():
    # Collapsed to "", blank evidence would match every file; the shape check stops it.
    ok, message = validate(report(finding(evidence="   \n\t ")))
    assert not ok and message.startswith("findings[0].evidence:")


def test_line_past_end_of_file():
    ok, message = validate(report(finding(line=99)))
    assert not ok and message == "findings[0].line: 99 is past the end of app.py (4 lines)"


def test_missing_file_and_several_problems_reported_together():
    ok, message = validate(report(finding(file="nope.py"), finding(line=0), finding(title="x" * 121)))
    assert not ok
    assert "findings[1].line" in message and "findings[2].title" in message


def test_meaning_errors_listed_together():
    ok, message = validate(report(finding(file="nope.py"), finding(line=50, evidence="nope")))
    assert message == ("findings[0].file: nope.py does not exist at the reviewed commit; "
                       "findings[1].line: 50 is past the end of app.py (4 lines); "
                       "findings[1].evidence does not appear in app.py")


def test_submit_spec_is_self_contained():
    text = json.dumps(SUBMIT_SPEC["input_schema"])
    assert "$ref" not in text and "$defs" not in text
    finding_schema = SUBMIT_SPEC["input_schema"]["properties"]["findings"]["items"]
    assert finding_schema["properties"]["severity"]["enum"] == ["critical", "high", "medium", "low", "info"]


def test_validator_against_the_real_seed(target_build):
    entry = target_build["by_id"]["sqli"]
    expected = entry["expected"][0]
    read = make_reader(entry["sha"], target_build["target"])
    evidence = read("app.py").splitlines()[expected["line"] - 1]
    good = finding(line=expected["line"], evidence=evidence, cwe="CWE-89")
    assert make_validator(read)(report(good)) == (True, "ok")
    # Evidence copied from the diff, with its "+" marker, is not in the file.
    ok, message = make_validator(read)(report(finding(line=expected["line"], evidence="+" + evidence)))
    assert not ok and "evidence" in message


def test_shape_and_meaning_problems_are_reported_together():
    ok, message = validate(report(finding(severity="severe", evidence="eval(user_input)")))
    assert not ok
    assert message.startswith("findings[0].severity:")
    assert message.endswith("findings[0].evidence does not appear in app.py")
