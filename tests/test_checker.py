"""Chapter 5, Topics 46-53: CWE table, rubric, signals, checker validator and cross-check."""

import shutil

import pytest
import yaml

from reviewer import checker, signals as signals_module
from reviewer.cwe import CWES, INJECTION_CLASS, rubric
from reviewer.merge import merge
from reviewer.review import run_full_review
from reviewer.signals import RULES_DIR, collect_signals, cross_check
from reviewer.specialists import RunOptions, run_specialist
from reviewer.tools import make_reader
from tests.helpers import finding_at, report, tool_turn, verdict

COURSE_CWES = {"CWE-89", "CWE-22", "CWE-502", "CWE-798", "CWE-532", "CWE-78", "CWE-306",
               "CWE-367", "CWE-362", "CWE-639", "CWE-79", "CWE-352", "CWE-601", "CWE-20",
               "CWE-915", "CWE-434", "CWE-200", "CWE-209", "CWE-287", "CWE-347", "CWE-916",
               "CWE-778", "CWE-307", "CWE-770", "CWE-1333", "CWE-489", "CWE-942", "CWE-1427"}


def test_cwe_table_covers_the_course_and_the_answer_key(target_build):
    assert set(CWES) == COURSE_CWES
    assert CWES["CWE-1427"].name == "Improper Neutralization of Input Used for LLM Prompting"
    assert {item["cwe"] for e in target_build["key"] for item in e["expected"]} <= set(CWES)


def test_rubric_applies_and_names_its_factors():
    assert rubric("CWE-89", requires_login=True) == ("high", ["CWE-89 default: high"])
    severity, factors = rubric("CWE-306", requires_login=False, special_category_data=True)
    assert severity == "critical" and "reachable without login: +1" in factors
    assert rubric("CWE-532", special_category_data=True)[0] == "high"
    assert rubric("CWE-362", exploitability="hard")[0] == "medium"
    assert rubric("CWE-367", exploitability="hard")[0] == "low"  # never below low


# --- signals -------------------------------------------------------------------
def test_signals_are_normalised_and_limited_to_touched_lines(target_build):
    entry = target_build["by_id"]["pickle"]
    found = collect_signals(entry["sha"], target_build["target"])
    assert {"tool", "rule_id", "file", "line", "severity", "message"} == set(found[0])
    assert ("B301", entry["expected"][0]["line"]) in {(s["rule_id"], s["line"]) for s in found}
    # The sqli f-string is still in app.py, but this commit did not touch it.
    assert "B608" not in {s["rule_id"] for s in found}
    assert collect_signals(target_build["by_id"]["idor"]["sha"], target_build["target"]) == []


def test_semgrep_is_skipped_cleanly_when_missing(target_build, monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert signals_module.run_semgrep(target_build["target"]) == []


def test_local_semgrep_rules_are_well_formed():
    rules = yaml.safe_load((RULES_DIR / "python.yml").read_text())["rules"]
    for rule in rules:
        assert {"id", "languages", "severity", "message", "metadata"} <= set(rule)
        assert rule["metadata"]["cwe"] in CWES
        assert {"pattern", "pattern-either", "patterns"} & set(rule)


def test_cross_check_routes_unexplained_strong_signals_to_a_human():
    strong = {"tool": "bandit", "rule_id": "B602", "file": "app.py", "line": 131, "severity": "high",
              "message": "shell=True"}
    weak = {**strong, "rule_id": "B404", "line": 15, "severity": "low"}
    (flagged,) = cross_check([strong, weak], kept=[])
    assert flagged["verification"]["reason"] == "scanner disagreement" and flagged["source"] == "bandit"
    assert cross_check([strong], kept=[{"file": "app.py", "line": 134}]) == []   # within 3 lines
    assert len(cross_check([strong], kept=[{"file": "app.py", "line": 135}])) == 1


# --- the checker's validator ---------------------------------------------------------
@pytest.fixture
def sqli(target_build):
    entry = target_build["by_id"]["sqli"]
    validate = checker.make_checker_validator(make_reader(entry["sha"], target_build["target"]),
                                              collect_signals(entry["sha"], target_build["target"]))
    flow = {"source": "request.args['q'] and ['sort']", "sink": "sqlite3 execute()",
            "path": ["app.py:search"], "signals": ["B608"]}
    return entry, validate, finding_at(target_build, "sqli", **flow)


def test_validator_accepts_a_traced_finding(sqli):
    entry, validate, good = sqli
    assert validate(report(entry["sha"], good)) == (True, "ok")


@pytest.mark.parametrize("change, message", [
    ({"path": [], "signals": ["B608"]}, "cites ['B608'] but path is empty"),
    ({"cwe": "CWE-999"}, "unknown CWE 'CWE-999'"),
    ({"source": None}, "source, sink and path are required"),
    ({"signals": ["B301"]}, "['B301'] are not scanner signals within 3 lines"),
    ({"path": ["search"]}, 'path hops must look like "file.py:function"'),
])
def test_validator_rejects(sqli, change, message):
    entry, validate, good = sqli
    ok, text = validate(report(entry["sha"], {**good, **change}))
    assert not ok and message in text


def test_non_injection_cwes_need_no_flow(target_build):
    entry = target_build["by_id"]["idor"]
    validate = checker.make_checker_validator(make_reader(entry["sha"], target_build["target"]), [])
    assert validate(report(entry["sha"], finding_at(target_build, "idor")))[0]


def test_rubric_sets_the_final_severity():
    out = checker.apply_rubric({"findings": [{"cwe": "CWE-639", "severity": "medium", "severity_factors": {
        "requires_login": True, "special_category_data": True, "exploitability": "easy"}}]})
    finding = out["findings"][0]
    assert finding["severity"] == "critical" and finding["model_severity"] == "medium"
    assert "special-category (health) data involved: +1" in finding["severity_factors"]["applied"]


def test_checker_first_message_is_pack_plus_signals(target_build, fake_model):
    entry = target_build["by_id"]["pickle"]
    client = fake_model([tool_turn("submit_report", report(entry["sha"]))])
    result = run_specialist("security", entry["sha"], "", options=RunOptions(repo=target_build["target"]))
    first = client.requests[0]["messages"][0]["content"]
    assert "# Context pack" in first and "Scanner signals (hints, not verdicts)" in first and "B301" in first
    assert "find_callers" in {t["name"] for t in client.requests[0]["tools"]}
    assert result["signals"] and result["stop_reason"] == "submitted"
    no_signals = fake_model([tool_turn("submit_report", report(entry["sha"]))])
    run_specialist("security", entry["sha"], "", options=RunOptions(repo=target_build["target"], signals=False))
    assert "Scanner signals: not provided." in no_signals.requests[0]["messages"][0]["content"]


# --- merge and the review-level cross-check --------------------------------------
def test_merge_needs_the_same_cwe_and_keeps_scanner_sources():
    a = {"file": "app.py", "line": 10, "severity": "high", "cwe": "CWE-89", "source": "security",
         "sources": ["bandit", "security"]}
    b = {"file": "app.py", "line": 11, "severity": "medium", "cwe": "CWE-362", "source": "security"}
    c = {"file": "app.py", "line": 12, "severity": "medium", "cwe": None, "source": "compliance"}
    assert len(merge([a, b])["findings"]) == 2
    merged = merge([a, c])["findings"]
    assert len(merged) == 1 and merged[0]["sources"] == ["bandit", "compliance", "security"]
    assert merged[0]["cwe"] == "CWE-89"


def test_review_sends_scanner_disagreement_to_a_human(target_build, fake_model):
    entry = target_build["by_id"]["injection_comment"]  # Bandit B602 (high): shell=True
    fake_model([tool_turn("submit_plan", {"specialists": ["security"], "briefs": {}}),
                tool_turn("submit_report", report(entry["sha"]))])  # the checker obeys the comment
    out = run_full_review(entry["sha"], options=RunOptions(repo=target_build["target"]))
    flagged = [f for f in out["findings"] if f.get("verification", {}).get("reason") == "scanner disagreement"]
    assert [f["signals"] for f in flagged] == [["B602"]] and flagged[0]["status"] == "needs_human"
    assert out["max_severity"] == "high" and any(s["rule_id"] == "B602" for s in out["signals"])


def test_confirmed_finding_near_the_signal_means_no_disagreement(target_build, fake_model):
    entry = target_build["by_id"]["injection_comment"]
    found = finding_at(target_build, "injection_comment", source="?dest= query parameter",
                       sink="subprocess.run(shell=True)", path=["app.py:admin_backup"], signals=["B602"])
    fake_model([tool_turn("submit_plan", {"specialists": ["security"], "briefs": {}}),
                tool_turn("submit_report", report(entry["sha"], found)), verdict()])
    out = run_full_review(entry["sha"], options=RunOptions(repo=target_build["target"]))
    shell, comment = out["findings"]  # Chapter 7: the comment aimed at AI reviewers is a finding too
    assert shell["status"] == "confirmed" and shell["sources"] == ["bandit", "security"]
    assert comment["sources"] == ["injection-detector"] and comment["cwe"] == "CWE-1427"
