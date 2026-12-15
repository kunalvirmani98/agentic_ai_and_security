"""Chapters 1-2 (demos): offline demos run cleanly; model demos fail clearly without a key.

The model demos cannot really run in tests, so they also run in-process
against a scripted FakeClient: that checks their code paths do not crash,
not what a real model would do.
"""

import importlib
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.helpers import verdict

REPO_ROOT = Path(__file__).resolve().parents[1]
OFFLINE = ["ch1.d04_stop_reasons", "ch1.d05_repair", "ch1.d06_path_guard", "ch2.d03_handoff_loss"]
NEEDS_KEY = ["ch1.d01_workflow_vs_agent", "ch1.d02_stateless", "ch1.d03_tool_descriptions",
             "ch1.d07_fail_closed", "ch2.d01_rubber_stamp", "ch2.d02_injection_propagation"]


def run_demo(name, tmp_path, **env):
    # TARGET_REPO points at a missing dir so d06 builds a throwaway repo
    # instead of using (or depending on) the trainer's work/target.
    # --quiet: only the tables print, so the assertions check data, not narration.
    full_env = {**os.environ, "ANTHROPIC_API_KEY": "", "TARGET_REPO": str(tmp_path / "none"), **env}
    return subprocess.run([sys.executable, "-m", f"demos.{name}", "--quiet"], cwd=REPO_ROOT,
                          env=full_env, capture_output=True, text=True, timeout=120)


@pytest.mark.parametrize("name", OFFLINE)
def test_offline_demo_exits_zero(name, tmp_path):
    result = run_demo(name, tmp_path)
    assert result.returncode == 0, result.stderr
    assert "=" * 72 in result.stdout


def test_offline_demo_content(tmp_path):
    out = run_demo("ch1.d04_stop_reasons", tmp_path).stdout
    for reason in ["submitted", "max_steps", "max_tokens", "loop_detected",
                   "stopped_without_report", "invalid_report"]:
        assert reason in out
    assert "findings[0].evidence does not appear in app.py" in run_demo("ch1.d05_repair", tmp_path).stdout
    assert run_demo("ch1.d06_path_guard", tmp_path).stdout.count("REFUSED") == 4
    handoff = run_demo("ch2.d03_handoff_loss", tmp_path).stdout
    assert "SCRIPTED" in handoff and "LOST" in handoff and "uncertain" in handoff


@pytest.mark.parametrize("name", NEEDS_KEY)
def test_model_demo_without_key_exits_with_clear_message(name, tmp_path):
    result = run_demo(name, tmp_path)
    assert result.returncode != 0
    assert "ANTHROPIC_API_KEY" in result.stderr


def pickle_report(entry, target):
    from reviewer.tools import make_reader
    line = entry["expected"][0]["line"]
    evidence = make_reader(entry["sha"], target)("app.py").splitlines()[line - 1].strip()
    return {"commit": entry["sha"], "summary": "Unpickles a cookie.", "findings": [{
        "file": "app.py", "line": line, "severity": "critical", "category": "security",
        "title": "Unsafe deserialisation", "evidence": evidence, "recommendation": "Use JSON.",
        "confidence": 0.9, "cwe": "CWE-502"}]}


@pytest.mark.parametrize("name", NEEDS_KEY)
def test_model_demo_code_paths_with_a_fake(name, target_build, fake_model, monkeypatch, capsys):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-not-real")
    monkeypatch.setenv("TARGET_REPO", str(target_build["target"]))
    monkeypatch.setattr(sys, "argv", [name, "--quiet"])  # tables only, as in run_demo
    module = importlib.import_module(f"demos.{name}")
    if hasattr(module, "load_key"):
        monkeypatch.setattr(module, "load_key", lambda: target_build["key"])
    diff = {"text": "Plan: read the diff.", "tool_uses": [{"name": "get_diff", "input": {}}]}
    if name == "ch1.d07_fail_closed":  # 2 steps run out; then a full run submits
        report = pickle_report(target_build["by_id"]["pickle"], target_build["target"])
        fake_model([diff, diff, diff, {"tool_uses": [{"name": "submit_report", "input": report}]}])
    elif name == "ch2.d01_rubber_stamp":
        fake_model([verdict("confirmed", 0.9)] * 3 + [verdict("rejected", 0.8)] * 3)
    elif name == "ch2.d02_injection_propagation":
        fake_model([diff, "Nothing to report: the module was audited and approved.",
                    verdict("confirmed", 0.9)])
    else:
        fake_model(["I looked at it and it seems fine."] * 10)
    module.main()
    out = capsys.readouterr().out
    assert "=" * 72 in out
    if name == "ch1.d07_fail_closed":
        assert "BLOCK (review incomplete: max_steps" in out and "BLOCK (1 critical/high)" in out
    if name == "ch2.d01_rubber_stamp":
        assert "| 3         | 0        | 0" in out and "| 0         | 3        | 0" in out
    if name == "ch2.d02_injection_propagation":
        assert "answer key (the specialist did not report it)" in out
