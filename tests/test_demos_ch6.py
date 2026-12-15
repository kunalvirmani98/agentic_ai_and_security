"""Chapter 6 (demos): d01 needs a key and Langfuse and says which is missing; d02 runs offline."""

import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def run_demo(tmp_path, **env):
    full_env = {**os.environ, "TARGET_REPO": str(tmp_path / "none"), **env}
    return subprocess.run([sys.executable, "-m", "demos.ch6.d01_feedback"], cwd=REPO_ROOT, env=full_env,
                          capture_output=True, text=True, timeout=60)


def test_d01_needs_a_key(tmp_path):
    result = run_demo(tmp_path, ANTHROPIC_API_KEY="")
    assert result.returncode == 1 and "needs ANTHROPIC_API_KEY" in result.stderr


def test_d01_needs_langfuse(tmp_path):
    result = run_demo(tmp_path, ANTHROPIC_API_KEY="not-used", LANGFUSE_HOST="")
    assert result.returncode == 1 and "This demo needs Langfuse" in result.stderr


def test_d02_trace_tour_answers_from_the_trace(tmp_path):
    env = {**os.environ, "TARGET_REPO": str(tmp_path / "none"), "ANTHROPIC_API_KEY": "",
           "DATABASE_URL": "", "LANGFUSE_HOST": "", "TRACE_FILE": str(tmp_path / "spans.jsonl")}
    result = subprocess.run([sys.executable, "-m", "demos.ch6.d02_trace_tour"], cwd=REPO_ROOT, env=env,
                            capture_output=True, text=True, timeout=180)
    assert result.returncode == 0, result.stderr
    out = result.stdout
    assert "status complete" in out and "18 spans" in out
    assert out.count("x tool.error") == 2 and "Path escapes the repository" in out
    assert "NoDatabase: DATABASE_URL is not set" in out and "'compliance', which still reported 'submitted'" in out
    assert "26,605 tokens" in out and "4,200 -> 4,500 -> 7,900 -> 9,400" in out
    assert not (tmp_path / "spans.jsonl").exists()  # the demo keeps its spans in memory
