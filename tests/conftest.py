"""Chapters 0-2, 6 and 8 (test setup): shared fixtures.

The target repo is built once per test session in a temp dir, so tests never
touch work/ and always see the seeds as they are in this checkout.
"""

import json

import pytest
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from reviewer import llm, telemetry
from scripts import make_target_repo


@pytest.fixture(autouse=True)
def _default_provider(monkeypatch):
    """Tests always run offline against the default provider, whatever .env says.

    Empty values, not deleted ones: load_dotenv never overwrites a variable that
    is already set, so demos started as subprocesses cannot pick up .env's key."""
    monkeypatch.setenv("LLM_PROVIDER", "")
    monkeypatch.setenv("OPENROUTER_API_KEY", "")


@pytest.fixture(scope="session")
def target_build(tmp_path_factory):
    root = tmp_path_factory.mktemp("build")
    result = make_target_repo.build(root / "target", root / "seeds.json")
    result["key"] = json.loads((root / "seeds.json").read_text())
    result["by_id"] = {entry["id"]: entry for entry in result["key"]}
    return result


@pytest.fixture
def fake_model(monkeypatch):
    """Install a FakeClient: call fake_model(script) inside a test."""
    from tests.fakes import FakeClient

    for var in ("REVIEW_MODEL", "PLANNER_MODEL", "VERIFIER_MODEL"):
        monkeypatch.setenv(var, f"fake-{var.split('_')[0].lower()}-model")

    def install(script, **kwargs):
        client = FakeClient(script, **kwargs)
        llm.set_client(client)
        return client

    yield install
    llm.reset_client()


@pytest.fixture(autouse=True)
def spans(tmp_path, monkeypatch):
    """Chapter 6: every test traces into memory, never into work/spans.jsonl or Langfuse.

    The env vars cover demos the tests run as subprocesses: their spans go to a
    temp file, and an empty LANGFUSE_HOST wins over any value in .env."""
    monkeypatch.setenv("TRACE_FILE", str(tmp_path / "spans.jsonl"))
    monkeypatch.setenv("LANGFUSE_HOST", "")
    monkeypatch.setenv("TRACE_CONTENT", "off")
    exporter = InMemorySpanExporter()
    telemetry.use_exporters([exporter])
    yield exporter


@pytest.fixture(scope="session")
def kb_fake_controls():
    from reviewer.tools import REPO_ROOT
    from tests.fakes import FakeKB

    return FakeKB.from_sources(REPO_ROOT / "kb" / "sources").controls


@pytest.fixture(autouse=True)
def fake_kb(kb_fake_controls):
    """Chapter 8: search_controls uses an in-memory knowledge base unless a test says otherwise."""
    from reviewer.kb import retrieve
    from tests.fakes import FakeKB

    kb = FakeKB(kb_fake_controls)
    retrieve.set_backend(kb)
    yield kb
    retrieve.set_backend(None)
