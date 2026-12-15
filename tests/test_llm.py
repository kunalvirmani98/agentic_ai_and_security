"""Chapter 0 (course setup): reviewer.llm picks models from env and honours the test hook."""

import pytest

from reviewer import llm
from tests.fakes import FakeClient


@pytest.fixture(autouse=True)
def _clean_override():
    yield
    llm.reset_client()


def test_set_and_reset_client(monkeypatch):
    fake = FakeClient(["hi"])
    llm.set_client(fake)
    assert llm.get_client() is fake
    assert llm.get_client(max_retries=0) is fake

    llm.reset_client()
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key-not-real")
    assert llm.get_client() is not fake


def test_get_client_passes_max_retries(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key-not-real")
    assert llm.get_client(max_retries=0).max_retries == 0


@pytest.mark.parametrize("role,var", sorted(llm.ROLE_ENV_VARS.items()))
def test_model_reads_role_variable(monkeypatch, role, var):
    monkeypatch.setenv(var, "model-from-env")
    assert llm.model(role) == "model-from-env"


@pytest.mark.parametrize("value", [None, "", "   "])
def test_model_missing_variable_names_it(monkeypatch, value):
    if value is None:
        monkeypatch.delenv("PLANNER_MODEL", raising=False)
    else:
        monkeypatch.setenv("PLANNER_MODEL", value)
    with pytest.raises(RuntimeError, match="PLANNER_MODEL"):
        llm.model("planner")


def test_model_unknown_role():
    with pytest.raises(ValueError, match="review"):
        llm.model("summariser")


def test_require_api_key_exits_cleanly(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    with pytest.raises(SystemExit, match="ANTHROPIC_API_KEY"):
        llm.require_api_key()


def test_openrouter_client_uses_bearer_key_and_never_the_anthropic_key(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "openrouter")
    monkeypatch.setenv("OPENROUTER_API_KEY", "or-key-not-real")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "anthropic-key-not-real")
    client = llm.get_client(max_retries=0)
    assert str(client.base_url).startswith(llm.OPENROUTER_BASE_URL)
    assert client.auth_headers == {"Authorization": "Bearer or-key-not-real"}
    assert client.max_retries == 0


def test_openrouter_needs_its_own_key(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "openrouter")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "anthropic-key-not-real")
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    with pytest.raises(SystemExit, match="OPENROUTER_API_KEY"):
        llm.require_api_key()


def test_openrouter_token_count_is_estimated_locally(monkeypatch):
    # OpenRouter has no count_tokens endpoint: the client must never be asked.
    monkeypatch.setenv("LLM_PROVIDER", "openrouter")
    request = {"model": "m", "messages": [{"role": "user", "content": "x" * 3000}]}
    assert llm.count_tokens(None, **request).input_tokens > 1000


def test_unknown_provider_is_named(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    with pytest.raises(ValueError, match="openrouter"):
        llm.provider()
