"""Chapter 0 (course setup): reviewer.llm picks models from env and honours the test hook.

OpenRouter's HTTP client is exercised with a fake transport, never the network.
FakeClient still covers call_model and forced_tool_call offline.
"""

import json

import pytest

from reviewer import llm
from reviewer.openrouter import (ModelTimeout, OpenRouterClient, backoff_delay, parse_response)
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
    assert isinstance(client, OpenRouterClient)
    assert str(client.base_url).startswith(llm.OPENROUTER_BASE_URL)
    assert client.auth_headers == {"Authorization": "Bearer or-key-not-real"}
    assert "anthropic-key-not-real" not in repr(client)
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


def _message(text="ok", tool=None, usage=None):
    """A small Anthropic-shaped body the parser accepts."""
    content = [{"type": "text", "text": text}]
    if tool:
        content.append({"type": "tool_use", "id": "t1", "name": tool, "input": {"ok": True}})
    return {"type": "message", "role": "assistant", "model": "from-env", "content": content,
            "stop_reason": "tool_use" if tool else "end_turn",
            "usage": usage or {"input_tokens": 2, "output_tokens": 3}}


def test_fake_client_still_answers_when_provider_is_openrouter(monkeypatch):
    # The override must win: an offline test never builds a real OpenRouter client.
    monkeypatch.setenv("LLM_PROVIDER", "openrouter")
    monkeypatch.setenv("OPENROUTER_API_KEY", "or-key-not-real")
    fake = FakeClient(["from-the-fake"])
    llm.set_client(fake)
    response = llm.call_model(llm.get_client(), model="m", max_tokens=8,
                              messages=[{"role": "user", "content": "hello"}])
    assert response.content[0].text == "from-the-fake"
    assert fake.requests[0]["model"] == "m"


def test_forced_tool_call_reads_the_fake_clients_tool_input(monkeypatch):
    monkeypatch.setenv("REVIEW_MODEL", "from-env")
    fake = FakeClient([{"tool_uses": [{"name": "submit", "input": {"ok": True}}]}])
    llm.set_client(fake)
    tool = {"name": "submit", "description": "done", "input_schema": {"type": "object", "properties": {}}}
    got, tokens = llm.forced_tool_call("review", "sys", [{"role": "user", "content": "go"}], tool)
    assert got == {"ok": True}
    assert tokens == 15


def test_parse_anthropic_message_and_string_tool_input():
    message = parse_response({"content": [
        {"type": "text", "text": "look"},
        {"type": "tool_use", "id": "t1", "name": "submit", "input": "{\"ok\": true}"},
    ], "usage": {"input_tokens": 4, "output_tokens": 5}})
    assert message.content[0].text == "look"
    assert message.content[1].input == {"ok": True}
    assert message.stop_reason == "tool_use"
    assert message.usage.output_tokens == 5


def test_parse_chat_completion_tool_call():
    message = parse_response({"model": "vendor/model", "usage": {"prompt_tokens": 6, "completion_tokens": 7},
                              "choices": [{"finish_reason": "tool_calls", "message": {
                                  "content": None,
                                  "tool_calls": [{"id": "c1", "function": {
                                      "name": "submit", "arguments": "{\"n\": 1}"}}]}}]})
    assert message.model == "vendor/model"
    assert message.stop_reason == "tool_use"
    assert message.content[0].name == "submit" and message.content[0].input == {"n": 1}
    assert (message.usage.input_tokens, message.usage.output_tokens) == (6, 7)


def test_parse_maps_length_finish_reason_and_rejects_non_json():
    message = parse_response({"choices": [{"finish_reason": "length", "message": {"content": "cut"}}]})
    assert message.stop_reason == "max_tokens" and message.content[0].text == "cut"
    with pytest.raises(ValueError, match="not JSON"):
        parse_response(b"nope")
    with pytest.raises(ValueError, match="no message content"):
        parse_response({"id": "only"})


def test_backoff_delay_doubles_then_caps():
    assert backoff_delay(0) == 0.5
    assert backoff_delay(1) == 1.0
    assert backoff_delay(2) == 2.0
    assert backoff_delay(20) == 8.0


def test_timeout_is_not_retried_when_max_retries_is_zero():
    sleeps = []

    def transport(_payload):
        raise TimeoutError("timed out")

    client = OpenRouterClient(api_key="sk-or-test-secret", max_retries=0, transport=transport,
                              sleep=sleeps.append)
    with pytest.raises(ModelTimeout, match="did not answer") as caught:
        client.messages.create(model="m", max_tokens=1, messages=[])
    assert sleeps == []
    assert "sk-or-test-secret" not in str(caught.value)
    assert "sk-or-test-secret" not in repr(client)


def test_timeout_backoff_then_parsed_success():
    sleeps = []
    calls = {"n": 0}

    def transport(_payload):
        calls["n"] += 1
        if calls["n"] < 3:
            raise TimeoutError("timed out")
        return 200, _message("done")

    client = OpenRouterClient(api_key="k", max_retries=3, transport=transport, sleep=sleeps.append)
    message = client.messages.create(model="m", max_tokens=1, messages=[])
    assert message.content[0].text == "done"
    assert calls["n"] == 3
    assert sleeps == [backoff_delay(0), backoff_delay(1)]


def test_retryable_status_uses_backoff_and_bad_request_does_not():
    import anthropic

    sleeps = []
    calls = {"n": 0}

    def flaky(_payload):
        calls["n"] += 1
        if calls["n"] == 1:
            return 429, b'{"error":{"message":"slow down"}}'
        return 503, b'{"error":{"message":"unavailable"}}'

    client = OpenRouterClient(api_key="k", max_retries=1, transport=flaky, sleep=sleeps.append)
    with pytest.raises(anthropic.InternalServerError):
        client.messages.create(model="m", max_tokens=1, messages=[])
    assert sleeps == [backoff_delay(0)]

    sleeps.clear()

    def bad(_payload):
        return 400, json.dumps({"error": {"message": "prompt is too long for the context window"}}).encode()

    client = OpenRouterClient(api_key="sk-or-test-secret", max_retries=2, transport=bad, sleep=sleeps.append)
    with pytest.raises(anthropic.BadRequestError, match="too long") as caught:
        client.messages.create(model="m", max_tokens=1, messages=[])
    assert sleeps == []
    assert llm.is_context_overflow(caught.value)
    assert "sk-or-test-secret" not in str(caught.value)


def test_error_text_strips_an_echoed_key_and_auth_is_not_retried():
    import anthropic

    key = "sk-or-test-secret"
    sleeps = []

    def transport(_payload):
        return 401, json.dumps({"error": {"message": f"rejected {key}"}}).encode()

    client = OpenRouterClient(api_key=key, max_retries=2, transport=transport, sleep=sleeps.append)
    with pytest.raises(anthropic.AuthenticationError, match="redacted") as caught:
        client.messages.create(model="m", max_tokens=1, messages=[])
    assert sleeps == []
    assert key not in str(caught.value)


def test_call_model_parses_openrouter_json_without_the_key_in_the_body():
    seen = {}

    def transport(payload):
        seen["payload"] = payload
        return 200, _message("parsed", tool="submit")

    client = OpenRouterClient(api_key="sk-or-test-secret", max_retries=0, transport=transport)
    response = llm.call_model(client, model="from-env", max_tokens=8, system="be brief",
                              messages=[{"role": "user", "content": "hello"}])
    assert response.content[1].name == "submit" and response.content[1].input == {"ok": True}
    assert response.usage.input_tokens == 2
    body = json.dumps(seen["payload"])
    assert seen["payload"]["model"] == "from-env"
    assert "sk-or-test-secret" not in body


def test_forced_tool_falls_back_when_openrouter_rejects_tool_choice(monkeypatch):
    monkeypatch.setenv("REVIEW_MODEL", "from-env")
    seen = []

    def transport(payload):
        seen.append((payload["model"], payload["tool_choice"]["type"]))
        if payload["tool_choice"]["type"] == "tool":
            return 400, b'{"error":{"message":"tool_choice is unsupported"}}'
        return 200, _message("", tool="submit")

    llm.set_client(OpenRouterClient(api_key="k", max_retries=0, transport=transport))
    tool = {"name": "submit", "description": "done", "input_schema": {"type": "object", "properties": {}}}
    got, tokens = llm.forced_tool_call("review", "Be careful.", [{"role": "user", "content": "go"}], tool)
    assert seen == [("from-env", "tool"), ("from-env", "auto")]
    assert got == {"ok": True}
    assert tokens == 5


def test_gateway_timeout_uses_the_same_error_and_backoff():
    sleeps = []
    calls = {"n": 0}

    def transport(_payload):
        calls["n"] += 1
        return 408, b'{"error":{"message":"gateway timeout"}}'

    client = OpenRouterClient(api_key="k", max_retries=2, transport=transport, sleep=sleeps.append)
    with pytest.raises(ModelTimeout):
        client.messages.create(model="m", max_tokens=1, messages=[])
    assert calls["n"] == 3
    assert sleeps == [backoff_delay(0), backoff_delay(1)]


def test_openrouter_default_retries_match_the_sdk_default(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "openrouter")
    monkeypatch.setenv("OPENROUTER_API_KEY", "or-key-not-real")
    assert llm.get_client().max_retries == llm.DEFAULT_MAX_RETRIES


def test_parsed_blocks_are_sent_back_as_json():
    # The harness appends response.content to the next request. Those blocks are
    # SimpleNamespace objects; the client has to turn them into JSON dicts.
    first = parse_response(_message("plan", tool="read_file"))
    seen = {}

    def transport(payload):
        seen["content"] = payload["messages"][0]["content"]
        return 200, _message("ok")

    client = OpenRouterClient(api_key="k", max_retries=0, transport=transport)
    client.messages.create(model="m", max_tokens=1,
                           messages=[{"role": "assistant", "content": first.content}])
    assert seen["content"][1] == {"type": "tool_use", "id": "t1", "name": "read_file", "input": {"ok": True}}


def test_timeout_setting_must_be_a_positive_number(monkeypatch):
    monkeypatch.setenv("LLM_TIMEOUT_SECONDS", "soon")
    with pytest.raises(RuntimeError, match="LLM_TIMEOUT_SECONDS"):
        OpenRouterClient(api_key="k", max_retries=0)
    monkeypatch.setenv("LLM_TIMEOUT_SECONDS", "0")
    with pytest.raises(RuntimeError, match="greater than 0"):
        OpenRouterClient(api_key="k", max_retries=0)
