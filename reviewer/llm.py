"""Chapter 0 (course setup): the single doorway to the model.

Every model call in the course goes through this module. Keeping client
creation and model selection in one place means:

- tests can swap in a fake client (set_client) and run offline;
- Chapter 3 can turn off SDK retries (max_retries=0) so Temporal owns them;
- no model name is ever hard-coded; each role reads it from the environment;
- Chapter 6: every model call gets a trace span (call_model) in one place;
- Chapter 7: every request is redacted here, the last stop before the network;
- one switch (LLM_PROVIDER) picks who answers: Anthropic, or OpenRouter.
  OpenRouter is an HTTP client in reviewer/openrouter.py: it parses the
  Messages JSON, raises a timeout error, and retries with exponential backoff.
  The rest of the course still sees the same message objects.
"""

from __future__ import annotations

import json
import os
import sys
from types import SimpleNamespace
from typing import Any

from dotenv import load_dotenv

from reviewer import redact, telemetry
from reviewer.openrouter import DEFAULT_MAX_RETRIES, OPENROUTER_BASE_URL, OpenRouterClient

# Load .env once, at import. Real environment variables win over .env values,
# so CI or a shell export can always override the file.
load_dotenv()

# Each role the agent plays maps to the environment variable naming its model.
# Different roles can use different models (e.g. a cheaper planner).
ROLE_ENV_VARS = {
    "review": "REVIEW_MODEL",
    "planner": "PLANNER_MODEL",
    "verifier": "VERIFIER_MODEL",
}

# LLM_PROVIDER -> the environment variable holding that provider's key.
PROVIDERS = {
    "anthropic": "ANTHROPIC_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
}
# OPENROUTER_BASE_URL is defined in reviewer/openrouter.py and re-exported above.
# The client appends /v1/messages itself, so the constant must NOT end in /v1.

# Test hook: when set, get_client() returns this instead of a real client.
_override_client: Any | None = None

# Chapter 3: Temporal activities set this to 0 so Temporal is the only retry
# layer. None keeps the SDK's own default.
_default_max_retries: int | None = None


def set_default_max_retries(max_retries: int | None) -> None:
    """Set the retry count every later get_client() uses when none is passed.

    Chapter 3's Temporal worker passes 0; None goes back to the SDK default."""
    # `global` lets this function rebind the module-level variable instead of
    # creating a local one with the same name.
    global _default_max_retries
    _default_max_retries = max_retries


def set_client(client: Any) -> None:
    """Make get_client() return `client` (used by tests with FakeClient)."""
    global _override_client
    _override_client = client


def reset_client() -> None:
    """Undo set_client() so get_client() builds real clients again."""
    global _override_client
    _override_client = None


def provider() -> str:
    """Which service answers: LLM_PROVIDER, "anthropic" (the default) or "openrouter"."""
    name = os.environ.get("LLM_PROVIDER", "").strip().lower() or "anthropic"
    if name not in PROVIDERS:
        raise ValueError(f"LLM_PROVIDER={name!r}; expected one of: {', '.join(PROVIDERS)}")
    return name


def api_key_var() -> str:
    """The name of the environment variable holding the current provider's key."""
    return PROVIDERS[provider()]


def has_api_key() -> bool:
    """True if the current provider's key is set (offline demos check this)."""
    return bool(os.environ.get(api_key_var(), "").strip())


def get_client(max_retries: int | None = None) -> Any:
    """Return the current provider's client, or the test override.

    max_retries=None keeps the default (the SDK's, or DEFAULT_MAX_RETRIES for
    OpenRouter). Chapter 3 passes 0 because retrying in two layers (here and
    Temporal) multiplies attempts and hides failures from the workflow history.
    """
    # Tests installed a fake: hand it back and never touch the network.
    if _override_client is not None:
        return _override_client

    # An explicit argument wins; otherwise fall back to the module-wide default.
    # Still None means "use the provider default".
    if max_retries is None:
        max_retries = _default_max_retries

    if provider() == "openrouter":
        # Our HTTP client, not the Anthropic SDK. The key is OpenRouter's bearer
        # token; ANTHROPIC_API_KEY is never read on this path, so it is never sent.
        retries = DEFAULT_MAX_RETRIES if max_retries is None else max_retries
        return OpenRouterClient(api_key=os.environ.get("OPENROUTER_API_KEY", "").strip(),
                                base_url=OPENROUTER_BASE_URL, max_retries=retries)

    # Imported here, not at module top, so the OpenRouter path never needs the SDK.
    import anthropic

    # Still None means "let the SDK decide", so we do not pass the argument at all.
    options = {} if max_retries is None else {"max_retries": max_retries}
    # anthropic.Anthropic() reads ANTHROPIC_API_KEY from the environment itself.
    return anthropic.Anthropic(**options)


def model(role: str) -> str:
    """Return the model name for `role` ("review", "planner" or "verifier").

    Raises ValueError for an unknown role and RuntimeError if its variable is unset."""
    # A typo in a role name should fail loudly, listing the valid roles.
    if role not in ROLE_ENV_VARS:
        known = ", ".join(sorted(ROLE_ENV_VARS))
        raise ValueError(f"Unknown model role {role!r}; expected one of: {known}")

    # Read the model name from the environment; an empty value counts as missing.
    var = ROLE_ENV_VARS[role]
    value = os.environ.get(var, "").strip()
    if not value:
        raise RuntimeError(
            f"Environment variable {var} is not set. "
            f"Set it in .env (see .env.example) to choose the {role} model."
        )
    return value


def redact_request(request: dict) -> dict:
    """A copy with the system prompt, every message and every tool result redacted
    (Chapter 7). The caller's conversation keeps the real text; only this copy is sent."""
    # The Redactor for the current review. Using the same one for every call keeps
    # placeholders stable, so a name becomes the same placeholder each time.
    r = redact.current()
    # A shallow copy: we replace keys on `out` and never mutate the caller's dict.
    out = dict(request)
    if isinstance(out.get("system"), str):
        out["system"] = r.redact(out["system"], "text")
    # Only "user" turns carry outside text (the task and tool results). Assistant
    # turns were written by the model from already-redacted input, so they pass as is.
    # {**m, "content": ...} copies the message dict with one key replaced.
    out["messages"] = [{**m, "content": _redact_content(r, m["content"])} if m.get("role") == "user" else m
                       for m in request.get("messages", [])]
    return out


def _redact_content(r: "redact.Redactor", content: Any) -> Any:
    """Redact one message's content: a plain string, or a list of content blocks.

    Returns new blocks; the originals are left untouched."""
    # Anthropic message content is either a string or a list of typed blocks.
    if isinstance(content, str):
        return r.redact(content, "text")
    # Block shapes: {"type": "text", "text": ...} and
    # {"type": "tool_result", "tool_use_id": ..., "content": ...}. Other block types,
    # and tool results whose content is a list rather than a string, pass unchanged.
    blocks = []
    for block in content:
        if isinstance(block, dict) and block.get("type") == "text":
            block = {**block, "text": r.redact(block["text"], "text")}
        elif isinstance(block, dict) and block.get("type") == "tool_result" and isinstance(block.get("content"), str):
            block = {**block, "content": r.redact(block["content"], "auto")}  # code-aware for file listings
        blocks.append(block)
    return blocks


def count_tokens(client: Any, **request: Any) -> Any:
    """Ask the API how many input tokens `request` would use; the result has .input_tokens.

    The request is redacted first, so counting sends nothing the real call would not."""
    request = redact_request(request)
    if provider() == "openrouter":
        # OpenRouter has no token-counting endpoint, and every vendor's tokenizer
        # differs. So we estimate from the request's size: code averages roughly
        # 3-4 characters per token, and dividing by 3 errs high, so the harness
        # trims a little early rather than sending a prompt that overflows.
        return SimpleNamespace(input_tokens=len(json.dumps(request, default=str)) // 3)
    return client.messages.count_tokens(**request)


def call_model(client: Any, **request: Any) -> Any:
    """client.messages.create(**request), redacted, inside a span with model, tokens and stop reason."""
    # Redact first: everything below, including the span, sees only the redacted copy.
    request = redact_request(request)
    model_name = request.get("model", "")
    # Chapter 6: the span is named and tagged with OpenTelemetry's GenAI conventions,
    # so trace viewers such as Langfuse recognise it as a model call.
    with telemetry.span(f"chat {model_name}", {"gen_ai.operation.name": "chat",
                                                "gen_ai.provider.name": provider()}) as span:
        # record_content stores prompt and answer only when TRACE_CONTENT=on.
        telemetry.record_content(span, "gen_ai.prompt", request.get("messages"))
        response = client.messages.create(**request)
        telemetry.record_model_call(span, model_name, response.usage, response.stop_reason)
        telemetry.record_content(span, "gen_ai.completion", response.content)
        return response


def require_api_key() -> None:
    """Exit with a clear message if the current provider's key is missing
    (ANTHROPIC_API_KEY, or OPENROUTER_API_KEY when LLM_PROVIDER=openrouter).

    Demos that call a real model call this first, so a missing key fails
    before any work starts instead of deep inside an SDK stack trace.
    """
    if not has_api_key():
        sys.exit(
            f"This demo calls a real model and needs {api_key_var()} (LLM_PROVIDER={provider()}).\n"
            "Copy .env.example to .env and fill in your key, then try again."
        )


def is_context_overflow(exc: BaseException) -> bool:
    """True if the API refused a request because the prompt was too long."""
    import anthropic

    # The SDK has no dedicated exception for this, so we match a 400 Bad Request
    # by its message text.
    text = str(exc).lower()
    return isinstance(exc, anthropic.BadRequestError) and (
        "too long" in text or "context window" in text or "context length" in text)


def forced_tool_call(role: str, system: str, messages: list[dict], tool: dict,
                     max_tokens: int = 8000) -> tuple[dict | None, int]:
    """One model call that must answer through `tool`. Returns (tool input or None, tokens).

    Forcing tool_choice is the cleanest way to get a structured answer, but
    some models refuse it (for example models whose thinking is always on).
    Then we ask once more with tool_choice "auto" and an explicit instruction.
    """
    import anthropic

    # The settings both attempts share; only system and tool_choice differ.
    client = get_client()
    request = {"model": model(role), "max_tokens": max_tokens, "messages": messages, "tools": [tool]}
    # First attempt: tool_choice {"type": "tool", "name": ...} forces that one tool.
    try:
        response = call_model(
            client, **request, system=system, tool_choice={"type": "tool", "name": tool["name"]})
    except anthropic.BadRequestError as exc:
        # Any other bad request is a real bug, so let it propagate.
        if "tool_choice" not in str(exc):
            raise
        # Fallback: let the model choose ("auto") but tell it plainly to use the tool.
        response = call_model(
            client, **request, system=f"{system}\n\nAnswer only by calling the {tool['name']} tool.",
            tool_choice={"type": "auto"})
    tokens = response.usage.input_tokens + response.usage.output_tokens
    # The answer is the input of the tool_use block that named our tool. A tool_use
    # block carries .name and .input (the arguments as a dict, already parsed from JSON).
    for block in response.content:
        if block.type == "tool_use" and block.name == tool["name"]:
            return block.input, tokens
    # The model answered in text only (possible in the "auto" fallback).
    return None, tokens
