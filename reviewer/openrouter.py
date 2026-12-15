"""Chapter 0 (course setup): OpenRouter over HTTP.

llm.get_client() returns this client when LLM_PROVIDER=openrouter. The rest of
the course still speaks the Anthropic Messages API (messages.create, content
blocks, stop_reason, usage). This module is the part the SDK would otherwise
hide: parsing the JSON, a timeout error when one attempt runs too long, and
exponential backoff between retries.

The API key is read from the environment (OPENROUTER_API_KEY). It is sent only
as a bearer token and never written into the JSON body, an exception message,
or this client's repr.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from types import SimpleNamespace
from typing import Any, Callable

# The Anthropic SDK appends /v1/messages itself; we append it in _urllib_post.
# llm.py re-exports this so callers keep using llm.OPENROUTER_BASE_URL.
OPENROUTER_BASE_URL = "https://openrouter.ai/api"

# Matches the Anthropic SDK default. max_retries=0 (Chapter 3) is one attempt:
# Temporal owns the waits then, and two retry layers would hide attempts.
DEFAULT_MAX_RETRIES = 2
DEFAULT_TIMEOUT_SECONDS = 60.0
# First retry waits this long, then twice as long, until the cap.
BACKOFF_BASE_SECONDS = 0.5
BACKOFF_CAP_SECONDS = 8.0
# 408 is handled as a timeout. The rest are worth another try; a 400 is not.
RETRYABLE_STATUS = frozenset({409, 429, 500, 502, 503, 504})

# OpenAI finish_reason -> the stop_reason the harness already branches on.
_STOP_REASONS = {
    "stop": "end_turn",
    "end_turn": "end_turn",
    "tool_calls": "tool_use",
    "tool_use": "tool_use",
    "length": "max_tokens",
    "max_tokens": "max_tokens",
    "content_filter": "refusal",
    "refusal": "refusal",
}


class ModelTimeout(TimeoutError):
    """One OpenRouter attempt produced no answer before the deadline.

    Subclasses TimeoutError so a caller that catches timeouts still sees it.
    Retried with backoff while attempts remain; raised once they are spent.
    """

    def __init__(self, timeout: float):
        super().__init__(f"OpenRouter did not answer within {timeout:g}s")
        self.timeout = timeout


def timeout_seconds() -> float:
    """How long one attempt may take: LLM_TIMEOUT_SECONDS, or the default.

    A bad value fails here, not as a socket error deep in urllib."""
    raw = os.environ.get("LLM_TIMEOUT_SECONDS", "").strip()
    if not raw:
        return DEFAULT_TIMEOUT_SECONDS
    try:
        value = float(raw)
    except ValueError:
        raise RuntimeError("LLM_TIMEOUT_SECONDS must be a number of seconds") from None
    if value <= 0:
        raise RuntimeError("LLM_TIMEOUT_SECONDS must be greater than 0")
    return value


def backoff_delay(retry_index: int, *, base: float = BACKOFF_BASE_SECONDS,
                  cap: float = BACKOFF_CAP_SECONDS) -> float:
    """Seconds to wait before another try. retry_index 0 is the first retry.

    base * 2^n, then the cap. No jitter: the waits are the ones a reader and
    the tests can predict. This is the in-process schedule; Chapter 3 turns it
    off (max_retries=0) and uses Temporal's policy instead.
    """
    return min(cap, base * (2 ** retry_index))


def parse_response(raw: Any) -> SimpleNamespace:
    """A Messages-shaped result: .content, .stop_reason, .usage, .model, .role.

    OpenRouter's messages endpoint returns Anthropic JSON. Some responses are
    chat-completions shaped (choices[].message); those are translated so the
    harness can keep reading blocks and token counts the same way.
    """
    payload = _payload(raw)
    if isinstance(payload.get("choices"), list):
        return _from_chat(payload)
    if "content" in payload or payload.get("type") == "message":
        return _from_messages(payload)
    raise ValueError("OpenRouter response had no message content")


def _payload(raw: Any) -> dict:
    """The JSON object in `raw`. A dict is accepted so tests can skip encoding."""
    if isinstance(raw, dict):
        return raw
    text = raw.decode(errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    text = text.strip()
    if not text:
        raise ValueError("OpenRouter returned an empty body")
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("OpenRouter returned a body that is not JSON") from exc
    if not isinstance(payload, dict):
        raise ValueError("OpenRouter returned JSON that is not an object")
    return payload


def _token_count(usage: dict, *keys: str) -> int:
    """The first present token field. Zero is a real count, so missing means absent, not 0."""
    for key in keys:
        if usage.get(key) is not None:
            try:
                return int(usage[key])
            except (TypeError, ValueError):
                return 0
    return 0


def _usage(payload: dict) -> SimpleNamespace:
    """input_tokens / output_tokens, accepting OpenAI's prompt/completion names."""
    usage = payload.get("usage") or {}
    return SimpleNamespace(
        input_tokens=_token_count(usage, "input_tokens", "prompt_tokens"),
        output_tokens=_token_count(usage, "output_tokens", "completion_tokens"),
    )


def _stop(name: Any, blocks: list) -> str:
    """A harness stop_reason. Unknown names pass through; a tool block implies tool_use."""
    if isinstance(name, str) and name:
        return _STOP_REASONS.get(name, name)
    if any(getattr(block, "type", None) == "tool_use" for block in blocks):
        return "tool_use"
    return "end_turn"


def _tool_input(value: Any) -> dict:
    """Tool arguments as a dict. A JSON string is parsed; anything else is {}."""
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def _text_block(text: Any) -> SimpleNamespace:
    return SimpleNamespace(type="text", text=text or "")


def _tool_block(name: Any, tool_input: Any, tool_id: Any) -> SimpleNamespace:
    # Same attributes FakeClient and the Anthropic SDK expose on a tool_use block.
    return SimpleNamespace(type="tool_use", id=str(tool_id or ""), name=str(name or ""),
                           input=_tool_input(tool_input))


def _from_messages(payload: dict) -> SimpleNamespace:
    """Anthropic message JSON -> the object call_model returns."""
    raw_blocks = payload.get("content") or []
    if isinstance(raw_blocks, str):
        raw_blocks = [{"type": "text", "text": raw_blocks}]
    if not isinstance(raw_blocks, list):
        raise ValueError("OpenRouter response content was not a list")
    blocks = []
    for block in raw_blocks:
        if not isinstance(block, dict):
            continue
        if block.get("type") == "tool_use":
            blocks.append(_tool_block(block.get("name"), block.get("input"), block.get("id")))
        elif block.get("type") in (None, "text") or "text" in block:
            blocks.append(_text_block(block.get("text")))
        # Thinking and other vendor blocks are dropped: the harness only reads
        # text and tool_use, and echoing unknown blocks back can make the next
        # request fail.
    return SimpleNamespace(content=blocks, stop_reason=_stop(payload.get("stop_reason"), blocks),
                           usage=_usage(payload), model=str(payload.get("model") or ""), role="assistant")


def _from_chat(payload: dict) -> SimpleNamespace:
    """Chat-completions JSON -> the same shape as an Anthropic message."""
    choices = payload.get("choices") or []
    if not choices or not isinstance(choices[0], dict):
        raise ValueError("OpenRouter response had no message content")
    choice = choices[0]
    message = choice.get("message") or {}
    blocks: list = []
    content = message.get("content")
    if isinstance(content, str):
        if content:
            blocks.append(_text_block(content))
    elif isinstance(content, list):
        for part in content:
            if isinstance(part, dict):
                blocks.append(_text_block(part.get("text")))
    for call in message.get("tool_calls") or []:
        if not isinstance(call, dict):
            continue
        function = call.get("function") or {}
        name = function.get("name") if isinstance(function, dict) else call.get("name")
        arguments = function.get("arguments") if isinstance(function, dict) else call.get("arguments")
        blocks.append(_tool_block(name, arguments, call.get("id")))
    return SimpleNamespace(content=blocks, stop_reason=_stop(choice.get("finish_reason"), blocks),
                           usage=_usage(payload), model=str(payload.get("model") or ""), role="assistant")


def _error_message(raw: Any) -> str:
    """A short message from an error body, never the whole payload."""
    text = raw.decode(errors="replace") if isinstance(raw, (bytes, bytearray)) else (
        json.dumps(raw) if isinstance(raw, dict) else str(raw))
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return text.strip()[:300]
    if isinstance(payload, dict):
        err = payload.get("error")
        if isinstance(err, dict) and err.get("message"):
            return str(err["message"])[:300]
        if isinstance(err, str):
            return err[:300]
        if payload.get("message"):
            return str(payload["message"])[:300]
    return text.strip()[:300]


def _jsonable(value: Any) -> Any:
    """Plain JSON types. SimpleNamespace blocks from an earlier reply become dicts."""
    if isinstance(value, SimpleNamespace):
        return {key: _jsonable(item) for key, item in vars(value).items()}
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    return value


class _Messages:
    """The client.messages namespace the rest of the course calls."""

    def __init__(self, client: "OpenRouterClient"):
        self._client = client

    def create(self, **request: Any) -> SimpleNamespace:
        return self._client._create(request)


class OpenRouterClient:
    """HTTP client for OpenRouter's Anthropic-compatible /v1/messages endpoint.

    `transport` and `sleep` are test hooks: the default transport is urllib,
    and the default sleep is time.sleep. Offline tests pass fakes and never
    touch the network. max_retries is extra attempts after the first, matching
    the Anthropic SDK (0 means do not retry).
    """

    def __init__(self, *, api_key: str, base_url: str = OPENROUTER_BASE_URL,
                 max_retries: int = DEFAULT_MAX_RETRIES, timeout: float | None = None,
                 transport: Callable[[dict], tuple[int, Any]] | None = None,
                 sleep: Callable[[float], None] | None = None):
        self.base_url = base_url
        self.max_retries = max_retries
        self.timeout = timeout_seconds() if timeout is None else timeout
        # Kept for the same check the Anthropic SDK client exposes. Not part of repr.
        self.auth_headers = {"Authorization": f"Bearer {api_key}"}
        self._api_key = api_key
        self._post = transport or self._urllib_post
        self._sleep = sleep or time.sleep
        self.messages = _Messages(self)

    def __repr__(self) -> str:
        # The key stays out of logs and pytest assertion diffs of the client itself.
        return (f"OpenRouterClient(base_url={self.base_url!r}, max_retries={self.max_retries}, "
                f"timeout={self.timeout})")

    def _scrub(self, text: str) -> str:
        """Drop the key if a provider error echoes it back."""
        if self._api_key:
            text = text.replace(self._api_key, "[redacted]")
        return text

    def _retry(self, attempt: int) -> bool:
        """Sleep, then True if another attempt is allowed.

        `attempt` is the one that just failed, starting at 0. No sleep when
        this was the last try.
        """
        if attempt >= self.max_retries:
            return False
        self._sleep(backoff_delay(attempt))
        return True

    def _create(self, request: dict) -> SimpleNamespace:
        payload = _jsonable(request)
        for attempt in range(self.max_retries + 1):
            try:
                status, raw = self._send(payload)
            except ModelTimeout:
                if self._retry(attempt):
                    continue
                raise
            except (ConnectionError, urllib.error.URLError) as exc:
                # HTTPError is a URLError, but a status we already understand
                # must not be retried here; _urllib_post turns those into codes.
                if isinstance(exc, urllib.error.HTTPError) or not self._retry(attempt):
                    raise
                continue
            if status == 200:
                return parse_response(raw)
            # A gateway timeout is the same failure as a socket timeout.
            if status == 408:
                if self._retry(attempt):
                    continue
                raise ModelTimeout(self.timeout)
            if status in RETRYABLE_STATUS and self._retry(attempt):
                continue
            raise self._status_error(status, raw)
        raise AssertionError("retry loop exited without a result")  # unreachable

    def _send(self, payload: dict) -> tuple[int, Any]:
        """One POST. A bare TimeoutError becomes ModelTimeout so callers see one type."""
        try:
            return self._post(payload)
        except ModelTimeout:
            raise
        except TimeoutError as exc:
            raise ModelTimeout(self.timeout) from exc

    def _urllib_post(self, payload: dict) -> tuple[int, bytes]:
        """POST /v1/messages. Honours HTTPS_PROXY so a locked-down worker can reach out."""
        url = self.base_url.rstrip("/") + "/v1/messages"
        # anthropic-version: this is the messages API. Authorization is bearer,
        # not x-api-key, so an Anthropic key is never the credential we send.
        request = urllib.request.Request(
            url, data=json.dumps(payload).encode(), method="POST",
            headers={"Accept": "application/json", "Content-Type": "application/json",
                     "anthropic-version": "2023-06-01", **self.auth_headers})
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return response.status, response.read()
        except TimeoutError as exc:
            raise ModelTimeout(self.timeout) from exc
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()
        except urllib.error.URLError as exc:
            reason = exc.reason
            if isinstance(reason, TimeoutError) or "timed out" in str(reason).lower():
                raise ModelTimeout(self.timeout) from exc
            raise

    def _status_error(self, status: int, raw: Any) -> BaseException:
        """An Anthropic SDK error, so forced_tool_call and Temporal keep their catches.

        The synthetic request carries no Authorization header: str(error) and a
        traceback must not grow a copy of the key.
        """
        import importlib
        import importlib.util

        import anthropic

        # anthropic 2.x imports httpx2; older releases import httpx. Same pattern as tests/helpers.py.
        http = importlib.import_module("httpx2" if importlib.util.find_spec("httpx2") else "httpx")
        message = self._scrub(_error_message(raw)) or f"OpenRouter HTTP {status}"
        response = http.Response(status, request=http.Request("POST", "https://openrouter.ai/api/v1/messages"))
        kinds = {400: anthropic.BadRequestError, 401: anthropic.AuthenticationError,
                 403: anthropic.PermissionDeniedError, 404: anthropic.NotFoundError,
                 409: anthropic.ConflictError, 422: anthropic.UnprocessableEntityError,
                 429: anthropic.RateLimitError}
        if status in kinds:
            cls = kinds[status]
        elif status >= 500:
            cls = anthropic.InternalServerError
        else:
            cls = anthropic.APIStatusError
        return cls(message, response=response, body=None)
