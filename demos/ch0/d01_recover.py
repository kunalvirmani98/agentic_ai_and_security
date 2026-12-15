"""Chapter 0 (course setup): watch OpenRouter recover from a bad attempt.

The first three scenes inject the failure in the transport: a 429, a dropped
connection, a timeout. OpenRouterClient does the retry and the wait itself.
The last scene is one real call, so you can see what the key actually gets.

Run: python -m demos.ch0.d01_recover        (add --quiet for the log only)

Watch for: each scene prints the error, then the wait, then recovered.
The real call prints ok, or the provider's error with the key removed.
"""

from __future__ import annotations

import os
import re
import time

from demos import narrate
from reviewer import llm
from reviewer.openrouter import OpenRouterClient

_OK = {"type": "message", "role": "assistant", "stop_reason": "end_turn",
       "content": [{"type": "text", "text": "pong"}],
       "usage": {"input_tokens": 2, "output_tokens": 1}}
# Two 429s so the second wait is longer than the first: backoff, not a fixed pause.
_SCENES = (
    ("rate limit", ((429, b'{"error":{"message":"rate limit"}}'),) * 2),
    ("dropped connection", (ConnectionError("connection dropped"),)),
    ("timeout", (TimeoutError("timed out"),)),
)


def scrub(text: str, key: str = "") -> str:
    """Drop the key, a bearer token, or a key id a provider error might echo."""
    if key:
        text = text.replace(key, "[redacted]")
    text = re.sub(r"sk-or-[A-Za-z0-9_\-]+", "[redacted]", text)
    text = re.sub(r"Bearer\s+\S+", "Bearer [redacted]", text)
    return re.sub(r"(keys/)[0-9a-fA-F]{16,}", r"\1[redacted]", text)


def _label(fault) -> str:
    if isinstance(fault, TimeoutError):
        return "timed out"
    if isinstance(fault, ConnectionError):
        return "connection dropped"
    return "HTTP 429 rate limit"


def _scene(name: str, faults: tuple, sleep) -> None:
    """One recovery: the transport fails, then the client's backoff tries again."""
    seen = {"n": 0}

    def transport(_payload):
        seen["n"] += 1
        if seen["n"] <= len(faults):
            fault = faults[seen["n"] - 1]
            # Printed here, before the client decides to retry, so the error is
            # on screen while the wait still belongs to OpenRouterClient.
            print(f"[{name}] attempt {seen['n']} error: {_label(fault)}", flush=True)
            if isinstance(fault, BaseException):
                raise fault
            return fault
        return 200, _OK

    def wait(seconds: float) -> None:
        print(f"[{name}] retry: waiting {seconds:g}s", flush=True)
        sleep(seconds)

    # Same class get_client() returns. The key stays on the client and is not
    # sent: this transport never touches the network.
    key = os.environ.get("OPENROUTER_API_KEY", "").strip() or "not-sent"
    client = OpenRouterClient(api_key=key, max_retries=len(faults), timeout=1,
                              transport=transport, sleep=wait)
    model = os.environ.get("REVIEW_MODEL", "").strip() or "scripted"
    message = client.messages.create(model=model, max_tokens=16,
                                     messages=[{"role": "user", "content": "Reply with pong."}])
    print(f"[{name}] recovered: stop={message.stop_reason} "
          f"tokens={message.usage.input_tokens}/{message.usage.output_tokens}", flush=True)


def run_injected(sleep=time.sleep) -> None:
    """Three injected failures, each recovered by the real client's backoff."""
    for name, faults in _SCENES:
        _scene(name, faults, sleep)


def live_call(transport=None) -> None:
    """One real messages.create, or `transport` in the offline test.

    Prints a single line. The key is never part of that line.
    """
    key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if not key or not os.environ.get("REVIEW_MODEL", "").strip():
        print("[live] skipped: set OPENROUTER_API_KEY and REVIEW_MODEL", flush=True)
        return
    if transport is None:
        # The doorway every review uses, aimed at OpenRouter for this one call.
        os.environ["LLM_PROVIDER"] = "openrouter"
        llm.reset_client()
        client = llm.get_client(max_retries=0)
    else:
        client = OpenRouterClient(api_key=key, max_retries=0, timeout=30, transport=transport)
    try:
        message = client.messages.create(
            model=llm.model("review"), max_tokens=32,
            messages=[{"role": "user", "content": "Reply with the single word pong."}])
    except Exception as exc:
        print(f"[live] {type(exc).__name__}: {scrub(str(exc), key)[:300]}", flush=True)
        return
    text = " ".join(block.text for block in message.content if getattr(block, "type", "") == "text")
    print(f"[live] ok stop={message.stop_reason} "
          f"tokens={message.usage.input_tokens}/{message.usage.output_tokens} "
          f"text={scrub(text, key)[:40]!r}", flush=True)


def main() -> None:
    narrate.start("A rate limit, a dropped connection, and a timeout are retried by the "
                  "OpenRouter client, then one real call shows what the key gets back.",
                  "Chapter 0 (course setup)")
    narrate.step(1, "Inject three failures and let the client retry",
                 "The transport fails on purpose. The wait and the next attempt are "
                 "OpenRouterClient, the same object a review uses.")
    run_injected()
    narrate.result("Each scene printed the error, then the wait, then recovered. "
                   "The rate limit waited 0.5s, then 1s.")
    narrate.step(2, "Send one real request",
                 "No injected failure. A refused key or a real answer both print here, "
                 "with the key removed.")
    live_call()
    narrate.shows("Retries live in the client, not in the review loop. A 429, a dropped "
                  "connection, or a timeout waits and tries again. max_retries=0, which "
                  "the Temporal worker sets, is one attempt and leaves the schedule to Temporal.")


if __name__ == "__main__":
    main()
