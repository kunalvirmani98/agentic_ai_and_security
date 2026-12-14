"""Chapter 9, Topic 82: the one HTTP call the CI adapters make, so tests can replace it.

Standard library only (urllib). Every adapter function takes `send=request`;
tests pass a fake that records calls and returns canned JSON.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request


class HttpError(RuntimeError):
    """A 4xx or 5xx answer; keeps the status code and the first 300 characters of the body."""

    def __init__(self, status: int, url: str, body: str):
        """Build the message from status, URL and a short piece of the response body."""
        super().__init__(f"HTTP {status} from {url}: {body[:300]}")
        self.status = status


def request(method: str, url: str, headers: dict | None = None, body: object = None,
            proxy: str | None = None) -> object:
    """Send JSON, return parsed JSON (or None for an empty body). Raises HttpError on 4xx/5xx."""
    # Encode the body as JSON bytes (none for a GET). Caller headers come last, so they win.
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Accept": "application/json", "User-Agent": "agentic-reviewer",
        **({"Content-Type": "application/json"} if data is not None else {}), **(headers or {})})
    # Use the proxy only when one is given (Bitbucket Pipelines). An empty ProxyHandler({})
    # also turns off urllib's automatic proxies from HTTP(S)_PROXY environment variables.
    handlers = [urllib.request.ProxyHandler({"http": proxy, "https": proxy} if proxy else {})]
    # urllib raises HTTPError for 4xx/5xx; we turn it into our HttpError with the body text,
    # which usually explains what the API rejected.
    try:
        with urllib.request.build_opener(*handlers).open(req, timeout=30) as response:
            text = response.read().decode()
    except urllib.error.HTTPError as exc:
        raise HttpError(exc.code, url, exc.read().decode(errors="replace")) from None
    return json.loads(text) if text.strip() else None
