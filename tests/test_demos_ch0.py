"""Chapter 0: the OpenRouter recovery demo, offline. No network and no real key."""

from demos.ch0 import d01_recover


def test_injected_scenes_print_error_retry_and_recovery(capsys, monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test-secret")
    monkeypatch.setenv("REVIEW_MODEL", "from-env")
    d01_recover.run_injected(sleep=lambda _seconds: None)
    out = capsys.readouterr().out
    assert "sk-or-test-secret" not in out
    assert out.index("[rate limit] attempt 1 error: HTTP 429 rate limit") < out.index(
        "[rate limit] retry: waiting 0.5s") < out.index(
        "[rate limit] attempt 2 error: HTTP 429 rate limit") < out.index(
        "[rate limit] retry: waiting 1s") < out.index("[rate limit] recovered:")
    assert "[dropped connection] attempt 1 error: connection dropped" in out
    assert "[dropped connection] retry: waiting 0.5s" in out
    assert "[dropped connection] recovered:" in out
    assert "[timeout] attempt 1 error: timed out" in out
    assert "[timeout] retry: waiting 0.5s" in out
    assert "[timeout] recovered: stop=end_turn tokens=2/1" in out


def test_live_call_redacts_an_echoed_key(capsys, monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test-secret")
    monkeypatch.setenv("REVIEW_MODEL", "from-env")

    def transport(_payload):
        return 403, b'{"error":{"message":"rejected sk-or-test-secret"}}'

    d01_recover.live_call(transport=transport)
    out = capsys.readouterr().out
    assert "sk-or-test-secret" not in out
    assert "[live] PermissionDeniedError:" in out
    assert "[redacted]" in out


def test_live_call_skips_without_a_key(capsys, monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "")
    monkeypatch.delenv("REVIEW_MODEL", raising=False)
    d01_recover.live_call()
    assert "[live] skipped: set OPENROUTER_API_KEY and REVIEW_MODEL" in capsys.readouterr().out
