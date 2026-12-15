"""Chapter 7, Topic 64: Markdown that is safe to post."""

from reviewer.render import clean, render

HOSTILE = ("Fix it. ![x](https://evil.example/p.png?d=<SECRET_ab12cd>) ![y][ref] "
           "[guide](https://evil.example/login) <https://evil.example/a> https://evil.example/b "
           "<img src=x onerror=alert(1)><script>alert(1)</script> [ref]: https://evil.example/r")


def test_images_are_removed_and_links_made_inert():
    out = clean(HOSTILE, 1000)
    assert "![" not in out and "p.png" not in out and "<img" not in out.lower()
    assert "`guide (https://evil.example/login)`" in out and "`https://evil.example/a`" in out
    assert "`https://evil.example/b`" in out
    assert "<script>" not in out and "&lt;script&gt;" in out
    # Outside inline code, no URL remains for Markdown to turn into a link.
    outside = "".join(part for i, part in enumerate(out.split("`")) if i % 2 == 0)
    assert "http" not in outside and "](" not in outside


def test_fields_are_capped_and_single_line():
    out = clean("# Heading\n\n| a | b |\n" + "x" * 5000, 100)
    assert len(out) < 140 and "\n" not in out and "\\|" in out


def test_backticks_cannot_break_out_of_code():
    out = clean("a ` b [l](https://evil.example/x) ` c", 200)
    assert out.count("`") == 2


def test_nul_markers_in_model_text_cannot_be_forged():
    # Our link markers are "\x00N\x00"; a forged one used to crash or duplicate a link.
    assert clean("boom \x009\x00", 200) == "boom 9"
    out = clean("[a](https://evil.example/x) and \x000\x00", 200)
    assert out.count("evil.example") == 1


def test_render_report():
    finding = {"file": "app.py", "line": 3, "severity": "high", "cwe": "CWE-1427", "status": "needs_human",
               "title": "<b>bold</b> claim", "evidence": 'KEY = "<SECRET_ab12cd>"', "recommendation": HOSTILE,
               "sources": ["security"], "verification": {"reason": "verifier unsure"}}
    md = render({"status": "complete", "commit": "abcdef1234567890", "max_severity": "high",
                 "findings": [finding]})
    assert md.startswith("### Automated security review: complete") and "`abcdef123456`" in md
    assert "&lt;b&gt;bold&lt;/b&gt;" in md and "&lt;SECRET\\_ab12cd&gt;" in md
    assert "evil.example/p.png" not in md and "why a human: verifier unsure" in md
    assert render({"status": "complete", "findings": []}).rstrip().endswith("No findings.")
