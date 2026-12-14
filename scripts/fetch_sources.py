"""Chapter 8, Topic 67: download the knowledge base's legal and standards text from official sources.

Legal text is never typed from memory: a paraphrase that drops "unless" or
"shall" changes the law. This script fetches each source, keeps only the
parts the course uses, and writes a sidecar <file>.meta.json with the source
URL, retrieval date, version and licence next to every file.

    python -m scripts.fetch_sources            # all sources
    python -m scripts.fetch_sources gdpr       # one of: internal gdpr hipaa owasp

With no network, each missing file is written as a placeholder that says how
to fetch it (kb/sources/README.md). SOC 2 is not fetched: see kb/sources/soc2/.
"""

from __future__ import annotations

import datetime
import gzip
import html
import json
import re
import shutil
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "kb" / "sources"
TODAY = datetime.date.today().isoformat()
# The Publications Office's content-negotiation endpoint: the official machine
# route to the Official Journal text. (EUR-Lex's web pages challenge scripts; a
# script must not try to get past that.) Human-readable copy:
# https://eur-lex.europa.eu/eli/reg/2016/679/oj
GDPR_URL = "https://publications.europa.eu/resource/celex/32016R0679"
GDPR_ARTICLES = [5, 6, 9, 25, 28, 30, 32, 33, 34, 35, 44, 45, 46]
ECFR_TITLES = "https://www.ecfr.gov/api/versioner/v1/titles.json"
ECFR_SECTION = "https://www.ecfr.gov/api/versioner/v1/full/{date}/title-45.xml?part=164&section=164.312"
ASVS_VERSION = "5.0.0"
ASVS_URL = ("https://github.com/OWASP/ASVS/releases/download/v5.0.0_release/"
            "OWASP_Application_Security_Verification_Standard_5.0.0_en.flat.json")
# The sections a review of a small Flask app with health data actually touches.
ASVS_SECTIONS = ["V1.2", "V1.5", "V3.3", "V8.2", "V8.3", "V13.3", "V13.4", "V14.1", "V14.2",
                 "V14.3", "V16.2", "V16.3", "V16.4"]
LICENCES = {
    "gdpr": ("EUR-Lex reuse policy (Commission Decision 2011/833/EU): reuse allowed with attribution",
             "© European Union, https://eur-lex.europa.eu/. Only the Official Journal of the "
             "European Union is authentic."),
    "hipaa": ("Public domain (US government work, 17 U.S.C. 105)",
              "Electronic Code of Federal Regulations (eCFR), ecfr.gov. The eCFR is not an "
              "official legal edition of the CFR."),
    "owasp": ("CC BY-SA 4.0", "OWASP Application Security Verification Standard 5.0.0, OWASP "
              "Foundation, https://owasp.org/www-project-application-security-verification-standard/. "
              "Changes: only selected sections kept. Derived chunks are shared under CC BY-SA 4.0."),
}


class Response:
    """A downloaded body as text, with a .json() helper (the same shape as a `requests` response)."""

    def __init__(self, body: bytes):
        """Decode the raw bytes as UTF-8 into `.text`."""
        self.text = body.decode("utf-8")

    def json(self):
        """Parse `.text` as JSON and return the result."""
        return json.loads(self.text)


def get(url: str, **headers: str) -> Response:
    """Download `url` with the standard library (urllib) and return it as a Response.

    Extra keyword arguments become HTTP headers. HTTP errors raise urllib.error.HTTPError.
    """
    # eCFR refuses uncompressed responses, so ask for gzip and undo it here.
    request = urllib.request.Request(url, headers={"User-Agent": "course-kb-fetch/1.0",
                                                   "Accept-Encoding": "gzip", **headers})
    # Read the raw bytes; if the server did gzip them, decompress before decoding.
    with urllib.request.urlopen(request, timeout=60) as response:
        body = response.read()
        if response.headers.get("Content-Encoding") == "gzip":
            body = gzip.decompress(body)
    return Response(body)


def write(path: Path, text: str, url: str, version: str, licence: str, attribution: str) -> None:
    """Save `text` at `path`, plus a `<path>.meta.json` sidecar recording where and when it came from."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    # The sidecar is what lets a citation name its source, date, version and licence (Chapter 8).
    meta = {"source_url": url, "retrieved": TODAY, "version": version,
            "licence": licence, "attribution": attribution}
    Path(f"{path}.meta.json").write_text(json.dumps(meta, indent=2) + "\n")


def placeholder(path: Path, url: str, error: Exception) -> None:
    """After a failed fetch, write a stub at `path` saying how to fetch it; never overwrite real text."""
    # A real file from an earlier successful fetch is better than a stub: keep it.
    if path.exists() and not path.read_text().startswith("PLACEHOLDER"):
        print(f"  kept the existing {path.name}", file=sys.stderr)
        return
    # The stub starts with "PLACEHOLDER" so a later run (above) knows it may replace it.
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"PLACEHOLDER: not fetched ({type(error).__name__}).\n"
                    f"Run: python -m scripts.fetch_sources\nSource: {url}\n")
    Path(f"{path}.meta.json").write_text(json.dumps({"source_url": url, "status": "placeholder"}) + "\n")


def html_text(fragment: str) -> list[str]:
    """Strip HTML tags from `fragment`; return its non-blank lines of plain text, whitespace collapsed."""
    # A point label and its text sit in two table cells; join them onto one line first.
    fragment = re.sub(r"</p>\s*</td>\s*<td[^>]*>\s*<p[^>]*>", " ", fragment)  # "(a)" | "text" -> one line
    # Paragraph ends and <br> become line breaks; then drop every other tag and decode
    # entities such as &amp; back to characters.
    fragment = re.sub(r"</p>|<br\s*/?>", "\n", fragment)
    text = html.unescape(re.sub(r"<[^>]+>", "", fragment))
    return [" ".join(line.split()) for line in text.splitlines() if line.strip()]


def gdpr_article(page: str, number: int) -> str:
    """Cut article `number` out of the whole GDPR XHTML page and return it as Markdown."""
    # The article runs from its own id="art_N" element to the next article or chapter id.
    # index() and rindex() find positions in the string (and raise ValueError if missing).
    anchor = page.index(f'id="art_{number}"')
    start = page.rindex("<", 0, anchor)  # from the article's own <div
    end = re.compile(r'id="(?:art_\d+|cpt_[^"]+)"').search(page, anchor + 10)
    lines = html_text(page[start:page.rindex("<", 0, end.start()) if end else len(page)])
    title = lines[1]  # lines[0] is "Article N"
    # A line starting "1. ", "2. " ... opens a numbered paragraph; other lines (points such as
    # "(a) ...") belong to the paragraph above them.
    paragraphs: list[list[str]] = []
    for line in lines[2:]:
        if re.match(r"^\d+\.\s", line) or not paragraphs:
            paragraphs.append([line])
        else:
            paragraphs[-1].append(line)
    body = "\n\n".join("\n".join(p) for p in paragraphs)
    return f"# Article {number}: {title}\n\n{body}\n"


def fetch_gdpr() -> None:
    """Download the GDPR once and save each article in GDPR_ARTICLES as kb/sources/gdpr/article-NN.md."""
    # The Accept headers ask the content-negotiation endpoint for the English XHTML version.
    page = get(GDPR_URL, Accept="application/xhtml+xml", **{"Accept-Language": "eng"}).text
    for number in GDPR_ARTICLES:
        write(OUT / "gdpr" / f"article-{number:02d}.md", gdpr_article(page, number), GDPR_URL,
              "Regulation (EU) 2016/679, OJ L 119, 4.5.2016 (original text)", *LICENCES["gdpr"])


def fetch_hipaa() -> None:
    """Save 45 CFR 164.312 (the HIPAA Security Rule's technical safeguards) as eCFR XML."""
    # The eCFR API needs a date: ask which issue of title 45 is the latest, then fetch that one.
    date = get(ECFR_TITLES).json()
    date = next(t["latest_issue_date"] for t in date["titles"] if t["number"] == 45)
    url = ECFR_SECTION.format(date=date)
    write(OUT / "hipaa" / "45-cfr-164.312.xml", get(url).text, url,
          f"45 CFR 164.312, eCFR as of {date}", *LICENCES["hipaa"])


def fetch_owasp() -> None:
    """Download the ASVS 5.0.0 JSON and keep only the requirements in ASVS_SECTIONS."""
    requirements = get(ASVS_URL).json()["requirements"]
    kept = [r for r in requirements if r["section_id"] in ASVS_SECTIONS]
    write(OUT / "owasp" / f"asvs-{ASVS_VERSION}-selected.json",
          json.dumps({"requirements": kept}, indent=2) + "\n", ASVS_URL,
          f"ASVS {ASVS_VERSION}", *LICENCES["owasp"])


def copy_internal() -> None:
    """Copy the course's own sample policy into the knowledge base, with its sidecar."""
    target = OUT / "internal" / "policy.md"
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / "policies" / "policy.md", target)
    Path(f"{target}.meta.json").write_text(json.dumps({
        "source_url": "policies/policy.md", "retrieved": TODAY, "version": "sample",
        "licence": "Same as this course repo", "attribution": "Fictional training policy"}, indent=2) + "\n")


# name -> (function that fetches it, file to stub on failure, URL to name in the stub).
FETCHERS = {"internal": (copy_internal, None, None),
            "gdpr": (fetch_gdpr, OUT / "gdpr" / "article-05.md", GDPR_URL),
            "hipaa": (fetch_hipaa, OUT / "hipaa" / "45-cfr-164.312.xml", ECFR_TITLES),
            "owasp": (fetch_owasp, OUT / "owasp" / f"asvs-{ASVS_VERSION}-selected.json", ASVS_URL)}


def main(argv: list[str]) -> int:
    """Fetch the sources named in `argv` (all if none); return 1 if any failed, else 0."""
    failed = 0
    # Each source is tried on its own: one failure writes a placeholder and the rest still run.
    for name in argv or list(FETCHERS):
        fetch, placeholder_path, url = FETCHERS[name]
        try:
            fetch()
            print(f"{name}: ok")
        except (urllib.error.URLError, OSError, ValueError, KeyError, StopIteration) as exc:
            failed += 1
            print(f"{name}: FAILED ({type(exc).__name__}: {exc})", file=sys.stderr)
            placeholder(placeholder_path, url, exc)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
