"""Chapter 8, Topics 68-69: structure-aware chunking of the compliance sources.

A control is the unit a reviewer cites, so it is the unit we retrieve: one
chunk per policy section, GDPR article paragraph, HIPAA standard, ASVS
requirement or SOC 2 criterion. Fixed-size chunks (fixed_chunks, used only by
demos/ch8/d01_chunking.py) cut controls in half and lose their IDs.

Each source format has its own small adapter that yields units; every chunk
keeps framework, control ID, title, heading path, version, source URL and
licence. A unit longer than MAX_CHARS splits at paragraph boundaries, and the
control ID goes on every piece.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

import yaml

MAX_CHARS = 1500


@dataclass
class Chunk:
    """One retrievable piece of a source: a control (or part of one) plus the metadata to cite it."""
    id: str
    framework: str
    control_id: str
    title: str
    text: str
    version: str = ""
    metadata: dict = field(default_factory=dict)

    @property
    def embed_text(self) -> str:
        """The text that is turned into this chunk's vector: framework, ID and title, then the body."""
        # The ID and title go into the vector too: queries often name them.
        return f"{self.framework} {self.control_id} {self.title}\n{self.text}"


def meta_for(path: Path) -> dict:
    """The source's sidecar "<file>.meta.json" (URL, date, version, licence), or {} if it has none."""
    sidecar = Path(f"{path}.meta.json")
    return json.loads(sidecar.read_text()) if sidecar.exists() else {}


def policy_md(path: Path):
    """## LOG-1: title / body  ->  one unit per section."""
    # Each adapter yields (framework, control_id, title, text, heading_path) tuples.
    # re.M lets ^ match at every line start; re.S lets . cross newlines. The lookahead
    # (?=^## |\Z) ends a section at the next "## " heading or at the end of the file.
    for match in re.finditer(r"^## ([A-Z]+-\d+): (.+?)\n(.*?)(?=^## |\Z)", path.read_text(), re.M | re.S):
        yield "INTERNAL", match[1], match[2].strip(), match[3].strip(), ["Data-handling policy", match[1]]


def gdpr_md(path: Path):
    """# Article N: title, then numbered paragraphs  ->  one unit per paragraph."""
    # The first line is the article heading; the rest are paragraphs separated by blank lines.
    head, _, body = path.read_text().partition("\n")
    number, title = re.match(r"# Article (\d+): (.+)", head).groups()
    for text in [p.strip() for p in body.split("\n\n") if p.strip()]:
        # Numbered paragraphs ("1. ...") get their number in the heading path. All paragraphs share
        # the article's control ID; chunk_file() numbers them so their chunk IDs stay unique.
        para = re.match(r"(\d+)\.\s", text)
        path_ = ["GDPR", f"Article {number}: {title}"] + ([f"paragraph {para[1]}"] if para else [])
        yield "GDPR", f"Art. {number}", title, text, path_


def ecfr_xml(path: Path):
    """eCFR section XML  ->  one unit per lettered standard, e.g. 164.312(a)."""
    # The section number (e.g. 164.312) is the root's N attribute. " ".join(x.split())
    # collapses all runs of whitespace, since XML text keeps the source's line breaks.
    root = ET.fromstring(path.read_text())
    section = root.get("N")
    heading = " ".join("".join(root.find("HEAD").itertext()).split())
    # Walk the paragraphs in order. A "(a) Standard: ..." paragraph opens a new unit; later
    # paragraphs belong to the open unit. Paragraphs before the first standard are the
    # section's lead-in, which is added to every unit so each one reads on its own.
    units: list[list[str]] = []
    lead = []
    for p in root.iter("P"):
        text = " ".join("".join(p.itertext()).split())
        if re.match(r"^\([a-z]\)(?:\(\d+\))? Standard:", text):  # not "(i) Unique user ..."
            units.append([text])
        elif units:
            units[-1].append(text)
        else:
            lead.append(text)
    # The letter is the character after "(" and the title is the text after "Standard:".
    for unit in units:
        letter = unit[0][1]
        title = re.search(r"Standard: ([^.]+)\.", unit[0])[1]
        yield ("HIPAA", f"{section}({letter})", title, "\n".join(lead + unit),
               ["45 CFR Part 164", heading, f"({letter}) {title}"])


def asvs_json(path: Path):
    """OWASP ASVS JSON  ->  one unit per requirement, with its level (L1-L3) in the text."""
    for r in json.loads(path.read_text())["requirements"]:
        yield ("OWASP-ASVS", r["req_id"], r["section_name"], f"{r['req_description']} (level {r['L']})",
               [f"{r['chapter_id']} {r['chapter_name']}", f"{r['section_id']} {r['section_name']}"])


def soc2_yaml(path: Path):
    """SOC 2 criteria YAML  ->  one unit per criterion; the text is our own summary (AICPA copyright)."""
    data = yaml.safe_load(path.read_text())
    for c in data["criteria"]:
        yield "SOC2", c["id"], c["summary"], f"{c['summary']} (course summary, not AICPA text)", ["SOC 2 TSC", c["id"]]


def adapter_for(path: Path):
    """Pick the adapter function for a source file by its suffix (and folder, for Markdown); None if unknown."""
    if path.suffix == ".md":
        return gdpr_md if path.parent.name == "gdpr" else policy_md
    return {".xml": ecfr_xml, ".json": asvs_json, ".yaml": soc2_yaml}.get(path.suffix)


def source_files(root: Path) -> list[Path]:
    """Every source under root, skipping sidecars, READMEs, notes and unfetched placeholders."""
    return sorted(p for p in Path(root).rglob("*") if p.is_file() and adapter_for(p)
                  and not p.name.endswith(".meta.json") and p.name not in ("README.md", "LICENCE-NOTE.md")
                  and not p.read_text().startswith("PLACEHOLDER"))


def split(text: str, max_chars: int = MAX_CHARS) -> list[str]:
    """Pack paragraphs (then lines) into pieces of at most max_chars; never cut mid-paragraph
    unless a single paragraph is longer than max_chars on its own."""
    # Short text stays whole. Longer text is split at every newline into blocks, which are
    # then packed greedily: start a new piece when the next block would overflow this one.
    blocks = [b for b in re.split(r"\n\n|\n", text) if b.strip()] if len(text) > max_chars else [text]
    pieces, current = [], ""
    for block in blocks:
        if current and len(current) + 1 + len(block) > max_chars:
            pieces.append(current)
            current = ""
        current = f"{current}\n{block}" if current else block
    return pieces + [current] if current else pieces


def chunk_file(path: Path, max_chars: int = MAX_CHARS) -> list[Chunk]:
    """Turn one source file into Chunks, each carrying the file's sidecar metadata."""
    meta, chunks, seen = meta_for(path), [], {}
    for framework, control_id, title, text, heading_path in adapter_for(path)(path):
        unit = seen[control_id] = seen.get(control_id, 0) + 1  # paragraphs of one article
        # Chunk IDs look like "GDPR:Art. 5/2" (second unit with that control ID) and get "#n"
        # when an over-long unit was split into pieces. Stable IDs make re-ingesting an upsert.
        pieces = split(text, max_chars)
        for n, piece in enumerate(pieces, 1):
            suffix = f"/{unit}" + (f"#{n}" if len(pieces) > 1 else "")
            chunks.append(Chunk(
                id=f"{framework}:{control_id}{suffix}", framework=framework, control_id=control_id,
                title=title, text=piece, version=meta.get("version", ""),
                metadata={"heading_path": heading_path, "source_url": meta.get("source_url"),
                          "licence": meta.get("licence"), "attribution": meta.get("attribution"),
                          "file": path.name, "piece": n, "pieces": len(pieces)}))
    return chunks


def chunk_sources(root: Path, max_chars: int = MAX_CHARS) -> list[Chunk]:
    """Chunks for every source file under `root`, in file-name order."""
    return [c for path in source_files(root) for c in chunk_file(path, max_chars)]


def plain_text(path: Path) -> str:
    """The file's text as a person would read it, with no structure kept."""
    if path.suffix == ".xml":
        return "\n".join(" ".join("".join(e.itertext()).split()) for e in ET.fromstring(path.read_text())
                         .iter() if e.tag in ("HEAD", "P"))
    if path.suffix == ".json":
        return "\n".join(f"{r['req_id']} {r['req_description']}" for r in json.loads(path.read_text())["requirements"])
    return path.read_text()


def fixed_chunks(root: Path, size: int = 800) -> list[Chunk]:
    """The naive baseline: each file's text cut every `size` characters, no IDs, no structure."""
    chunks = []
    for path in source_files(root):
        text = plain_text(path)
        for i in range(0, len(text), size):
            chunks.append(Chunk(id=f"fixed:{path.name}:{i // size}", framework="", control_id="",
                                title=path.name, text=text[i:i + size]))
    return chunks
