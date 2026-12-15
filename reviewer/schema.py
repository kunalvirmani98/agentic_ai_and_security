"""Chapter 1, Topic 9 (Chapter 7, Topic 62; Chapter 8, Topic 70): the report schema and a validator that checks meaning.

Pydantic checks the shape (types, enums, ranges). That is not enough: a
well-formed finding can still point at a file that does not exist or quote
code nobody wrote. The validator checks every finding against the commit.
"""

from __future__ import annotations

from typing import Any, Callable, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from reviewer import redact


class ControlRef(BaseModel):
    """One compliance control a finding cites: its framework and its ID."""
    # extra="forbid": a field the schema doesn't name is a validation error, not silently kept.
    model_config = ConfigDict(extra="forbid")

    framework: str = Field(description='As search_controls returned it, e.g. "GDPR" or "INTERNAL"')
    id: str = Field(description='The control ID as returned, e.g. "Art. 32" or "LOG-1"')


class Finding(BaseModel):
    """One problem the reviewer found: where it is, how bad, the exact code, and what to do.

    Field(...) adds limits (ge = at least, le = at most, max_length) and a description;
    both end up in the JSON Schema the model reads. Literal[...] becomes an enum."""
    model_config = ConfigDict(extra="forbid")

    file: str = Field(description="Path relative to the repo root, e.g. app.py")
    line: int = Field(ge=1, description="Line number in the file at the reviewed commit, "
                                        "as read_file shows it (not a position in the diff)")
    severity: Literal["critical", "high", "medium", "low", "info"]
    category: Literal["security", "compliance"]
    title: str = Field(max_length=120)
    evidence: str = Field(min_length=1, description="Code copied exactly from the file, "
                                                    "without line numbers or diff +/- markers")
    recommendation: str
    confidence: float = Field(ge=0, le=1)
    cwe: str | None = Field(default=None, description='For example "CWE-89"')
    # Chapter 8: required (at least one) on compliance findings; checked by reviewer/kb/cite.py.
    controls: list[ControlRef] | None = Field(default=None, description=(
        "Compliance findings: the controls this breaks, each one returned by search_controls in this review"))

    @field_validator("evidence")
    @classmethod
    def evidence_has_code(cls, value: str) -> str:
        """min_length=1 lets "   " through, and blank evidence "appears" in every file
        once whitespace is collapsed. So it must hold at least one visible character."""
        if not value.strip():
            raise ValueError("must be code copied from the file, not only whitespace")
        return value


class Report(BaseModel):
    """The whole review: the commit, a summary and every finding (possibly none)."""
    model_config = ConfigDict(extra="forbid")

    commit: str
    summary: str
    findings: list[Finding]


def _inline_refs(node: Any, defs: dict) -> Any:
    """Return a copy of JSON Schema `node` with every {"$ref": ...} replaced by its definition
    and the "$defs" section dropped."""
    # Pydantic puts Finding under $defs and points at it with $ref. Inlining
    # gives the model (and any strict schema checker) one self-contained schema.
    # Walk the schema recursively: dicts and lists are rebuilt, plain values returned as is.
    # A $ref looks like "#/$defs/Finding"; the last part is the key into `defs`.
    if isinstance(node, dict):
        if "$ref" in node:
            return _inline_refs(defs[node["$ref"].split("/")[-1]], defs)
        return {key: _inline_refs(value, defs) for key, value in node.items() if key != "$defs"}
    if isinstance(node, list):
        return [_inline_refs(item, defs) for item in node]
    return node


def report_schema() -> dict:
    """The Report model as one self-contained JSON Schema, for the submit tool's input_schema."""
    schema = Report.model_json_schema()
    return _inline_refs(schema, schema.get("$defs", {}))


# The submit tool's definition. The model "calls" it to hand in the report; the harness
# never runs it, it validates the input instead. Built once, at import.
SUBMIT_SPEC = {
    "name": "submit_report",
    "description": "Submit the final review. Call exactly once, at the end, with every finding.",
    "input_schema": report_schema(),
}


def _field(loc: tuple) -> str:
    """("findings", 2, "severity") -> "findings[2].severity"."""
    # Pydantic's error location is a tuple of field names and list indexes.
    # Indexes become [n]; names after the first get a leading dot.
    path = ""
    for part in loc:
        path += f"[{part}]" if isinstance(part, int) else (f".{part}" if path else str(part))
    return path or "report"


def _normalise(text: str) -> str:
    """Collapse every run of whitespace (spaces, tabs, newlines) to one space.

    So evidence still matches when the model re-indented or re-wrapped the code."""
    return " ".join(text.split())


def make_validator(read_at_commit: Callable[[str], str | None], model: type[BaseModel] = Report):
    """Return validate(data) -> (ok, message). Messages name the exact field.

    `model` is the report model to check the shape against (Chapter 5's
    checker passes its extended report)."""

    def check_meaning(i: int, finding: dict) -> list[str]:
        """Problems with finding number `i` that a shape check cannot see: missing file,
        line past the end, evidence not in the file. An empty list means no problems."""
        # Works on raw dicts so it can run even when the shape check failed.
        # No usable file name: the shape check already reports that, so add nothing here.
        file, line, evidence = finding.get("file"), finding.get("line"), finding.get("evidence")
        if not isinstance(file, str):
            return []
        # The file must exist at the reviewed commit.
        text = read_at_commit(file)
        if text is None:
            return [f"findings[{i}].file: {file} does not exist at the reviewed commit"]
        problems, total = [], len(text.splitlines())
        if isinstance(line, int) and line > total:
            problems.append(f"findings[{i}].line: {line} is past the end of {file} ({total} lines)")
        # Chapter 7: the model saw redacted text, so its evidence may hold placeholders.
        # So the evidence counts if it appears in any version of the file the model could
        # have seen (raw, or redacted as code or as text), ignoring whitespace differences.
        views = redact.views(file, text)
        if isinstance(evidence, str) and evidence and not any(_normalise(evidence) in _normalise(v)
                                                              for v in views):
            problems.append(f"findings[{i}].evidence does not appear in {file}")
        return problems

    def validate(data: Any) -> tuple[bool, str]:
        # Report every problem at once, shape and meaning together: the model
        # gets only one repair attempt, so it must learn everything from it.
        problems = []
        # Shape: model_validate raises ValidationError listing every bad field at once.
        try:
            model.model_validate(data)
        except ValidationError as exc:
            problems += [f"{_field(e['loc'])}: {e['msg']}" for e in exc.errors()]
        # Meaning: check each finding that is at least a dict, even if its shape was wrong.
        findings = data.get("findings") if isinstance(data, dict) else None
        for i, finding in enumerate(findings if isinstance(findings, list) else []):
            if isinstance(finding, dict):
                problems += check_meaning(i, finding)
        return (False, "; ".join(problems)) if problems else (True, "ok")

    return validate
