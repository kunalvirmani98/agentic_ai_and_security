"""Chapter 8, Topic 70: a compliance finding may cite only controls it was shown.

A model asked for "the relevant GDPR article" will happily write one that
sounds right. Two rules stop that, and the rejection names the control so the
one repair attempt can fix it:
- the control must exist in the knowledge base (kb_chunks);
- it must have been returned by a search_controls call in this run, so the
  model read its text before relying on it.
"""

from __future__ import annotations

from typing import Callable

from reviewer.kb import db, retrieve


def require_controls(validate: Callable, retrieved: set, known: Callable[[], set] | None = None) -> Callable:
    """Wrap a validator (data -> (ok, message)) so it also checks every cited control.

    `retrieved` is this run's set of (framework, id) keys that search_controls returned;
    `known` lists every control in the knowledge base. Returns the wrapped validator.
    """
    known = known or retrieve.known_controls

    def checked(data):
        """Run the original validator, then the citation rules; collect every problem in one message."""
        # Keep the original validator's verdict and add ours, so one repair can fix both.
        ok, message = validate(data)
        problems = [] if ok else [message]
        findings = data.get("findings") if isinstance(data, dict) else None
        # Every finding must cite at least one control. Shapes are checked defensively because
        # this runs on raw model output, which may not match the schema.
        in_kb = None
        for i, finding in enumerate(findings if isinstance(findings, list) else []):
            controls = finding.get("controls") if isinstance(finding, dict) else None
            if not controls:
                problems.append(f"findings[{i}].controls: cite at least one control returned by "
                                "search_controls, as {\"framework\": ..., \"id\": ...}")
                continue
            for j, control in enumerate(controls if isinstance(controls, list) else []):
                if not isinstance(control, dict) or not control.get("framework") or not control.get("id"):
                    continue  # the shape check above already names it
                # Load the knowledge base's control list once, and only if a control needs checking.
                if in_kb is None:
                    try:
                        in_kb = known()
                    except db.NoDatabase:  # no database: only what search returned can be trusted
                        in_kb = set(retrieved)
                # Compare normalised keys ("GDPR", "ART.5"), so "Art. 5" and "art.5" match.
                name, k = f"{control['framework']} {control['id']}", retrieve.key(control["framework"], control["id"])
                if k not in in_kb:
                    problems.append(f"findings[{i}].controls[{j}]: {name} is not in the knowledge base")
                elif k not in retrieved:
                    problems.append(f"findings[{i}].controls[{j}]: {name} was not returned by any "
                                    "search_controls call in this review (search for it and read it first)")
        return (False, "; ".join(problems)) if problems else (True, "ok")

    return checked
