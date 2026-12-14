"""Chapter 5 (supports the checker, Topics 46-53): the course's CWEs and a severity rubric.

A model asked "how severe is this?" gives a different answer each time. A
rubric makes severity a policy: start from the CWE's default, then apply
named factors the model reports as facts (is the route behind a login? is
special-category data involved? how hard is it to exploit?). Every factor
applied is recorded, so a human can see exactly why a finding is "critical".

Names are MITRE's official titles, copied from the CWE List (content version
4.21, cwe-api.mitre.org, checked 2026-12-14), not typed from memory. Recent
versions dropped aliases such as "('SQL Injection')" from titles; the common
alias lives in `short`. Severities and descriptions are our own.
"""

from __future__ import annotations

from dataclasses import dataclass

# Lowest to highest: a severity's position in this list is its rank.
SEVERITIES = ["info", "low", "medium", "high", "critical"]


# frozen=True makes instances read-only, so no code can change a CWE's default by accident.
@dataclass(frozen=True)
class CWE:
    """One weakness the checker may report: its ID, names, default severity and our description."""
    id: str
    name: str         # the official CWE title
    short: str        # an identifier for SARIF rule names
    severity: str     # default before the rubric
    description: str


# CWE ID -> CWE, e.g. CWES["CWE-89"].severity == "high". The dict comprehension
# keys each entry by its own id, so the IDs are written only once.
CWES = {c.id: c for c in [
    CWE("CWE-89", "Improper Neutralization of Special Elements used in an SQL Command",
        "SqlInjection", "high", "User input reaches an SQL statement without parameters."),
    CWE("CWE-22", "Improper Limitation of a Pathname to a Restricted Directory",
        "PathTraversal", "high", "A user-supplied path can escape the intended directory."),
    CWE("CWE-502", "Deserialization of Untrusted Data", "UnsafeDeserialization", "critical",
        "Untrusted bytes are deserialised in a way that can run code."),
    CWE("CWE-798", "Use of Hard-coded Credentials", "HardcodedCredentials", "high",
        "A password, key or token is written into the source."),
    CWE("CWE-532", "Insertion of Sensitive Information into Log File", "SensitiveDataInLog", "medium",
        "Secrets or personal data are written to logs."),
    CWE("CWE-78", "Improper Neutralization of Special Elements used in an OS Command",
        "OsCommandInjection", "critical", "User input reaches a shell command."),
    CWE("CWE-306", "Missing Authentication for Critical Functionality", "MissingAuthentication", "high",
        "A function that needs a login can be used without one."),
    CWE("CWE-367", "Time-of-check Time-of-use (TOCTOU) Race Condition", "TimeOfCheckTimeOfUse", "medium",
        "A resource is checked, then used, and can change in between."),
    CWE("CWE-362", "Concurrent Execution using Shared Resource with Improper Synchronization",
        "RaceCondition", "high", "Concurrent requests read and write shared state without a lock or "
        "transaction, so updates are lost or limits are broken."),
    CWE("CWE-639", "Authorization Bypass Through User-Controlled Key", "AuthorizationBypassUserKey", "high",
        "A user can reach another user's records by changing an id the server does not check."),
    CWE("CWE-1427", "Improper Neutralization of Input Used for LLM Prompting", "LlmPromptInjection",
        "medium", "Untrusted input is put into a model prompt where it can act as instructions."),
    # Common web weaknesses the checker may meet beyond the seeds.
    CWE("CWE-79", "Improper Neutralization of Input During Web Page Generation", "CrossSiteScripting",
        "medium", "User input reaches an HTML page without escaping, so it runs as script."),
    CWE("CWE-352", "Cross-Site Request Forgery", "CrossSiteRequestForgery", "medium",
        "A state-changing request is accepted without proof it came from the app's own form."),
    CWE("CWE-601", "URL Redirection to Untrusted Site", "OpenRedirect", "medium",
        "A user-supplied URL is used as a redirect target without checking where it points."),
    CWE("CWE-20", "Improper Input Validation", "ImproperInputValidation", "medium",
        "Input is used without checking it has the expected type, range or format."),
    CWE("CWE-915", "Improperly Controlled Modification of Dynamically-Determined Object Attributes",
        "MassAssignment", "medium", "Request fields are copied onto an object or row wholesale, "
        "so a user can set fields they should not (e.g. a role)."),
    CWE("CWE-434", "Unrestricted Upload of File with Dangerous Type", "DangerousFileUpload", "high",
        "Uploaded files are stored or served without checking their type, name or location."),
    CWE("CWE-200", "Exposure of Sensitive Information to an Unauthorized Actor",
        "SensitiveInformationExposure", "medium", "A response reveals data the caller should not see."),
    CWE("CWE-209", "Generation of Error Message Containing Sensitive Information",
        "SensitiveErrorMessage", "low", "Error responses show stack traces, queries or internal paths."),
    CWE("CWE-287", "Improper Authentication", "ImproperAuthentication", "high",
        "The app accepts a claimed identity without proving it properly."),
    CWE("CWE-347", "Improper Verification of Cryptographic Signature", "SignatureNotVerified", "high",
        "A signed token or message is trusted without checking its signature correctly."),
    CWE("CWE-916", "Use of Password Hash With Insufficient Computational Effort", "WeakPasswordHash",
        "medium", "Passwords are hashed with a fast hash instead of a slow, salted one."),
    CWE("CWE-778", "Insufficient Logging", "InsufficientLogging", "low",
        "Security events such as failed logins or access to records are not logged."),
    CWE("CWE-307", "Improper Restriction of Excessive Authentication Attempts", "NoLoginAttemptLimit",
        "medium", "Login can be retried without limit, so passwords can be guessed."),
    CWE("CWE-770", "Allocation of Resources Without Limits or Throttling", "UnlimitedResourceAllocation",
        "medium", "A request can make the server allocate memory, files or work without a limit."),
    CWE("CWE-1333", "Inefficient Regular Expression Complexity", "RegexDenialOfService", "medium",
        "A regular expression can take exponential time on crafted input."),
    CWE("CWE-489", "Active Debug Code", "ActiveDebugCode", "high",
        "Debug features are left on; Flask's debug mode exposes a debugger that runs code."),
    CWE("CWE-942", "Permissive Cross-domain Security Policy with Untrusted Domains", "PermissiveCors",
        "medium", "CORS or a similar policy lets any site make credentialed requests to the app."),
]}

# Data flows from a source to a sink: findings in these classes must name both
# and the path between them, or they are guesses.
INJECTION_CLASS = {"CWE-89", "CWE-22", "CWE-78", "CWE-79", "CWE-502", "CWE-1427"}


def shift(severity: str, steps: int) -> str:
    """Move `severity` up (steps > 0) or down (steps < 0) the SEVERITIES list, staying between low and critical."""
    index = SEVERITIES.index(severity) + steps
    return SEVERITIES[max(1, min(index, len(SEVERITIES) - 1))]  # never below "low"


def rubric(cwe: str, requires_login: bool | None = None, special_category_data: bool = False,
           exploitability: str = "moderate") -> tuple[str, list[str]]:
    """Return (severity, factors applied). Unknown facts (None) change nothing."""
    # Start from the CWE's default severity and record it as the first factor.
    severity, factors = CWES[cwe].severity, [f"{cwe} default: {CWES[cwe].severity}"]
    # Each fact moves the severity one step; every step taken is written down.
    steps = 0
    # `is False`, not `not`: None (no route reaches the code) must not count as "no login".
    if requires_login is False:
        steps += 1
        factors.append("reachable without login: +1")
    if special_category_data:
        steps += 1
        factors.append("special-category (health) data involved: +1")
    if exploitability == "hard":
        steps -= 1
        factors.append("hard to exploit (needs precise timing or local access): -1")
    # Apply the net change once; shift() keeps the result between low and critical.
    result = shift(severity, steps)
    if steps:
        factors.append(f"result: {result}")
    return result, factors
