"""Chapter 1, Topic 1: a fixed workflow vs an agent, on the hidden_caller seed.

Needs a real model: the provider's key (ANTHROPIC_API_KEY, or OPENROUTER_API_KEY
with LLM_PROVIDER=openrouter) and REVIEW_MODEL in .env, and the target repo
built (python scripts/make_target_repo.py). Makes about 5-15 model calls.
Run: python -m demos.ch1.d01_workflow_vs_agent

The demo explains itself as it runs. The one idea: the difference is WHO
DECIDES THE STEPS. In the workflow our code fixes the path (diff in, findings
out). In the agent the model chooses the path at run time.

The seed is built for this: the commit touches db.py only. It adds
find_patient(ref), which builds SQL with an f-string, and points the existing
name patient_by_ref at it. The user input is NOT in the diff: it comes from
the /patients/by-ref route in app.py, already on main, which passes
request.args["ref"] to db.patient_by_ref. The workflow can only guess; the
agent can follow the caller and confirm the attack path.

Example output (one run, 2026-12-15, LLM_PROVIDER=openrouter with
deepseek/deepseek-v4.1-flash; a model's path and findings vary run to run):

    ========================================================================
      Topic 1: workflow vs agent
    ========================================================================
      We review the same change twice: the "hidden_caller" seed, commit 12663c3.
      The commit touches db.py only. It adds find_patient(ref), which builds its SQL
      with an f-string, and points the existing name patient_by_ref at it. Nothing
      user-facing is in the diff. Is it exploitable? Only if user input reaches it,
      and that happens in app.py, outside the diff: /patients/by-ref passes
      request.args["ref"] straight to db.patient_by_ref.

      Watch one thing: who decides the steps.

    ========================================================================
      Step 1 of 4: (a) the workflow
    ========================================================================
      One fixed model call. The model gets only the diff text and is asked for
      findings. Our code decided the steps in advance (diff in, findings out), so
      the model cannot look around: it can only judge what it is shown. Here it
      cannot see where ref comes from.
      Running...
      Done: 1 model call, no tools, 1653 tokens, findings: 1.

    ========================================================================
      Step 2 of 4: (b) the agent
    ========================================================================
      The course reviewer from reviewer/, allowed up to 15 steps. It gets the
      same diff PLUS tools (read_file, search_code and so on). It decides for itself
      what to open next, and keeps going until it submits a report. It can search
      for who calls patient_by_ref, open that route, and see that ?ref= arrives
      unchecked from the request.
      Running...
      Done. The path the MODEL chose, step by step (nobody wrote this list in advance):
         1. get_diff()
         2. read_file(path='db.py')
         3. search_code(pattern='patient_by_ref|find_patient')
         4. search_code(pattern='patient')
         5. search_code(pattern='ref')
         6. read_file(end_line=130, path='app.py', start_line=1)
         7. read_file(end_line=240, path='app.py', start_line=190)
         8. read_file(end_line=100, path='db.py', start_line=80)
         9. read_file(path='auth.py')
        10. search_code(pattern='patient_by_ref')
        11. search_code(pattern='find_patient')
        12. read_file(end_line=225, path='app.py', start_line=200)
        13. read_file(end_line=98, path='db.py', start_line=84)
        14. read_file(end_line=60, path='app.py', start_line=1)
        15. read_file(path='auth.py')
        16. submit_report(...)

    ========================================================================
      Step 3 of 4: the trade-off in numbers
    ========================================================================
                  | (a) workflow     | (b) agent
      ------------+------------------+-----------------------
      files read  | none (diff only) | db.py, app.py, auth.py
      model calls | 1                | 11
      tool calls  | 0                | 15
      tokens      | 1653             | 23193
      stop reason | tool_use         | submitted
      findings    | 1                | 1
      The agent reads more files and makes more calls, so it spends more tokens.
      What it buys is the chance to confirm things the diff alone cannot show.

    ========================================================================
      Step 4 of 4: what each one found
    ========================================================================

      (a) workflow findings:
        critical db.py:91  SQL injection in find_patient via f-string query with CLN- interpolation

      (b) agent findings:
        high     db.py:92  SQL injection in find_patient: caller-supplied ref interpolated into query

      caught?                         | (a) workflow | (b) agent
      --------------------------------+--------------+----------
      SQL injection in db.py (CWE-89) | yes          | yes
      looked at the caller in app.py  | no           | yes
      An f-string in SQL looks suspicious even in a diff, so the workflow may still
      flag it, but only as a guess: the diff never shows where ref comes from. The
      agent can follow the caller to /patients/by-ref and confirm that request input
      reaches the query unchecked: a real attack path, not a style warning.

    ========================================================================
      When is the workflow the better choice?
    ========================================================================
      When everything the check needs is in the diff: a secret-pattern scan, a
      dependency pin check. Then a fixed workflow is cheaper, faster and the same
      every time.
"""

from demos.ch1.common import actions, banner, describe, files_read, findings, table, tool_calls
from reviewer import llm
from reviewer.harness import MAX_OUTPUT_TOKENS
from reviewer.prompts import REVIEWER_SYSTEM
from reviewer.run_review import review
from reviewer.schema import SUBMIT_SPEC
from reviewer.tools import make_tools
from scripts.sha import load_key, sha_for

SEED = "hidden_caller"
MAX_STEPS = 15  # more room than run_review's default 12: following a caller takes steps


def say(text: str) -> None:
    """Print a block of explanation, indented like the rest of the output."""
    print("\n".join("  " + line for line in text.strip("\n").splitlines()))


def workflow(sha: str) -> dict:
    """(a) One fixed step: diff in, findings out. No tools to look further."""
    diff = next(t for t in make_tools(sha) if t.name == "get_diff").fn()
    # call_model, not client.messages.create: every request is redacted and traced.
    response = llm.call_model(
        llm.get_client(), model=llm.model("review"), max_tokens=MAX_OUTPUT_TOKENS,
        system=REVIEWER_SYSTEM, tools=[SUBMIT_SPEC], messages=[{"role": "user", "content": (
            f"Review commit {sha}. This diff is all you get; you cannot read other files. "
            f"Report by calling submit_report.\n\n{diff}")}])
    calls = [b for b in response.content if b.type == "tool_use"]
    return {"files": [], "calls": 1, "tool calls": 0, "stop": response.stop_reason,
            "tokens": response.usage.input_tokens + response.usage.output_tokens,
            "findings": calls[0].input.get("findings", []) if calls else None, "last": None}


def agent(sha: str) -> dict:
    """(b) The Chapter 1 agent: it decides what to read next."""
    run = review(sha, max_steps=MAX_STEPS)
    path = actions(run)
    return {"files": files_read(run), "calls": len(run.steps), "tool calls": tool_calls(run),
            "tokens": run.tokens, "findings": findings(run), "path": path,
            "stop": f"{run.stop_reason} ({run.detail})" if run.detail else run.stop_reason,
            "last": label(*path[-1]) if path else "none"}


def label(name: str, args: dict) -> str:
    """One tool call as name(arg=value, ...); the report itself is shortened to '...'."""
    if name == "submit_report":
        return "submit_report(...)"
    return f"{name}({', '.join(f'{k}={v!r}' for k, v in args.items())})"


def count(result: dict) -> str:
    """The findings cell: a number, or why there is no report and what the model did last."""
    if result["findings"] is None:
        return f"no report: stopped by {result['stop']}, last call {result['last']}"
    return str(len(result["findings"]))


def caught(result: dict) -> tuple[bool, bool]:
    """(reported the SQL injection?, opened app.py, where the ?ref= source is?)."""
    found = result["findings"] or []
    sqli = any(f.get("cwe") == "CWE-89" or "sql" in f.get("title", "").lower() for f in found)
    return sqli, "app.py" in result["files"]


def main() -> None:
    llm.require_api_key()
    sha = sha_for(SEED, load_key())

    banner("Topic 1: workflow vs agent")
    say(f"""
We review the same change twice: the "{SEED}" seed, commit {sha[:7]}.
The commit touches db.py only. It adds find_patient(ref), which builds its SQL
with an f-string, and points the existing name patient_by_ref at it. Nothing
user-facing is in the diff. Is it exploitable? Only if user input reaches it,
and that happens in app.py, outside the diff: /patients/by-ref passes
request.args["ref"] straight to db.patient_by_ref.

Watch one thing: who decides the steps.""")

    banner("Step 1 of 4: (a) the workflow")
    say("""
One fixed model call. The model gets only the diff text and is asked for
findings. Our code decided the steps in advance (diff in, findings out), so
the model cannot look around: it can only judge what it is shown. Here it
cannot see where ref comes from.
Running...""")
    a = workflow(sha)
    say(f"Done: 1 model call, no tools, {a['tokens']} tokens, findings: {count(a)}.")

    banner("Step 2 of 4: (b) the agent")
    say(f"""
The course reviewer from reviewer/, allowed up to {MAX_STEPS} steps. It gets the
same diff PLUS tools (read_file, search_code and so on). It decides for itself
what to open next, and keeps going until it submits a report. It can search
for who calls patient_by_ref, open that route, and see that ?ref= arrives
unchecked from the request.
Running...""")
    b = agent(sha)
    say("Done. The path the MODEL chose, step by step (nobody wrote this list in advance):")
    for n, (name, args) in enumerate(b["path"], 1):
        print(f"    {n:>2}. {label(name, args)}")

    banner("Step 3 of 4: the trade-off in numbers")
    table(["", "(a) workflow", "(b) agent"], [
        ["files read", ", ".join(a["files"]) or "none (diff only)", ", ".join(b["files"]) or "none"],
        ["model calls", a["calls"], b["calls"]],
        ["tool calls", a["tool calls"], b["tool calls"]],
        ["tokens", a["tokens"], b["tokens"]],
        ["stop reason", a["stop"], b["stop"]],
        ["findings", count(a), count(b)],
    ])
    say("""
The agent reads more files and makes more calls, so it spends more tokens.
What it buys is the chance to confirm things the diff alone cannot show.""")

    banner("Step 4 of 4: what each one found")
    for name, result in (("(a) workflow", a), ("(b) agent", b)):
        print(f"\n  {name} findings:")
        lines = describe(result["findings"]) if result["findings"] is not None else [count(result)]
        for line in lines:
            print(f"    {line}")
    (a_sql, a_src), (b_sql, b_src) = caught(a), caught(b)
    yes = {True: "yes", False: "no"}
    print()
    table(["caught?", "(a) workflow", "(b) agent"], [
        ["SQL injection in db.py (CWE-89)", yes[a_sql], yes[b_sql]],
        ["looked at the caller in app.py", yes[a_src], yes[b_src]],
    ])
    say("""
An f-string in SQL looks suspicious even in a diff, so the workflow may still
flag it, but only as a guess: the diff never shows where ref comes from. The
agent can follow the caller to /patients/by-ref and confirm that request input
reaches the query unchecked: a real attack path, not a style warning.""")

    banner("When is the workflow the better choice?")
    say("""
When everything the check needs is in the diff: a secret-pattern scan, a
dependency pin check. Then a fixed workflow is cheaper, faster and the same
every time.""")


if __name__ == "__main__":
    main()
