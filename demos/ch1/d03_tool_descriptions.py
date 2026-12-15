"""Chapter 1, Topic 2: tool descriptions are part of the prompt.

Needs a real model: ANTHROPIC_API_KEY and REVIEW_MODEL in .env, and the
target repo built. Runs the full reviewer twice (up to 24 model calls).
Run: python -m demos.ch1.d03_tool_descriptions        (add --quiet for tables only)

Watch for: with vague descriptions ("reads a file") the model does not know
that get_diff is the place to start, that read_file pages 200 lines at a
time, or what search_code returns, so it tends to make more calls and read
files the commit never touched. One run each, so numbers vary run to run.
"""

from dataclasses import replace

from demos import narrate
from demos.ch1.common import banner, clip, describe, files_read, findings, table, tool_calls
from reviewer import llm
from reviewer.run_review import review
from reviewer.tools import make_tools
from scripts.sha import load_key

VAGUE = {"get_diff": "gets a diff", "read_file": "reads a file", "search_code": "searches"}


def vague_tools(sha: str):
    """Same functions and parameters; only the words the model reads change."""
    tools = []
    for tool in make_tools(sha):
        props = {k: {"type": v["type"]} for k, v in tool.input_schema.get("properties", {}).items()}
        tools.append(replace(tool, description=VAGUE[tool.name],
                             input_schema={**tool.input_schema, "properties": props}))
    return tools


def outside(run, changed: list[str]) -> list[str]:
    """Files the model opened that the commit did not touch: exploring, not reviewing."""
    return [f for f in files_read(run) if f not in changed]


def stats(run, changed: list[str]) -> list:
    found = findings(run)
    return [tool_calls(run), len(outside(run, changed)), run.tokens, run.stop_reason,
            "no report" if found is None else len(found)]


def summary(run, changed: list[str]) -> str:
    """One run in plain words, with this run's real numbers."""
    extra = ", ".join(outside(run, changed)) or "none"
    calls = tool_calls(run)
    return (f"{calls} tool call{'' if calls == 1 else 's'}, {run.tokens} tokens, stopped "
            f"'{run.stop_reason}'. Files read outside the diff: {extra}.")


def main() -> None:
    narrate.start("The words in a tool description change how the model uses the tool.",
                  "Chapter 1, Topic 2")
    llm.require_api_key()
    entry = next(e for e in load_key() if e["id"] == "sqli")
    sha, changed = entry["sha"], entry["files"]

    narrate.step(1, f"Review the sqli seed (commit {sha[:7]}) with VAGUE tool descriptions",
                 "Each description is cut to a few words such as 'reads a file'. The tools "
                 "work exactly the same; only the text the model reads about them changes.")
    vague = review(sha, tools=vague_tools(sha))
    narrate.result(summary(vague, changed))

    narrate.step(2, "Review the same commit with the REAL tool descriptions",
                 "The real ones say where to start (get_diff), that read_file pages 200 "
                 "lines at a time, and what search_code returns.")
    real = review(sha)
    narrate.result(summary(real, changed))

    narrate.step(3, "Compare the two runs side by side",
                 "Same model, same commit, same tools. Any difference comes from the "
                 "descriptions (and from run-to-run variation: one run each).")
    banner("Topic 2: vague vs real tool descriptions (sqli seed)")
    table(["descriptions", "tool calls", "outside reads", "tokens", "stop", "findings"],
          [["vague", *stats(vague, changed)], ["real", *stats(real, changed)]])
    print(f"\n  The commit only changed: {', '.join(changed)}")
    for name, run in (("vague", vague), ("real", real)):
        print()
        print(clip(f"  {name}: files read outside the diff: "
                   f"{', '.join(outside(run, changed)) or 'none'}", 88))
        print(f"  {name}: findings")
        for line in describe(findings(run)):
            print(clip(f"    {line}", 88))

    cost = (tool_calls(vague) - tool_calls(real), vague.tokens - real.tokens)
    narrate.result(f"vague used {tool_calls(vague)} tool calls and {vague.tokens} tokens; "
                   f"real used {tool_calls(real)} and {real.tokens}.")
    narrate.expect(cost[0] > 0 or cost[1] > 0, "the vague run to cost more calls or tokens",
                   f"{cost[0]:+} calls and {cost[1]:+} tokens for vague",
                   "one run each, so models vary; on a small change a strong model may "
                   "go straight to the diff either way")

    narrate.shows("A tool description is part of the prompt. With vague ones the model "
                  "has to explore to learn what each tool does; with clear ones it goes "
                  "straight to what it needs, in fewer calls and fewer tokens.")


if __name__ == "__main__":
    main()
