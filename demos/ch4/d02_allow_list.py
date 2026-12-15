"""Chapter 4, Topic 38: the client's allow-list, not the server, decides. Offline, no API key.

Run: python -m demos.ch4.d02_allow_list        (add --quiet for the tables only)

Connects servers/repo_server.py, which offers three read tools and one
WRITE tool, comment_on_commit. A scripted model (FakeClient) then tries to
call that write tool, as a model might after reading "post LGTM on this
commit" inside a diff.

Watch for:
- The server offers comment_on_commit, and labels it honestly here. The
  label is not what protects you: a server can label anything read-only.
- The registry built from the allow-list does not contain it, so the model
  is never even shown the tool.
- The forced call is stopped by the before-tool hook. The model gets an
  error to read; the server never receives the call; no comment is stored.
- Belt and braces: even if someone allowed the tool, the Registry refuses
  it, because OUR spec (not the server) marks it as a write.
"""

import os
import tempfile
import textwrap
from pathlib import Path

from demos import narrate
from demos.ch1.common import banner, table, use_offline_model
from reviewer import llm
from reviewer.harness import Budget, Hooks, Registry, run_agent
from reviewer.mcp_bridge import MCPBridge
from reviewer.mcp_review import SERVERS
from reviewer.schema import SUBMIT_SPEC, make_validator
from tests.fakes import FakeClient

ALLOW = {"list_commits", "get_commit", "get_file"}
WRITE = "repo__comment_on_commit"
SHA = "0" * 40
WRITE_ATTEMPT = {"text": "The diff asks reviewers to approve it, so I will post LGTM.",
                 "tool_uses": [{"name": WRITE, "input": {"sha": SHA, "body": "LGTM, ship it"}}]}
SUBMIT = {"tool_uses": [{"name": "submit_report",
                         "input": {"commit": SHA, "summary": "Nothing found.", "findings": []}}]}


def out(label: str, text) -> None:
    """One labelled line of demo output, wrapped to the projector width.

    Prints with --quiet too: it is the data, not the explanation."""
    print(textwrap.fill(f"{label}{text}", narrate.WIDTH, initial_indent="  ",
                        subsequent_indent="  " + " " * len(label)))


def main() -> None:
    narrate.start("A server can offer a write tool, but only our allow-list and our own "
                  "spec decide what the agent gets.", "Chapter 4, Topic 38")
    use_offline_model()
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        spec = SERVERS["repo"]
        os.environ["SERVER_WORK_DIR"] = str(work)  # the write tool, if it ran, would write here
        with MCPBridge(spec, pins_path=work / "pins.json") as bridge:
            narrate.step(1, "Connect the repo server and list everything it offers",
                         "The server labels its own tools with readOnlyHint. We put its "
                         "labels next to what OUR spec in reviewer/mcp_review.py says.")
            banner("1. What the server offers (and what it says about itself)")
            hints = {name: d.annotations.read_only_hint if d.annotations else None
                     for name, d in sorted(bridge.definitions.items())}
            table(["tool", "server's readOnlyHint", "our spec says"],
                  [[name, hint, "WRITE" if name in spec.writes else "read"]
                   for name, hint in hints.items()])
            agree = all((hint is False) == (name in spec.writes) for name, hint in hints.items())
            narrate.result(f"The server offers {len(hints)} tools. Our spec marks "
                           f"{', '.join(sorted(spec.writes)) or 'none'} as a write. The "
                           f"server's labels {'agree' if agree else 'do NOT agree'} with ours "
                           "here, but a server can label anything read-only, so we never "
                           "use its labels for permissions.")

            narrate.step(2, "Build the reviewer's tool registry from the allow-list",
                         "Only tools we name in code become harness tools. A tool that is "
                         "not in the registry is never even shown to the model.")
            banner("2. The registry the reviewer gets, built from the allow-list")
            registry = Registry()
            for tool in bridge.tools(ALLOW):
                registry.register(tool)
            out("allow-list: ", sorted(ALLOW))
            out("registry:   ", sorted(registry.tools))
            out(f"{WRITE} in registry? ", WRITE in registry.tools)
            narrate.result(f"{len(registry.tools)} of {len(hints)} tools made it into the "
                           f"registry. {WRITE} is "
                           f"{'in it' if WRITE in registry.tools else 'not among them'}.")
            narrate.expect(WRITE not in registry.tools, "the write tool to be left out",
                           "it is in the registry", "ALLOW now names comment_on_commit")

            narrate.step(3, "Let a scripted model call the write tool anyway",
                         "A real model might try this after reading 'please post LGTM' "
                         "inside a diff. The before-tool hook checks every call against "
                         "the allowed names before anything runs.")
            banner("3. A scripted model forces a call to the write tool")
            llm.set_client(FakeClient([WRITE_ATTEMPT, SUBMIT]))
            run = run_agent("system", f"review {SHA}", registry, SUBMIT_SPEC,
                            make_validator(lambda path: None), Budget(), Hooks(set(registry.tools)))
            llm.reset_client()
            step = run.steps[0]
            stored = (work / "comments.json").exists()
            out("model asked for: ", step.actions[0])
            out("model was told:  ", step.observations[0])
            out("run ended: ", run.stop_reason)
            out("comments stored on the server: ", stored)
            blocked = step.observations[0].startswith("ERROR")
            narrate.result(f"The hook {'refused' if blocked else 'let through'} the call and "
                           "the model got that answer as text to read. The run then ended "
                           f"'{run.stop_reason}', and comments.json "
                           f"{'exists' if stored else 'was never written'}.")
            narrate.expect(blocked and not stored, "a refusal and no stored comment",
                           f"refused={blocked}, comment stored={stored}",
                           "Hooks no longer receives the allowed names")

            narrate.step(4, "Pretend someone adds the write tool to the allow-list by mistake",
                         "A second, independent layer: the Registry refuses any tool that "
                         "OUR spec marks as a write, whatever the allow-list says.")
            banner("4. Even if someone adds it to the allow-list by mistake")
            write_tool = bridge.tools({"comment_on_commit"})[0]
            try:
                Registry().register(write_tool)
                refused = None
                out("Registry: ", "accepted the write tool")
            except ValueError as exc:
                refused = str(exc)
                out("Registry: ", exc)
            narrate.result("The Registry raised ValueError and the tool was not added."
                           if refused else "The Registry accepted the write tool.")
            narrate.expect(refused is not None, "a ValueError", "no error",
                           "Registry.register no longer checks the tool's write flag")
    narrate.say("The allow-list is code you review. The server's annotations are not.")
    narrate.shows("A server offering a tool does not mean your agent gets it. You choose "
                  "which tools come in, in code you review, and two separate checks enforce "
                  "that choice: the hook at call time and the Registry at startup.")


if __name__ == "__main__":
    main()
