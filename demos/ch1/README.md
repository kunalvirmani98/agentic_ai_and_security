# Chapter 1 demos

Small, projectable demos for Chapter 1. Run each from the repo root as a
module. Demos marked "key" call a real model: they need `ANTHROPIC_API_KEY`
and `REVIEW_MODEL` in `.env`, plus the target repo
(`python scripts/make_target_repo.py`), and stop with a clear message if the
key is missing. Offline demos use the scripted `FakeClient` from
`tests/fakes.py`.

| Demo | Topic | Needs | Shows |
|------|-------|-------|-------|
| `python -m demos.ch1.d01_workflow_vs_agent` | 1 | key | One diff-only model call vs the agent (up to 15 steps) on the hidden_caller seed, whose user input is outside the diff. Explains each step, prints the path the model chose, a table with stop reasons, which run looked at the caller, and when a workflow is the better choice. |
| `python -m demos.ch1.d02_stateless` | 2 | key | Input tokens grow each turn because the harness re-sends history; turn 3 sent alone has forgotten everything. Replies are quoted ("(empty reply)" if none), and turn 3's lone reply is printed in full. |
| `python -m demos.ch1.d03_tool_descriptions` | 2 | key | The reviewer on the sqli seed with vague vs real tool descriptions: tool calls, files read outside the diff, tokens. |
| `python -m demos.ch1.d04_stop_reasons` | 4 | offline | Every stop reason and what `run_review` reports to the pipeline; only `submitted` is complete. |
| `python -m demos.ch1.d05_repair` | 9 | offline | An invalid report, the exact validator message the model sees, and the repaired report. |
| `python -m demos.ch1.d06_path_guard` | 7 | offline | `read_file` refusing `../../.env`, `/etc/passwd`, `reports/../../config.py`; a `--output=` "commit" refused before git runs. |
| `python -m demos.ch1.d07_fail_closed` | 4, 13 | key | The pickle seed with 2 and 12 max steps, and what a naive vs fail-closed merge gate concludes. |

Each demo's docstring says what to watch for. Demos that use a real model
make one run each, so their numbers vary from run to run.

`common.py` holds the few printing and counting helpers the demos share.
