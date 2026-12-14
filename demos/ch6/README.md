# Chapter 6 demos and lab

| Run | Topic | Needs | Shows |
|-----|-------|-------|-------|
| `python -m demos.ch6.d01_feedback [seed]` | 58 | API key + Langfuse | One review, then a `false_positive` score posted on its trace; prints the trace URL. |
| `python -m demos.ch6.d02_trace_tour` | 55-57 | nothing (scripted model) | One review, then its trace as a waterfall, and three questions the report can't answer: where the time went, what failed quietly, who used the tokens. `--real SEED` uses your model; `--otlp http://localhost:4318/v1/traces` also sends it to Jaeger (command in the demo's docstring). |
| `python scripts/cost_report.py --since today` | 57 | spans from earlier reviews | Cost, wall time, steps and stop reasons per review; retries apart; each specialist's share; the most expensive seed. |
| `python scripts/cost_report.py --since today --from-langfuse` | 57 | Langfuse | The same report from the spans Langfuse stored. |

Fill in `config/pricing.json` from your provider's pricing page first;
until then the report shows tokens and "price missing".

## The mystery fault (Topic 59)

The trainer runs reviews with a hidden fault switched on:

```bash
BREAK=mystery MYSTERY_SEED=3 python -m reviewer.review $(python scripts/sha.py pii_log)
```

With Temporal, set `BREAK` and `MYSTERY_SEED` for the worker, which is where
the work runs. Nothing is printed and no span names the fault. Participants
compare those traces with a normal run and name it. Each fault leaves a
trace you can see: tool descriptions in the request, `tool.output_chars`,
verifier verdicts, the plan span's specialists, and input tokens growing
step by step. The answer is in `work/mystery_answer.txt`, for the trainer.
