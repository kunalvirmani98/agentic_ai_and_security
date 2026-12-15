# Deploying the reviewer (Chapter 9, Topics 88-89)

One image (`Dockerfile`) runs the Temporal worker and every CLI.
`deploy/docker-compose.yml` runs it locally with everything it talks to:
Temporal and its UI, Postgres with pgvector (Chapter 8) and, behind a
profile, Langfuse (Chapter 6).

## Run it

From the repo root, once:

```bash
python scripts/make_target_repo.py                       # the worker reviews work/target (mounted read-only)
```

```bash
cd deploy/pgvector && [ -f .env ] || printf 'PGVECTOR_PASSWORD=%s\n' "$(openssl rand -hex 16)" > .env; cd -
```

Create `deploy/langfuse/.env` as in [deploy/langfuse/README.md](../deploy/langfuse/README.md)
even if you will not start Langfuse: compose reads every included file. The
repo's `.env` must hold the three `*_MODEL` names and `ANTHROPIC_API_KEY`, or
`LLM_PROVIDER=openrouter` and `OPENROUTER_API_KEY`.

Start the stack (the first build downloads about 1.5 GB of wheels and models):

```bash
docker compose --env-file deploy/pgvector/.env -f deploy/docker-compose.yml up -d --build
```

```bash
docker compose --env-file deploy/pgvector/.env -f deploy/docker-compose.yml run --rm worker ingest
```

Start a review against the containerised worker, from your machine (or with
`run --rm worker start <sha>`):

```bash
python -m reviewer.temporal.start $(python scripts/sha.py pickle)
```

The Temporal UI is at http://localhost:8080. Add `--profile langfuse` to the
`up` command for Langfuse at http://localhost:3000 (and set the two
`LANGFUSE_` keys in `.env`; the worker is pointed at `http://langfuse-web:3000`).

What the image guarantees:

| Property | How |
|---|---|
| Reproducible base | `python:3.11.18-slim-bookworm` pinned by tag and digest |
| Locked dependencies | `pip install --require-hashes -r requirements.lock` (Linux, CPU-only PyTorch) |
| Non-root | user `reviewer` (uid 10001) |
| Read-only root filesystem | compose sets `read_only: true`; writes go only to `/app/work` (a volume) and `/app/work/tmp` (tmpfs) |
| No downloads at run time | the embedding model is baked in; `HF_HUB_OFFLINE=1` |
| Fewer privileges | `cap_drop: [ALL]`, `no-new-privileges` |

## Egress: the hosts the worker needs

The worker reads code and sends (redacted) parts of it to a model. Limit
where it can connect, so a prompt injection or a compromised dependency
cannot send data anywhere else. In this compose setup it needs exactly:

| Destination | Port | Why | Needed |
|---|---|---|---|
| Model provider API: `api.anthropic.com`, or `openrouter.ai` when `LLM_PROVIDER=openrouter` | 443 | every model call (`reviewer/llm.py`) | always |
| Temporal: `temporal` (here) or `<namespace>.<account>.tmprl.cloud` | 7233 | workflow tasks and history | always |
| Postgres: `pgvector` | 5432 | `search_controls`, `finding_memory` | always (Chapter 8) |
| Langfuse: `langfuse-web` (here) or your Langfuse host | 3000 / 443 | traces and scores | only with `LANGFUSE_*` set |
| Code host: `api.github.com` / `api.bitbucket.org` (and `github.com` / `bitbucket.org` for git) | 443 | posting comments, check runs, Code Insights; fetching | only where the worker publishes or fetches (in CI, the runner does this; the compose worker reads a mounted repo) |

Not needed at run time: Hugging Face, PyPI, Docker Hub (build time only).
DNS to the resolver the platform provides is implied.

### Enforcing it with Docker networks and an egress proxy

Put the worker on an `internal` network (no route out), next to the
services it talks to, and give it one way out: a proxy that allows only the
model API. The Anthropic SDK honours `HTTPS_PROXY`.

```yaml
# deploy/egress.override.yml (example, not used by default)
services:
  egress:
    image: ubuntu/squid:7.2-26.04_stable   # pin by digest once you have reviewed it
    volumes: [./squid.conf:/etc/squid/squid.conf:ro]
    networks: [internal, outside]
  worker:
    environment:
      HTTPS_PROXY: http://egress:3128
      NO_PROXY: temporal,pgvector,langfuse-web
    networks: [internal]
  temporal: {networks: [internal]}
  pgvector: {networks: [internal]}
networks:
  internal: {internal: true}   # no default route: nothing leaves except through egress
  outside: {}
```

```
# deploy/squid.conf (example)
acl model_api dstdomain api.anthropic.com openrouter.ai
acl SSL_ports port 443
http_access deny CONNECT !SSL_ports
http_access allow CONNECT model_api
http_access deny all
http_port 3128
```

Test it: from the worker, a request to the model API works and anything else
fails:

```bash
docker compose --env-file deploy/pgvector/.env -f deploy/docker-compose.yml -f deploy/egress.override.yml run --rm worker python -c "import urllib.request; urllib.request.urlopen('https://example.com', timeout=5)"
```

In Kubernetes the same idea is a `NetworkPolicy` with egress rules plus an
egress gateway; in a cloud VPC, security groups plus a NAT with a domain
allow list.

## Workflow versioning: changing ReviewWorkflow safely

Temporal replays a running workflow's history against the current code. If
a new worker version issues different commands (a new activity, a removed
one, a different order) for a review that started on the old version, the
replay fails with a non-determinism error and that review is stuck. Reviews
can wait for a human approval for 24 hours, so old and new code overlap.

Example change: run a new `notify_activity` after verification. Deployed as
is, every review already past "verifying" would break on replay. With
Temporal's patching API:

```python
# reviewer/temporal/workflow.py (example)
        report = await workflow.execute_activity(verify_and_merge_activity, ...)

        # Step 1: both paths. New runs (and replays of runs that saw this patch)
        # take the new path; replays of older runs skip it, as they did.
        if workflow.patched("notify-after-verify"):
            await workflow.execute_activity(notify_activity, report,
                                            start_to_close_timeout=timedelta(minutes=1),
                                            retry_policy=RETRY)
```

1. **Deploy with `workflow.patched("notify-after-verify")`**. The patch marker
   is recorded in new histories.
2. **When no workflow started before step 1 is still open** (check with
   `temporal workflow list --query 'ExecutionStatus="Running"'`, and wait out
   the namespace retention if you still query old ones), replace the `if` with
   `workflow.deprecate_patch("notify-after-verify")` followed by the new code
   unconditionally.
3. **When no workflow from step 1 is open either**, delete the
   `deprecate_patch` line.

Test every change with Temporal's replayer against real histories before
deploying: export a history (`temporal workflow show --workflow-id review-<sha>
--output json > history.json`) and replay it with
`temporalio.worker.Replayer(workflows=[ReviewWorkflow]).replay_workflow(...)`
in a test. Chapter 9's `Approval.finding_ids` field is the other safe kind of
change: a new dataclass field with a default, which old histories decode
without it.
