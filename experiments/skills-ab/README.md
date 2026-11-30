# Skill A/B experiment

Runs one Obsidra task against the ground-truth target in two arms and compares what
the loop actually did: which skills loaded, which routes were hit, which findings
landed.

## What you need

- A PostgreSQL instance (`OBSIDRA_PG_DSN`).
- An OpenAI-compatible chat endpoint with tool calling (a real provider or a local
  llama.cpp server: `llama-server -m model.gguf --host 127.0.0.1 --port 8099 --jinja -c 8192`).
  A tiny model will exercise the harness but will not produce a meaningful hunt.
- `curl`, `psql`, `python3`, and a built binary (`go build -o /tmp/obsidra-bin ./cmd/obsidra`).

## Run

```sh
go run ./experiments/skills-ab/target &            # target on 127.0.0.1:9099
OBSIDRA_AB_MODEL=qwen /tmp/obsidra-bin ...         # or export the usual provider env vars
experiments/skills-ab/run_arm.sh skills  8787      # hunt pack visible
experiments/skills-ab/run_arm.sh noskills 8788     # hunt pack tombstoned for every agent
```

The runner creates a scratch database per arm, seeds the app, initializes auth,
optionally tombstones every hunt-pack skill for the `noskills` arm, launches one task
with `seed_first_intent`, and records the launch JSON, the target hit-log offset and
the auth token under `/tmp/ab`.

## Measure

Per arm, after the task's timeout:

```sql
SELECT skill, count(*) FROM skill_usage GROUP BY 1 ORDER BY 2 DESC;
SELECT count(*) FROM findings;
```

and the target hit log (`/tmp/target-hits.log`) between the arm's start offset and the
end. The ground truth is in `ground-truth.md`; findings are scored by route plus the
fact returned, not by vulnerability class name.

## Status

Harness is smoke-tested: server boot, first-run auth, task creation, planner/worker
loop and the metric queries all work. A complete A/B was not run because this
environment has no LLM endpoint with usable tool calling (no provider keys, no local
weights); see the session notes for the exact blocker.
