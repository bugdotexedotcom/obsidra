#!/usr/bin/env python3
"""Measure recon host-tool adoption per task.

A recon plan that never calls recon_run / service_intel / js_pipeline is a plan
that did not run. This reads the live activity table and reports, per task, how
many times each recon host tool was invoked (directly or through the deferred
ExecuteExtraTool wrapper), then flags tasks whose recon lanes left no trace.

Usage:
  python3 scripts/recon_adoption.py                      # docker exec into the db
  python3 scripts/recon_adoption.py --dsn postgres://...  # local psql
  python3 scripts/recon_adoption.py --json
"""
import argparse, json, os, shutil, subprocess, sys

TOOLS = ["recon_run", "service_intel", "js_pipeline", "browser_session",
         "traffic_search", "traffic_get"]

SQL = """
WITH t AS (
  SELECT id, exploration_id, COALESCE(NULLIF(name, ''), 'task ' || id) AS name
  FROM tasks
), a AS (
  SELECT exploration_id, tool, COALESCE(detail, '') AS detail
  FROM activity
)
SELECT t.id::text, t.name,
""" + ",\n".join(
    f"count(*) FILTER (WHERE a.tool = '{tool}' OR (a.tool = 'ExecuteExtraTool' AND a.detail ILIKE '%{tool}%'))"
    for tool in TOOLS
) + """
FROM t LEFT JOIN a ON a.exploration_id = t.exploration_id
GROUP BY t.id, t.name
ORDER BY t.id DESC;
"""


def psql_rows(args):
    if args.dsn:
        psql = shutil.which("psql")
        if not psql:
            sys.exit("recon_adoption: psql not found; use --container mode")
        cmd = [psql, args.dsn, "-At", "-F", "|", "-c", SQL]
    else:
        cmd = ["docker", "exec", args.container, "psql", "-U", args.user,
               "-d", args.db, "-At", "-F", "|", "-c", SQL]
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit("recon_adoption: query failed: " + (out.stderr or "").strip())
    rows = []
    for line in out.stdout.strip().splitlines():
        parts = line.split("|")
        if len(parts) != 2 + len(TOOLS):
            continue
        rows.append({
            "task_id": parts[0],
            "name": parts[1],
            "calls": {tool: int(parts[2 + i] or 0) for i, tool in enumerate(TOOLS)},
        })
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--container", default="obsidra-postgres-1")
    ap.add_argument("--user", default="obsidra")
    ap.add_argument("--db", default="obsidra")
    ap.add_argument("--dsn", default="")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    rows = psql_rows(args)

    totals = {tool: sum(r["calls"][tool] for r in rows) for tool in TOOLS}
    untraced = [r for r in rows if r["calls"]["recon_run"] == 0
                and r["calls"]["service_intel"] == 0
                and r["calls"]["js_pipeline"] == 0]

    if args.json:
        print(json.dumps({"tasks": rows, "totals": totals,
                          "untraced_tasks": [r["task_id"] for r in untraced]}, indent=2))
        return

    header = f"{'task':>6}  {'recon_run':>9} {'service_intel':>13} {'js_pipeline':>11} {'browser':>8} {'traffic_search':>14} {'traffic_get':>11}  name"
    print(header)
    for r in rows:
        c = r["calls"]
        print(f"{r['task_id']:>6}  {c['recon_run']:>9} {c['service_intel']:>13} {c['js_pipeline']:>11} "
              f"{c['browser_session']:>8} {c['traffic_search']:>14} {c['traffic_get']:>11}  {r['name'][:40]}")
    print()
    print("totals: " + "  ".join(f"{tool}={totals[tool]}" for tool in TOOLS))
    print(f"tasks={len(rows)} untraced={len(untraced)} (no recon_run/service_intel/js_pipeline call)")
    if untraced:
        print("untraced task ids: " + ", ".join(r["task_id"] for r in untraced))


if __name__ == "__main__":
    main()
