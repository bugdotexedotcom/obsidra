#!/usr/bin/env python3
"""Worker live-stream error report: classes, deploy-aware regression alarms.

Worker live-stream errors are three things mixed together: real code defects,
expected control flow (budget interrupts, approvals, governance blocks), and
environment (targets/providers unreachable). This script groups them by class and
alarms ONLY when a previously fixed signature reappears after the last backend
deploy, so a historical occurrence cannot masquerade as a regression.

Usage:
  python3 scripts/worker_error_report.py                # since last deploy + 24h window
  python3 scripts/worker_error_report.py --since '2026-11-23 21:29:30+00'
  python3 scripts/worker_error_report.py --json
"""
import argparse, json, re, shutil, subprocess, sys

# Signatures that were fixed. An occurrence AFTER the deploy cutoff is an alarm.
FIXED_SIGNATURES = {
    "anchors_fk": "exploration_anchors_asset_id_fkey",
    "js_evidence_copy": "copy response evidence",
    "traffic_get_raw_sql": "sql: no rows in result set",
    "vision_path_confined": "image must be inside this run directory",
    "engine_readiness": "did not start listening",
}

QUERY = """
SELECT tool,
       COALESCE(regexp_replace(detail, '[[:space:]]+', ' ', 'g'), '') AS flat,
       count(*) AS n,
       to_char(max(created_at), 'YYYY-MM-DD HH24:MI:SS') AS last_seen
FROM activity
WHERE is_error AND kind='tool_result' AND created_at > now() - interval '%(hours)s hours'
GROUP BY tool, flat
ORDER BY n DESC
"""


def classify(tool, detail):
    low = detail.lower()
    if "tool execution interrupted" in low:
        return "interrupted (budget/cancel)"
    if "blocked by hook" in low:
        return "governance block (by design)"
    if "context deadline exceeded" in low or "command timed out after" in low:
        return "timeout (tool/network)"
    if "approval_required" in low or "waits for a human approval" in low:
        return "approval pending (by design)"
    if "private address" in low or "refusing to reach" in low:
        return "egress policy refusal (by design)"
    if "did not start listening" in low:
        return "engine readiness"
    if "browser engine" in low or "playwright-mcp" in low or "browser supervisor" in low:
        return "browser engine"
    if "exploration_anchors" in low:
        return "anchors FK"
    if "copy response evidence" in low:
        return "js evidence copy"
    if "traffic: no captured row" in low or "sql: no rows" in low:
        return "traffic lookup"
    if "image must be inside" in low or "image not found" in low:
        return "vision image path"
    if tool == "Bash":
        return "bash other (target/exit)"
    return "other"


def psql(args, sql):
    if args.dsn:
        psql = shutil.which("psql")
        if not psql:
            sys.exit("worker_error_report: psql not found; use --container mode")
        cmd = [psql, args.dsn, "-At", "-F", "\x1f", "-c", sql]
    else:
        cmd = ["docker", "exec", args.container, "psql", "-U", args.user, "-d", args.db,
               "-At", "-F", "\x1f", "-c", sql]
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit("worker_error_report: query failed: " + (out.stderr or "").strip())
    return out.stdout


def last_deploy(args):
    """Backend start time from the container log, the cutoff for regressions."""
    if args.since:
        return args.since, "argument"
    if args.dsn:
        return None, "unavailable (pass --since with --dsn)"
    out = subprocess.run(["docker", "logs", args.log_container], capture_output=True, text=True)
    starts = re.findall(r"(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) Obsidra .* backend listening",
                        (out.stdout or "") + (out.stderr or ""))
    if not starts:
        return None, "not found in container log"
    return starts[-1], "container log"


def _quote(s):
    return "'" + s.replace("'", "''") + "'"


def parse(raw):
    rows = []
    for line in raw.splitlines():
        parts = line.split("\x1f")
        if len(parts) != 4:
            continue
        rows.append({"tool": parts[0], "detail": parts[1], "n": int(parts[2]), "last_seen": parts[3]})
    return rows


def summarize(rows):
    classes, alarms = {}, {}
    for r in rows:
        classes[classify(r["tool"], r["detail"])] = classes.get(
            classify(r["tool"], r["detail"]), 0) + r["n"]
        for name, needle in FIXED_SIGNATURES.items():
            if needle in r["detail"]:
                seen = alarms.get(name, {"n": 0, "last_seen": ""})
                seen["n"] += r["n"]
                if r["last_seen"] > seen["last_seen"]:
                    seen["last_seen"] = r["last_seen"]
                alarms[name] = seen
    return classes, alarms


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hours", type=int, default=24)
    ap.add_argument("--since", default="", help="regression cutoff; default = last backend start")
    ap.add_argument("--container", default="obsidra-postgres-1")
    ap.add_argument("--log-container", default="obsidra-obsidra-1")
    ap.add_argument("--user", default="obsidra")
    ap.add_argument("--db", default="obsidra")
    ap.add_argument("--dsn", default="")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    cutoff, cutoff_src = last_deploy(args)
    window = parse(psql(args, QUERY % {"hours": args.hours}))
    classes, alarms = summarize(window)
    regressions = {}
    if cutoff:
        # Re-query after the cutoff: only the fixed-signature count matters here.
        cut_sql = """
SELECT tool, COALESCE(regexp_replace(detail,'[[:space:]]+',' ','g'),'') AS flat, count(*),
       to_char(max(created_at),'YYYY-MM-DD HH24:MI:SS')
FROM activity
WHERE is_error AND kind='tool_result'
  AND created_at > to_timestamp(%s, 'YYYY/MM/DD HH24:MI:SS')
GROUP BY tool, flat
""" % _quote(cutoff)
        cut_rows = parse(psql(args, cut_sql))
        total_since = sum(r["n"] for r in cut_rows)
        for r in cut_rows:
            for name, needle in FIXED_SIGNATURES.items():
                if needle in r["detail"]:
                    regressions[name] = regressions.get(name, 0) + r["n"]

    if args.json:
        print(json.dumps({"window_hours": args.hours, "regression_cutoff": cutoff,
                          "cutoff_source": cutoff_src, "classes": classes,
                          "regressions_since_cutoff": regressions,
                          "since_cutoff_total": total_since if cutoff else None,
                          "rows": window}, indent=2))
        return

    total = sum(classes.values())
    print(f"worker live-stream errors, last {args.hours}h: {total}")
    for cls, n in sorted(classes.items(), key=lambda kv: -kv[1]):
        print(f"  {n:>5}  {cls}")
    if cutoff:
        print(f"\nsince {cutoff} ({cutoff_src}): {total_since} errors")
        print("regressions:")
        if regressions:
            for name, n in regressions.items():
                print(f"  ALARM  {name}: {n}")
        else:
            print("  none")
    else:
        print("\nregression cutoff unavailable: " + cutoff_src)
    notable = [r for r in window if classify(r["tool"], r["detail"]).startswith(("browser", "vision", "anchors", "js "))]
    if notable:
        print("\ncode-signal details:")
        for r in notable[:10]:
            print(f"  {r['n']:>5}  [{r['tool']}] {r['detail'][:110]} (last {r['last_seen']})")


if __name__ == "__main__":
    main()
