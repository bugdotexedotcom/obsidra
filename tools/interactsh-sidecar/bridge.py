#!/usr/bin/env python3
"""Bridge interactsh-client JSONL interactions into the Obsidra oob_hits table.

Validates the token against oob_tokens (expiry-aware), dedupes by
(token, proto, received_at), and persists a byte offset so restarts do not
replay old interactions.
"""
import json
import os
import re
import subprocess
import time

JSONL = os.environ.get("INTERACTSH_JSONL", "/tmp/interactsh.jsonl")
OFFSET_FILE = os.environ.get("INTERACTSH_BRIDGE_OFFSET", "/tmp/interactsh_bridge.offset")
LOG = open(os.environ.get("INTERACTSH_BRIDGE_LOG", "/tmp/interactsh_bridge.log"), "a", buffering=1)
TOKEN_RE = re.compile(r"^[0-9a-f]{32}$")


def psql(sql):
    p = subprocess.run(
        ["docker", "exec", "-i", "obsidra-postgres-1", "psql", "-U", "obsidra", "-d", "obsidra", "-Atc", sql],
        capture_output=True, text=True, timeout=20,
    )
    return p.stdout.strip(), p.stderr.strip()


def q(value):
    return "NULL" if value is None else "'" + str(value).replace("'", "''") + "'"


def token_task(token):
    out, err = psql(
        f"SELECT task_id FROM oob_tokens WHERE token={q(token)} "
        "AND (expires_at IS NULL OR expires_at > now()) LIMIT 1"
    )
    if err:
        LOG.write(f"lookup error: {err}\n")
        return None
    try:
        return int(out)
    except ValueError:
        return None


def insert_hit(token, task_id, proto, method, host, path, remote, ua, headers, ts):
    headers_json = json.dumps(headers)
    sql = (
        "INSERT INTO oob_hits(token,task_id,proto,method,host,path,remote_addr,user_agent,headers,body,received_at) "
        f"SELECT {q(token)},{task_id},{q(proto)},{q(method)},{q(host)},{q(path)},{q(remote)},{q(ua)},{q(headers_json)},'',{q(ts)} "
        f"WHERE NOT EXISTS (SELECT 1 FROM oob_hits WHERE token={q(token)} AND proto={q(proto)} AND received_at={q(ts)})"
    )
    _, err = psql(sql)
    if err:
        LOG.write(f"insert error: {err}\n")
    else:
        LOG.write(f"hit bridged: {proto} {host}{path} token={token[:8]}… task={task_id}\n")


def handle(d):
    proto = d.get("protocol", "")
    ts = d.get("timestamp", "")
    token = None
    if proto == "http":
        req = (d.get("raw-request") or "").replace("\r\n", "\n")
        lines = req.split("\n")
        parts = lines[0].split(" ") if lines else []
        path = parts[1] if len(parts) > 1 else "/"
        m = re.search(r"/oob/([0-9a-f]{32})", path)
        if m:
            token = m.group(1)
        host = next((l.split(":", 1)[1].strip() for l in lines if l.lower().startswith("host:")), "")
        ua = next((l.split(":", 1)[1].strip() for l in lines if l.lower().startswith("user-agent:")), "")
        method = parts[0] if parts else "GET"
        headers = {"Host": host, "User-Agent": ua}
        host_path = host + path
    elif proto == "dns":
        full_id = (d.get("full-id") or "").strip()
        first = full_id.split(".")[0]
        if TOKEN_RE.match(first):
            token = first
        host = full_id
        ua, method = "", ""
        host_path = full_id
        headers = {"q-type": d.get("q-type", "")}
    else:
        return
    if not token:
        return
    task_id = token_task(token)
    if task_id is None:
        LOG.write(f"ignored interaction for unknown/expired token {token[:8]}…\n")
        return
    insert_hit(token, task_id, proto, method, host, host_path, d.get("remote-address", ""), ua, headers, ts)


def load_offset():
    try:
        with open(OFFSET_FILE, "r", encoding="utf-8") as fh:
            return int(fh.read().strip())
    except (OSError, ValueError):
        return 0


def save_offset(value):
    tmp = OFFSET_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(str(value))
    os.replace(tmp, OFFSET_FILE)


offset = load_offset()
LOG.write(f"bridge started at offset {offset}\n")
while True:
    try:
        if os.path.exists(JSONL):
            size = os.path.getsize(JSONL)
            if size < offset:
                offset = 0
            if size > offset:
                with open(JSONL, "r", encoding="utf-8", errors="replace") as fh:
                    fh.seek(offset)
                    for line in fh:
                        try:
                            handle(json.loads(line))
                        except Exception as exc:  # noqa: BLE001 - keep the bridge alive
                            LOG.write(f"parse error: {exc}\n")
                    offset = fh.tell()
                save_offset(offset)
    except Exception as exc:  # noqa: BLE001 - keep the bridge alive
        LOG.write(f"loop error: {exc}\n")
    time.sleep(1)
