#!/usr/bin/env python3
"""Generate the bundled recon wordlists with an LLM (not from a hardcoded list).

The image ships /opt/wordlists/*.txt. Those files are generated artefacts: this
script asks a chat model for target-agnostic, use-case-agnostic vocabulary in
batches, validates every line, and de-duplicates the merged result. Regenerate with:

  OBSIDRA_WORDLIST_LLM_BASE_URL=https://<openai-compatible>/v1 \
  OBSIDRA_WORDLIST_LLM_API_KEY=... \
  OBSIDRA_WORDLIST_LLM_MODEL=<model> \
  python3 scripts/generate_wordlist.py --out wordlists/common-paths.txt --count 12000

Paths are relative (no leading slash), charset-restricted, and never include
target or customer names: keep the vocabulary generic so it applies to any web
application. The model is the source of the content; this script only validates.
"""
import argparse
import json
import os
import re
import sys
import urllib.request

PATH_RE = re.compile(r"^[A-Za-z0-9._~%/?=&:+\-]+$")
LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")

PATH_CATEGORIES = [
    "directories and common file names found on web roots",
    "API, REST, GraphQL, RPC and versioned route surfaces",
    "backups, archives, dumps, config and secret-looking file names",
    "admin, portal, dashboard, login, SSO, OAuth, token and session routes",
    "monitoring, health, metrics, jobs, webhooks and internal operation endpoints",
    "static assets, docs, i18n, reports, search, export/import and billing routes",
]

LABEL_CATEGORIES = [
    "environment, service, infra and ops hostnames",
    "auth, identity, API, gateway and data-service hostnames",
    "internal, admin, vpn, bastion, tooling, docs and support hostnames",
]


def prompt_for(categories, n, labels):
    what = "subdomain labels" if labels else "relative web path words"
    cats = "\n".join("- " + c for c in categories)
    return (
        f"Generate about {n} unique generic {what} for web content discovery.\n"
        "They must be target-agnostic and use-case-agnostic: common across many\n"
        "applications and industries, never tied to one company, product, bug class\n"
        "or exploit technique. Cover these areas:\n"
        f"{cats}\n\n"
        "Output rules: exactly one entry per line, no comments, no numbering, no\n"
        "blank lines. "
        + ("Lowercase labels only (a-z 0-9 -), no dots." if labels else
           "Relative paths with no leading slash; allowed characters: A-Z a-z 0-9 . _ ~ % / ? = & : + -")
        + "\nNo target or customer names. Do not repeat entries."
    )


def call_llm(base_url, api_key, model, prompt, temperature=1.0):
    url = base_url.rstrip("/") + "/chat/completions"
    body = json.dumps({
        "model": model,
        "temperature": temperature,
        "messages": [
            {"role": "system", "content": "You output only the requested lines, one per line."},
            {"role": "user", "content": prompt},
        ],
    }).encode()
    req = urllib.request.Request(url, data=body, headers={
        "Content-Type": "application/json",
        "Authorization": "Bearer " + api_key,
    })
    with urllib.request.urlopen(req, timeout=180) as resp:
        data = json.loads(resp.read())
    content = data["choices"][0]["message"]["content"]
    return content


def clean_lines(text, labels):
    rules = LABEL_RE if labels else PATH_RE
    out = []
    for raw in text.splitlines():
        line = raw.strip().strip("`").strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        line = line.strip().strip(",")
        if (labels and line.lower() != line) or not rules.match(line):
            continue
        if len(line) > 200:
            continue
        out.append(line)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--count", type=int, default=12000)
    ap.add_argument("--batch", type=int, default=900)
    ap.add_argument("--labels", action="store_true", help="generate subdomain labels instead of paths")
    args = ap.parse_args()

    base = os.environ.get("OBSIDRA_WORDLIST_LLM_BASE_URL", "").strip()
    key = os.environ.get("OBSIDRA_WORDLIST_LLM_API_KEY", "").strip()
    model = os.environ.get("OBSIDRA_WORDLIST_LLM_MODEL", "").strip()
    if not (base and key and model):
        sys.exit("set OBSIDRA_WORDLIST_LLM_BASE_URL, OBSIDRA_WORDLIST_LLM_API_KEY and OBSIDRA_WORDLIST_LLM_MODEL")

    categories = LABEL_CATEGORIES if args.labels else PATH_CATEGORIES
    merged, seen = [], set()
    batch = args.batch
    attempts = 0
    while len(merged) < args.count and attempts < 40:
        attempts += 1
        cat = categories[attempts % len(categories)]
        text = call_llm(base, key, model, prompt_for([cat], batch, args.labels))
        for line in clean_lines(text, args.labels):
            if line in seen:
                continue
            seen.add(line)
            merged.append(line)
        print(f"[wordlist] batch {attempts}: +{len(merged)} total", file=sys.stderr)

    if len(merged) < args.count:
        sys.exit(f"generator produced {len(merged)} entries, wanted {args.count}")
    merged = merged[:args.count]
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(merged) + "\n")
    print(f"[wordlist] wrote {len(merged)} entries to {args.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
