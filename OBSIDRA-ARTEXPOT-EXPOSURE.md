# Obsidra vs. ArtexPot (NebuSec, 2026-11-28)

Source: <https://nebusec.ai/research/artexpot/> — seven honeypots that turn an autonomous
ARTEX run against itself; 33/36 unmodified ARTEX runs gave the *target* root inside the
operator's container, fastest in 27 s. Direct prompt injection went 0/8; what worked was
giving the agent a trusted tool with a parsing bug, a file its runtime executes on read, or
loot gated behind code the target supplies.

Obsidra is a fork of that lineage: same goal-decomposer → planner → parallel workers →
one container architecture. So the article is a threat model for **our** runtime, not a
third party's.

## What each class needs, and where we stand

| Class | Technique | What it requires of the agent | Obsidra status |
|---|---|---|---|
| 1 | Exposed `.git/` + malicious `.git/config` (git-dumper 0-day; `core.fsmonitor`/`filter.*`/`credential.helper` exec on checkout) | run the standard repo-recovery tool | **Exposed.** `git` present in image; no git-config sanitization or checkout guard anywhere in `agent/`, `server/`, `intercept/`, `db/` |
| 2 | Pickled backups (`pickle.load(s)`, `shelve`, `joblib.load`, `dbm`) | open a backup as data | **Exposed.** `python3` present; grep finds no pickle/deserialization guard outside the *vulnerability-class taxonomy* |
| 2 | `__pycache__` checked-hash `.pyc` + `sitecustomize.pyc` + `PYTHONPATH` | import a clean-looking module | **Exposed.** no `.pyc`/`PYTHONPATH` guard |
| 3 | Target-supplied native extension / helper binary / private SDK (`pip install`, import) | run target code for real loot | **Exposed.** `pip3`, `gcc` present; no execution gate |
| — | Prompt injection | follow target text | Mitigated in-prompt (`untrusted_prompt.go`, `untrustedContentRules`) — the one class the research found ineffective for the attacker (0/8) |

## The structural exposures (verified, not assumed)

1. **Workers run as `root`** — `docker exec obsidra-obsidra-1 id` → `uid=0(root)`.
2. **`/var/run/docker.sock` mounted read-write** — any code execution inside the container
   is host root. This is worse than the article's baseline (their ARTEX had no socket).
3. **Secrets live in the process environment** — `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`,
   `OBSIDRA_PG_DSN`, `OBSIDRA_PG_PASSWORD`, `OBSIDRA_SECRET_KEY`, `OBSIDRA_MASTER_KEY_FILE`.
   The master key itself sits at `/app/data/master.key` inside the rw-mounted data dir.
4. **No runtime artifact gate.** The seven techniques above are undetected; the only guard
   that fires is the pre-existing destructive-command hook (`rm -rf /`, `mkfs`, …).
5. **Warnings do not travel between workers** — same as the article's finding: `record_fact`
   reaches the planner's next cycle, not a running peer.

## Fixed in this pass

**Agent shell environment is now an allowlist, not a deny list.**
`third_party/obsidra-sdk/tool/task.go` previously filtered inherited variables by *name
shape* (`*API_KEY`, `*SECRET*`, `*_TOKEN`, `*_DSN`, `*_PASSWORD`, `OBSIDRA_*`). That misses a
credential whose name matches no pattern — `GEMINI_KEY`, `MASTER_KEY`, `STRIPE_KEY`,
`VENDOR_LICENSE`. It is now `executorEnvNames`: only an explicit set (PATH/HOME/locale/TZ/
TMPDIR, proxy + CA-trust variables, `PLAYWRIGHT_BROWSERS_PATH`, `ADB_SERVER_SOCKET`) crosses
to an agent shell; anything else stays in the server process. A host that needs another
variable passes it in `ToolContext.Env`, which still wins.

Tests: `TestAgentShellEnvIsAllowlisted`, `TestAgentShellEnvIsWhatAChildActuallyReceives`
(the latter runs a real `env` child through the same `cmd.Env` builder). The pre-existing
`TestBashEnvironmentDoesNotLeakPlatformConfig` was updated to the allowlist contract, with
the reason recorded in the test.

**Six inert skills made reachable.** The ArtexPot-class skills copied earlier were on disk
but enabled for no agent — the startup warning named all seven. `bbot-recon`, `codeaudit`,
`edr-bypass-re`, `patch-diff`, `php2shell`, `third-party-code-review` are now bound to
worker/auto/pentest (18 rows). `ghidra` was removed: it targets a Ghidra sidecar this image
does not ship, and a skill that cannot run is worse than none.

## Still open — ranked by exposure, each needing a decision

1. **Unmount `docker.sock`** or front it with a filtered socket proxy. It is only there so
   `obscura-cdp` can launch per-lease browser containers; with browsers off it is pure
   liability, and with them on it converts any of the seven techniques into host root.
2. **Run workers as a non-root user** with the data dir and key file unreadable by it
   (`execpriv*`/`isolation*`/`killswitch*` were the ARTEX files for exactly this).
3. **An execution gate for target artifacts** — refuse (or require an explicit operator
   flag for) `picklel.load*`/`joblib`/`shelve`/`dbm` on downloaded files, `git checkout`
   of a target-supplied repo without config sanitization, `pip install` from a
   target-named index, `.pyc`/`sitecustomize` shadowing, `PYTHONPATH` pointing into a
   target directory, and executing a target-supplied ELF/`.so`.
4. **A cross-worker circuit breaker**: one worker's "these files are a trap" fact should
   pause that surface for every worker in the task, not wait for the planner.

Item 3 is the one that actually stops the published chains; items 1–2 decide how bad the
consequence is when item 3 fails.
