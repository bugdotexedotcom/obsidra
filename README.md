<div align="center">

# Obsidra

Autonomous black-box bug bounty hunting system. Multi-agent LLM, Go backend, Next.js frontend.

Autonomous black-box bug bounty hunter (Go backend + Next.js frontend).

[![Release](https://img.shields.io/github/v/release/obsidra/obsidra)](https://github.com/obsidra/obsidra/releases)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)

</div>

Obsidra is a multi-agent system for autonomous black-box bug bounty hunting: a planner and workers share an asset graph and an exploration graph, with human-in-the-loop approval and full traffic recording. It ships as one binary or a Docker Compose stack.

---

## Screenshots

The images are rendered from the frontend's demo mode (`NEXT_PUBLIC_MOCK=1`), so
every name, host and finding in them is synthetic.

| Dashboard (operations overview / activity stream) | Task queue |
| :---: | :---: |
| ![Dashboard](screenshots/dashboard.png) | ![Tasks](screenshots/tasks.png) |

| Task · execution (sessions / tool calls) | Findings ledger |
| :---: | :---: |
| ![Execution](screenshots/sessions.png) | ![Findings](screenshots/findings.png) |

| Assets | Traffic recording |
| :---: | :---: |
| ![Assets](screenshots/assets.png) | ![Traffic](screenshots/traffic.png) |

| Human-in-the-loop chat | Hunt board |
| :---: | :---: |
| ![Chat](screenshots/chat.png) | ![Hunt board](screenshots/hunt-board.png) |

| Agent management | LLM configuration |
| :---: | :---: |
| ![Agents](screenshots/agents.png) | ![LLM](screenshots/llm.png) |

| Intercept approvals | Backend logs |
| :---: | :---: |
| ![Intercept](screenshots/intercept.png) | ![Logs](screenshots/logs.png) |

| Skill library | Tool catalog |
| :---: | :---: |
| ![Skills](screenshots/skills.png) | ![Tools](screenshots/tools.png) |

---

## Approval record details

The global "approval records", the per-task "intercept approval" and the approval cards in chat all expand to show details. The layout follows a compact approval-detail pattern, reusing Obsidra components and theme:


## Asset sync

Sync asset data from an external asset-sync service instead of collecting it again:

- enter the service address and API key on the **Asset sync** page to connect the data source;
- choose the targets and asset types to sync by **project** or **task** (domains / subdomains / IPs / ports / sites / endpoints...);
- import in one click and merge them by company asset scope, straight into Obsidra's asset graph for the agent to explore.

---

## Installation

> Requires the **PostgreSQL** database; exploration needs **LLM** configuration (`ANTHROPIC_API_KEY` or `OPENAI_API_KEY`, or set it in the UI).

### Option 1: one-command install script (recommended)

```bash
git clone https://github.com/obsidra/obsidra
cd Obsidra
./install.sh
```

The script will: detect / auto-install Docker → let you choose **① everything in Docker** or **② build and run locally**:

- **① everything in Docker**: enter a Postgres password (Enter for a random one) → it writes `.env` → `docker compose up -d`.
- **② run locally**: choose the database (connect to an existing one / start one with Docker) → generate `config.json` → compile the embedded single binary with `go` → start.

Once installed, open **http://localhost:8787** (the first visit goes to `/setup` to set the admin password).

### Option 2: Docker Compose (recommended)

```bash
git clone https://github.com/obsidra/obsidra
cd Obsidra
cp .env.example .env          # set POSTGRES_PASSWORD and optionally ANTHROPIC_API_KEY
docker compose up -d          # pull the obsidra image + postgres
# → http://localhost:8787
```

The image already ships common tools (ripgrep/curl/vim/npm/nmap...); `./skills` and `./data` are persisted with bind mounts.

For remote MCP you can choose `http` (Streamable HTTP) or `sse` (legacy SSE) in system settings.
A legacy SSE server usually uses `GET /sse` to open the event stream and then receives JSON-RPC
requests through the `/message?sessionId=...` URL it returns; configure the URL as `/sse` and the
header as `Authorization=Bearer <token>`.

### Option 3: build the single binary from source

```bash
# 1) static frontend export
cd web && npm ci && npm run build:static && cd ..
# 2) copy into the embed directory
cp -r web/out server/webui/dist
# 3) build (-tags embedui is what embeds the frontend)
CGO_ENABLED=0 go build -tags embedui -o obsidra ./cmd/obsidra
./start.sh
```

### Option 4: build cross-platform release archives

`build.sh` builds and embeds the frontend first, then strips debug info with the Go linker and zips the release files. Release mode produces zips for Linux amd64/arm64, macOS amd64/arm64 and Windows amd64 by default:

```bash
./build.sh --release
# output: dist/obsidra-0.3.3-*.zip
```

UPX self-extracting binaries may be incompatible with some Linux kernels, virtualization environments or security policies, so UPX is off by default. Customize targets with `OBSIDRA_TARGETS`; pass `--upx` explicitly to shrink the binary further once the target runtime is known to be compatible:

```bash
OBSIDRA_TARGETS=linux/amd64,windows/amd64 ./build.sh --release
./build.sh --target linux/amd64 --upx
```

---

## Updating and upgrading

> Upgrading only replaces the program, never the data: the Postgres data volume `pgdata`, `./data` (jwt.key / SQLite, etc.) and `./skills` are all preserved. **No manual database migration is needed** -- `obsidra` idempotently re-runs `schema.sql` on every start (with `ADD COLUMN` / `CREATE INDEX IF NOT EXISTS`), i.e. "restart is migration". Back up `./data` and the database before upgrading anyway.

### Option 1: one-command update script

```bash
cd Obsidra
./update.sh
```

The script first offers an optional `git pull` of the latest code, then lets you choose **① Docker update** or **② local build update** (matching `install.sh`):

- **① Docker**: you can specify a target image tag (Enter keeps `OBSIDRA_TAG` from `.env`, default `latest`) → `docker compose pull` → `docker compose up -d` (restarting on the new image migrates automatically).
- **② local**: rebuild the frontend static artifacts → recompile `./obsidra` (restart the process afterwards for it to take effect).

### Option 2: Docker Compose (manual)

```bash
cd Obsidra
# pin a version: set OBSIDRA_TAG=v0.2.0 in .env; otherwise latest is used
docker compose pull obsidra
docker compose up -d obsidra     # restart on the new image -> schema migrates automatically
docker image prune -f          # clean up old images (optional)
```

### Option 3: rebuild and swap the binary

Download the new version's zip from [Releases](https://github.com/obsidra/obsidra/releases), stop the old process, then overwrite `obsidra` and `skills/` (keeping your `config.json` and `data/`) and restart:

```bash
cp -r <extract dir>/skills ./ && cp <extract dir>/obsidra ./
./start.sh
```

### Option 4: build from source

```bash
cd web && npm ci && npm run build:static && cd ..
rm -rf server/webui/dist && cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -trimpath -tags embedui -o obsidra ./cmd/obsidra
# restart ./start.sh
```

---

## Configuration

**Database** (`config.json`, or override with the `OBSIDRA_PG_DSN` environment variable):

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "obsidra", "password": "yourpass",
    "dbname": "obsidra", "sslmode": "disable"
  }
}
```

**LLM**: `export ANTHROPIC_API_KEY=sk-...` (or `OPENAI_API_KEY`), or fill it in on the "LLM configuration" page in the UI.
Optional: `OBSIDRA_LLM_PROVIDER` / `OBSIDRA_LLM_MODEL` / `OBSIDRA_LLM_BASE_URL` / `OBSIDRA_LLM_PROXY`.

**Concurrency**: the number of work agents per task is configured in "System settings" (default 3).

**Common flags**: `./start.sh -addr :8787 -proxy :8788` (`-addr` frontend + API, `-proxy` traffic recording proxy). The start script passes the flags through to `obsidra` unchanged.

### Bounty program polling proxy (`OBSIDRA_PROGRAMS_PROXY`)

Programs and scope are refreshed by a background poller, not by the agents. Some platforms
(HackerOne and Bugcrowd in particular) block datacenter IPs, so the poller can be pointed at a
separate egress proxy while the rest of the platform keeps talking to targets directly:

```shell
export OBSIDRA_PROGRAMS_PROXY=http://user:pass@egress.example:8080   # http://, https:// or socks5://
# Optional: platforms that work directly (or time out through the proxy) stay direct.
export OBSIDRA_PROGRAMS_PROXY_EXCLUDE=hackenproof
```

It applies **only** to the platform API calls (program, scope and changelog reads). Agent
traffic is unaffected - that is the separate global proxy setting in the UI. Leave it unset
to poll directly. A proxy that is misconfigured shows up as platform errors on the Programs
page, never as a startup failure, so a broken proxy cannot keep the console offline.

Sessions reconnect instead of waiting: a Bugcrowd cookie that expires mid-round is retried
once when a fresh cookie has been saved, saving a cookie clears any parked schedule and
starts a poll immediately, and a dropped HackenProof MCP session is re-dialled and the call
retried once (an MCP session is stateful, so otherwise one drop fails every remaining
program read in the round). A session that genuinely expired still parks the platform and
says so on the Programs page.

### Out-of-band collaborator (`oob_public_url`)

The proof for a blind SSRF, XXE, command injection or template injection is not in the
response: it is that the target contacted a host we control. Obsidra runs a small callback
collaborator for exactly that, and a blind-class finding is **quarantined** until the
callback is recorded - a suspicion without a hit is never promoted into the report.

1. Give the instance an externally reachable base URL, either in
   **System settings → Out-of-band collaborator** or through the API:

   ```shell
   TOKEN=...   # the console JWT
   curl -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
        -d '{"public_url":"https://collab.example.com"}' \
        http://127.0.0.1:8787/api/settings/oob
   ```

   The URL must be reachable from the internet (through the reverse proxy above or a tunnel).
   Without it tokens can be minted but no payload can call home, and agents are told to report
   blind classes honestly instead of inventing a URL.

2. A target that fetches `https://collab.example.com/oob/<token>` is recorded against the task
   that minted the token. Tokens are 16 random bytes; an unknown token is answered exactly like
   a missing path, and a hit is always filed under the token's own task, so the public endpoint
   is neither an oracle nor a way to inject evidence.

3. **DNS is optional.** Blind payloads that resolve a name but cannot open HTTP (UNC paths,
   JNDI, external DTDs) are caught by the DNS listener:

   ```shell
   export OBSIDRA_OOB_DNS_ADDR=:53     # or set the field in the same settings card
   ```

   It answers `A 127.0.0.1` for a live token and NXDOMAIN otherwise, and records the query
   (`proto=dns`) as evidence. Point the callback zone's NS record at this host, and remember
   port 53 is commonly taken on a host by systemd-resolved: publish it explicitly (compose has
   a commented `53:53` mapping) or leave DNS off.

The collaborator is disabled by default and stores only what a target sends (method, path,
remote address, headers, body) against the minting task. `GET /api/settings/oob` reports
`enabled`/`addr`/`zone`/`ready` so the UI (and the agent reading its own tool output) can tell
whether a DNS payload can work right now.

### Automatic memory and scoring

Two settings keys tune how long the cross-task hunt memory is kept, both writable through
`PUT /api/settings/hunt-memory` and readable (with current size, age range and cluster count)
through `GET /api/settings/hunt-memory`:

- `hunt_memory_retention_days` (default 90, clamped 1-3650): a direction not touched for this
  long is deleted. Memory is a prior - a year-old "this is dead" is worse than none after the
  target was rebuilt.
- `hunt_memory_max_rows` (default 20000, clamped 100-1000000): the table keeps the most
  recently touched rows and deletes the rest, so an install hunting thousands of hosts cannot
  grow it without bound.

The frontier's expected-value priors are learned from this install's own outcomes: settled
intents are attempts, and an intent that yielded a surviving finding is a success. The learned
values are smoothed toward the hand-written priors and installed at startup and every six
hours; `GET /api/settings/ev-priors` shows the base prior, the learned prior and the
observations behind both, per class, together with how often the planner named a class itself
(the compliance number the guidance is judged by).

### Reverse proxy deployment (HTTPS / expose only 443)

The frontend and the API/SSE are both served by the same backend port (`:8787` by default), and the realtime activity stream uses a **same-origin** address by default, so **`NEXT_PUBLIC_SSE_BASE` needs no configuration**; just expose 443 publicly and keep 8787 on the internal network.

SSE is a long-lived connection with continuous pushes, so the reverse proxy **must disable buffering**, otherwise the browser connects but never receives events (the activity stream spins forever). Nginx example:

```nginx
server {
    listen 443 ssl;
    server_name your.domain.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;

        # SSE essentials: no buffering, long timeout, HTTP/1.1
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
```

> Set `NEXT_PUBLIC_SSE_BASE` **at build time** only when SSE must come from an origin different from the page (e.g. a separate subdomain); the variable is baked into the static bundle by `next build` and setting it while the container runs has no effect.

---



## Development

### Manual vulnerability retest

The "Retest" tab on the task detail page lets you page through this task's findings, view past conclusions and evidence, and start a retest by hand. The current tab is kept after starting, showing a spinner and "retesting"; confirming a fix updates the finding status.

Click "Retest" in each finding row's action area, or "Start retest" in the "Vulnerability retest" section of a finding, and fill in the optional fixed version, test conditions or limits; the system creates a separate retest agent session and keeps the current page after launch. The list's flat, by-task-grouped and asset views all support this entry point; while a retest runs, a spinner and "retesting" are shown, click through to the matching session when you need it, and "Retest" returns when it finishes. A retest needs no restart of the original scan task, and the conclusion is one of "still reproducible", "fixed" or "cannot confirm"; every conclusion, evidence and session link is kept on the finding detail.

The first start of the new backend seeds an editable "vulnerability retest" (`retester`) agent whose prompt, LLM, budget and tools can be configured in agent management. It uses its bound LLM by default, or the globally active configuration when unbound. When a retest session finishes successfully with the conclusion "fixed", the system sets the finding's handling status to "fixed" automatically; running, failed, stopped or other conclusions keep the original status. The original evidence and report are always kept. You can also pick "fixed" manually from the status dropdown. While a finding is being retested, the existing session is reused; after a stop, failure or service restart you can start another.

This version's history is viewed through the finding detail and the session, and is not yet part of finding report exports or task archives, nor is traffic automatically linked. Demo mode only produces clearly marked simulated records and never contacts a real target.

### Running and testing locally

```bash
./dev.sh    # backend(:8787) + traffic proxy(:8788) + frontend next dev(:5173) → http://localhost:5173
```

- Backend: `go run ./cmd/obsidra` (without `-tags embedui` the frontend is not embedded)
- Frontend: `cd web && npm run dev` (`/api` is reverse-proxied to the backend, with hot reload)
- Tests: `go test ./...`
- Mock preview (no backend): `cd web && NEXT_PUBLIC_MOCK=1 npm run dev`

---

## System architecture

Obsidra is an **LLM multi-agent driven autonomous bug bounty hunter**: a Go monolith backend (with an embedded Next.js frontend) plus PostgreSQL, where agent capabilities come from the `obsidra-sdk` SDK (`agentcore` / `tool` / `permission` / `harness` / `memory` / `transcript`). At its core is a **dual-graph architecture** and the two autonomy mechanisms built around it: **process-level information exchange between workers** and the **planner's multi-round shared todolist that keeps the attack chain stable**.

### Overall layering

```mermaid
flowchart TB
  subgraph FE["frontend Next.js (go:embed single binary)"]
    UI["dashboard · tasks · assets · coverage graph · traffic · workspace · system settings"]
  end
  subgraph SRV["server (Go net/http)"]
    API["REST /api/* JWT auth SSE"]
    ENG["engine scheduling loop"]
    MGR["Manager task/engine/store lifecycle"]
  end
  subgraph AG["agent (obsidra-sdk)"]
    GO["goals: objective decomposition + scope extraction"]
    PL["planner: the only intent producer"]
    WK["worker: executor xN"]
    MA["mainagent: human in the loop"]
  end
  subgraph DB["PostgreSQL"]
    AGRAPH["asset graph: assets / companies / task_scope"]
    EGRAPH["exploration graph: exploration_nodes / anchors / activity"]
  end
  subgraph SUB["supporting subsystems"]
    PROXY["traffic recording proxy: MITM + CA trail"]
    GUARD["guard / intercept: tool approval gate"]
    ENR["enrich: async DNS / HTTP completion"]
    EXT["MCP · skills · memory · report"]
  end

  UI -->|HTTP| API
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  PL --> DB
  WK --> DB
  MA --> DB
  GO --> DB
  WK -->|"Bash / HTTP fully recorded"| PROXY
  WK --> GUARD
  WK --> ENR
  PL -.-> EXT
  WK -.-> EXT
  MA -.-> EXT
```

| Layer | Responsibility |
| --- | --- |
| **Frontend** | Next.js static export embedded into the single binary with `go:embed`; visualizes tasks/assets/exploration chain/coverage graph and the human-in-the-loop chat |
| **server** | `net/http` routing + JWT auth + SSE; `Manager` owns the lifecycle of tasks, engines and DB stores |
| **engine** | one `plannerLoop` plus N worker goroutines per task; intent claiming, timeouts/pause/drain |
| **agent** | goals / planner / worker / mainagent, with a `ToolSet` exposing both graphs as LLM tools |
| **db** | the two graphs landed in Postgres (pgx); the schema is idempotently migrated on every start via `go:embed` |
| **support** | recording MITM proxy, approval gate, async enrichment, MCP/skills/memory/report |

### Dual-graph architecture: exploration graph + asset graph

The system splits "**what the target is**" and "**how far it has been tested**" into two graphs that are independent yet joined by anchors:

- **Asset graph (globally shared)**: the single source of asset truth across tasks. Nodes are `root_domain / subdomain / ip / service / app / endpoint` and belong to a company; the parent-child relations and dedup keys from domain to subdomain to service to endpoint are all computed by the program, and the agent only submits raw information.
- **Exploration graph (per task)**: the "thinking and advancing" of one task. Nodes are `goal / intent / fact / finding / hint`, joined by edges such as `spawns / derived_from / yields / proves` into a **lineage chain** answering "which direction derived from which facts and produced what".
- **The two graphs are joined by anchors**: `exploration_anchors(node_id, asset_id)` anchors intents/facts/findings onto concrete assets -- so you can see which assets an exploration direction hits, and also look up from an asset which intents tested it in this task and which facts came out of it. This also powers **asset test coverage** and the **asset coverage graph** (in-scope assets + tested highlighting).

```mermaid
flowchart LR
  subgraph EG["exploration graph (per task · advancement chain)"]
    direction TB
    G["goal objective"]
    I1["intent A"]
    F1["fact"]
    I2["intent B"]
    FD["finding vulnerability"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
  end
  subgraph AG["asset graph (globally shared · source of truth)"]
    direction TB
    RD["root_domain"]
    SD["subdomain"]
    SV["service"]
    EP["endpoint"]
    RD --> SD --> SV --> EP
  end
  I1 -. anchor .-> SD
  F1 -. anchor .-> SV
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

> Division of labour: the **planner** reads the exploration graph situation, judges the objective and only dispatches an **intent** into the frontier when there is an uncovered new direction; a **worker** claims **one intent**, executes it with real tools and stops once the new assets/facts/findings are written back to both graphs. The asset graph is shared truth; the exploration graph is the per-task advancement chain.

### Engine and intent lifecycle (the loop of one exploration)

The engine is an **event-driven** loop: any graph change wakes the planner, the planner dispatches intents, workers claim and execute them and write back, and the write-back triggers the next round -- until the objective is proven (`prove_goal`).

```mermaid
sequenceDiagram
  autonumber
  participant EV as graph-change debounce
  participant P as planner
  participant FR as frontier intent queue
  participant W as worker
  participant PX as recording proxy
  participant DB as both graphs + activity

  EV-->>P: wake
  P->>DB: read situation (graph_overview prefetch + coverage/scope)
  P->>FR: dispatch 0..N intents (with asset_ids)
  Note over P,FR: most wakes dispatch 0 -- no new direction means done
  W->>FR: claimNext claims one intent
  W->>DB: fetch the raw assets for the intent's asset_ids as initial info
  W->>PX: real tool execution (Kali / Bash / HTTP)
  PX-->>W: response (fully recorded + CA verified)
  W->>DB: write back fact / asset / finding + per-step activity
  DB-->>EV: graph change
  EV-->>P: wake again (loop)
```

### Process-level information exchange between workers

In a deep exploration, many valuable observations (an error, a response fragment, a hidden parameter) appear inside one worker's **execution process** and may never become a formal fact. To avoid duplicated work and let workers along a chain stand on each other's shoulders, workers can **search other works' processes**:

- `search_all_worker_traces(q)`: keyword-search the **execution processes of this task's other works** (skipping its own intent's steps automatically); hits carry an `intent_id`;
- `list_worker_traces` / `get_worker_trace(intent_id, step_ids=[...])`: see which works have run, then fetch the full content of specific steps of one work for a detailed exchange.

So even when the exploration graph has no matching fact yet, later workers can reuse observations from other processes -- **information flows between workers at "execution process" granularity**, with unchanged boundaries (each worker still only works on the intent it claimed).

```mermaid
flowchart LR
  WA["worker A (intent #12)"] -->|"per-step activity"| ACT[("exploration graph · activity process store")]
  WB["worker B (intent #34)"] -->|"per-step activity"| ACT
  WC["worker C (intent #56)"] ==>|"1) search_all_worker_traces(q)"| ACT
  ACT ==>|"2) matched A/B steps (excluding self)"| WC
  WC ==>|"3) get_worker_trace(id, step_ids)"| ACT
  ACT ==>|"4) return the full process content"| WC
```

### planner shares a todolist across rounds → a stable attack chain

A real attack chain is usually a **multi-step sequence with dependencies** (e.g. find an injection point → harvest credentials → move laterally → escalate privileges), and dispatching all of it in parallel at once only creates chaos. The planner therefore holds a **per-task todolist shared across wakes**:

- the planner is event-driven -- any graph change wakes it, but **every wake is a brand-new session**; the shared todolist lets it **record a serial exploitation chain once** and then **dispatch intents step by step along the dependencies** in later rounds, instead of front-loading the whole chain in one round;
- each round dispatches an intent only for the next step whose prerequisites are done and whose facts already exist, updating the list as progress is made (marking steps satisfied by facts as complete).

```mermaid
flowchart TB
  subgraph TODO["shared todolist (per task · persists across wakes)"]
    direction LR
    T1["1 injection point [done]"]
    T2["2 harvest credentials [in progress]"]
    T3["3 lateral movement [waiting on prerequisite]"]
    T4["4 privilege escalation [waiting on prerequisite]"]
    T1 -. prerequisite met .-> T2 -.-> T3 -.-> T4
  end
  R1["round 1 wake: dispatch intent 1"] --> T1
  R2["round 2 (intent 1 produced a fact): dispatch intent 2"] --> T2
  R3["round 3 (intent 2 produced a fact): dispatch intent 3"] --> T3
```

So the attack chain still **advances stably, without repetition or wrong ordering** in an "event-driven + stateless session" environment -- this is what lets Obsidra autonomously complete multi-step exploitation chains.

---

## License and disclaimer

### Open-source license

This project is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**; the full terms are in the [LICENSE](LICENSE) file at the repository root.

This means anyone may freely use, modify and distribute the project, but **derivative works must also be open-sourced under AGPL-3.0**; in particular, **if you modify the project and offer it to users over the network (e.g. deployed as an online service), you must also publish the complete corresponding source to those users**.

> ⚠️ **Important**: the license itself does not restrict what the software may be used for. The usage conditions and the disclaimer below are the operator's own statement to users and must be observed.

**Obsidra is an offensive-security platform. Run it only against systems you own or are explicitly authorized in writing to test.**

### Permitted scope of use

- Authorized penetration tests, bug bounty programs whose published policy covers the target, CTF environments, and your own assets;
- Lab and staging environments where you control both sides of the engagement.

### Prohibitions

- **Do not use this tool against any system you are not authorized to test**; a scope document or program policy is the only thing that makes a target legitimate;
- Do not exceed the authorized scope: an in-scope host does not authorize its neighbours, its third-party providers, or its users' accounts;
- Do not use this tool for unauthorized intrusion, data theft, extortion, denial of service or any destructive or criminal activity;
- Do not use this tool to act in violation of the laws and regulations of your country/region.

### Compliance responsibility

Users must themselves observe all laws and regulations of their country/region on cybersecurity, data protection and computer crime, and the terms of any program or engagement that authorizes their testing. **All legal liability and consequences arising from the use of this tool rest with the user.**

### Disclaimer

This project is provided "AS IS" without any express or implied warranty. The author and contributors accept no liability for any direct or indirect loss, data loss, system damage or legal dispute caused by using this tool (whether or not used properly). **Downloading, installing or using this project means you have read, understood and agreed to all the terms above.**
