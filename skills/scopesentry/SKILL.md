---
name: scopesentry
category: tooling
description: Manage the the external asset sync service security scanning platform (projects, tasks, templates, assets, nodes) through the the external asset sync service MCP. Use when the user mentions the external asset sync service, MCP, API Key, scan tasks, or asset queries.
---

# the external asset sync service MCP Usage Guide

For users of an **already deployed the external asset sync service instance**. Connect to the platform through Cursor (or another MCP client); no local source code needed.

## 1. Preparation

### 1.1 Confirm the service is reachable

- Default web UI: `http://<host>`
- MCP endpoint: `http://<host>/mcp` (if a reverse proxy or frontend proxy sits in front, use the actual `/mcp` address)

### 1.2 Create an API Key

1. Log in to the the external asset sync service web UI in a browser
2. Open the **API Key** management page and create a key (or create one through the admin-provided endpoint)
3. Save the returned `ssk_...` string (**shown only once**)

### 1.3 Configure the Cursor MCP

Cursor → Settings → MCP → add a server:

```json
{
  "mcpServers": {
    "scopesentry": {
      "url": "http://<your-host>:8082/mcp",
      "headers": {
        "X-API-Key": "ssk_your_key"
      }
    }
  }
}
```

You can also use: `Authorization: Bearer ssk_your_key`

After configuring, restart the MCP or reload Cursor and confirm that tools such as `list_projects` and `list_assets` appear in the tool list.

---

## 2. Tools overview


| Tool                   | Purpose                                        |
| ---------------------- | ---------------------------------------------- |
| `list_projects`        | Project tree grouped by tag (includes project IDs) |
| `list_projects_data`   | Paginated project list, searchable by name     |
| `get_project`          | Project details                                |
| `create_project`       | Create a project                               |
| `list_tasks`           | Scan task list                                 |
| `get_task`             | Task details                                   |
| `list_scan_templates`  | Scan template list                             |
| `get_scan_template`    | Template details                               |
| `list_plugin_modules`  | Scanning pipeline module names                 |
| `list_plugins`         | Available plugins (with hash and default parameters) |
| `create_scan_template` | Create a scan template                         |
| `create_scan_task`     | Create a scan task                             |
| `list_assets`          | Query the various asset kinds (paginated list) |
| `count_assets`         | Count assets (`/api/assets/common/total`)      |
| `get_asset_detail`     | Asset or vulnerability details                 |
| `add_asset_tag`        | Add a tag to an asset                          |
| `list_nodes`           | Scan node list                                 |


Tool arguments follow the MCP tool description (schema); `list_assets` / `count_assets` share the same search and filter syntax, so read the `list_assets` description before querying assets.

When you need to know "how many in total", use `count_assets` (it backs the web pagination total endpoint) instead of paging through `list_assets` repeatedly just to count.

---

## 3. Common workflows

### 3.1 Query assets by project

When the user or the context **already has a project condition**, pass `filter.project` to narrow the range first, so the response does not slow down from too much cross-project data. Without a definite project, a project filter is not mandatory.

1. `list_projects` or `list_projects_data` to get the target project's **ObjectID** (`id` / `children[].value`)
2. `list_assets` with `filter.project` (**must be an ID, never the project's Chinese name**)

```json
{
  "asset_type": "asset",
  "pageIndex": 1,
  "pageSize": 20,
  "search": "domain=^example.com",
  "filter": {
    "project": ["<project ObjectID>"]
  }
}
```

### 3.2 Create a scan task

1. `list_nodes` to get online node names
2. `list_scan_templates` or `create_scan_template` to get the template **ObjectID**
3. `create_scan_task`: `name` and `node` are required; `template` takes the template ID (not the template name)

**Target source `targetSource` (same as the web UI):**

| targetSource | Description | Required parameters |
| --- | --- | --- |
| `general` | Enter targets directly | `target` |
| `project` | Read targets from a project | `project` (array of project ObjectIDs) |
| `asset` | Search the web asset library | `search`; optional `project`, `filter`, `targetNumber` |
| `RootDomain` | Search the root-domain library | `search`; optional `project`, `filter`, `targetNumber` |
| `subdomain` | Search the subdomain library | `search`; optional `project`, `filter`, `targetNumber` |
| `UrlScan` | Search URL scan results | `search`; optional `project`, `filter`, `targetNumber` |
| `*Source` (e.g. `subdomainSource`) | Create from "select/search" on an asset page | `search` when `targetTp=search`; `targetIds` when `targetTp=select` |

**Example -- scan root domains directly:**

```json
{
  "name": "example-subdomain-collection",
  "node": ["node-1"],
  "template": "<template ObjectID>",
  "targetSource": "general",
  "target": "example.com\nfoo.com",
  "project": ["<project ObjectID>"]
}
```

**Example -- continue scanning from the subdomain library (filtered by the previous task name):**

```json
{
  "name": "example-ports-and-vulns",
  "node": ["node-1"],
  "template": "<follow-up module template ObjectID>",
  "targetSource": "subdomain",
  "search": "task==\"example-subdomain-collection\"",
  "project": ["<project ObjectID>"]
}
```

### 3.3 Full collection for a root domain (two phases recommended)

When the input is a **root domain** and you want **full information collection**, prefer two separate scans instead of running the whole pipeline in one go.

**Why:** distributed tasks are dispatched **per single target**. With a root domain as the target, once a node is handed that root domain, the subdomains scanned on that node also keep running the later modules on the same node, which easily causes uneven load, is slow and is error-prone.

**Best practice:**

1. **Phase one -- subdomain collection only**
   - `targetSource`: `general`
   - `target`: all root domains (multiple lines)
   - Template: enable only `SubdomainScan` and `SubdomainSecurity` (subdomain scan + subdomain takeover)
   - Use `get_task` to wait for the task to finish

2. **Phase two -- later modules**
   - `targetSource`: `subdomain`
   - `search`: `task=="<phase-one task name>"` (exact task-name match)
   - Optionally add `project` to narrow the range
   - Template: port scan, asset mapping, vulnerability scan, etc. (may omit SubdomainScan)
   - Subdomains are dispatched to the nodes as independent targets, which parallelizes much better

You can also filter by task name on the "subdomain" asset page in the web UI and use "create task from subdomains" for the same effect.

```mermaid
flowchart LR
  A[root domain list] --> B[phase 1: general + SubdomainScan]
  B --> C[subdomains stored]
  C --> D[phase 2: subdomain + task==phase-1 task name]
  D --> E[port/asset/vuln modules]
```

### 3.4 Create a scan template

1. `list_plugin_modules` → module name list
2. `list_plugins` (filterable by `module`) → each plugin's `hash` and default `parameter`
3. `create_scan_template`: use `modules` to specify "module → array of plugin hashes"

---

## 4. Asset queries (`list_assets` / `count_assets`)

`count_assets` takes the same `asset_type`, `search` and `filter` as `list_assets` and returns `{ "total": N }`, backing the web `/api/assets/common/total`.

```json
{
  "asset_type": "subdomain",
  "search": "task==\"some-task-name\"",
  "filter": {"project": ["<project ObjectID>"]}
}
```

**Performance advice (applies to both `list_assets` and `count_assets`):** with a project condition, narrow the range with `filter.project` first; in `search`, prefer `==` equality or `^` prefix matching on indexed fields (see [4.3](#43-search-expressions)) and avoid wide `=` fuzzy queries that slow the response. Without a project context, a project filter is not mandatory.

Asset types that support `filter.project` are listed in the [4.4](#44-filter-exact-filtering) table.

### 4.1 Asset type `asset_type`

`asset`, `RootDomain`, `subdomain`, `app`, `mp`, `UrlScan`, `SensitiveResult`, `DirScanResult`, `crawler`, `vulnerability`, `PageMonitoring`, `IPAsset`, `SubdomainTakerResult`

Alias examples: `web`→asset, `vuln`→vulnerability, `ip`→IPAsset, `url`→UrlScan

### 4.2 Parameter reference


| Parameter                | Description                                        |
| ------------------------ | -------------------------------------------------- |
| `pageIndex` / `pageSize` | Pagination, defaults 1 / 20                        |
| `search`                 | Search expression (see the next section)           |
| `filter`                 | Exact filter JSON (see the next section)           |
| `sort`                   | Only UrlScan and DirScanResult support sorting by `length` |
| `sid`                    | SensitiveResult only: sensitive rule name          |


`search` and `filter` **may be used together**.

### 4.3 search expressions

Custom DSL (**not SQL**):


| Operator | Meaning | Index | Example                            |
| ---- | ---- | ---- | --------------------------- |
| `=`  | Fuzzy match (regex) | no index | `domain=example`            |
| `==` | Exact match (equality) | **uses index** | `port==443`                 |
| `!=` | Exclude | - | `port!="80"`                |
| `&&` | AND | - | `domain==example.com && port==443` |
| `||` | OR | - | `title=admin || body=login` |


**Indexes and operators:** fields such as `domain`, `ip`, `port` and `title` are indexed, but only **`==` equality** or a **prefix match whose value starts with `^`** (e.g. `domain=^example.com`) can use the index; **`=` becomes a regex fuzzy match and cannot use the index**, so it easily gets slow on large data sets.

**search fields common to all types:** `tag`, `task` (task name), `rootDomain`

**project cannot be written in search** (it is either invalid or errors when combined with `&&`). Use `filter.project` to filter by project.

**Common search fields per type:**


| asset_type           | Fields                                                                              |
| -------------------- | ----------------------------------------------------------------------------------- |
| asset                | domain, ip, port, service, app, title, statuscode, icon, banner, type, body, header |
| RootDomain           | domain, icp, company                                                                |
| subdomain            | domain, ip, type, value                                                             |
| app                  | name, icp, company, category, description, url, apk                                 |
| mp                   | name, icp, company, category, description, url                                      |
| UrlScan              | url, input, source, resultId, type                                                  |
| SensitiveResult      | url, sname, body, info, md5                                                         |
| DirScanResult        | url, statuscode, redirect, length                                                   |
| vulnerability        | url, vulname, matched, request, response, level                                     |
| crawler              | url, method, body, resultId                                                         |
| PageMonitoring       | url, hash, diff, response                                                           |
| IPAsset              | ip, domain, port, service, webServer, app                                           |
| SubdomainTakerResult | domain, value, type, response                                                       |


**search examples:**

- `domain==www.example.com && port==443` (equality, uses index)
- `domain=^example.com` (prefix match, uses index)
- `ip==192.168.1.1`
- `task=="some-task-name"`
- `level==high` (vulnerability)
- `statuscode==200` (DirScanResult)

Use `=` only for fuzzy containment, e.g. `title=admin` (no index; pair it with conditions such as the project to narrow the range).

### 4.4 filter exact filtering

JSON object: multiple values under the same key are **OR**, different keys are **AND**.

**Prefer `project` when a project condition exists:** if the user or context already identifies the project and the asset_type supports `project`, pass it to narrow the range; it is not mandatory without project information.


| filter key   | Meaning    | Value description                                          |
| ------------ | -------- | -------------------------------------------------------- |
| `project`    | Owning project | **ObjectID**, from `list_projects` / `list_projects_data` |
| `task`       | Source task | **Task name**, the `name` from `list_tasks`                |
| `port`       | Port       | e.g. `"443"`                                             |
| `service`    | Service/protocol | e.g. `"https"`                                    |
| `app`        | Application fingerprint | e.g. `"Nginx"`                                |
| `icon`       | Icon hash  |                                                          |
| `statuscode` | HTTP status code | Mainly for asset                                     |
| `status`     | Status     | UrlScan/DirScan HTTP code; vulnerability/sensitive-info handling status |
| `level`      | Vulnerability severity | critical / high / medium / low / info       |
| `type`       | Type       | e.g. subdomain record type A, CNAME                      |
| `color`      | Sensitive rule color | SensitiveResult                               |
| `sname`      | Sensitive rule name | SensitiveResult                                |
| `tags`       | Tags       |                                                          |


**filter keys available per type:**


| asset_type                            | filter key                                                      |
| ------------------------------------- | --------------------------------------------------------------- |
| asset                                 | project, port, service, app, icon, statuscode, type, task, tags |
| RootDomain                            | project, tags                                                   |
| subdomain                             | project, type, task, tags                                       |
| app / mp                              | project, tags                                                   |
| UrlScan                               | status, tags                                                    |
| DirScanResult                         | status, tags                                                    |
| SensitiveResult                       | status, color, sname, tags                                      |
| crawler                               | project, task, tags                                             |
| vulnerability                         | project, level, status, task, tags                              |
| PageMonitoring / SubdomainTakerResult | tags                                                            |
| IPAsset                               | project, port, service, app                                     |


**filter example:**

```json
{"project": ["<project ObjectID>"], "port": ["443"]}
```

**Combined query example:**

```json
{
  "asset_type": "asset",
  "search": "domain=^baidu && port==443",
  "filter": {"project": ["<project ObjectID>"]},
  "pageIndex": 1,
  "pageSize": 10
}
```

**Notes:**

- With a project condition, pass `filter.project` first (when supported); without project context it is not mandatory
- `filter.project` must not be the project display name
- Use `==` for known values and `^` for prefixes; avoid abusing `=` fuzzy matching on large tables
- For UrlScan HTTP status use `filter.status`; for DirScanResult use `statuscode==200` in search
- For SensitiveResult by rule name: `sname=rule-name` in `search`, or `filter.sname`

### 4.5 Sorting with sort

Supported only for **UrlScan** and **DirScanResult**:

```json
{"length": "ascending"}
```

Other types ignore `sort` and use the default time ordering.

---

## 5. Scan template module names

`TargetHandler`, `SubdomainScan`, `SubdomainSecurity`, `PortScanPreparation`, `PortScan`, `PortFingerprint`, `AssetMapping`, `AssetHandle`, `URLScan`, `WebCrawler`, `URLSecurity`, `DirScan`, `VulnerabilityScan`, `PassiveScan`

---

## 6. Troubleshooting


| Symptom        | Fix                                                  |
| --------- | -------------------------------------------------- |
| No MCP tools   | Check the URL, the API Key and whether the external asset sync service is running |
| 401 / 403 | Re-create or replace the API Key                     |
| Assets not found     | Confirm `filter.project` is an ObjectID; do not write project in search |
| Template/task creation fails | `template` must be a template ObjectID; `node` takes online node names |
| Queries are slow or hang   | With a project, add `filter.project`; switch indexed search fields to `==` or a `^` prefix and use `=` less; lower `pageSize` |


---

