---
name: coverage-and-stops
category: methodology
description: Read the platform's asset-based coverage honestly, decide which assets are decided, blocked, or unexplored, and turn gaps into intents with asset_ids and fact or finding parents instead of claiming completeness
depends_on: [surface-mapping, program-intelligence]
---

# Coverage and Stops

Coverage exists for whoever plans. The ranking inputs that decide what the remaining coverage is
worth are owned by **asset-prioritization**; this skill owns the coverage ledger and stop rules. The situation block carries it, and the whole
block is removed from the worker's view before a worker launches, so a worker
cannot see the number and cannot add scope. A worker's job is one intent, written
back as assets and a fact. The planner owns what is still unexplored, what is
decided, and when to stop, and the numbers below are the only coverage the
platform has.

## When to Use

- At the start of a task, to plan the first intents against a real denominator.
- Between planning loops, to judge whether the frontier is real or already decided.
- When a worker or lane ends, to read its result as decided, blocked, or missing.
- Before `prove_goal`, when a goal contains a quantified acceptance bar.
- Before wrapping up, to report what was decided, blocked, and knowingly left.
- When a boundary fact invalidates earlier clean judgments.

## What the coverage number is, and is not

Read it from the situation block under `coverage`:

| Key | Meaning |
|---|---|
| `denominator` | number of assets in scope for this task and its direct sources, plus assets anchored in their explorations |
| `tested` | how many of those assets are anchored by a node of kind `fact` |
| `by_type` | per asset type: `{type, total, tested}` for root_domain, subdomain, service, app, endpoint, ip |
| `pct` | `tested / denominator`; `null` when the denominator is zero |
| `status` | `scope not anchored` exactly when the denominator is zero |
| `scope` | the task's scope rows, with company rows expanded into their rules |
| `host_count` | host candidates resolved from assets and scope |
| `note` | the platform's own framing: a rough reference, not a completion signal |

- The denominator is **assets**, not cells. There is no per-class axis and no
  per-principal axis: the engine cannot compute "IDOR coverage", and no skill can.
- The denominator is a union: assets that match a scope row (`company`,
  `root_domain`, `subdomain`, `ip`, `cidr`, `icp`), plus assets anchored by any
  node in this task's or a direct source task's exploration. A `root_domain` row
  pulls in every asset whose root domain equals it: hosts, services, and endpoints
  together.
- "Tested" is a fact anchor, nothing else. A finding anchors its assets too, so
  `report_finding` widens the denominator but never raises `tested`. A task with
  confirmed findings can still show a low percentage, and that is not a defect.
- Intent anchors count as denominator too. `add_intent` with `asset_ids` makes
  those assets countable before anyone tests them: the intent is a commitment
  that a fact will land later. Over-anchoring intents inflates the denominator.
- An endpoint or service insert materializes its host rows as a side effect. A
  lane that registers many endpoints therefore grows the `subdomain` and
  `root_domain` bands without testing them, and `pct` can fall while work
  advances. Read `by_type` before concluding anything from the total.
- `pct` is a floor and a registration artifact. It changes when you register more
  surface, when scope is added, and when facts land. Compare it within one task
  over time; never across tasks.
- Facts from directly linked source tasks count as tested here, and their scope
  is read-only from this task. Do not re-dispatch what a source already decided.
- When the task has the coverage feature off, none of the keys above exist
  except `host_count`, and `list_untested_assets` is not available. Decide from
  assets and facts instead; do not reconstruct a metric the engine is not keeping.
- Workers do not see any of this. A worker that "optimizes coverage" is working
  outside its information and its authority; the only coverage work a worker does
  is registering assets and anchoring facts to the assets they decided.

### What a scope row pulls into the denominator

| Scope row kind | Assets it counts | Consequence for planning |
|---|---|---|
| `company` | every asset attributed to that company | one company row can make the denominator large before any discovery; check attribution before trusting it |
| `root_domain` | every asset whose root domain equals the value, across hosts, services, and endpoints | the main band on most tasks; endpoint-heavy work inflates it |
| `subdomain` | assets whose domain column equals that exact host, not its siblings | this is what a worker's insert auto-adds; sibling hosts need their own intent or a root_domain row |
| `ip` | assets whose `ip` field falls inside the single address | a service registered without an ip is not pulled in by this row |
| `cidr` | assets whose `ip` field falls inside the range | shared hosting can put unrelated assets inside the range; scope discipline is the operator's call |
| `icp` | assets whose ICP or app ICP equals the value | a registration-based band, with no DNS relation to the target |
| `keyword` | nothing by itself | a keyword row is a hint for the agent; it does not add assets, so register what you find |

## Three states, and a cell is decided only when a fact exists

Every surface item the plan tracks has exactly one state:

- **tested-clean**: a fact states the probes run and the outcome, anchored to the
  asset. Example: "order detail returned the caller's own order for user A and
  403 for the same object as user B; no cross-tenant read", anchored to the
  endpoint asset and the principal-tested service asset, confidence observed.
- **tested-blocked**: a fact states what blocked it and the precondition that
  would reopen it, anchored to the asset. Example: "rate-limit lane not run: the
  program policy forbids load testing; reopen only under an approved load window",
  confidence observed because the policy text was read.
- **unexplored**: no such fact. Example: the discovery lane registered twelve
  endpoints and anchored its fact to the host only; all twelve endpoints are
  unexplored, whatever the total suggests.

Unknown is not clean, and a plan that cannot name the fact deciding an item has
not decided it. That naming requirement is what makes the stop rules falsifiable.

One honest consequence: the engine cannot distinguish "probed and clean" from
"noted but not tested", because both are just a fact anchored to the asset. Anchor
a fact only to the assets whose control state it actually establishes. A
discovery fact listing endpoints belongs on the host asset; the endpoints become
decided only when a probe fact names them.

## The matrix is a worksheet, not the metric

The endpoint x class x principal matrix is still the right way to choose intents,
but it is not what the platform measures. Do not report it as coverage and do not
try to fill every cell.

- Rows are assets from `list_untested_assets` (by type, paged) or `list_assets`
  (whole scoped store by query). Columns are the (class, principal) pairs worth
  trying on that asset.
- A cell is decided by one fact naming the asset id, the class, the principal,
  and the verdict. Several cells on one asset can share a fact only when the fact
  names them in its detail.
- Match classes to the asset's data flow: object identifiers to `idor`; URL and
  file parameters to `ssrf`, `path-traversal-lfi-rfi`, and
  `upload-handler-enumeration`; reflected parameters to `xss`; body fields to
  `mass-assignment`; state-changing operations to `csrf` and `race-conditions`;
  workflows and quotas to `business-logic`; authorization asymmetry to
  `auth-bypass` and `broken-function-level-authorization`.
- Principals: anonymous, owner account, other user at the same privilege, admin,
  expired or revoked token, plus the intermediate states (unverified, suspended,
  deactivated, pending approval). Keep 401 and 403 distinct: 401 is the
  authentication layer, 403 the authorization layer, and merging them destroys
  the signal about which control decided.
- Resource x transition: enumerate which transitions the resource exposes (create,
  read, update, delete, list, invoke) and decide each supported transition per
  principal. The common miss is finding cross-user exposure on read, calling the
  resource done, and never testing update.
- Prefer cells that pay: state-changing endpoints cross-user first, then
  financial and quota operations for race and logic, then upload and parser
  endpoints, then read endpoints cross-user, then authentication endpoints
  anonymous and expired, then breadth.

## Finding the frontier

- `list_untested_assets` is the in-scope backlog: `{assets:[{id,type,label}],
  total, page, page_size}`, filterable by type. Filter by the type that matters
  instead of paging hosts to feel productive, and use `total` as the honest size
  of the backlog.
- `list_assets` queries the scoped store by DSL when the gap lies outside the
  untested view, for example a technology or status-code slice. An empty result
  with `task_scope_total` set means the task has scope and no discovered assets
  yet: that is a discovery gap, not a testing gap.
- Compare `by_type` totals: the type with the largest untested count is where a
  planning loop buys the most, unless a higher-value family is already open.
- If the goal contains a quantified bar, read the measured `pct` and per-type
  counts before `prove_goal`. Marking a coverage bar met from the impression that
  "the core was covered" while `pct` is below the bar is a failed goal, not a
  judgment call.

### Reading a number that looks wrong

| Symptom | Likely cause | Action |
|---|---|---|
| denominator 0, `status` scope not anchored | no scope rows and no anchored assets | add task scope with the operator's explicit target and a reason; if there is no authorized target, stop and ask |
| denominator above 0, tested 0 | assets exist but no fact anchors them | check whether lane facts omitted `asset_ids`, then dispatch the first deciding probe |
| `pct` fell after a loop | new assets were registered, including hosts materialized by endpoint inserts | expected; read `by_type`, name the new band, and decide it deliberately |
| `pct` high but the backlog is large | one asset type is decided, others untouched | read `by_type`; a high total usually means container assets or hosts, not operations |
| endpoint total 0, service total positive | discovery stopped at hosts | dispatch a `surface-mapping` intent for endpoint extraction on that host |
| host types untested while endpoint facts exist | facts were anchored only to endpoints | decide the host band if it matters, or report it as unexplored |
| `list_untested_assets` total 0 | every counted asset has some fact anchor | not completeness: class and principal cells can still be open, and findings need evidence |
| the coverage block is missing | the task has the coverage feature off | there is no metric; decide from assets and facts and say so |

### One planning loop, worked

Suppose the situation shows `denominator` 64, `tested` 21, and `by_type` with
endpoints 12/40, services 5/8, subdomains 4/16; the backlog `total` is 52, one
finding exists, and one lane is blocked on a missing second principal. Read it in
this order:

1. **Trust the shape, not the total.** The percentage is a floor; the useful fact
   is that 28 endpoints are untested while services are nearly covered. Endpoints
   are where the authorization cells live.
2. **Filter the band by value.** Pull the untested endpoints and keep the
   state-changing ones first, then the ones with object identifiers. A fact that
   names the app's write routes justifies that ordering; without such a fact, the
   ownership of the asset list decides.
3. **Dispatch, with ids and parents.** One intent for cross-user write on the
   order endpoints (asset ids from the list, parent id = the fact naming the write
   routes), one for cross-user read on the same family, one for the authentication
   endpoint anonymous and expired. Each summary states what must be written back.
4. **Handle the blocked lane.** It stays blocked until the missing principal
   exists; either dispatch the intent that leases one or leave it and spend
   elsewhere. Re-dispatching it unchanged is not planning.
5. **Expect the number to move the wrong way.** The next mapping intent that
   registers endpoints will materialize new host rows, so `pct` may fall even
   though testing advanced. Record it and keep reading `by_type`, not the total.
6. **Write the stop claim only after the facts land.** If only some of the intents
   return, the family is partially decided: name the rest as unexplored and say
   which intent covers each, rather than calling the family done.

## Stop rules that can be checked

- **Decided, not felt.** A stop claim for an item must name its fact. No fact, no
  claim.
- **Lane budget.** Set the budget before dispatching: a number of intents, a
  deadline, or an allowed count of test accounts. Exhausting it ends the lane as
  tested-blocked with the reason, never as done.
- **Convergence.** Stop a surface family after two consecutive planning loops
  produce no new assets and no new facts on that frontier. Measure it: the
  backlog `total` is unchanged, the `facts` count is unchanged, and
  `recent_done_intents` contains only repeats. Stop the family, not the task.
- **Two loops with no new assets** mean that family's discovery is exhausted:
  stop sending `surface-mapping` intents at it even while testing facts still
  land. The reverse is not true: new assets without new facts means the mapping
  lane registered surface and never closed it with a conclusion.
- **One re-check per negative direction.** A negative fact with weak or inferred
  evidence earns at most one re-check intent. If it is still negative with
  reasonable evidence, respect it and stop dispatching that direction.
- **No verdict on a partial probe.** One request that returned an error, a
  timeout, or a WAF page is not a clean result. Either probe enough to decide, or
  record it blocked with the weakness stated.
- **A blocked lane re-dispatched without a changed precondition** is a wasted
  budget, not progress. The changed precondition must exist first.
- **Never claim completeness.** Report `pct` as a floor, with per-type
  tested/total and the counts of decided, blocked, and unexplored items. "The
  matrix must have no gaps" is not a stop rule: after a budget there will be
  gaps, and the honest report names them.

## Turning a gap into an intent

An untested asset that is not dispatched stays untested, and a blocked lane
re-dispatched unchanged wastes the budget. Convert deliberately:

1. **Pick the asset ids.** Take them from `list_untested_assets` or `list_assets`,
   never from labels in prose. Group assets into one intent only when one run can
   decide them together, for example every verb on one endpoint, or one class
   across the endpoints of one feature.
2. **Anchor the intent.** `parent_ids` must be existing fact or finding node ids
   that justify the direction; several facts can combine into one intent. Empty
   is allowed only for a genuinely new top-level direction, which attaches to the
   origin fact. Never point at an intent, a goal, or a hint: the write is
   rejected.
3. **State a decidable question.** In one sentence: what is tested, with which
   principal, and what result counts as clean versus as a lead. If it cannot be
   decided in one run, split it.
4. **Ask for the write-back.** Say in the intent that the conclusion must be a
   fact whose `asset_ids` include the tested assets, and that any finding needs
   reproduced evidence, so the next loop reads a decision instead of re-testing.
5. **Anchor only what the intent will decide.** Every asset id on the intent
   enters the denominator immediately. Passing a whole inventory "for coverage"
   is the opposite of what coverage means.
6. **Blocked lanes need a changed precondition first**: a new account state or
   principal, a program-policy answer on load, the missing credential or
   callback service, a scope addition, or a rule change from the operator. If
   none changed, leave it blocked and spend the budget elsewhere.
7. **Read-only inherited scope is not a dispatch target.** If the gap is outside
   this task's scope, add task scope explicitly with the operator's target and a
   reason, or record it as out of scope. A linked task's scope cannot be widened
   from here, and an intent for assets you cannot test will end blocked.
8. **No second principal means no cross-user intent.** Either dispatch the intent
   that creates or leases the principal (`obsidra_test_account`), or record the
   class blocked for that asset. An estimate that "IDOR probably works" is not a
   dispatchable direction.
9. **Respect the round budget and dedup.** Batch the directions; the planning
   prompt asks for at most the four most valuable per round. Compare against open,
   running, and recent intents: an intent already covered is not added, and a
   re-dispatch needs materially new mechanics, not new wording.

### Intent shapes that decide nothing

| Shape | Why it decides nothing | Fix |
|---|---|---|
| "Test the API for authorization issues" | no asset, no principal, no verdict definition | name the endpoint ids, the two principals, and the failure you expect |
| "Enumerate more endpoints" | discovery output, no decision | state the host or feature, what counts as done, and that assets plus a fact are the write-back |
| Inventory-wide anchors "so coverage goes up" | inflates the denominator and marks nothing decided | anchor only the assets the run will test |
| Re-dispatch of a blocked lane with no changed precondition | same block, new budget spent | name the changed precondition or spend elsewhere |
| Re-dispatch of a settled negative | duplicate work, duplicate fact | one re-check only, then respect the evidence |
| A success criterion of "found something" | unfalsifiable, cannot end cleanly | state what a clean result looks like as well |

## Honest limits

- There is no per-principal or per-class completeness metric. "IDOR coverage"
  exists only as facts that say what was tested with whom.
- Rate-limit and brute-force probing needs a program-policy gate and must obey the
  task's operation constraints. If load is forbidden, the correct state is
  tested-blocked with the policy reason, never clean.
- Coverage counts only registered assets. Unregistered surface is invisible to it;
  the remedy is a `surface-mapping` intent, not a coverage claim.
- `pct` depends on registration granularity, so comparing it across tasks is
  meaningless. Endpoint-heavy work and large enumerations keep it low by design.
- Blind classes need a configured callback service. Without one, the honest
  outcome is a fact recording what was sent, not a finding and not a clean cell.
- A platform governance block is policy, not target defense. The operation is
  forbidden; the correct record is blocked with the policy reason, and the correct
  action is another direction, never re-encoding the request to evade.

## When a trust boundary moves

A fact showing the boundary is not where it was assumed voids the earlier clean
and not-applicable judgments for everything newly reachable. Examples: a token
minted by one client is accepted by another origin, the CDN origin answers
directly, an internal host becomes reachable, or a tenant selector turns out not
to be an authorization boundary.

Treat it as new surface: register the reachable assets, add scope if authorized,
re-derive priorities, and keep 401 and 403 distinct. Record the boundary change
as a fact with the differential evidence. Do not mark the old cells clean because
they were tested under the old, wrong assumption; a clean result under a wrong
model is not a clean result.

## Stop checklist

- Every decided item has a fact anchored to its asset, with evidence and honest
  observed or inferred confidence.
- Every blocked lane names the blocking condition and the precondition that would
  reopen it.
- The report gives per-type tested/total, `pct` as a floor, and decided, blocked,
  and unexplored counts, and names remaining gaps as either dispatched or left
  unexplored.
- No "all tested", no "complete", no percentage presented as a verdict, and no
  coverage bar marked met while the measured number is below it.
