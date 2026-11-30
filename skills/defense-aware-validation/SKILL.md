---
name: defense-aware-validation
category: methodology
description: Record defense mechanisms on FALSE_POSITIVE findings so other agents (and future scans) skip defended patterns — the SAGE concept adapted for bug bounty
depends_on: []
---

# Defense-Aware Validation

When a hypothesis fails — a finding is FALSE_POSITIVE, an attack path is blocked, a bypass doesn't land — the defense that stopped it is signal. This skill captures that signal so it compounds across agents and across scans.

## When to Use

- After any finding is dismissed as FALSE_POSITIVE or REFUTED
- After an exploit attempt fails due to a specific mitigation
- After a bypass attempt is blocked by a security control
- Before testing a new hypothesis against a component where prior defenses are recorded

## Core Principle

A disproved hypothesis is not wasted work — it's a defense observation. The defense mechanism, its location, and its scope tell future analysis where NOT to spend time and where to look for gaps in the defense surface.

## Methodology

### 1. Record on Dismissal

Every time you determine a finding is not exploitable, write a defense observation with `record_fact`:

**Format** (fields carried in the `record_fact` summary):
```
[DEFENSE] component={component_name}
  pattern_class={vulnerability_class}
  defense_type={see table below}
  defense_location={file:line or endpoint}
  scope={what the defense covers}
  gaps={what it does NOT cover, if known}
```

**Defense types**:

| Type | Example |
|------|---------|
| `input_validation` | Regex filter, allow-list, type check |
| `access_control` | Auth middleware, role check, ownership validation |
| `rate_limit` | Per-IP/per-user throttle, lockout |
| `token_protection` | CSRF token, nonce, anti-replay |
| `encoding_sanitization` | HTML encode, parameterized query, WAF rule |
| `cryptographic` | HMAC verification, signature check, hash comparison |
| `temporal` | Timelock, cooldown, deadline enforcement |
| `economic` | Minimum deposit, slippage check, fee floor |
| `reentrancy_guard` | Mutex, CEI pattern, nonReentrant modifier |
| `overflow_protection` | SafeMath, checked arithmetic, Solidity 0.8+ |

### 2. Check Before Testing

Before investing time in an attack path, check existing defense facts for the target component (`list_facts`):
- If a defense covers your exact attack class → skip unless you have a specific bypass in mind
- If a defense covers a RELATED class → note the gap and target it
- If no defense is recorded → proceed normally

### 3. Defense Surface Mapping

After recording 3+ defenses for a protocol, look for asymmetry:
- **Component A has defense X but component B doesn't** — test B for the same vulnerability class
- **Defense covers path P1 but not P2** — test P2 (the same function via a different entry point)
- **Defense present in normal flow but absent in emergency/admin/fallback flow** — test the undefended path

### 4. Upgrade Observations

When a defense is incomplete or bypassable but not fully exploitable, record it as a defense with gaps rather than discarding it:

```
[DEFENSE] component=TokenTransfer
  pattern_class=reentrancy
  defense_type=reentrancy_guard
  defense_location=src/Vault.sol:45
  scope=deposit() and withdraw()
  gaps=emergencyWithdraw() does NOT have the guard
```

This tells future analysis: reentrancy on deposit/withdraw is wasted effort, but emergencyWithdraw is a live target.

### 5. Cross-Agent Value

Defenses recorded by one agent are visible to all agents via shared facts (`list_facts`). Key patterns:
- **Recon agent** records WAF/CDN defenses → attack agents skip known-blocked payloads
- **Auth agent** records auth middleware → authz agent knows the baseline and tests for bypasses
- **Smart contract agent A** records CEI pattern → agent B skips reentrancy, tests read-only reentrancy instead

### 6. Severity Implication

A defense gap is context, not capability. A finding that exists behind a defense with a gap is not HIGHER severity than the same finding with no defense: the gap says the control is imperfect and points at where to look next, but severity still comes from the proven capability. Per `independent-triage-gate` and `program-intelligence`, defense records may support a downgrade or leave severity unchanged; they never justify an upgrade.

## Validation

- Every FALSE_POSITIVE dismissal has a corresponding `[DEFENSE]` fact
- Defense facts include the `gaps` field (even if "none known")
- At least one defense asymmetry check was performed when 3+ defenses are recorded
- No attack path was skipped without checking for defense gaps first

## Worked Defense-Record Examples

**WAF-blocked XSS probe, repeated by every worker:**
`record_fact(summary="WAF blocks <img onerror payloads on /profile
(reflected XSS surface), defense=WAF vendor X signature 'html-events'",
confidence=high)` — the fact names the surface, the defense class, and the
evidence exchange id. Future intents on that surface start with the
mXSS/attribute/form-parameter families instead (`mutation-xss`), or note
the defense as a finding candidate itself (defense bypass).

**Framework-escaped reflection:** the app renders user input through
auto-escaping (Jinja `{{ }}` verified by marker) — record the surface as
defended for plain payloads; the remaining families are the template sink
(`ssti`) and attribute-context (`client-side-template-injection`)
variants.

**Per-tenant defense:** a control that exists only on tier-A tenants —
the record scopes the defense (tenant X tested; tenant Y untested), so
the skip applies only where the evidence says so, and the untested tenant
becomes an explicit follow-up, not a silent assumption.

## Validation Protocol

A defense record requires: (1) the probe exchange that the defense
rejected (bound as evidence), (2) the defense mechanism identified by
response signature (WAF block page, framework escape visible in output,
sanitizer transform observable — not "it didn't work"), (3) the scope
(surface + endpoints + tenants where observed). Records without (2) are
`NEEDS-EVIDENCE`, not skips. Re-validate per engagement — defenses
change between deployments.
