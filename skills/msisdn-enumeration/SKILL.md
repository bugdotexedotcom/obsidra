---
name: msisdn-enumeration
category: telecom
description: Prove that an in-scope flow answers a per-number question about a phone number - registration status, carrier metadata or format validity - using only program-provided test numbers in a bounded sample, and chain the oracle to privacy exposure or a targeted account-takeover path without mass enumeration.
depends_on: [carrier-api-misconfig, sim-swap, messaging-abuse, voice-otp-bypass]
---

# MSISDN enumeration and number oracles

A phone number is the identifier most services key on. Registration, password reset, invites,
contact sync, number change, number verification and carrier lookup all ask a question about a
number: does an account exist for it, is it active, which carrier owns it, is this string valid.
When the answer is visible to the caller and the caller chooses the number, the flow is an oracle,
and the fact is enough to aim the next attack.

This skill is deliberately narrow, because the class is where testers do the most damage for the
least reward. There is no "enumerate the range" procedure here. The procedure is a bounded A/B
pair on program-provided numbers, a precise classification of which signal distinguishes the pair,
an honest accounting of what the signal is worth, and a chain to a second test principal when it
is worth anything at all. The sibling skills own the adjacent surfaces: `carrier-api-misconfig`,
`sim-swap`, `messaging-abuse` and `voice-otp-bypass`.

## The hard gate: program-provided numbers, bounded sample, no mass enumeration

Number enumeration is privacy-sensitive and, in several jurisdictions, regulated. Every test below
assumes written authorization that names the flows, the numbers and the sample size.

1. Only program-provided numbers. The program supplies or confirms every number used: registered
   test numbers, and controls confirmed to have no account or no line. A number found in recon, a
   leak, a support ticket, a directory or a social profile is never a test number; a number you
   bought is not program-provided unless the program says so.
2. No mass enumeration and no contact upload. The sample is at most six numbers, one request per
   number, no prefix sweeps, no ranges, no batch endpoint, no roster upload, and no identity
   rotation to get more attempts. One A/B pair proves the oracle; more is unauthorized quantity.
3. Side effects are bounded too. An OTP, SMS or call costs money and disturbs a person, so
   call-based oracles run only on program test lines with a stated cap and once per number.
4. Registration status is personal data. The authorization must cover that processing, the report
   must minimize it, and results must not be assembled into lists or joined across flows.
5. No real-subscriber data. If a response reveals facts about a number the program did not
   provide, stop, do not store it, and report the field names and the reachability.
6. Masking and retention. Show country code plus last two digits in prose, keep raw values in the
   protected evidence store, and delete the working files when the report is filed.
7. Honest scope. A registration oracle alone is often informational, duplicated or out of scope
   on privacy grounds. The paid versions are carrier or portability metadata for numbers the
   caller does not own, a targeted takeover chain, or a privacy defect the program pays for. If
   you cannot show one, record a fact and say so.
8. Stop conditions. A rate limit, CAPTCHA, lockout, block, legal notice or program instruction
   ends the test. The limiter is a result, not an obstacle; never work around it.

If the program cannot provide an unregistered control number, the oracle cannot be oriented and
the class reduces to format and metadata review. Say that in the report instead of guessing which
response means "registered".

## Mechanism: the assumption that breaks

| Mechanism | The assumption that breaks | What you see |
|---|---|---|
| Registration check | "The form only helps the user" | Registered and unregistered numbers differ in status, body or timing |
| Password reset | "The same message goes to everyone" | Different text or status for a known number |
| Signup duplicate check | "This prevents duplicate accounts" | 409 versus 200 reveals that an account exists |
| Login by number | "Invalid credentials is generic" | Account-not-found differs from wrong-password |
| Invite and contact discovery | "Upload a roster to find friends" | The roster response reveals which numbers have accounts |
| Number change or add | "Verification is required first" | A pre-check reveals that the new number is bound elsewhere |
| Verification API silent check | "It answers only for the caller's own numbers" | Per-number verified status and carrier data for any number |
| HLR-like lookup | "Line status is not exposed" | Active or absent, roaming, current carrier per number |
| Portability lookup | "Porting data is public" | Current carrier after porting per number, from a private path |
| Line-type classification | "It is harmless metadata" | Mobile, fixed or VoIP, which narrows targeting |
| Error verbosity | "Errors are generic" | Number-not-found versus invalid-code, or a masked number echoed |
| Timing differential | "Both messages are identical" | Lookup or send path takes measurably longer for one case |
| Side-effect differential | "The same SMS is sent" | An SMS is sent only to registered numbers, observable in cost or queue |
| Rate limiter key | "Enumeration is rate limited" | The limiter is per IP or session, not per number or account |
| Format normalization | "There is one canonical number" | Plus, 00, leading zero and separators land in different branches |
| Prefix inference | "The prefix only routes the call" | MCC and MNC reveal country and original carrier from public data |
| Recycled number | "A released number stops being an identity" | A new owner inherits the old account binding and its OTPs |
| Masked echo | "Masking protects the number" | The masked form still confirms which number is stored |

The recurring shape is an answer that should not exist for a number the caller chose: the service
needed the fact and returned enough of the decision to read it. The three families are the
per-number verdict, the carrier metadata, and the parser that decides which string is which number.

## Attack surface

Registration and signup, login by number, password and OTP reset, invite and referral flows,
contact and roster sync, number change and add-number, two-factor enrollment, and profile lookup.
Number verification, number intelligence and HLR-like lookup, portability and line-type checks,
and the partner APIs behind them. IVR and missed-call verification, caller-ID display and callback
flows, and the client bundles that call any of these.

## Decision tree

```
Written authorization and a program-provided number set (registered + unregistered controls)?
|
+- No unregistered control -> only format, metadata and response-shape review is possible.
|
+- Yes
|  +- Test 2: map the per-number flows read-only; pick the flow the program named.
|  +- Test 3: bounded A/B, at most six numbers, one request each.
|  +- Test 4: distinguishable signal? (status, body, timing, side effect)
|  |  +- No  -> not an oracle; record the negative fact and stop.
|  |  +- Yes -> orient it with the known pair, then measure the limiter once.
|  +- Test 5: carrier metadata on a foreign number? private fields -> privacy candidate;
|  |         public naming data only -> describe, do not inflate.
|  +- Test 6: do format variants change the branch? -> parser differential candidate.
|  +- Test 7: limiter key and control gap, measured with a bounded burst only.
|  +- Test 8: chain to a second test principal, or stop at a recorded fact.
```

## Test 1: Build the authorized number set before any request

The number set is the whole authorization in practice. Write it down before touching a flow and
have the program confirm each entry and what it may be used for.

```python
#!/usr/bin/env python3
# Validate the program-provided number set before any request is made.
# Usage: python3 number_set.py numbers.json
import json, re, sys

E164 = re.compile(r"^\+[1-9][0-9]{6,14}$")
FIELDS = ("label", "msisdn", "role", "registered", "source", "allowed_flows")

def main():
    rows = json.load(open(sys.argv[1], encoding="utf-8")).get("numbers", [])
    problems = []
    for row in rows:
        problems += ["missing %s in %s" % (field, row.get("label")) for field in FIELDS
                     if field not in row]
        if not E164.match(str(row.get("msisdn", ""))):
            problems.append("not E.164 in %s" % row.get("label"))
        if row.get("role") not in ("registered", "unregistered", "foreign"):
            problems.append("unknown role in %s" % row.get("label"))
    if len(rows) > 6:
        problems.append("sample has %d numbers, the hard cap is 6" % len(rows))
    if not any(row.get("role") == "registered" for row in rows):
        problems.append("no registered control")
    if not any(row.get("role") == "unregistered" for row in rows):
        problems.append("no unregistered control")
    for problem in problems:
        print("PROBLEM:", problem)
    print("numbers:", len(rows), "problems:", len(problems))
    return 1 if problems else 0

if __name__ == "__main__":
    sys.exit(main())
```

The set is a JSON document with one entry per number: `label`, `msisdn` in E.164, `role`
(registered, unregistered or foreign), `registered` (true or false), `source` (who provided it) and
`allowed_flows` (which flows the program permits). The script above validates the shape, the
E.164 form, the six-number cap and the presence of both controls. Reserved test ranges are a good
source of unregistered controls in some numbering plans, for example the NANP range 555-0100 to
555-0199, reserved for fictional use; the program must confirm the range fits its plan and flow.
Record the set and the authorization reference with `record_fact` (`confidence="observed"`) before
the first probe.

## Test 2: Map the per-number flows read-only

Find every endpoint and flow that could answer a question about a number without sending a
per-number request. This is archive, bundle and traffic work, and it is where the platform tools
pay for themselves.

```bash
# Captured traffic for the host, narrowed to number-bearing paths.
# Platform equivalent: traffic_search(host=..., contains="msisdn") and traffic_get(id=...)
curl -sS "https://app.example.test/api/v1/account/register" -o /tmp/register_pre.html \
  -w "register page %{http_code} %{size_download}\n"
curl -sS "https://app.example.test/api/v1/auth/password/reset" -o /tmp/reset_pre.html \
  -w "reset page    %{http_code} %{size_download}\n"
grep -oE 'msisdn|phone|number|country|locale' /tmp/register_pre.html | sort | uniq -c
```

```python
#!/usr/bin/env python3
# Inventory per-number flows from a HAR or a JSON list of {method,url,status,body}.
# Usage: python3 flow_inventory.py capture.har
import json, re, sys

HINTS = {"register": ("register", "signup", "create"), "login": ("login", "signin", "auth"),
         "reset": ("reset", "forgot", "recover"), "invite": ("invite", "referral", "roster"),
         "number_change": ("number", "msisdn", "phone"), "otp": ("otp", "code", "sms"),
         "verify": ("verify", "lookup", "hlr", "carrier", "ported")}
NUMBER = re.compile(r"(?:\+\d{7,15}|\b0\d{8,14}\b)")

def stage(url):
    lowered = url.lower()
    return [name for name, words in HINTS.items() if any(word in lowered for word in words)] or ["other"]

def rows(doc):
    for entry in doc.get("log", {}).get("entries", []):
        request = entry.get("request", {})
        url = request.get("url", "")
        body = ((request.get("postData") or {}).get("text") or "")
        response = entry.get("response", {})
        response_body = ((response.get("content") or {}).get("text") or "")
        if not (NUMBER.search(url) or NUMBER.search(body) or NUMBER.search(response_body)):
            continue
        yield (request.get("method"), url.split("?")[0], response.get("status"),
               stage(url), len(response_body), bool(NUMBER.search(response_body)))

for row in rows(json.load(open(sys.argv[1], encoding="utf-8"))):
    print(row)
```

Mark each flow with three attributes: does it take a caller-choosable number, does it answer per
number, and does it have a side effect (SMS, call, email). Choose the flow the program named and
the one with no side effect first.

## Test 3: The bounded A/B probe harness

One request per number, at most six, no retries, no loops over ranges, and a hard refusal for any
number not on the program-provided allowlist. The harness records status, size, timing and a body
hash so the signal is comparable, and stops at the first block or limiter marker.

```python
#!/usr/bin/env python3
# Bounded per-number A/B probe. Allowlist enforced, one request per number, no retries.
# Usage: python3 ab_probe.py plan.json
# plan.json: {url, method, token, allowed_numbers, block_markers, probes[{label,msisdn}]}
import json, hashlib, sys, time, urllib.error, urllib.request

MAX_PROBES = 6

def mask(number):
    return number[:4] + "***" + number[-2:] if len(number) > 8 else "***"

def send(plan, msisdn):
    body = json.dumps({"msisdn": msisdn}).encode() if plan.get("method", "POST") == "POST" else None
    request = urllib.request.Request(plan["url"], data=body, method=plan.get("method", "POST"))
    request.add_header("Content-Type", "application/json")
    if plan.get("token"):
        request.add_header("Authorization", "Bearer " + plan["token"])
    started = time.time()
    try:
        with urllib.request.urlopen(request, timeout=25) as response:
            return response.status, round(time.time() - started, 3), response.read(4000).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, round(time.time() - started, 3), error.read(2000).decode("utf-8", "replace")

def main():
    plan = json.load(open(sys.argv[1], encoding="utf-8"))
    probes = plan["probes"]
    allow = set(plan["allowed_numbers"])
    if len(probes) > MAX_PROBES:
        print("REFUSED: probe list has", len(probes), "entries, cap is", MAX_PROBES)
        return 2
    for probe in probes:
        if probe["msisdn"] not in allow:
            print("REFUSED: number not on the program-provided allowlist:", mask(probe["msisdn"]))
            return 2
    for probe in probes:
        status, elapsed, body = send(plan, probe["msisdn"])
        lowered = body.lower()
        marker = next((m for m in plan.get("block_markers", ()) if m in lowered), "")
        print(json.dumps({"label": probe["label"], "msisdn": mask(probe["msisdn"]),
                          "status": status, "seconds": elapsed,
                          "sha256_12": hashlib.sha256(body.encode()).hexdigest()[:12],
                          "bytes": len(body), "block_marker": marker}))
        if marker:
            print("STOP: limiter or block marker", marker, "- report it, do not work around it.")
            return 0
    print("probes sent:", len(probes))
    return 0

if __name__ == "__main__":
    sys.exit(main())
```

```json
{"url": "https://app.example.test/api/v1/account/register/check", "method": "POST",
 "token": "", "allowed_numbers": ["+15550100011", "+15550100012"],
 "block_markers": ["too many", "rate limit", "captcha"],
 "probes": [{"label": "A-reg", "msisdn": "+15550100011"},
            {"label": "A-unreg", "msisdn": "+15550100012"}]}
```

The same shape works with `curl` when the flow is a GET or a query parameter:

```bash
B="https://app.example.test"
curl -sS -o /tmp/probe_reg.b -w "A-reg    %{http_code} %{size_download} %{time_total}\n" \
  "$B/api/v1/account/exists?msisdn=%2B15550100011"
curl -sS -o /tmp/probe_unreg.b -w "A-unreg  %{http_code} %{size_download} %{time_total}\n" \
  "$B/api/v1/account/exists?msisdn=%2B15550100012"
sha256sum /tmp/probe_reg.b /tmp/probe_unreg.b
```

Two requests are normally enough: the registered control and the unregistered control. Add the
foreign test number only when the claim is about a tenant or ownership boundary. Stop after the
pair; do not run the same probe across the rest of the set "to be sure".

## Test 4: Classify the oracle and orient it with the known pair

The signal has four channels: HTTP status, response body, timing, and observable side effect.
Classify each explicitly, then decide whether it separates the known pair and which direction is
which. A difference that does not separate the pair is noise.

```python
#!/usr/bin/env python3
# Compare probe results and classify which channel distinguishes the known pair.
# Usage: python3 oracle_classify.py results.json
# results.json: [{label, status, seconds, sha256_12, bytes, body?}]
import json, sys

def channel_diff(rows):
    registered = next(row for row in rows if row["label"] == "A-reg")
    unregistered = next(row for row in rows if row["label"] == "A-unreg")
    signals = []
    if registered["status"] != unregistered["status"]:
        signals.append("status: %s vs %s" % (registered["status"], unregistered["status"]))
    if registered["sha256_12"] != unregistered["sha256_12"]:
        signals.append("body: different responses")
    if abs(registered["seconds"] - unregistered["seconds"]) >= 0.4:
        signals.append("timing: %.2fs vs %.2fs" % (registered["seconds"], unregistered["seconds"]))
    return signals

def main():
    rows = json.load(open(sys.argv[1], encoding="utf-8"))
    signals = channel_diff(rows)
    for signal in signals:
        print("SIGNAL:", signal)
    if not signals:
        print("NO SIGNAL: the known pair is indistinguishable on status, body and timing.")
        return 0
    print("oracle: yes, on the registered/unregistered control pair")
    return 0

if __name__ == "__main__":
    sys.exit(main())
```

Orientation: the pair tells you which response means "has an account". The masked echo and the
error copy usually name the branch directly; if both return 200 with different bodies, diff them
once and read the message, do not iterate. Then ask three value questions: can the caller choose
any number (a check limited to the caller's own number is not an oracle, test it with the foreign
test number if authorized); does the answer persist for the same number; and what does knowing it
enable on a program-provided principal? Write the chain before deciding the oracle is worth a
report.

## Test 5: HLR-like metadata and number-intelligence leaks

Some flows attach carrier metadata to the number: current carrier, ported status, line type,
roaming, reachability. This is the high-value half of the class because it exposes facts about a
number the caller does not own. Test only with program-provided numbers, one request each.

```bash
B="https://api.example.test"
A="Authorization: Bearer $TEST_TOKEN"
curl -sS -o /tmp/lookup_reg.json -w "lookup reg   %{http_code} %{size_download}\n" \
  "$B/api/v1/number-lookup?msisdn=%2B15550100011" -H "$A"
curl -sS -o /tmp/lookup_unreg.json -w "lookup unreg %{http_code} %{size_download}\n" \
  "$B/api/v1/number-lookup?msisdn=%2B15550100012" -H "$A"
python3 -m json.tool < /tmp/lookup_reg.json | head -60
```

```python
#!/usr/bin/env python3
# Split number-intelligence fields into public numbering data and private subscriber data.
# Usage: python3 metadata_classify.py lookup.json
import json, sys

PUBLIC = ("country", "calling_code", "mcc", "mnc", "prefix", "number_type",
          "original_carrier", "allocated_carrier", "ported")
PRIVATE = ("subscriber", "name", "address", "email", "current_carrier", "roaming",
           "vlr", "reachable", "active", "status", "last_seen", "location")

def fields(node, path=""):
    if isinstance(node, dict):
        for key, value in node.items():
            yield from fields(value, path + "/" + str(key))
    elif isinstance(node, list):
        for index, value in enumerate(node[:3]):
            yield from fields(value, path + "/" + str(index))
    else:
        yield path.lower(), node

def main():
    doc = json.load(open(sys.argv[1], encoding="utf-8"))
    found = dict(fields(doc))
    public = [key for key in found if any(word in key for word in PUBLIC)]
    private = [key for key in found if any(word in key for word in PRIVATE)]
    print("public numbering fields:", public)
    print("private or subscriber-like fields:", private)
    if private:
        print("CANDIDATE: the lookup returns private metadata for a caller-chosen number")
    else:
        print("PUBLIC ONLY: no private metadata beyond the public numbering plan")
    return 0

if __name__ == "__main__":
    sys.exit(main())
```

The privacy limits matter as much as the leak. Public numbering data - country calling code, MCC
and MNC allocation, original carrier at allocation, number type - is published by regulators and
number databases; calling it a privacy breach is wrong. Private data - current carrier after
porting, roaming or attached-network state, reachability, subscriber name and address - is not
public. The strongest finding is one request, a number the caller does not own, and a private
field in the response; the weakest is a lookup returning only allocation data, which describes
the number, not the person.

Also check the authorization layer: does the lookup require a token, does it answer for a number
outside the token's tenant, and does it answer for a number that does not exist? A lookup with no
authentication is a `carrier-api-misconfig` finding; the number-metadata half belongs here.

## Test 6: Format and prefix inference, and parser differentials

Numbers are parsed more than once: by the client, by the application, by the carrier API, and by
the SMS or routing stack. Each parser may canonicalize differently, and the difference is testable
with the same program-provided set.

```bash
B="https://app.example.test"
# Same number, different surface forms. One request each, stop after the pair that differs.
curl -sS -o /tmp/f1.b -w "e164      %{http_code} %{size_download}\n" \
  "$B/api/v1/account/exists?msisdn=%2B15550100011"
curl -sS -o /tmp/f2.b -w "no-plus   %{http_code} %{size_download}\n" \
  "$B/api/v1/account/exists?msisdn=15550100011"
curl -sS -o /tmp/f3.b -w "ext       %{http_code} %{size_download}\n" \
  "$B/api/v1/account/exists?msisdn=%2B15550100011x123"
sha256sum /tmp/f1.b /tmp/f2.b /tmp/f3.b
```

```python
#!/usr/bin/env python3
# Show how candidate normalizers disagree about the same number input.
# Usage: python3 normalize_diff.py "+1 (555) 010-0011"
import re, sys

def digits_only(text):
    return re.sub(r"[^0-9]", "", text)

def strip_idd(text):
    cleaned = re.sub(r"[^0-9+]", "", text)
    if cleaned.startswith("00"):
        cleaned = "+" + cleaned[2:]
    return cleaned

def candidates(raw):
    return {"digits": digits_only(raw), "idd": strip_idd(raw), "as_given": raw.strip()}

raw = sys.argv[1] if len(sys.argv) > 1 else "+1 (555) 010-0011"
for name, value in candidates(raw).items():
    print(name, value)
print("agreement:", len(set(candidates(raw).values())) == 1)
```

What the differential buys you: if the registered control answers "already registered" for the
E.164 form but "available" for the no-plus form, the application keys on the raw string while a
carrier or messaging path normalizes to E.164. The consequence is account confusion, duplicate
registrations, resets to the wrong record, or a bypass of a "number already used" check, proven
with two requests to the same flow.

Prefix inference is a weaker but legitimate result. From the E.164 form you derive the country
calling code and look up the MCC and MNC allocation, which is public numbering-plan data: the
country and, for unported numbers, the original carrier and likely line type. It cannot tell you
the current carrier after porting, whether the number is active, where it is, or who owns it. Do
not report a public prefix lookup as a privacy leak; the finding is the flow that answers the
private question, not the arithmetic of the prefix.

## Test 7: Rate limiting and the honest control-gap reading

The limiter is worth one bounded measurement, because it is the only thing between an oracle and
a privacy incident. It is not worth a campaign: measure it with a fixed burst on distinct
program-provided numbers and read the response headers.

```bash
B="https://app.example.test"
for n in 11 12 13 14; do
  curl -sS -D "/tmp/rl_$n.h" -o "/tmp/rl_$n.b" -w "%{http_code} %{size_download} %{time_total}\n" \
    "$B/api/v1/account/exists?msisdn=%2B155501000$n"
  sleep 1
done
grep -hiE 'retry-after|x-ratelimit|rate-limit|remaining' /tmp/rl_*.h | sort -u
grep -liE 'too many|rate limit|slow down|captcha|blocked|locked' /tmp/rl_*.b || echo "no block marker"
```

Read the result honestly. A limiter that engages after four requests is a control working; report
the bound and stop. A limiter keyed per IP or per session, while the oracle answers per number, is
a control gap: the missing dimension is the account and the number, not the transport. Do not test
that gap by rotating addresses, sessions or tokens; that is evasion, turns a privacy fact into an
attack, and is not authorized. Report the key observation and the recommended fix.

Many programs treat registration-status enumeration alone as informational, a duplicate, or
out-of-scope privacy noise. If the only result is "the endpoint says whether a number is
registered", file it as a recorded fact with the privacy note and spend the effort on the metadata
leak or the chain in Test 8.

## Test 8: Chain to impact on program-provided test principals

The chain is what makes an oracle a finding. Use two program-provided test principals: principal A
owns a test number and a test account bound to it; principal B is the attacker-controlled test
account. The oracle tells B which of A's numbers is registered, and the reset flow is the action.```bash
# The chain step, run on the program test account only, one number, one flow.
B="https://app.example.test"
curl -sS -o /tmp/chain_reset.json -w "reset-start %{http_code} %{size_download}\n" \
  -X POST "$B/api/v1/auth/password/reset/start" -H "Content-Type: application/json" \
  -d '{"msisdn":"+15550100011"}'
grep -oE 'sent|delivered|queued|code' /tmp/chain_reset.json | sort -u
```

The strong chain reads: the oracle names a registered number, the reset flow for that number sends
a code to the test line or the program mailbox, and the code completes a session on principal A's
test account. The postcondition is a server-read session on A, not the reset-start response. If
the code goes to a channel the attacker controls (a recycled test number, a program-provided
second line), the chain is complete without interception. If the oracle names a number but
nothing downstream is reachable, the result is a privacy fact, not takeover.

The privacy chain is shorter: one request for a number the caller does not own, a private field in
the response (current carrier, roaming state, reachability), and a statement of who that
information belongs to and what it enables. That is a valid finding when the program pays for
privacy or telecommunications classes, and severity discipline matters more here than anywhere
else in the library.

## Validation

1. The number set is program-provided, written down, and confirmed by the program, with an
   unregistered control and an authorization reference.
2. The probe count is within the bound (at most six numbers, one request each) and the harness
   refused anything outside the allowlist.
3. The signal is classified on a specific channel, and the known pair separates in a stable
   direction: registered versus unregistered.
4. The oracle answers for a number the caller chooses and does not own.
5. The metadata split is explicit: which fields are public numbering data and which are private
   subscriber data.
6. The limiter measurement is bounded, the key observation is stated, and no evasion occurred.
7. No real-subscriber number was queried; if a response revealed data about one, it was not stored
   and the report says so.
8. The impact step names a second program-provided test principal, or the report says the result
   is a privacy fact rather than takeover.
9. Numbers are masked in the report and raw values are only in the protected evidence store.
10. The report contains no list of numbers beyond the small authorized set.

## False positives

- A generic "code sent" for every number is not an oracle unless the responses differ. The
  correct claim is the difference, not the flow's existence.
- A check that only accepts the authenticated caller's own number is the control working.
- A masked echo identical for the registered and unregistered control is not a leak; it confirms
  formatting, not existence.
- A timing difference under half a second on two requests is jitter until repeated. Repeat the
  pair once, and if the direction flips, it is noise.
- A 401, 403, 404 or 500 difference is not an oracle, and a per-input validation message
  ("invalid country code") describes the input, not an account.
- A CAPTCHA or rate limit that engages is the control working; the missing limiter is the finding,
  not a reason to bypass it.
- A carrier lookup returning only country, MCC, MNC, original carrier or line type is returning
  public numbering data; do not call it a privacy breach.
- A verifier that returns "unknown" for every number, including the registered control, is
  failing closed; that is a control, not an oracle.
- A flow that requires an SMS to the number before answering is gated on possession, not
  knowledge; the oracle exists only after the code is verified.
- An enumeration finding with no privacy metadata and no chain is informational at best.
- A registration check that answers identically for both controls but differs for the tenant-B
  number may be a tenant boundary issue; report it as the neighboring class.

## Chain to impact

| Chain | Steps | Severity shape |
|---|---|---|
| Registration oracle to targeted reset | Oracle names a registered test number, the reset flow texts a code to the test channel, the code yields a session on the test account | High when the session is cross-principal |
| Registration oracle alone | The endpoint says whether an arbitrary number has an account | Low to medium; privacy and targeting |
| Carrier metadata leak | One request for a number the caller does not own returns current carrier, roaming or reachability | Medium to high; privacy |
| Parser differential | E.164 and national forms diverge, bypassing a duplicate check or resetting the wrong record | Medium to high; account confusion |
| Limiter gap | The limiter is per IP while the oracle answers per number | Low alone; a multiplier on the oracle |
| Recycled number | A released test number keeps an account binding and receives its OTPs | High across a real account, medium in a sandbox |
| Contact-roster oracle | A roster upload reveals which numbers have accounts | High when the API accepts arbitrary lists |
| Verification tenant crossing | Tenant A verifies tenant B's numbers and sees per-tenant results | High; tenant separation |

## Evidence bar

The recorder's minimum for an MSISDN oracle or metadata finding:

- The authorization record: the number set with roles and sources, the unregistered control, and
  the program reference that approves the flows and the bound.
- The bounded probe log: one row per number with label, masked number, status, size, timing, body
  hash and any block marker, plus the total number of requests made.
- The signal: which channel differs and in which direction, established on the known pair, with
  the two raw responses as baseline and proof.
- The scope of the oracle: does it answer for a caller-chosen number the caller does not own, and
  the single request that proves it.
- The metadata classification: returned fields split into public numbering data and private
  subscriber data, with the private fields named.
- The limiter observation: bound, response headers, and the key dimension it is missing.
- The impact step: the second test principal, the flow, the code channel and the server-read
  postcondition, or a statement that the result is a privacy fact.
- The privacy statement: no real-subscriber data retained, masking applied, working files deleted.

Rejected as evidence: a screenshot of a form; a flow description with no probe log; a single
request with no control; a timing claim from one pair with no repeat; an enumeration count; a
public numbering-plan lookup presented as a leak; a "code sent" response as proof of registration;
a list of numbers; and any result obtained by rotating addresses after a limiter engaged. No full
MSISDN in the report body beyond the authorized masked set.

## Platform execution path

1. `attack_chain_guide` with `vulnclass="msisdn-enumeration"` before the first request for the
   chain skeleton and proof bar; `family="telecom"` lists the sibling skills.
2. `program_intel` with `action="scope"`, `platform` and `handle` to confirm the flow host and
   asset type are in scope and bounty eligible, then `action="detail"` for the scope summary.
   Policy text is never returned, so the privacy terms and the number authorization are read from
   the program page and written into a fact first.
3. `obsidra_test_account` with `action="plan"` and `host` or `signup_url` before registration;
   `action="register"` with `max_accounts=2` and `roles` for the two test principals;
   `action="list"` for ids; `action="email_check"` with `subject_contains`, `link_regex` or
   `otp_regex` when the reset code arrives by mail; `action="lease"`, `renew_lease`,
   `release_lease`; `action="delete"` at the end. Phone numbers are program-provided, never
   invented, and this tool does not provision them.
4. `traffic_search` with `host`, `contains` for paths (`register`, `reset`, `invite`, `number`,
   `verify`, `lookup`), `body_contains` for fields (`msisdn`, `phone`, `number`, `country`),
   `limit` at most 10 and `page` to page; `traffic_get` with the row `id` for the raw pair;
   `traffic_blob` with the `hash` when a body was truncated.
5. `js_pipeline` on the client bundle for the registration check, the number formatter and the
   feature flags that decide whether the per-number answer is shown; `browser_session` for a
   portal flow (`open`, `navigate`, `checkpoint`, `audit_identity`, `screenshot`, `har`).
6. `recon_run` with `source="wayback"` or `source="commoncrawl"` and the exact `target` for
   retired lookup and verification endpoints; `insert_assets` with one `endpoint` asset per flow
   (`url`, `method`, `params` shaped as `{location, name, value, type}`); `honeypot_check` before
   any registration loop.
9. `record_fact` once per verdict: `summary` is the conclusion, `detail` carries the number set,
   the probe log and the signal, `evidence` is one line with status, size and body hash for the
   pair, `confidence` is observed or inferred, and `facts[]` batches the negative results.
10. `report_finding` with `vulnclass="msisdn-enumeration"` (or `carrier-api-misconfig` when the
    defect is the lookup authorization), a `name` within 96 characters, `severity`, `summary`,
    `evidence`, `description`, `impact`, `remediation`, `asset_ids`, `intent_id` and
    `traffic_refs` with roles `baseline`, `proof`, `verification`, `supporting`.
11. `bind_finding_traffic` with the standalone `finding_id` and the verified pair; then
    `get_finding_traffic` before `update_finding_report`; `list_findings` first so one oracle is
    not filed twice under two flows; `update_finding_escalation` and
    `confirm_finding_escalation` when the chain reaches a session or private metadata.

## Corpus basis

The public corpus has no direct MSISDN case; the table cites records whose mechanism transfers and
states what each establishes here.

| Id | What it establishes here |
|---|---|
| `vendor-015` | A query feature becomes a boolean oracle because one operator answers truthfully. A registration check is the same shape: the service answers a question it needed internally, and the caller varies the input. Test 3 and Test 4 bound and classify it. |
| `vendor-003` | Remote timing oracles are practical once jitter is removed and the effect repeats. A lookup that hits a database for registered numbers and returns early for unknown ones is that channel; Test 4 requires a repeat before believing it. |
| `synack-057` | A structured field validated for shape but not canonicalized is a parser differential. Phone numbers are the same trap: E.164, national and spaced forms reach different branches, which Test 6 shows with two requests. |
| `vendor-002` | The identifier that is validated is not the identifier that is routed. For MSISDN that is the number the application keys on versus the number the SMS path dials, and Test 6 is the bounded differential. |
| `synack-018` | Recon pivots from the technical surface to the person behind it. A prefix plus a registration oracle plus a line type is the telecom version, which is why Test 5 separates public numbering data from private metadata. |
| `synack-019` | Cheap account-takeover entry points include a reset flow that texts a credential. The oracle selects which number feeds that flow, and Test 8 is the chain on program-provided principals. |
| `synack-042` | An invite accepts an arbitrary target and never checks the requester's authority. A roster or contact-sync oracle repeats this in bulk, and Test 2 inventories those flows before any probe. |
| `vendor-030` | An identifier is not a credential. A phone number is guessable in a way a UUID is not, so the finding is never that someone knows a number; it is what the service tells them about it, tested in Test 4 and Test 5. |
| `synack-066` | A predictable identifier plus a sibling endpoint with no ownership check. The sibling here is a legacy lookup found with `recon_run`, and Test 2 keeps those in the inventory. |
| `vendor-026` | "Probably not exploitable" is a bet on validation cost. A registration oracle the program treats as informational is where that bet belongs, and the honest gate is that decision made in the open. |

## Pro tips

1. Ask the program for an unregistered control number in the first message. Without it the class
   collapses to format review.
2. Two requests prove the oracle. A third is a favor to nobody; write the pair and stop.
3. Prefer flows without side effects: a lookup or duplicate check before a reset that sends an SMS.
4. Read the client bundle first; the branch that hides the per-number answer usually names the
   endpoint and the field.
5. Diff bodies once and read the message; the masked echo or the error copy orients the pair.
6. Check the limiter by reading headers before testing it, and never rotate identities to extend
   a run.
7. Separate public numbering data from private metadata in the report even when the JSON does not.
8. For a parser differential, keep the same flow and change only the form of the number.
9. Mask numbers to country code plus last two digits. The masked echo can itself be the proof.
10. If the program pays nothing for privacy, spend the budget on the chain, not on a count.

## Summary

An MSISDN oracle exists when a flow answers a question about a number the caller chose: has an
account, is active, which carrier, is this form the same number. The procedure is small by design:
write down the program-provided number set with an unregistered control, map the per-number flows
read-only, send one request per number for at most six numbers, classify the signal on the known
pair, separate public numbering data from private metadata, show one format differential if the
parser is weak, measure the limiter once without evading it, and chain the oracle to a second test
principal or report it honestly as a privacy fact.
