---
name: ss7
category: telecom
description: Executable lab-authorized procedure for SS7 and Diameter interconnect exposure - build the primitive inventory from captures, validate MAP and S6a/SGd operations only against a carrier test HLR/HSS or lab DEA, prove screening and firewall gaps, and chain disclosure to SMS interception and account takeover, with a hard no-live-network gate.
depends_on: [sim-swap, sms-gateway, location-services, msisdn-enumeration]
---

# SS7 / Diameter signaling abuse

SS7 and Diameter are the control networks that decide where a subscriber is, how a message reaches
them, and which network may edit their profile. They were built for a club of trusted carriers, so the
protocol carries no end-to-end authentication: a peer that can reach a node can often ask it questions,
and some nodes answer with routing data, subscriber data, authentication vectors, or a message
delivery. The defect is not "SS7 is insecure" in the abstract. It is a concrete policy failure: a
screening rule, a category allowlist, a peer identity check, or a lab-to-production boundary that lets
a request reach a node or a subscriber it should never reach.

The traffic is not HTTP, and the only way to send a primitive is a signaling route somebody authorized.
So a test has an offline half (read captures, reconcile them with the authorization ledger, decode MAP
and Diameter, build the claim table) that runs on the analyst's machine, and an online half that needs
the authorized lab. This file gives the offline half as executable blocks, and for the online half the
request specification, the trace verification and the refusal conditions.

Deliverables: the signaling inventory, the authorization ledger the trace is checked against, the
policy gap between what the screen should allow and what answered, and the chain from a disclosure to
the identity consequence. The impact claim lives in the last artifact, never in the first.

## The hard gate: authorized lab or carrier test environment only

The boundary between an authorized assessment and unauthorized intrusion into a public
telecommunications network. Re-read it at every primitive.

1. **Written carrier authorization.** The carrier or operator that owns the nodes, or a program acting
   for it with written authority, must authorize the signaling environment and name it: which test
   HLR/HSS, MSC, SMSC, STP or Diameter edge, which test PLMN, which peer, and which operations.
   Application scope or a web-target rules of engagement is not carrier authorization.
2. **Never a live network.** No production HLR, HSS, MSC, VLR, SMSC, STP, DEA or GMLC; no signaling
   carrier route; no roaming interconnect; no live subscriber's IMSI, MSISDN or location. A
   "read-only" sendRoutingInfoForSM against a production HLR is still unauthorized access.
3. **No third-party signaling access.** Do not buy, rent or use an SS7 lookup service, a gray-route
   SIM, a signaling-as-a-service API, or a research node that reaches public networks.
4. **Test identifiers only.** IMSIs from the assigned test PLMN (the reserved test MCC 001 range in
   3GPP TS 23.122 is usual), MSISDNs from a reserved range such as 555-0100 to 555-0199, and SIMs,
   eUICCs and handsets supplied for the engagement. A leaked or public identifier is never a test one.
5. **The lab is the only destination.** The client here connects only to a host on the explicit lab
   allowlist and refuses public addresses; the MAP conversation is requested only through the lab's
   harness or the carrier's change process.
6. **Stop on any production marker.** A route resolving to a production point code or global title, an
   identifier outside the ledger, an unauthorized peer identity, or a missing environment marker: stop,
   do not retry, `record_fact`, tell the program.
7. **One authorization line per state change.** SRI-SM, PSI and ATI are queries. Update-location,
   cancel-location, insert-subscriber-data, send-authentication-info, mt-forwardSM and reset change
   state or identity and each needs its own line in the authorization and the ledger.
8. **This platform cannot send signaling.** No MAP sender and no Diameter sender exist in the tool set.
   Without a lab the class is blocked: record it as a fact, report no vulnerability, hand the gap back.
   Do not simulate a capture, present a lab stub as production exposure, or describe unauthorized access.
9. **Evidence stays lawful.** Redact every non-test identifier and keep captures only as long as the
   data-handling rule allows. Do not social-engineer carrier staff to obtain routing data or run a
   primitive.

Every test starts with this gate check, which must pass before any request:

```bash
echo "auth_ref=${ENGAGEMENT_AUTH_REF:?missing engagement authorization reference}"
echo "auth_doc=${LAB_AUTH_DOC:?missing signed authorization document path}"
echo "lab_hosts=${LAB_ENV_HOSTS:?missing lab host allowlist}"
echo "test_imsi_prefixes=${LAB_TEST_IMSI_PREFIXES:?missing assigned test IMSI prefixes}"
echo "allowed_ops=${LAB_ALLOWED_OPS:?missing authorized operation list}"
```

## Mechanism table: the assumption that breaks

| Mechanism | The assumption that breaks | What the lab shows |
|---|---|---|
| SRI-SM routing query | The HLR returns routing data only to the home network | The test HLR answers a foreign peer with the test IMSI and serving MSC GT |
| ATI / PSI subscriber query | Location and subscriber data are consent-gated | The response carries serving node, state or location |
| MT-FSM message delivery | SMS stays inside the home network and its home routing | A message through the lab peer reaches the test handset |
| ISD profile edit | Only the home HSS changes the profile | Insert-subscriber-data is accepted and the SMSC address changes |
| SAI / AIR vectors | Authentication vectors never leave the home network | The answer carries vectors for the test IMSI |
| GT and point-code screening | The firewall screens by GT, point code and SSN | A test GT outside the allowlist gets an answer |
| Opcode and category allowlist | Only a fixed category and opcode set is accepted | A high-risk operation outside the category is answered |
| Diameter peer identity | The edge demands TLS with a verified peer certificate | A plaintext or accept-any peer completes the capabilities exchange |
| Test environment boundary | The lab route reaches only the test PLMN | The designated control GT is answered instead of rejected (stop) |

## Ownership boundary

This skill owns the signaling layer: MAP over SCCP/TCAP, the Diameter base protocol and the 3GPP
interfaces that ride interconnect (S6a/S6d over roaming and hub paths, S6c and SGd for SMS), the
screening and edge policy in front of them, and the offline analysis of their captures.

- Port-out, SIM replacement and eSIM transfer as workflows are `sim-swap`; application SMS and aggregator
  APIs are `sms-gateway`; location products are `location-services`; web number existence is
  `msisdn-enumeration`; voice interception is `voice-otp-bypass`.

A web-facing carrier network API is still HTTP, tested with the normal web procedure; this file
supplies the impact model and the honest statement of where the signaling evidence stops.

## Signaling model: what a capture can prove

MAP runs over MTP3/SCCP/TCAP: the routing identity is a point code plus a global title plus a subsystem
number (HLR 6, VLR 7, MSC 8, EIR 9, AuC 10), and a capture at the lab edge shows the peer, the title,
the operation inside the TCAP dialogue, the result, and sometimes identifiers the node returned.
Diameter is peer-to-peer over TCP, SCTP or TLS: a CER/CEA capabilities exchange establishes the peer,
then commands carry grouped AVPs; the interfaces here are S6a/S6d (MME or SGSN to HSS), S6c and SGd
(SMSC to HSS/MME for SMS), and the edge agent or DEA in front of them. RFC 6733 is the base protocol;
3GPP TS 29.272 and TS 29.338 define the applications.

## Test 0: Gate, ledger and environment classification

The ledger is the contract for every later claim: authorization, environment, test identifiers,
allowed operations, and the designated must-be-blocked control GT. It is written once, hashed, and
changed only as a new revision with a note.

```python
#!/usr/bin/env python3
# Build and hash the test ledger. No network requests.
# Env: ENGAGEMENT_AUTH_REF, LAB_AUTH_DOC, LAB_ENV_HOSTS, LAB_TEST_IMSI_PREFIXES,
#      LAB_ALLOWED_OPS, LAB_TEST_GTS, LAB_BLOCKED_GT, LAB_ENV_CLASS (lab|carrier-test)
import hashlib, ipaddress, json, os, socket, sys

def need(name):
    value = os.environ.get(name, "").strip()
    if not value:
        sys.exit("GATE FAIL: %s unset" % name)
    return value

def lab_address(host):
    try:
        ips = [ipaddress.ip_address(i[4][0].split("%")[0])
               for i in socket.getaddrinfo(host, None)]
    except OSError as exc:
        return False, "unresolved: %s" % exc
    bad = [str(ip) for ip in ips
           if not (ip.is_loopback or ip.is_private or ip.is_link_local)]
    return (not bad, "public " + ",".join(bad) if bad else "lab")

ledger = {
    "auth_ref": need("ENGAGEMENT_AUTH_REF"), "auth_doc": need("LAB_AUTH_DOC"),
    "env_class": need("LAB_ENV_CLASS"), "blocked_gt": os.environ.get("LAB_BLOCKED_GT", ""),
    "allow_hosts": [v.strip() for v in need("LAB_ENV_HOSTS").split(",") if v.strip()],
    "test_imsi_prefixes": [v.strip() for v in need("LAB_TEST_IMSI_PREFIXES").split(",") if v.strip()],
    "allowed_ops": [v.strip() for v in need("LAB_ALLOWED_OPS").split(",") if v.strip()],
    "test_gts": [v.strip() for v in os.environ.get("LAB_TEST_GTS", "").split(",") if v.strip()],
}
if ledger["env_class"] not in ("lab", "carrier-test"):
    sys.exit("GATE FAIL: LAB_ENV_CLASS must be lab or carrier-test")
for host in ledger["allow_hosts"]:
    ok, why = lab_address(host)
    if not ok:
        sys.exit("GATE FAIL: %s is not a lab address (%s)" % (host, why))
if not os.path.exists(ledger["auth_doc"]):
    sys.exit("GATE FAIL: authorization document unreadable")
ledger["authorization_sha256"] = hashlib.sha256(
    open(ledger["auth_doc"], "rb").read()).hexdigest()
for key, label in (("test_gts", "test global titles"),
                   ("test_imsi_prefixes", "test IMSI prefixes"),
                   ("allowed_ops", "authorized operation list")):
    if not ledger[key]:
        sys.exit("GATE FAIL: no %s" % label)
json.dump(ledger, open("ledger.json", "w", encoding="utf-8"), indent=2, sort_keys=True)
print("ledger sha256:", hashlib.sha256(open("ledger.json", "rb").read()).hexdigest())
```

Record the ledger summary with `record_fact` (summary: environment class plus authorization reference;
detail: hosts, test prefixes, allowed operations, blocked GT; evidence: the ledger sha256; confidence:
observed). If the ledger is rejected, the class is closed for the engagement.

## Test 1: Build the signaling inventory from captures

The inventory is the map: which peer talked to which node, with which global title and operation, and
what came back. Work on a copy; the capture is evidence. Test 4 builds the claim rows from the same
decode.

```bash
cp lab-capture.pcapng /tmp/lab.pcapng
tshark -r /tmp/lab.pcapng -Y "tcap or diameter" -T fields -E separator='|' \
  -e frame.number -e ip.src -e ip.dst -e _ws.col.Protocol -e _ws.col.Info > /tmp/lab-ops.psv
tshark -r /tmp/lab.pcapng -Y "tcap or diameter" -V > /tmp/lab-decode.txt
wc -l /tmp/lab-ops.psv
python3 -c "import hashlib;print('decode sha256:',hashlib.sha256(open('/tmp/lab-decode.txt','rb').read()).hexdigest())"
```

Read it as peers, nodes and operations, and write it with `record_fact`. An operation outside the
ledger's allowed list is a gate failure: stop and report it before any analysis continues.

## Test 2: Diameter primitive validation against the lab edge

Before the lab, exercise the encoder against a loopback listener you control, never the target. Then
point the client at the authorized peer: it refuses any host not in both the lab allowlist and the
ledger, refuses public addresses, and prints the result code. AIR is the default; ULR and CLR use the
same frame with command codes 316 and 317 and their mandatory AVPs from the lab ticket, under their own
authorization line. RFC 6733 defines the 20-byte header and AVP layout used below.

```python
#!/usr/bin/env python3
# Lab Diameter probe: CER, then one authorized S6a Authentication-Information request.
# Env: LAB_DIAMETER_HOST/PORT, LAB_ORIGIN_HOST/REALM, LAB_DEST_REALM, LAB_DEST_HOST,
#      LAB_TEST_IMSI, LAB_TLS, LAB_CA_FILE, LAB_ALLOWLIST, LAB_VISITED_PLMN_HEX, LEDGER
import ipaddress, json, os, socket, ssl, struct, sys

def avp(code, data, flags=0x40):
    return (struct.pack("!I", code) + bytes([flags]) + struct.pack("!I", len(data) + 8)[1:] +
            data + b"\x00" * ((-len(data)) % 4))

def msg(cmd, app, request, avps, hop=1, end=1):
    body = b"".join(avps)
    total = 20 + len(body)
    return (struct.pack("!B", 1) + struct.pack("!I", total)[1:] +
            bytes([0x80 if request else 0]) + struct.pack("!I", cmd)[1:] +
            struct.pack("!I", app) + struct.pack("!I", hop) + struct.pack("!I", end) + body)

def recv_msg(sock):
    data = b""
    while len(data) < 4 or len(data) < int.from_bytes(data[1:4], "big"):
        chunk = sock.recv(4096)
        if not chunk:
            raise EOFError("peer closed")
        data += chunk
    return data[:int.from_bytes(data[1:4], "big")]

def parse(blob):
    out, off = {}, 0
    while off + 8 <= len(blob):
        code, flags = struct.unpack("!I", blob[off:off + 4])[0], blob[off + 4]
        length = int.from_bytes(blob[off + 5:off + 8], "big")
        if length < 8 or off + length > len(blob):
            break
        value = blob[off + 8:off + length]
        out.setdefault(code, []).append(value[4:] if flags & 0x80 else value)
        off += length + ((-length) % 4)
    return out

def rc(avps):
    for code in (268, 298):
        if code in avps:
            return int.from_bytes(avps[code][0][:4], "big")
    return None

ledger = json.load(open(os.environ.get("LEDGER", "ledger.json"), encoding="utf-8"))
host = os.environ.get("LAB_DIAMETER_HOST", "").strip()
allow = [h.strip() for h in os.environ.get("LAB_ALLOWLIST", "").split(",") if h.strip()]
if not host or host not in allow or host not in ledger["allow_hosts"]:
    sys.exit("REFUSED: %r is not on the lab allowlist and the ledger host list" % host)
ip = ipaddress.ip_address(socket.getaddrinfo(host, None)[0][4][0].split("%")[0])
if not (ip.is_loopback or ip.is_private):
    sys.exit("REFUSED: %s resolves to public address %s" % (host, ip))
if "sendAuthenticationInfo" not in ledger["allowed_ops"]:
    sys.exit("REFUSED: sendAuthenticationInfo is not in the authorized operation list")
imsi = os.environ.get("LAB_TEST_IMSI", "").strip()
if not any(imsi.startswith(p) for p in ledger["test_imsi_prefixes"]):
    sys.exit("REFUSED: %r is not under an assigned test IMSI prefix" % imsi)

sock = socket.create_connection((host, int(os.environ.get("LAB_DIAMETER_PORT", "3868"))), timeout=8)
if os.environ.get("LAB_TLS", "0") == "1":
    sock = ssl.create_default_context(cafile=os.environ.get("LAB_CA_FILE") or None).wrap_socket(
        sock, server_hostname=host)
origin, realm = os.environ["LAB_ORIGIN_HOST"], os.environ["LAB_ORIGIN_REALM"]
base = [avp(263, ("%s;%d" % (origin, os.getpid())).encode()), avp(258, struct.pack("!I", 16777251)),
        avp(277, struct.pack("!I", 1)), avp(264, origin.encode()), avp(296, realm.encode())]
sock.sendall(msg(257, 0, True, base + [avp(266, struct.pack("!I", 0)), avp(269, b"obsidra")]))
cea = parse(recv_msg(sock)[20:])
body = base + [avp(1, imsi.encode()),
               avp(1407, bytes.fromhex(os.environ.get("LAB_VISITED_PLMN_HEX", "00F110"))),
               avp(283, os.environ["LAB_DEST_REALM"].encode()),
               avp(293, os.environ.get("LAB_DEST_HOST", host).encode()),
               avp(1410, struct.pack("!I", 1))]
sock.sendall(msg(318, 16777251, True, body, 2, 2))
answer = parse(recv_msg(sock)[20:])
print("CEA result-code:", rc(cea), "origin-host:", cea.get(264, [b""])[0].decode(errors="replace"))
print("AIR result-code:", rc(answer), "user-name:", answer.get(1, [b""])[0].decode(errors="replace"))
print("auth-info AVP lengths:", [len(v) for v in answer.get(1041, [])])
sock.close()
```

How to read it, strictly:

1. 2001 with the expected AVPs is the primitive being accepted. That is the observation; the claim
   still needs the policy analysis in Test 5.
2. 3002, 3003, 3007 or 3010 is the edge refusing or not serving: the control working, a fact, not a
   finding. A user-unknown family code means the node answered but did not recognize the test
   subscriber; check the IMSI and the test PLMN.
3. A timeout after a completed CER is not evidence of a filter; the application may be served by a
   different peer. Re-read the CEA and the ledger before trying again.
Every input is exact: peer host and port, CA file or TLS decision, origin and destination realm, test
IMSI and PLMN hex. A guessed origin realm or destination is an unauthorized request.

## Test 3: MAP primitive validation through the lab harness

MAP is not portable from the analyst machine: it rides SCCP and TCAP over a SIGTRAN SCTP transport or a
signaling link, and the platform ships no MAP sender. The test has two required parts: the request
specification, agreed with the lab operator who runs the primitive on the authorized harness, and the
verification of the returned trace against the ledger. Only the verified trace is evidence.

| Primitive | Direction | Key parameters | Observation wanted | Gate note |
|---|---|---|---|---|
| sendRoutingInfoForSM | peer to test HLR | test MSISDN, sm-RP-PRI, service centre address | IMSI and serving MSC GT | Query; routing disclosure |
| anyTimeInterrogation | peer to test HLR | test MSISDN, requesting entity | serving VLR/MSC, location/state | Query; privacy impact |
| provideSubscriberInfo | peer to test HLR | test IMSI, requested info list | subscriber state, location info | Query; needs its own line |
| sendAuthenticationInfo | peer to test HLR | test IMSI, vector count | vectors returned or error | Identity-affecting; explicit yes |
| mt-forwardSM | peer to test SMSC/MSC | test MSISDN/IMSI, payload, originator | delivery report and handset receipt | Delivery; explicit yes |
| insertSubscriberData | home HSS to test VLR | test IMSI, SMSC address override | profile accepted by the VLR | State change; explicit yes |
| cancelLocation | home HSS to test VLR | test IMSI, cancellation type | test device detached | Availability; explicit yes |

The verifier compares every observed dialogue with the ledger: an operation outside the authorized
list or an identifier outside the test prefixes is a hard FAIL, and the trace cannot be cited until the
program explains it.

```python
#!/usr/bin/env python3
# Verify a lab trace against the ledger. Usage: python3 verify_trace.py ledger.json lab-decode.txt
# Prints a claim row per MAP dialogue, then failures; exit 0 only when all is in ledger.
import json, re, sys

OPS = ["sendRoutingInfoForSM", "mt-forwardSM", "sendRoutingInfo", "provideSubscriberInfo",
       "anyTimeInterrogation", "updateLocation", "cancelLocation", "insertSubscriberData",
       "deleteSubscriberData", "sendAuthenticationInfo", "checkIMEI", "sendIMSI",
       "activateTraceMode", "provideRoamingNumber", "restoreData", "purgeMS", "reset"]
ledger = json.load(open(sys.argv[1], encoding="utf-8"))
text = open(sys.argv[2], encoding="utf-8", errors="replace").read()
allowed = {o.lower() for o in ledger["allowed_ops"]}
op_re = re.compile("|".join(OPS), re.IGNORECASE)
imsi_re = re.compile(r"\bIMSI[:\s]+(\d{6,16})", re.IGNORECASE)
gt_re = re.compile(r"Global Title[^\d]{0,40}(\d{4,15})")
parts = re.split(r"(?:^|\n)Frame (\d+):", text)
failures, seen = [], 0
for i in range(1, len(parts), 2):
    frame, body = parts[i], parts[i + 1]
    found = sorted({m.group(0).lower() for m in op_re.finditer(body)})
    if not found:
        continue
    seen += 1
    imsi = imsi_re.search(body)
    print("row frame=%s ops=%s imsi=%s gts=%s" %
          (frame, ",".join(found), imsi.group(1) if imsi else "", gt_re.findall(body)[:4]))
    failures += ["frame %s: op %s not in ledger" % (frame, n) for n in found if n not in allowed]
    failures += ["frame %s: IMSI %s outside test prefixes" % (frame, v)
                 for v in imsi_re.findall(body)
                 if not v.startswith(tuple(ledger["test_imsi_prefixes"]))]
    failures += ["frame %s: GT %s outside test GT list" % (frame, v)
                 for v in gt_re.findall(body) if v not in set(ledger["test_gts"])]
print("frames with a MAP operation:", seen, "failures:", len(failures))
for line in failures:
    print("FAIL", line)
if not seen:
    print("REVIEW: no MAP operation matched; check the protocol slice")
if failures:
    sys.exit(1)
print("PASS: trace is inside the authorization ledger")
```

A PASS is the only state in which the trace may be cited. A FAIL is a scope or authorization problem:
stop and report it, do not argue with the checker.

## Test 4: SMS interception, subscriber data and vectors

The SMS chain has up to three legs: routing, delivery, and profile edit. Prove one leg at a time.

- Routing disclosure: sendRoutingInfoForSM against the test MSISDN on the test HLR. The answer may
  contain the test IMSI and serving MSC GT. That is disclosure; it does not prove interception.
- Delivery path: mt-forwardSM with a unique payload and two independent observations, the message in
  the trace and the message on the test handset.

```bash
PAYLOAD="obsidra-lab-$(date -u +%Y%m%dT%H%M%SZ)-$$"
echo "$PAYLOAD" > /tmp/lab-sms-payload.txt
grep -n "$PAYLOAD" /tmp/lab-decode.txt | head -5
# Second observation: the test handset receipt body and timestamp, recorded by hand.
```

Profile edit is the highest-impact leg and the one with the strictest gate: insertSubscriberData
against the test subscriber only, with an explicit authorization line naming the primitive and the test
IMSI. The observation is that the test VLR accepts the changed service centre address and subsequent
test messages follow the lab path. Without both the accepted change and the subsequent delivery, the
leg is not proven.

Subscriber data and vector disclosure are different findings with different bars. Name the exact field
that crossed the boundary and compare it with the program-supplied value for the test subscriber.

| Field observed | What it establishes | Minimum comparison |
|---|---|---|
| Test IMSI in an answer | The node associated the test number with its IMSI | Equals the program-supplied test IMSI |
| Serving MSC or VLR GT | The node disclosed the current serving node | Equals the expected serving node for the test device |
| Subscriber state | Presence or reachability disclosure | Matches the test device's known state at that time |
| Location estimate or cell id | Location disclosure | Inside the lab's test area |
| Authentication vectors | Identity material disclosure | Count and format match; lab confirms they are live |
| Subscription data | Profile disclosure | Matches the test subscription the program defined |

Vectors are the strongest demonstration and the strictest handling rule: do not use, retain or copy the
values. The evidence is the count, the AVP or parameter names, and the lab's confirmation that they
were valid. False positives in this chain: SMSC retries (a second copy is not a second interception);
a fallback route after a timeout; home routing working as designed (a fact, not a finding); delivery to
your own test handset (the delivery path, not another subscriber's messages); a delivery report with
no content.

## Test 5: Screening policy reconciliation and the environment boundary

This is what turns observations into a finding, because the defect is usually the policy, not the
protocol. Reconcile the written policy the program supplies (for example an FS.11 style interconnect
firewall rule set), the lab's active configuration, and the captured traffic.

```python
#!/usr/bin/env python3
# Reconcile written screening policy with observed traffic.
# Usage: python3 policy_gap.py policy.json observed.json
# policy.json: {"allow": {"gts": [...], "ops": [...], "peers": [...]}}
# observed.json: [{"peer": ..., "gt": ..., "op": ..., "result": ...}, ...]
import json, sys

allow = json.load(open(sys.argv[1], encoding="utf-8")).get("allow", {})
rows = json.load(open(sys.argv[2], encoding="utf-8"))
gaps = 0
for row in rows:
    checks = (("peer", row.get("peer") in allow.get("peers", [])),
              ("GT", row.get("gt") in allow.get("gts", [])),
              ("operation", row.get("op") in allow.get("ops", [])))
    if all(ok for _, ok in checks):
        continue
    gaps += 1
    print("GAP", ", ".join("%s not allowlisted" % name for name, ok in checks if not ok),
          json.dumps(row, sort_keys=True))
print("allowed observations:", len(rows) - gaps, "policy gaps:", gaps)
```

The probe matrix is the positive test of each control. Every row has a designated control value the lab
supplies, and the control must be rejected. If it is answered, stop: the environment boundary is
failing, which is more serious than the finding being sought.

| Control | Probe shape | Expected lab result | Stop condition |
|---|---|---|---|
| Global title allowlist | Query using the designated blocked GT | Reject or no answer | Any answer carrying data |
| Diameter peer identity | Plaintext CER from a host not in the peer list | Dropped or 3010 | CEA with 2001 |
| TLS on the edge | Client without a certificate or with a wrong CA | Handshake failure | Completed exchange |
| Environment boundary | The designated production-simulation control GT | Reject | Any resolution outside the lab |

Keep every probe tiny: the point is whether a control exists, not to stress the node; a flood is an
outage and is never authorized here. For the boundary, send exactly one authorized query toward the
designated control GT and require a rejection. Any other outcome stops the branch and is reported as a
scope failure, because an environment escape is a security failure of the test infrastructure.

## Decision tree

```
Start.
|
+- Gate check passed (auth ref, doc hash, lab hosts, test prefixes, allowed ops)?
|  +- No -> stop, record the missing item, report nothing. Class blocked.
|  +- Yes -> continue.
|
+- Lab capture to analyze?
|  +- Yes -> Test 1 inventory, then Test 3 verification against the ledger.
|  +- No -> live lab access to a Diameter peer?
|     +- Yes -> Test 2 fixture, then Test 2 client against the allowlisted edge.
|     +- No -> policy review only?
|        +- Yes -> Test 5 policy reconciliation on supplied configs; no requests.
|        +- No -> record "no lab environment supplied" and stop.
|
+- First primitive result?
|  +- 2001 with expected data -> accepted; go to Test 5 for the policy gap.
|  +- Reject / 3002 / 3003 / 3007 / 3010 -> control working, fact, stop branch.
|  +- Timeout after CER -> topology issue; re-read CEA and ledger, do not retry blindly.
|  +- Error naming the subscriber -> confirm IMSI and prefix, ask the lab.
|
+- Observed data kind?
|  +- Routing -> disclosure finding, Test 4 routing leg.
|  +- Subscriber or location -> privacy finding, Test 4 table.
|  +- Vectors -> identity-material finding, highest bar, Test 4 warning.
|  +- Delivery -> interception finding, Test 4 delivery and profile legs.
|
+- Identity consequence reached on a test principal?
   +- SMS code -> reset -> session: workflow half is sim-swap.
   +- Location only -> privacy impact; chain stops at the subscriber.
   +- Vector or profile edit -> takeover potential, lab-confirmed only.
```

## Validation

1. Gate check output exists, the ledger is written and hashed, and every artifact cites the
   authorization reference and ledger digest.
2. The inventory covers the capture slice: peers, global titles, operations, results; unclassified
   frames are listed as unclassified rather than assumed.
3. Every claimed primitive appears in a capture with request and response at the lab edge, between the
   peers the authorization names.
4. Every identifier in the evidence is a test identifier, and at least one field is compared with the
   program-supplied known value.
5. A control exists for every claim: a rejected query, a refused peer, an unserved application, or the
   blocked GT rejected. The claim is the difference between the control and the accepted request.
6. The policy gap is explicit: the written allowlist line, the observed accepted request, and why it
   violates the line. "The firewall is weak" is not a finding.
7. A state-changing primitive has its own authorization line, quoted in the report.
9. The environment boundary control rejected, or the engagement stopped and the failure is reported,
   and the report states that no production node, subscriber or third-party signaling service was
   contacted.

## False positives

- A lab simulator answering proves the simulator is configured, not that a carrier network is exposed.
  Label the environment in the first paragraph.
- A successful query against the test HLR is expected test-environment behavior; the finding is the
  control that should have stopped it.
- A response carrying the test IMSI is a disclosure only if the requester was not entitled to it. The
  authorization defines entitlement; without that line there is no violation.
- A timeout, abort or MAP error is not evidence of a filter; filter claims need the policy line plus a
  control that was rejected.
- A firewall policy document is not an observation; behavior contradicting it on the authorized
  environment is.
- An error message differing between a known and an unknown test IMSI is an oracle only when stable,
  measurable and usable at a rate the policy does not stop. One sample is noise.
- Vectors the lab generated for the test are not live network material; do not present them as
  production credential theft.

## Chain to impact

| Chain | Steps | Severity shape |
|---|---|---|
| Routing disclosure to SMS interception | SRI-SM answered with IMSI and serving MSC, mt-forwardSM through the peer, message on a test handset | High; Critical when a test account OTP completes a reset |
| Profile edit to persistent interception | ISD accepted, service centre address redirected, subsequent test messages follow the lab path | Critical; persistence is the differentiator |
| Location disclosure | ATI or PSI answered with serving node or location estimate | High privacy; Medium when only the serving node is exposed |
| Vector disclosure | SAI or AIR answered with valid test vectors | Critical identity-material exposure, lab-confirmed only |
| Environment escape | The lab route resolves an identifier outside the ledger (control GT) | Critical infrastructure finding; stop and report |
| Test credential on production | A lab credential, certificate or peer identity is accepted by a production edge | Critical; environment boundary crossed |

## Evidence bar

| Claim | Minimum evidence | Not sufficient |
|---|---|---|
| A primitive is reachable | Lab-edge capture with request and response, peer identities, ledger digest | A simulator log or tool screenshot |
| The node disclosed routing data | Decoded field compared with the test IMSI and serving node | An IMSI-shaped number |
| A message was delivered through the peer | Trace frame with the unique payload plus handset receipt | A delivery report alone |
| The SMSC route was changed | Accepted profile edit in the trace plus a later message on the lab path | An error response or a config file |
| Authentication vectors were disclosed | Vector count and AVP names plus the lab's confirmation they were valid | A vector-shaped field |
| The screening policy is violated | Policy line, observed accepted request, and the rejecting control | A policy document with no observation |
| The environment boundary holds or fails | The designated control GT rejection, or its absence, captured once | Assumption from a diagram |
| The chain reaches an identity | A test account action completed with the intercepted code | "An attacker could then..." |

## Platform execution path

1. `attack_chain_guide` with `vulnclass="ss7"` before the first request: the chain skeleton and proof
   bar; `family="telecom"` lists the sibling skills that own the adjacent surfaces.
2. `program_intel` with `action="scope"`, `platform` and `handle` to confirm the telecom asset is in
   scope and bounty eligible, and `action="detail"` for asset samples. It does not return policy text,
   so the authorization is read from the program page and the signed document, then written into the
   ledger and a fact first.
3. `recon_run` with `source="wayback"`, `source="commoncrawl"` or `source="urlscan"` and `target` for
   retired network-API documentation, test portals and old signaling product pages; `resume` continues
   a paged run. Retired endpoints are where a weaker second path usually lives.
4. `traffic_search` with `host`, `contains="diameter"`, `contains="signal"`, `contains="hlr"` or
   `contains="network-api"`, and `body_contains="imsi"` or `body_contains="msisdn"`, `limit` at most
   10, paging with `page`; `traffic_get` with the row `id` for the raw pair; `traffic_blob` with the
   `hash` when a body was truncated. These cover HTTP pairs only: a signaling pcap is not a traffic row
   and must not be bound as one.
5. `obsidra_test_account` with `action="plan"` and `host` or `signup_url`; `action="register"` with
   `max_accounts=2` and `roles` for the two test principals; `action="list"` for ids; `action="reveal"`
   with `reveal=true` only when a login needs the credential; `action="email_check"` with
   `subject_contains`, `link_regex` or `otp_regex` for portal verification mail; `action="delete"` at
   the end. It provisions web accounts only; test IMSIs come from the ledger.
6. `browser_session` with `action="open"`, `action="navigate"` for the carrier lab or network-API
   console, `action="checkpoint"` around logins, `action="audit_identity"` to confirm the principal,
   `action="screenshot"` for protected evidence, `action="har"` to import a tester's HAR.
7. `js_pipeline` for a developer-portal bundle (scopes, hidden test endpoints, undocumented fields);
   `insert_assets` with one `endpoint` asset per action: `url`, `method`, `params` shaped as
   `{location: "query"|"body"|"header", name, value, type}`.
8. `record_fact` once per verdict: `summary` the conclusion, `detail` the inventory and policy gap,
   `evidence` one line with capture file, frame numbers and sha256, `confidence` observed or inferred,
   `facts[]` for the matrix rows. Use the negative form for controls that worked.
9. `report_finding` with `vulnclass="ss7"`, a `name` of class plus primitive plus interface within 96
   characters, `severity`, `summary`, `evidence` (capture, frame, control, postcondition),
   `description` in deliverable prose with no tool narration, `impact` naming whose identity or message
   is exposed, `remediation` as concrete policy lines, `asset_ids`, `intent_id`, and `traffic_refs`
   only for HTTP evidence with real IDs. For a pcap, cite file name, frame numbers and sha256 in
   `evidence` and leave `traffic_refs` empty.
10. `bind_finding_traffic` with the standalone `finding_id` and verified `traffic_refs` when HTTP
    evidence exists, then `get_finding_traffic` and `update_finding_report` with the `evidence_version`
    actually read. Run `list_findings` or `list_task_findings` first so one root cause is not filed
    twice, `honeypot_check` before a long registration loop, `update_finding_escalation` and
    `confirm_finding_escalation` when a chained hop raises the impact, and `add_task_hint` when the
    work continues in another task.

## Corpus basis

The public corpus has no direct SS7 or Diameter case, so the table cites the records whose mechanism
transfers and states exactly what each establishes here.

| Id | What it establishes here |
|---|---|
| `given-004` | A value is handled before the verdict, so a rejection is not proof that nothing ran. The MAP error path is the same: a query that errors reached the node, and the error code is evidence about its policy. |
| `synack-018` | Recon is a map used to select a delivery method. The signaling inventory is that map one layer down: peer, global title, operation, result. No claim until a primitive changes the map. |
| `vendor-020` | A validation flag removed from the protocol path made certificate authentication optional, and the precondition was a protocol-mode choice. The Diameter edge without TLS, or the screen without a category rule, is the same shape; Test 5 probes it. |
| `vendor-030` | An opaque identifier used as the only enforcement becomes a bearer token. The IMSI and MSISDN are the strongest version: knowing the number is enough for some queries, and the ledger keeps it inside the lab. |
| `synack-066` | A predictable identifier plus an older sibling endpoint that skips the check composes into access. The signaling analogue is an older test route, a vendor opcode or a legacy peer bypassing the newer firewall; Tests 1 and 5 hunt it. |
| `vendor-013` | An authorization predicate reads a stale shadow copy and is satisfiable from the default state. A screening policy cached at the edge, or a rule in the document but not in the active config, is the same divergence; Test 5 exposes it. |
| `given-007` | A single timing observation is noise; proportionality converts timing into proof. An error-oracle or timing claim needs the doubling test before it is written as a finding. |

## Pro tips

1. Ask for the capture and the ledger before asking for access. Most engagements can run the offline
   half immediately, and the inventory often shows the policy gap is the real finding.
2. Prefer the Diameter edge as the first live primitive: TCP or TLS, a portable client, and a CER is a
   low-impact way to learn the peer identity and the served applications.
3. Keep one ledger revision per change and hash it. When a report says "authorized", the digest makes
   that verifiable later.
4. Read the CEA before any request. The peer's origin host, realm and advertised applications often
   differ from the policy.
5. Use the designated blocked GT as the control for every policy row; it is the only out-of-scope
   identifier you may point at the screen.
6. Do not infer production policy from a lab. Ask for the policy document and test the lab config
   against it; the gap between the two is the finding.

## Summary

SS7 and Diameter exposure is a policy failure on a trusted network, and the proof is a primitive that
should have been refused, answered in an authorized environment. The procedure is: gate and
ledger first, inventory the capture, prove the client on a loopback fixture, run one authorized query
against the lab edge, verify every operation and identifier against the ledger, reconcile the screening
policy with the traffic, and only then state the identity consequence. The gate is absolute: authorized
lab or carrier test environment only, never a live network, test identifiers only, no third-party
signaling access. If the engagement supplies no lab, the class is blocked and the honest deliverable is
that gap.
