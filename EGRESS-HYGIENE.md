# Egress & browser-identity hygiene

How Outbound assessment traffic is made to look like ordinary consumer traffic, and how to
verify it. Three layers, each with a proof you can run.

## 1. Exit IP rotation (host service on `:18080`)

`~/.obsidra/egress/gateway.py` is a self-healing HTTP/HTTPS→SOCKS5 rotating gateway.
Upstreams live in `~/.obsidra/egress/upstreams.txt` (mode `0600`, host only, never committed):

```
socks5://127.0.0.1:1081                                   # SSH -D tunnel
socks5://127.0.0.1:1082                                   # SSH -D tunnel
socks5://<user>:<pass>@<ip>:<port>                        # authenticated SOCKS5
```

Round-robin per connection, failed exits ejected for 15s, hot-reload on file change.
`OBSIDRA_EGRESS_NO_DIRECT_FALLBACK=1` (set in the LaunchAgent) makes the gateway fail closed
with `502` instead of leaking the operator's real IP when every exit is down.

Verify:

```bash
for i in $(seq 1 8); do curl -sS -x http://127.0.0.1:18080 https://api.ipify.org; echo; done | sort | uniq -c
```

## 2. Browser identity (User-Agent)

One canonical identity in `requestpolicy.DefaultAssessmentUserAgent`, a realistic pool in
`uapool`, and the same pool baked into the image at `/etc/obsidra/user-agents.txt` for the
`curl`/`wget`/python wrappers. The container files are shipped by `docker/deploy-overlay.sh`
so a binary-only redeploy can never leave a stale pool behind.

Every request passing through the recording proxy is sanitized by
`requestpolicy.SanitizeOutboundHeaders` immediately before it leaves:

- replaces missing, library-default, **HeadlessChrome**, scanner, and platform-named
  User-Agents with the assessment identity;
- rewrites `Sec-Ch-Ua*` headless brands to `Google Chrome`;
- strips `Via`, `Proxy-Connection`, and `X-Obsidra-*` leak headers.

Program-mandated researcher headers/suffixes (`applyHostPolicyHeaders`) are applied **after**
sanitization, so a program rule always wins.

`IsScannerUserAgent` matches what the shipped tools **actually emit**, not what they are
called: ffuf sends `Fuzz Faster U Fool v2.1.0-dev`, httpx/nuclei send
`<name> - Open-source project (github.com/projectdiscovery/...)`. A prefix-only check let a
live ffuf User-Agent reach a target; `requestpolicy/sanitize_test.go` pins these strings.

Verify:

```bash
docker exec obsidra-obsidra-1 curl -sS -k -x http://127.0.0.1:8788 \
  -A 'Fuzz Faster U Fool v2.1.0-dev' https://httpbin.org/headers
# expect a normal Chrome UA, no ffuf
```

## 3. Naming (accounts, files, payloads)

`account.GenerateHumanEmailLocal()` derives ordinary consumer local-parts
(`daniel.brooks412`, `hchen_83`, `mreed217`) instead of random alphanumeric tokens.
`agent.humanNamingGuidance` is appended to every agent system prompt (worker, planner,
main agent, auto, standalone pentest, mobile pentest) and bans scanner vocabulary
(`obsidra`, `pentest`, `hacker`, `poc`, `exploit`, `canary`, `ws-probe`, ...) in filenames,
form fields, comments, and headers, while requiring realistic everyday filenames.

## Verification suite

```bash
go test ./requestpolicy ./account ./agent -count=1     # identity + naming regressions
go test ./... -count=1                                  # full suite
./docker/deploy-overlay.sh /tmp/obsidra-<version>       # image carries UA files
```
