---
name: mobile-runtime-instrumentation
category: tooling
aliases: ["frida", "objection", "android-instrumentation", "ios-instrumentation", "runtime-hooking"]
description: Use when an authorized Android or iOS build is available on a test device and traffic, storage, or crypto must be observed at runtime - Frida hooking, objection workflows, TLS-unpinning, and keylog/keystore interception with scope discipline
depends_on: [android-exported-components, mobile-local-storage]
---

# Mobile Runtime Instrumentation

Static analysis tells you what the app *contains*; runtime instrumentation
tells you what it *does* with your input and your secrets. The full reversing ladder (static modes, framework extraction, device prerequisites and
fallbacks) is owned by **mobile-app-reversing**; this skill covers the runtime session itself.
On an authorized
test device with the engagement's build, hook the process: watch TLS keys
leave the keystore, watch pinning checks succeed or fail, watch token storage
writes, and watch the hidden request-signing step no proxy ever sees. This
skill is the tooling playbook and the discipline; the vulnerability classes
it feeds (`mobile-api`, `mobile-local-storage`, `authentication-jwt`) own the
findings themselves.

## Capability Gate (read before planning)

This file has no runnable path in the shipped image. Everything in it is the device
run the mobile skills call Mode D; the static-only mode they call Mode S is the
fallback ladder below. Two prerequisites must both hold, or the work is blocked:

1. **A reachable device.** Either an operator-supplied device exposed over the
   network (`frida -H <host>:<port> -f <bundle>`, with the operator running a
   matching `frida-server` on the device), or a real device allocated from the
   `mobile` MCP remote fleet (billed, and only after the operator approves the
   allocation). This image has no local device, no `adb` and no USB bridge.
2. **A Frida client on the host.** `frida`, `frida-ps`, `frida-tools` and
   `objection` are NOT installed in this image; they are operator-install only
   (`pip install frida-tools objection`, which needs egress), and the client version
   must match `frida-server` on the device.

When either is missing, record the verdict and take the static fallback ladder: do
not write a hook step you cannot run.

```text
blocked: no reachable device and no frida/objection in this image -
runtime instrumentation not run; static analysis only
```

## Static Fallback Ladder (when the gate is blocked)

1. `decompilers`: `jadx`/`apktool` on the APK, `unzip` + `jadx` on a JAR/AAR, for the
   class map and the framework seams the hook step would have enumerated.
2. `binutils`: `strings`, `objdump -T`, `readelf -d` on the `.so` files for exported
   JNI symbols and crypto libraries (no decompiler, no debugger, no runtime state).
3. `traffic_search`/`traffic_get`: what the app actually sent, from recorded traffic;
   a captured signing input or an unpinned endpoint needs no hook.
4. `mobile-api` and `mobile-local-storage`: the class questions a hook would answer
   are often answerable from a decoded tree plus the server side.

Only the static steps may be claimed as coverage. Anything that needed the device
stays "not tested: no device" in facts and in the closing summary.

## Preconditions

- An authorized build (the engagement's app, a lab build, or your own test
  app) on a rooted Android emulator/device or jailbroken/developer-mode iOS
  device the engagement provides.
- The device runs inside the engagement scope: instrumentation output is
  reconnaissance on *your* session of the app, never on other users.
- Frida server (matching version) on the device; `frida-tools` on the host
  (pip). objection (`pip install objection`) wraps the common flows. Neither is in
  this image: see the capability gate above, and treat the rest of this file as the
  procedure for a gated Mode D run.

## Workflow

### 1. Attach and enumerate

```
# Gate passed only: neither frida-tools nor objection is installed in this image
frida-ps -Ua                      # list running apps on the device
objection -g com.target.app explore
```

In the objection REPL: `android hooking list classes`,
`ios hooking list classes`, search for the classes that matter:
`*Pin*`, `*Certificate*`, `*SSL*`, `*KeyStore*`, `*Token*`, `*Sign*`,
`*Encrypt*`, and the app's own namespace (`com.target.*`). The class map is
the menu of what to hook.

### 2. TLS unpinning

```
objection -g com.target.app explore
> android sslpinning disable      # or: ios sslpinning disable
```

Then route the device through the platform's recording proxy and confirm the
app's traffic appears (`traffic_search` after use). When the generic bypass
fails (custom pinning, a second layer), hook the specific check:

```
frida -U -f com.target.app -l unpin.js --no-pause
```

Write `unpin.js` against the enumerated class (override the verify method to
return true). The finding this produces is the traffic visibility itself —
and any *unpinned* endpoint you discover (certificate pinning absent on some
hosts) is its own reportable observation.

### 3. Watch the hidden calls (signing, crypto, tokens)

Hook the crypto and storage seams and log arguments/results to the task work
directory:

| Hook seam | What it reveals | Class fed |
|---|---|---|
| `javax.crypto.Cipher.doFinal` / `CCCrypt` | Plaintext before/after encryption: token contents, PII | `cryptographic-weaknesses`, `authentication-jwt` |
| `Mac.doFinal` (HMAC) | The signing input and key material for request signing | `request-signing-replay` |
| `KeyStore`/`SecureKeyChain` get/set | What secrets are stored and under which alias | `mobile-local-storage` |
| `SharedPreferences`/`UserDefaults` writes | Token/flag storage (persisted session state) | `mobile-local-storage` |
| OkHttp/URLSession request builders | Full outbound requests incl. headers no proxy saw | `mobile-api` |
| Root/jailbreak/integrity checks | The tamper-detection surface (and its bypassability) | hygiene/report as defense observation |

objection shortcuts: `android hooking watch class_method <m> --dump-args
--dump-return`, `ios hooking watch ...`; for bulk capture use a small Frida
script per seam rather than dozens of REPL commands.

### 4. Reproduce the server-visible behavior

Every hook discovery becomes a *server-side* test through the proxy: the
signing input you captured lets you forge/replay requests; the token storage
format tells you which leak class applies; the plaintext before encryption
shows what a `insecure-file-uploads`-style export would carry. The device is
the microscope; the findings live on the API side.

## Scope and Safety Discipline

- Instrument only the engagement's build and accounts; hooks run in *your*
  session. Keylog-style hooks on password fields are legitimate for your own
  test account login — the captured artifact is your password and must be
  redacted from reports.
- Frida scripts and hook logs live in the task work directory; referenced by
  findings as evidence pointers.
- Dumping class internals of third-party SDKs is fine; publishing their
  internals is not — findings quote only what the target app does with them.
- Root/jailbreak detection bypass evidence is reported as a *defense*
  observation (detection bypassable) rather than a vulnerability by itself.

## Proof Minimum

- The hook transcript: the seam, arguments/results logged (secrets redacted
  to shapes/lengths in the report body).
- The downstream server-side effect, reproduced through the proxy and bound
  as a finding (e.g., replayed signed request accepted with the captured
  signature input).
- The control: the same flow without the hook showing nothing (proves the
  hook captured app behavior, not framework noise).

## Common Failures and Fixes

| Symptom | Cause | Fix |
|---|---|---|
| App crashes on attach | Anti-tamper on Frida server port/name | Rename server binary, use `frida-server -l 127.0.0.1` + adb reverse, or spawn-mode `-f` with early hook |
| sslpinning disable no effect | Custom pinning implementation | Enumerate and hook the specific class; check native pinning (BoringSSL hooks) |
| No classes found | Obfuscated names (ProGuard/R8) | Hook by framework seams instead; strings/`strings.xml` and native-lib enumeration to find the real names |
| Hooks fire but arguments unreadable | Non-serializable objects | Dump `.toString()`/byte lengths; hook the seam one layer up |
| Emulator detected by app | Integrity checks | Engagement-provided physical test device; report detection as defense observation if it blocks testing |

## Chains

Per `attack_chain_guide` per class: captured signing input →
`request-signing-replay`; observed token storage → `mobile-local-storage` →
export/backup leak classes; unpinned endpoint → direct API testing
(`mobile-api`); plaintext pre-encryption → `cryptographic-weaknesses` when
the cipher/mode misuse is the finding.

## Related Skills

- `mobile-api` (the server-side surface this uncovers)
- `mobile-local-storage` (storage findings the hooks reveal)
- `request-signing-replay` (signing-input payoff)
- `android-exported-components`, `android-dast-sast` (the static siblings)
