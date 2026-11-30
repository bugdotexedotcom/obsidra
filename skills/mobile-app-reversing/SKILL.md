---
name: mobile-app-reversing
category: mobile
description: "A mobile app reversing procedure that turns an APK, AAB or IPA artifact into testable truth: decompile with jadx, apktool and androguard to recover hidden endpoints, feature flags and secrets, locate certificate pinning and exported components, identify React Native, Hermes, Flutter, Unity and Cordova bundles, use frida only when a device is available, then hand the recovered request protocol to live API tests."
aliases: ["mobile reversing", "app reversing", "apk reversing", "ipa reversing", "decompile apk", "hermes bundle reversing", "flutter reversing", "native library triage"]
depends_on: [android-dast-sast, ios-testing, mobile-api, decompilers]
---

# Mobile App Reversing

The app is the spec. A shipped client describes the server API more fully
than any document: endpoints the web UI never calls, required headers, a
request signer, feature flags and the staging host a release manager forgot.
Reversing recovers that client-side truth. It is an asset and protocol
discovery method: a decompiled tree is worth exactly the tests it enables.

This skill runs from an artifact you hold to a request you can reproduce.
Store acquisition belongs to `recon-mobile-apps`; start once a path and hash
exist. Command depth is in `references/mobile-static-and-dynamic.md`;
framework internals in `references/mobile-frameworks-and-protocols.md`.

## When to Use

- The program scopes a mobile app (store id, APK or IPA asset) and the API
  behind it is the target.
- A web surface exists but a mobile-only endpoint, header or client version
  is suspected; the differential is the finding.
- You hold endpoints but cannot replay them because a signature, header or
  client identity is unknown.

## When Not to Use

- The target is web-only, or the HTTP surface is mapped and cheaper: finish
  the API tests, reverse only a blocker.
- The program forbids app analysis, decompilation, repackaging or emulator
  use. Read the policy before unzipping anything.
- The app is a thin WebView or Cordova shell: treat it as a web target and
  hand it to `js-analysis`.

## Inputs and Preconditions

1. `program_intel` with `action=scope` for app identifiers, eligible asset
   types, max severity and any app-testing clause.
2. An artifact you may hold (APK, split set, AAB, IPA) with SHA-256 and
   source recorded.
3. A device only if one is reachable: a session mobile MCP device (billed;
   allocate with operator agreement) or an operator-supplied device. Mode S
   needs none.
4. The capture proxy, read back with `traffic_search` and `traffic_get`.
5. The shipped chain: `jadx`, `apktool`, `aapt`, `androguard`, binutils,
   `keytool`, `node`, `python3`, `rg`, `unzip`. Not shipped: frida,
   objection, adb, ghidra, bundletool, blutter, hermes tools, Il2CppDumper.
6. Two test accounts from `obsidra_test_account`; one is not a differential.

## Mode S and Mode D

The static mode is the default. **Mode S (static)** needs no device, no
frida, no adb; it recovers endpoints, secrets, flags, components and
protocol shapes, and most bounty value lives there. **Mode D (device)**
needs frida, a matched frida-server or Gadget, objection, adb, a rooted or
debuggable target, or a reachable real device. Every Mode D step states its
prerequisite and fallback; when it is absent, record the blocked verdict,
not coverage.

| Artefact | Mode S with shipped tools | Mode D remainder | Record |
|---|---|---|---|
| `classes*.dex` | jadx/apktool/androguard: source, sinks | runtime values | decoded path |
| `lib/*.so` | readelf/objdump/strings: exports, literals | decompile, JNI map | fingerprint |
| RN bundle | plain: node and rg; Hermes: strings | hbctool, hook | magic + version |
| `libapp.so` | strings: object-pool URLs, tokens | blutter, TLS bypass | strings only |
| IPA | unzip, `plistlib`: plist, schemes | decrypted Mach-O | cryptid |

## Step 1 - Identity and set assembly

Acquisition is owned elsewhere: for store listings, mirrors and supplied
builds follow `recon-mobile-apps`. Before any decode, prove what you hold.

- Hash it: `shasum -a 256 app.apk` (python3 `hashlib` when shasum is absent); `aapt dump badging app.apk` gives package,
  versionCode and permissions.
- A split set is a zip of APKs (`.xapk`, `.apks`, `.apkm`); unzip it and
  identify each member. The ABI split holds `lib/`, so a base-only decode
  misses native libraries and density resources.
- APKEditor and bundletool are not installed: an installable APK is an
  operator step (`APKEditor.jar m`, `bundletool build-apks
  --mode=universal`), and without it decode each split and union results.
- An AAB is a build container, not the served artifact: read it as a zip
  (`base/manifest/`, `base/dex/`, `base/lib/`); feature modules can be
  absent. An IPA is a zip too: parse `Payload/*.app/Info.plist` with
  python `plistlib`; store binaries are usually FairPlay-encrypted and no
  `otool` or `codesign` exists, so iOS static work stops at plist and
  strings.
- `unzip -l app.apk | grep lib/` lists ABIs; work arm64-v8a. Hold two
  versions when possible, current plus one old (plain JS before Hermes,
  removed host, pre-fix behavior); hash both.
- Backup extraction is Mode D: `adb backup` excludes API 31+ apps and
  `run-as` needs a debuggable build. Without a device, `allowBackup` and
  `dataExtractionRules` are the static facts; never claim backup content.

## Step 2 - Static ladder

Run in a task work directory; each rung is cheap and each can stop the plan.

1. Manifest truth: `apktool d -f -o decoded app.apk` decodes the merged
   manifest, resources and smali; in a split set, union the manifests.
2. Source: `jadx -d jadx-out --deobf --show-bad-code app.apk` (`-r` for code
   only). Empty output is a packer signal, not an empty app; androguard
   under `python3` is the structured fallback (`APK(path)`).
3. Surface: exported activities, services, receivers, providers, intent
   filters, schemes and hosts, `networkSecurityConfig`, `usesCleartextTraffic`,
   `debuggable`, `allowBackup`; components to `android-exported-components`.
4. Resource sweep: `res/values/strings.xml`, `res/xml/`, `res/raw/`,
   `assets/`, `google-services.json`. `rg -n -S` for `api`, `key`,
   `secret`, `token`, `staging`, `internal`.
5. String sweep, app namespace first, vendored libraries excluded: endpoints
   (`rg -o 'https?://[^"'"'"' <>]+'`), then hosts and paths, then header
   names (`X-Sign`, `X-Client`, `X-App-Version`, `User-Agent`), the sign of
   a customized protocol.
6. Native triage, by size then symbols: `readelf -W --dyn-syms libx.so | grep -E
   'JNI_OnLoad|Java_'`, `objdump -T libx.so | grep Java_`, `strings -n 6
   libx.so | rg -i 'frida|magisk|pin|hmac|sha256'`. Absent `Java_*` exports
   mean dynamic registration, located by Mode D or a decompiler not shipped.
7. Pinning and debug facts: `pin-set` in the network config, OkHttp
   `CertificatePinner`, a custom `TrustManager`, an inlined pin hash in
   smali, `setWebContentsDebuggingEnabled`, `debuggable`. They predict that
   capture fails; they are not a finding.
8. Secret triage: public client identifiers (Firebase API key, Sentry DSN,
   CodePush key, OAuth client id) versus server-authoritative secrets
   (cloud keys, private keys, database URLs). The first needs authority
   testing; the second goes to `source-secret-detection`, which owns the
   class and the liveness check.

Fallbacks: a failed jadx is a packer or bad-zip question, not encryption,
so check entry counts; a tiny `classes.dex` beside a large
`.so` is a loader app, so record it.

## Step 3 - Identify the framework before reading further

`unzip -l app.apk` plus a grep for `index.android.bundle`, `libflutter`,
`libapp.so`, `libil2cpp`, `global-metadata`, `assets/www`, `assemblies/`
decides the next path. The full tree is in
`references/mobile-frameworks-and-protocols.md`; headline rules:

- React Native: the bundle is plain minified JS (read with node and rg) or
  Hermes bytecode (magic `c6 1f bc 03`, `strings` only until an operator
  runs hbctool or hermes-dec). An old version often ships plain JS.
- Flutter: `libflutter.so` plus `libapp.so`; AOT-snapshot strings carry
  URLs, tokens and paths, but names need blutter, not shipped. A
  `kernel_blob.bin` is a debug build: read it first.
- Unity: `libil2cpp.so` plus `global-metadata.dat`; the metadata file is a
  literal string table and often yields endpoints without Il2CppDumper.
- Cordova or Capacitor: `assets/www/` is the whole web app; hand it to
  `js-analysis` and stop native work. Xamarin or MAUI: `assemblies/`; no
  .NET decompiler exists, so record blocked and keep `strings` output.

## Step 4 - Dynamic work, only behind its prerequisite

Each step states what it needs and what to do without it.

- **Attach or spawn.** Prereq: reachable device and frida CLI matched to
  frida-server; `frida -U -f pkg -l hook.js --no-pause` for early hooks,
  attach late (`-n pkg`) when spawn is detected. Frida 17 dropped the
  built-in Java bridge, so scripts bundle frida-java-bridge or do nothing.
  objection wraps the basics: `objection -n pkg start`, `android
  sslpinning disable`, `android root disable`. Fallback: ship the hook as
  an operator script plus jadx evidence of the class; record "Mode D not
  available".
- **Hook the crypto output, not the algorithm.** Prereq: frida; intercept
  `Cipher.doFinal`, `Mac.doFinal` and `MessageDigest.digest`, log the
  return, always returning the original. Do not reimplement crypto before
  one correct output is seen. Fallback: name the scheme and key source in
  jadx; hand reconstruction to `client-protocol-reversing`.
- **Signing oracle for a native or VM signer.** Prereq: frida and a live
  app; export a sign function over RPC and drive it from Python, one batch
  per session. Fallback: replay a captured signed request from `traffic_get`
  read-only, and record mutation blocked.
- **JNI registration map.** Prereq: frida; trace `RegisterNatives` in libart
  for method-to-offset pairs. Fallback: `readelf --dyn-syms` and absent
  `Java_*`; without a decompiler the offsets stay unknown, so record the
  native boundary blocked.
- **Packed or runtime-decrypted code.** Prereq: frida and root to dump DEX
  or decrypted `.so`. Fallback: static shell; packed DEX is a recorded stop.
- **Root, emulator and integrity stubs.** Prereq: frida; stub Java-side
  checks (`isDeviceRooted`, `isDebuggerConnected`, `isFridaDetected`) and
  keep an unmodified copy. Fallback: enumerate them statically; a local
  stub never bypasses server-side attestation.

## Step 5 - iOS specifics

- Layout: `unzip -q app.ipa`; `Payload/App.app` is the bundle,
  `PlugIns/*.appex` extensions, `embedded.mobileprovision` the profile.
- `Info.plist` is binary; parse with python `plistlib` (no `plutil`). Read
  `CFBundleURLSchemes`, `LSApplicationQueriesSchemes`, `NSAppTransportSecurity`
  and `associated-domains`.
- Mach-O: without `otool`, read `LC_ENCRYPTION_INFO_64` with a small
  `python3` script; `cryptid 1` means FairPlay-encrypted, so static work is
  blocked until a decrypted build exists.
- Entitlements live in the code signature, not the profile, and neither
  `codesign` nor `security` exists here. `strings` recovers keys as leads;
  mark the formal entitlement set unverified.
- Universal links: fetch `/.well-known/apple-app-site-association` from a
  scoped host (Apple also serves it from its CDN); the path list is the
  routing spec. Hand it to `mobile-deep-link-hijacking`.
- Keychain, preferences and containers are Mode D (pymobiledevice3 or a
  jailbroken device). Pull the container before frida: preferences plist,
  Application Support, Caches. Fallback: no container access, no storage
  claim. `ios-testing` owns class depth.

## Step 6 - Protocol and hidden surface

- App versus web differential: send the same business action through the
  app and the web client and compare authorization, rate limits and version
  gates. A 401 or 403 difference is expected; only a data difference is a
  finding. `traffic_search` for the web twin, `traffic_get` for both.
- Mobile client shape: replay with the web session, then with a mobile user
  agent and the recovered `X-Client-*` and version headers, and note which
  combination is accepted. A normalization difference is worth recording.
- Version downgrade: request as an old client where the server accepts a
  version header, or install an old build (Mode D). Old builds keep old
  hosts, signing schemes and weaker checks; the test is of the server.
- Hidden surface: staging hosts from strings, flags and entitlements that
  gate server behavior, deep links that call privileged actions, debug menus,
  update-channel metadata. Test only hosts inside scope; the rest is an
  observation.
- Signing as a gate: a recovered signer turns replay into mutation. Prove
  one mutated request reaches the server; never report the scheme itself as
  a finding. GraphQL, gRPC-Web and binary frame shapes are in
  `references/mobile-frameworks-and-protocols.md`.

## Step 7 - Prove the mobile endpoint is usable

An extracted endpoint is a lead until it answers a request; this step fails
silently when skipped.

1. Replay through the capture proxy with the web session and with no auth,
   and compare status, body shape and headers against the web client's
   version of the same action.
2. If the server enforces a mobile client, supply the recovered identity:
   client id and secret, an app-issued token from a captured exchange, the
   required user agent, platform and version headers.
3. If attestation gates it (Play Integrity, App Attest, device binding) and
   no valid token exists, stop: record an unverified lead, note the gate,
   and test what is reachable without it. Never claim it was tested and
   never forge a live user's attestation.
4. Only a live-checked endpoint becomes an `endpoint` asset via
   `insert_assets`; before that, record a fact with `record_fact` carrying
   the decoded path and proof state.

## Step 8 - Handoff: reversing record to assets and findings

Write one reversing-artefact record for every downstream claim: `artifact`
(sha256, kind, source, version, package id), `framework` and `mode` (bundle
path, S or D), `recovered` (endpoints, schemes, components, flags, secrets
triaged), `proof` (hypothesis, checked live, or blocked with reason) and
`owner` (the consuming skill).

- New hosts become candidate assets only after a live check:
  `insert_assets`, then `list_assets` and `list_untested_assets` so they
  enter the denominator.
- Secrets are triaged, never pasted: `source-secret-detection` for the
  class, liveness and blast radius.
- A bypass is a finding only with impact and a reproducible request; the
  pinning bypass itself is an obstacle overcome. Record with `record_fact`
  and `report_finding`, bind the exchange with `bind_finding_traffic`, keep
  decoded path plus artifact hash.
- Hand the protocol to `mobile-api` for auth and pinning behavior, to
  `api-recon` for endpoint reconciliation, and to
  `client-protocol-reversing` when the signer must be reconstructed.

## Worked Example - one APK to one reproduced request

1. A program supplies `com.example.shop` build 412 and older build 388.
   `shasum -a 256` and `aapt dump badging` give hashes, versionCode and target
   SDK; both go in the record.
2. `unzip -l` shows a split set and `lib/` exists only in
   `config.arm64_v8a.apk`; jadx runs on base and ABI split together, and
   `apktool d` decodes one exported activity on a custom scheme.
3. Greps find `https://api.example.com/v3/` (public),
   `https://stg-api.example.com/v2/` and an `X-Sign` header in an OkHttp
   interceptor calling a native `sign` method.
4. No `Java_*` export exists in the `.so`, so the method is dynamically
   registered. Device plus frida is absent, so the signer is recorded
   blocked and a captured signed request is the read-only replay fallback.
5. `stg-api.example.com` is in scope: a GET to `/v2/orders` with the web
   session returns 401, and with the recovered `X-Client` and version
   headers returns 200 with a thinner object than the web route.
6. The mobile object omits a tenant field the web route includes. A second
   account from another tenant replays its identifier and receives the
   other tenant's order: confirmed server-side.
7. `insert_assets` registers the endpoint; `record_fact` carries artifact
   hash, decoded path, header shape and the proof; `report_finding` binds
   both exchanges. The record marks the signer blocked, so nobody later
   claims the signed path was tested.

Fallback ladder: wrong artifact, assemble the split set; empty decode, a
packer or wrong split; readable bundle, endpoints; Hermes or Flutter,
strings-only endpoints plus a blocked note; no device, a static signer
boundary and replayed requests; no attestation token, a lead not a test.

## Anti-Patterns and False Positives

- `strings app.apk` as a secret scan: the APK is a zip, so the strings are
  compression noise. Decode first, then strings per `.dex` and `.so`.
- Certificate pinning reported as a vulnerability: a bypass proves nothing
  unless a real request behind it is wrong.
- A public-by-design key reported as a secret: Firebase, Sentry, CodePush
  and OAuth client ids are identifiers until authority is proven.
- A secret value pasted into a fact, report or hint. Record location, class
  and fingerprint, never the value.

## Stop Rules and Scope

Stop and write the record when: the protocol is reproduced and mutable; a
fingerprint answers the question; the app is a thin WebView; the rest needs
a packed binary, a virtualized signer or a missing decompiler; the program
excludes app analysis, emulator use or repackaging; or the next step would
touch a host outside scope, defeat a real user's protection, or extract data
beyond a test account. Never redistribute the artifact, never bypass
protections for unauthorized access, and never treat a client-side control
as the vulnerability.

## Handoff and Related

Component classes: `android-exported-components`, `android-dast-sast`.
Links: `mobile-deep-link-hijacking`; bridges: `mobile-webview-security`.
API auth: `mobile-api`; endpoints: `api-recon`, `recon-mobile-apps`.
Signing: `client-protocol-reversing`, `request-signing-replay`,
`traffic-to-client`. Secrets: `source-secret-detection` (class and
liveness). Hooks: `mobile-runtime-instrumentation`,
`mobile-local-storage`. iOS: `ios-testing`; artifacts: `decompilers`.
Stops: `hunting-decision-logic`.

## References

- `references/mobile-static-and-dynamic.md`: artifact handling, the
  jadx/apktool/aapt/androguard ladder, manifest and native triage, secrets
  and endpoints, dynamic hooking, pinning and root bypass, no-device ladder.
- `references/mobile-frameworks-and-protocols.md`: React Native, Hermes,
  Flutter, Unity il2cpp, Cordova, Xamarin, iOS internals, protocol
  extraction, app-versus-web differential, downgrade and hidden surface.
