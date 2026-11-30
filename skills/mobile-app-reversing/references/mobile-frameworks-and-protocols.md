# Mobile frameworks and protocol extraction reference

This file is the framework decision tree and the protocol half of `SKILL.md`. For every framework it
states what the shipped tools can recover, what needs an operator-installed tool, and what the honest
limit is when that tool is absent. Protocol sections assume the traffic is already visible; section 8
covers what to do when it is not.

## 0 - Fingerprint before reading

`unzip -l app.apk` plus one grep decides the lane:

| Fingerprint | Framework | Shipped path | Operator tool | Honest limit |
|---|---|---|---|---|
| `assets/index.android.bundle` | React Native | `file` magic, `strings`, rg | hbctool or hermes-dec for Hermes | Hermes bytecode gives strings only |
| `libflutter.so` + `libapp.so` | Flutter | strings, readelf, rg | blutter for names; reFlutter for TLS | no function names without blutter |
| `libil2cpp.so` + `global-metadata.dat` | Unity | strings on metadata | Il2CppDumper / Il2CppInspector | metadata may be encrypted |
| `assets/www/` + `cordova.js` | Cordova / Ionic | full web source | none needed | none, treat as web |
| `libmonodroid.so` + `assemblies/` | Xamarin / MAUI | strings, unzip | pyxamstore, ILSpy | no .NET decompiler in image |

## 1 - React Native and Hermes

Files: `assets/index.android.bundle` (the JS), `libhermes.so`, `libreactnativejni.so`, and often
`assets/index.android.bundle` under a different name in older builds.

```bash
unzip -l app.apk | grep -E 'bundle|hermes|reactnative'
unzip -o app.apk assets/index.android.bundle -d rn
file rn/assets/index.android.bundle
xxd -l 8 rn/assets/index.android.bundle
```

Magic `c6 1f bc 03` means Hermes bytecode; the next bytes carry the HBC version. If the file reports ASCII
or UTF-8 text, it is minified JavaScript and fully readable after formatting.

Plain bundle path: read it without a formatter.

```bash
rg -n -o 'https?://[^"'"'"' <>]+' rn/assets/index.android.bundle | sort -u

rg -n 'CodePush|DeploymentKey|Sentry\.init|firebaseio|AIza[0-9A-Za-z_-]{30,}|AKIA[0-9A-Z]{16}' rn/assets/index.android.bundle
```

Hermes path: `strings` still recovers endpoints, header names and keys because the string table is
present, but control flow, guards and signing logic are not readable.  The cheapest path is often version downgrade:
React Native used Hermes as the Android default only from 0.70 onward, so an older build of the same app
frequently ships plain JavaScript.

 Hand bridge classes to
`cross-platform-bridge-security` and WebView usage to `mobile-webview-security`.

## 2 - Flutter

Files: `lib/arm64-v8a/libflutter.so`, `lib/arm64-v8a/libapp.so`, `assets/flutter_assets/`, and for debug
builds `assets/flutter_assets/kernel_blob.bin` plus `isolate_snapshot_data`/`vm_snapshot_data`.

```bash
unzip -l app.apk | grep -E 'libflutter|libapp|flutter_assets|kernel_blob'
strings -n 6 lib/arm64-v8a/libflutter.so | rg -m3 '^[0-9]+\.[0-9]+\.[0-9]+'
strings -n 6 lib/arm64-v8a/libapp.so | rg -i 'https?://|api|token|secret|bearer|stripe|supabase'
```

`kernel_blob.bin` present means a debug build: the Dart kernel is there to read and the AOT snapshot is
not needed. Release builds carry only the AOT snapshot in `libapp.so`.

`libapp.so` strings are the Dart object pool: string literals, URLs, header names, sometimes keys and JSON
field names. That is the recoverable part in this image. Symbol names, class names and method boundaries
need blutter (or a Dart SDK build to compile it), which is not shipped; without it, do not claim
decompiled Dart logic.

Flutter's traffic behaviour matters for scheduling: Dart's HTTP stack ignores both the system proxy and
the system CA store, so a proxy that works for every other app shows nothing here. The three routes are an
engine swap (reFlutter patches `libflutter.so` and repacks), a runtime hook of the BoringSSL verifier
(pattern scan, replace return with 1), or a codeshare script. All three are Mode D.

`dump.dart` from a patched engine lists method names with offsets relative to the Dart instructions image
(`_kDartIsolateSnapshotInstructions`, newer `_kDartSnapshotText`), not the ELF base; using the wrong base
is the classic Flutter hook crash.

Bridge recon from the Java side, which needs no device:

```bash
rg -n -S 'MethodChannel|EventChannel|BasicMessageChannel|plugins\.flutter\.io|invokeMethod|setMethodCallHandler' jadx-out/
```

## 3 - Unity il2cpp

Files: `lib/arm64-v8a/libil2cpp.so`, `assets/bin/Data/Managed/Metadata/global-metadata.dat`, plus
`libunity.so` and Unity asset bundles.

```bash
unzip -l app.apk | grep -E 'il2cpp|global-metadata|unity'
strings -n 6 assets/bin/Data/Managed/Metadata/global-metadata.dat | rg -i 'https?://|api|token|secret'
readelf -W --dyn-syms lib/arm64-v8a/libil2cpp.so | head -40
```

`global-metadata.dat` is largely a string and name table, so endpoints, header names and error strings
often come out with `strings` alone. Mapping those strings to C# methods needs Il2CppDumper or
Il2CppInspector, neither shipped; metadata version mismatch (Unity 2021, 2022, 6) and encrypted or
obfuscated metadata defeat even those tools.

## 4 - Cordova and Capacitor

`assets/www/` is the entire web application, `assets/www/cordova.js` and `cordova_plugins.js` list the
native bridge, and `res/xml/config.xml` holds allowlist and navigation policy. Capacitor keeps
`assets/public/` and `capacitor.config.json`.

```bash
unzip -o app.apk 'assets/www/*' -d cordova
rg -n -S 'api|token|secret|http' cordova/assets/www/ | head -50
rg -n 'allow-navigation|allow-intent|access origin' decoded/res/xml/config.xml
```

Treat this as a web target: the static analysis is JavaScript review, the runtime is a browser, and the
interesting classes are the JS-to-native bridge. Hand the JS to `js-analysis`, the bridge to
`mobile-webview-security`, and stop native reversing.

## 5 - Xamarin and .NET MAUI

Xamarin packs managed assemblies in `assemblies/` (or an assembly store blob) and ships
`libmonodroid.so`/`libmonosgen-*.so`; MAUI adds `libaot-*` libraries and may keep assemblies outside the
APK in fast-deployment builds.

```bash
unzip -l app.apk | grep -E 'assemblies|libmonodroid|libmonosgen|libaot|\.blob\.so'
strings -n 6 lib/arm64-v8a/libassemblies.arm64-v8a.blob.so | rg -i 'api|token|https?://' | head
```

The image has no .NET decompiler and no mono tooling, so this lane is a recorded block in Mode S: keep the
`strings` output and the assembly inventory, and hand the operator a plan (`pyxamstore unpack` for the
assembly store, ILSpy or dnSpy for the DLLs). Do not report C# logic as read when only the blob was
string-searched.

## 6 - WebView, providers and Firebase config

Static greps that cost seconds and feed named owners:

```bash
rg -n -S 'addJavascriptInterface|setJavaScriptEnabled|setAllowFileAccess|loadUrl\(' jadx-out/
rg -n 'android:authorities=|grantUriPermissions|android:exported="true"' decoded/AndroidManifest.xml
cat decoded/assets/google-services.json 2>/dev/null | jq '.project_info,.client[0].api_key'
```

Bridge classes go to `mobile-webview-security`, provider authorities to `android-exported-components`,
Firebase project data to `firebase-firestore`. The Firebase API key in `google-services.json` is a public
client identifier: its only security property is the rules protecting the project, which is a server test.

## 7 - iOS internals

Layout: `Payload/App.app/` with the main Mach-O, `Frameworks/` dylibs, `PlugIns/*.appex` extensions and
`embedded.mobileprovision`.

```python
import plistlib
p = plistlib.load(open("ipa/Payload/App.app/Info.plist", "rb"))
print(p.get("CFBundleURLTypes")); print(p.get("NSAppTransportSecurity"))
```

Entitlements live in the code signature (`LC_CODE_SIGNATURE` pointing at the `CS_SuperBlob`), not in the
provisioning profile, and the two sets can differ. `codesign -d --entitlements` is macOS-only. Without it,
scan both files for plist XML or entitlement keys (`keychain-access-groups`, `application-identifier`,
`com.apple.developer.associated-domains`) and mark the formal set unverified.

Mach-O without `otool`: parse the header (magic `0xfeedfacf` for 64-bit), walk load commands, and read
`LC_ENCRYPTION_INFO_64` (`cmd 0x2c`, fields `cryptoff`, `cryptsize`, `cryptid`). `cryptid 1` means the
text is FairPlay-encrypted and static reversing of code is blocked; plists, strings and layout are still
readable.

Objective-C and Swift symbols: `class-dump` is absent, but ObjC selector names survive in
`__objc_methname` and appear in `strings`, so a selector inventory for auth, signing and pinning classes
is still possible. Swift symbols need `swift-demangle` (absent); mangled names remain greppable. A
`frida-trace` or `ObjC.classes` walk is Mode D.

Keychain and container access is Mode D: an operator-supplied device pulls the preferences plist,
Application Support and Caches, and Keychain items are access-group scoped, so an injected process sees
only the groups it is entitled to. Without container access, no storage claim.

## 8 - Protocol extraction

### Request grammar

From the decoded tree, collect method, URL path, required and optional headers, body field names, and the
values that vary per request (timestamp, nonce, device id, signature).

### Locating the signer

```bash
rg -n -S 'HmacSHA|MessageDigest|getInstance\("AES|Cipher\.getInstance|SecretKeySpec|X-Sign|sign\(' jadx-out/ | head -40
rg -n -S 'native .*sign|native .*encrypt|System\.loadLibrary' jadx-out/ | head -20
```

A Java interceptor that attaches a header whose value comes from a `native` method tells you the split:
Java builds the request, native produces the value. A native `sign(int mode, byte[] data)` signature with
a mode integer is a dispatcher.

### Recovering the scheme

1. Find the header or body field name as a literal.
2. Grep neighbouring code for the hash or cipher construction.
3. If it crosses JNI, read `readelf --dyn-syms` for static exports; absent exports mean
   `RegisterNatives`, so the body needs Mode D.
4. Identify primitives by output size and structure: 16, 20, 32 and 64 bytes are MD5, SHA-1, SHA-256 and
   SHA-512; a 16-byte block structure with padding is AES; `0x36`/`0x5c` repeated over 64 bytes is HMAC.
   This size arithmetic is the highest-yield static heuristic.
5. Reimplement in Python and check against one captured (input, signature) pair before generalising.
6. Only then mutate and replay.

Caveats: an IV or key that sits in `.bss` can be identified but never read statically, so it must come
from the live process; a session-derived key makes replay fail from another session; and a wrong canonical
string produces server 403s that look like a WAF.

### mTLS

When capture fails with a client certificate error, the difference is the KeyManager array.
Extracting a client identity from a hardware-backed keystore returns null and is a dead end.

### gRPC-Web and protobuf

A gRPC-Web body is a 1-byte compression flag, a 4-byte big-endian message length, then protobuf. The
`-text` content type base64-wraps that frame. Without a schema, decode by hand: varint field tags are
`(field_number << 3) | wire_type`, where wire type 0 is varint, 1 is 64-bit, 2 is length-delimited, 5 is
32-bit.

```python
def varint(b, i):
    shift = val = 0
    while True:
        x = b[i]; i += 1
        val |= (x & 0x7f) << shift
        if not x & 0x80: return val, i
        shift += 7
```

Walk the payload with that helper and print field number, wire type and value; repeated calls reveal the
message shape.

### Encrypted bodies

Base64 or hex bodies with fixed block sizes are usually AES with a hardcoded or app-secret-derived key.
Recover the key source statically, then decrypt offline in Python and check magic bytes on the result. A
keyspace that varies per request is the sign the key is derived from session material.

## 9 - App versus web differential

The same business action through two clients is the highest-yield test in mobile work. Compare: endpoint
host and version, required headers (`User-Agent`, `X-Client`, `X-Platform`, app version), authentication
token source and audience, request and response field sets, rate limiting, and authorization decisions. A
401 or 403 difference is expected when token audiences differ; only a data difference on the same object
is a finding. Mobile is not automatically weaker: hardened programs add controls to web first, so verify
both directions. Register the endpoint only after a live check, and keep the comparison request pair as
evidence.

## 10 - Version downgrade

Old builds keep old hosts, old signing schemes, old debug flags and `cvTest`-style secrets, and servers
often keep accepting an old `X-App-Version` long after the client update. Sources: the program itself, a
mirror the program allows, or an operator-supplied build. The test is server-side: request with an old
version header and see whether the server still accepts the old behaviour, or whether a removed feature is
still reachable. Installing an old build needs Mode D (and `adb install -d` only works for debuggable or
test packages). A secret removed in the new build is fix confirmation for an N-day lead, not a duplicate
of the current state.

## 11 - Hidden surface

Staging and debug hosts in strings (`stg`, `dev`, `test`, `internal`, `localhost`), feature flags and
entitlements that gate server behavior, deep links that call privileged actions without the UI, debug
menus and developer settings, update-channel metadata, dynamic feature modules and asset packs, and app
config endpoints that return per-user flags. Test only hosts that resolve inside program scope; anything
else is an observation. A flag you can flip locally proves nothing until the server honors it for an
account that should not have it.

## 12 - Stop conditions

| Condition | Stop and record |
|---|---|
| bundle is Hermes and no tool can read it | strings inventory, blocked note |
| `libapp.so` only and no blutter | strings inventory, no Dart claims |
| il2cpp metadata encrypted or version unknown | strings inventory, blocked |
| signer is a virtualized native library | captured-request replay only |
| next step is outside scope | observation, not a test |
