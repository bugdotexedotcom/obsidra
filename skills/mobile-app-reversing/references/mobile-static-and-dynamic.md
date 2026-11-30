# Mobile static and dynamic reversing reference

This file expands the static ladder and the gated dynamic steps of `SKILL.md`. It is written against the tools
the shipped image actually contains, so every command is Mode S unless the section is marked Mode D.

Shipped (verified against the Dockerfile): `jadx` 1.5.1, `apktool`, `aapt`, `androguard`, binutils (`readelf`,
`objdump`, `nm`, `strings`, `ar`, `objcopy`), `default-jre-headless` and `keytool`, `unzip`, `rg`, `node` 20,
`python3` 3.12, `curl`, `jq`, `git`. Absent and not installable without egress: frida, objection, adb, ghidra,
radare2, binwalk, upx, bundletool, apksigner, dexdump, blutter, hermesc and hbctool, Il2CppDumper, MobSF,
mitmproxy, otool/codesign/plutil/class-dump. A mobile MCP device or an operator-supplied device can change the
dynamic lane, never the static tool list.

## 1 - Artifact handling

Work in a task directory, never in the repository. Pin the artifact first.

```bash
sha256sum app.apk
aapt dump badging app.apk | head -20
unzip -l app.apk | head -40
```

`aapt dump badging` prints package name, versionCode, versionName, sdkVersion, targetSdkVersion, uses-permission
lines and the launchable activity. That output plus the hash is the identity block of the reversing record.

A split set arrives as `.xapk`, `.apks` or `.apkm`, all zips of APKs:

```bash
unzip -o app.xapk -d app_extracted
for f in app_extracted/*.apk; do echo "== $f"; aapt dump badging "$f" | head -3; done
```

Rules that follow from the format: the base APK is not the app (native libraries usually live in
`config.arm64_v8a.apk`, density resources in `config.xxhdpi.apk`, language resources in `config.<lang>.apk`);
APKEditor and bundletool are absent, so without them decode every split into its own tree and union the
findings, and treat a merged, re-signed APK as an operator step that changes provenance; and check that
application id and versionCode agree across members, because a set assembled from different builds produces a
plausible but wrong tree.

An AAB is the build container. Without bundletool:

```bash
unzip -o app.aab -d aab_tree
ls aab_tree/base/manifest aab_tree/base/dex aab_tree/base/lib 2>/dev/null
```

An IPA is a zip with a fixed layout. Parse the plist with Python because `plutil` is macOS-only:

```python
import plistlib
p = plistlib.load(open("ipa/Payload/App.app/Info.plist", "rb"))
for k in ("CFBundleIdentifier", "CFBundleShortVersionString", "CFBundleURLTypes",
          "NSAppTransportSecurity", "LSApplicationQueriesSchemes", "NSUserActivityTypes"):
    print(k, p.get(k))
```

Store IPAs are FairPlay-encrypted. Without `otool`, read the encryption state by parsing the Mach-O load
commands in Python: find `LC_ENCRYPTION_INFO_64` (`0x2c`) and read `cryptid`. `cryptid 1` means the text segment
is encrypted and static reversing is blocked until a decrypted build exists.

Version selection: keep the newest build plus one old build when the store or program supplies both. The old
build is the cheapest evidence of what changed (a secret removed in the new build confirms a fix, a plain
JavaScript bundle predates Hermes defaults, an old signing scheme is often still accepted by the server).

## 2 - Decompiler ladder

Four tools, in increasing cost order.

```bash
aapt dump badging app.apk                      # identity, permissions
aapt dump xmltree app.apk AndroidManifest.xml | head -100   # manifest without a full decode
apktool d -f -o decoded app.apk                # manifest, res/, smali
apktool d -f -s -o decoded_res app.apk         # resources only
jadx -d jadx-out --deobf --show-bad-code app.apk
jadx -d jadx-out-code -r app.apk               # code only
jadx --single-class com.example.Foo app.apk
```

The decoded `AndroidManifest.xml` is the merged manifest: components injected by libraries are present there and
nowhere else. `res/xml/` holds the network security config, backup rules and app links. `smali/` is Dalvik
assembly, readable enough to confirm control flow and constants. Rebuilding with `apktool b` is possible but the
result is unsigned and unaligned, and `zipalign`/`apksigner` are absent, so a rebuild is an operator step and
the result is a different artifact from the store build.

Useful jadx flags: `--deobf` renames obfuscated identifiers, `--show-bad-code` emits best-effort Java where the
decompiler is unsure, `--no-res` keeps a run fast. jadx also reads JAR, AAR and a class directory.

Failure recovery, in order: decompile again with `--show-bad-code` and keep the tree even when some classes are
invalid Java; decode the same APK with apktool and read smali for the broken classes; ask androguard for the
manifest, permissions and DEX strings; and if output is empty rather than broken, suspect a packer or a
malformed APK (check `unzip -l` entry counts and look for a tiny `classes.dex` beside a large loader `.so`).

androguard is the only scriptable APK parser in the image:

```python
from androguard.core.apk import APK
a = APK("app.apk")
print(a.get_package(), a.get_androidversion_code())
print(a.get_permissions(), a.get_activities(), a.get_services())
print(a.get_receivers(), a.get_providers())
xml = a.get_android_manifest_xml()
```

It is slower than jadx but gives structured fields without scraping source, and it is the fallback when jadx
cannot parse the DEX.

## 3 - Manifest truth, exported components and deep links

Static identification only; class depth belongs to `android-exported-components` and
`mobile-deep-link-hijacking`.

```bash
rg -n 'exported="true"' decoded/AndroidManifest.xml
rg -n -B2 -A8 '<intent-filter' decoded/AndroidManifest.xml
rg -n 'scheme=|android:host=|pathPrefix=|pathPattern=' decoded/AndroidManifest.xml
rg -n 'networkSecurityConfig|usesCleartextTraffic|debuggable|allowBackup' decoded/AndroidManifest.xml
rg -n 'taskAffinity|launchMode|permission=' decoded/AndroidManifest.xml
```

Notes that prevent wrong conclusions: since API 31 an activity with an intent filter must declare
`android:exported` explicitly, so absence is a compatibility signal rather than an automatic export; in a split
set, union components across manifests because feature modules can declare their own; a scheme plus host in an
intent filter is a routing entry, not a vulnerability, and proving it needs a crafted intent delivered by
another app, which is Mode D.

## 4 - Resources, smali and assets

```bash
rg -n -S 'api|key|secret|token|password|staging|internal|license' decoded/res/values/ decoded/res/xml/ decoded/assets/
find decoded/assets -maxdepth 2 -type f | head -50
rg -n 'const-string' decoded/smali*/com/example/ | head -100
rg -n 'getExternalFilesDir|getSharedPreferences|openFileOutput' decoded/smali*/
```

Asset shapes worth opening by hand: `assets/www/` (Cordova), `assets/flutter_assets/` (Flutter),
`assets/index.android.bundle` (React Native), `google-services.json` (Firebase project id, app id, API key), any
JSON config with a base URL or environment field, and binary payloads in `res/raw/`.

Smali reading: `const/4 v0, 0x1` sets a register true, `.locals` and `.registers` declare the frame, and `if-eqz
v0, :label` means "if v0 is zero jump". 

Certificate identity, for provenance and not for trust: `keytool -printcert -jarfile app.apk`.

## 5 - Secrets and endpoint extraction

```bash
rg -o 'https?://[^"'"'"' <>]+' jadx-out/ decoded/ | sort -u
rg -n -S 'wss?://|graphql|/api/|/v[0-9]/|firebaseio|googleapis|amazonaws' jadx-out/ decoded/
rg -n -S 'X-Sign|X-Client|X-App-Version|X-Platform|Authorization' jadx-out/ | head -50
```

Classify before registering: drop CDN, analytics, crash-reporting and schema URLs, keep hosts and paths that
look like first-party API surface, group by scheme+host+path, and treat a host outside scope as an observation,
never a test.

Secrets are triaged, not collected.

| Class | Examples | What it needs |
|---|---|---|
| Public client identifier | Firebase API key, Sentry DSN, CodePush deployment key, OAuth client id, analytics write key | authority test (rules, project access), not a secret report |
| Server-authoritative secret | cloud access key, private key, webhook signing secret, database URL, JWT signing key | liveness and blast radius before any claim |
| Ambiguous | HMAC key, app secret used for request signing | proven use: reproduce a signature, then decide if it is shared or per-client |

Never paste a secret value into a fact, hint or report; record the class, the decoded path and a fingerprint.
For web-owned surfaces remember that `js_pipeline` returns secret fingerprints rather than values by design.

## 6 - Native libraries

```bash
unzip -o app.apk 'lib/*' -d native
file native/lib/arm64-v8a/libx.so
readelf -W -h native/lib/arm64-v8a/libx.so
readelf -W -d native/lib/arm64-v8a/libx.so
readelf -W --dyn-syms native/lib/arm64-v8a/libx.so | head -60
objdump -T native/lib/arm64-v8a/libx.so | grep Java_
nm -D --defined-only native/lib/arm64-v8a/libx.so | head -40
strings -n 6 native/lib/arm64-v8a/libx.so | rg -i 'frida|ptrace|magisk|pin|hmac|sha256|http'
```

What each read proves: `readelf -h` gives class, machine and type but not hardening, which needs `readelf -l`
and `readelf -d` (`GNU_STACK`, `GNU_RELRO`, `BIND_NOW`); `--dyn-syms` and `objdump -T` show the exported JNI
surface, where static registration uses names like `Java_com_example_Foo_method`; and no `Java_*` export at all
is information, because the app registers natives dynamically with `RegisterNatives` and the method table is
only reachable through `JNI_OnLoad`, which needs a decompiler this image does not ship or a Mode D trace.

Strings are indicators, not proof: `frida`, `ptrace`, `magisk`, `su`, `pin`, `hmac`, `sha256` hits tell you what
to look for, not what runs.

Packer and protection signals: a `classes.dex` of a few kilobytes beside a multi-megabyte `.so`, many
`JNI_OnLoad`-only libraries, strings mentioning `jiagu`, `legu`, `bangcle` or `ijiami`, a large encrypted blob
asset. A packed app is a stop in Mode S: record "packed, static shell only" and do not claim the code was read.

Decompilation is not available here. `objdump -d` produces an instruction listing useful for constants and call
shapes in a small function, never for reconstructing business logic. Time-box it and prefer strings plus the
jadx evidence of how the native method is called.

## 7 - Pinning, network security config and debug flags

| Signal | Where | Proves | Does not prove |
|---|---|---|---|
| `pin-set` in a network security config | `decoded/res/xml/` | declarative pinning for the listed domains | that code enforces it |
| `CertificatePinner` | jadx tree | OkHttp pinning for listed hosts | that every host is covered |
| custom `TrustManager` or `checkServerTrusted` | jadx tree | a code-level trust decision | what it accepts |
| inlined pin hash in smali | smali tree | a hardcoded hash compared somewhere | which host it covers |
| `android:debuggable="true"` | manifest | a debuggable build | that the store build is debuggable |

```bash
rg -n -A6 '<domain-config|<pin-set|<trust-anchors' decoded/res/xml/*.xml
```

This predicts that capture will fail and tells the operator which classes to unpin. Certificate pinning is a
protocol gate, not a finding. Root detection, emulator detection and integrity checks are the same: a bypass is
evidence of work done, not a vulnerability.

## 8 - Dynamic hooking (Mode D)

Prerequisite for this whole section: a reachable device or emulator, a frida CLI matched to a frida-server or
Gadget, and operator authorization for the device path. This image provides none of it; if the prerequisite is
absent, skip to the fallback ladder in section 9.

```bash
frida-ps -U                                         # device visible?
frida -U -f com.example.app -l hook.js --no-pause   # spawn early
frida -U -n com.example.app                         # attach late
```

Spawn mode catches checks that run in `Application.onCreate`; attach mode survives apps that detect spawn. Frida 17 removed the built-in Java and ObjC bridges from GumJS, so scripts that need `Java.perform` must bundle `frida-java-bridge` or silently do nothing. Keep CLI, server and gadget on the same major version. Fallback: no device means no hooks; use the ladder in section 9.

```javascript
setImmediate(function () {
  Java.perform(function () {
    var C = Java.use("com.example.app.Crypto");
    C.sign.overload("java.lang.String").implementation = function (s) {
      var out = this.sign(s);
      console.log("[sign] " + s + " -> " + out);
      return out;                 // always return the original
    };
  });
});
```

`setImmediate` avoids startup timeouts, `overload` selects the exact signature, and a `try`/`catch` around a
hook swallows class-not-found errors, which is how a script "runs" and changes nothing. Log an "installed" line
per hook and treat silence as failure.

objection (prerequisite: frida plus a device; fallback: list pinning and root classes statically) wraps the common actions: `objection -n com.example.app start`,
then `android sslpinning disable`, `android root disable`, `android hooking list activities`, `android hooking
list class_methods`. Legacy invocation is `objection -g com.example.app explore`. Without root the operator path
is `objection patchapk`, which repacks and re-signs the app, changes the artifact and can trip attestation.

Pinning and root bypass, in order (fallback: record the TLS stack and the guard classes, then section 9): hook `X509TrustManager.checkServerTrusted` to return and `SSLContext.init` to
install a permissive trust manager, but in an mTLS app replace only the trust manager array and keep the
original key manager array or the client certificate disappears and the handshake fails with a misleading error;
hook OkHttp `okhttp3.CertificatePinner.check` and `check$okhttp`; for native BoringSSL hook
`SSL_CTX_set_custom_verify` and zero the verify callback arguments, logging the export lookup because a stripped
symbol means a silent no-op; for Flutter, Java hooks cannot work because the TLS stack lives in `libflutter.so`,
so use the reFlutter engine swap described in `references/mobile-frameworks-and-protocols.md`. Root and emulator
stubs cover `Debug.isDebuggerConnected`, `Build.MODEL` and `FINGERPRINT`, `RootChecker.isDeviceRooted` and
`ActivityManager.getRunningAppProcesses`; they are Java-side, and native checks plus server attestation remain.

Hook the crypto output, not the algorithm. Fallback: name the scheme and key source from the jadx tree and hand reconstruction out. Intercept `Cipher.doFinal.overload("[B")`, `Mac.doFinal`,
`MessageDigest.digest`, `Cipher.getInstance` (log the transformation) and the `SecretKeySpec` constructor (log
the key bytes), print the result and always return the original. Hooking `MessageDigest` catches every hash in
the process, including cache keys, so correlate by call stack rather than first hit. A key that exists only in
`.bss` or is filled at runtime can only be read from the live process.

JNI registration map: when `Java_*` exports are absent (fallback: `readelf --dyn-syms` plus a blocked native boundary), trace `RegisterNatives` in `libart.so`, print `module +
offset` per `JNINativeMethod`, and feed the offsets to a decompiler outside this image. ART symbol names vary by
Android version, so log what matched; on 32-bit ARM clear the Thumb low bit before using an offset.

Signing oracle: when the signer is a bytecode VM or otherwise not portable, do not rewrite it. Export it with
`rpc.exports = { sign: function (p) { return Java.use("...Sign").sign(p); } }`, call
`script.exports_sync.sign(payload)` from Python, and build requests with real signatures. This buys mutation
testing at the cost of a live device per batch; if anti-instrumentation kills the session, fall back to
replaying exact captured requests.

Packed apps (prerequisite: frida and root): dump DEX from memory with a class-loader dump script, or dump the
decrypted `.so` from the mapped image. Mode S fallback: the static shell is all you have, and that is what the
record says.

Failure table:

| Symptom | Likely cause | Next move |
|---|---|---|
| hook logs but nothing changes | wrong overload, or a swallowed class-not-found | log the class lookup, enumerate overloads |
| app crashes on attach | anti-debug or spawn-time check | attach late, or hook before `onCreate` |
| TLS still fails after unpin | mTLS key manager replaced, or a native or Flutter pin | keep the key manager; check `SSL_CTX_set_custom_verify`; Flutter path |
| script no-ops after an update | Frida 17 missing Java bridge | bundle frida-java-bridge |

## 9 - No-device fallback ladder

Use in order and stop at the first rung that answers the question.

1. Static endpoints and secrets from the decoded tree: cheapest, always available, often enough
   for the next API test.
2. Static protocol shape (header names, path versions, field names, signer class name, pinning
   type): enough to replay captured requests.
3. Captured-traffic replay with the raw request from `traffic_get`, unchanged: it tests
   authorization without reconstructing the signature and is a real test, not a guess.
4. Operator script: a named hook script plus the exact class, method and expected output, so a
   device-capable environment can run one short session.
5. Operator build plan: what to decode, patch or dump, and which tool is needed (hbctool,
   blutter, Il2CppDumper, ghidra); recorded blocked with the tool named.
6. Record the wall, for example "signer is native and dynamically registered; no decompiler and
   no device here; read-only replay used". A recorded blocked state is honest coverage.

## 10 - What to ask an operator for

A device that is rooted or a debuggable build with the app installed and reachable over USB or network;
frida-server matching the host CLI plus authorization for repackaging if a Gadget or patch is needed; for iOS a
decrypted IPA or a device with pymobiledevice3 access; a proxy the device trusts with the CA installed at system
level for apps that ignore user certificates; and written confirmation that emulator use, instrumentation and
repackaging are allowed for this program.
