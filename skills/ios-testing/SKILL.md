---
name: ios-testing
aliases: ["ios-testing"]
category: mobile
description: iOS security testing covering IPA analysis, Keychain access, plist inspection, URL scheme testing, and ATS configuration review
depends_on: []
---

# iOS Security Testing

Security testing for iOS applications. Focus on IPA binary analysis, Keychain data access, plist inspection, URL scheme testing, and App Transport Security configuration review.

The cross-platform reversing ladder and the static-only fallback are owned by **mobile-app-reversing**; this skill keeps the iOS class checklist.

## Capability Banner (this image)

This image is Linux (`python:3.12-slim-bookworm`) with no Apple toolchain and no local device. Not installed: `otool`, `class-dump`, `plutil`, `codesign`, `security`, `keychain-dumper`, `ideviceinstaller`/`idevice_id`/`iproxy`, `frida-ios-dump`, Frida and `objection`. There is no local iOS device or simulator; real devices come only from the `mobile` MCP remote fleet, which is billed and needs operator approval. An App Store IPA is FairPlay-encrypted, so even the binary half is readable only when the engagement supplies a decrypted build (the same limit `recon-mobile-apps` states).

Two modes, and every step below is labelled with one:

- **Mode S (static, always available):** a program-supplied IPA is a ZIP; `unzip` it, parse `Info.plist` with Python `plistlib`, `strings` the Mach-O for endpoints and literals, and use `objdump` only where its BFD target recognises Mach-O. This mode covers plist/ATS/URL-scheme review and string-level secret hunting. It cannot read Keychain items, runtime storage, or pinning behaviour.
- **Mode D (device, operator environment only):** Keychain access, on-device data, scheme triggering, pinning bypass, and every `idevice*`/Frida/objection step need a jailbroken or operator-supplied device plus a macOS host outside this image. Without both, record `blocked: no iOS device and no Apple/Frida toolchain in this image` and keep the Mode S result.

## When to Use

- iOS IPA is in scope for security testing
- Mobile application communicates with a target API
- Client-side security controls need validation (pinning, jailbreak detection, data protection)
- Sensitive data storage on device needs assessment
- Custom URL schemes or universal links need testing

## Methodology

### 1. Static Analysis (IPA) - Mode S

**IPA Extraction and Inspection**
```bash
# The IPA is a ZIP: extract it (unzip ships in the image)
unzip -o target.ipa -d target_extracted
ls target_extracted/Payload/*.app/

# Info.plist is usually binary plist: parse with Python, not plutil (macOS-only)
python3 - <<'PY'
import plistlib
p = plistlib.load(open("target_extracted/Payload/App.app/Info.plist", "rb"))
print(p.get("CFBundleIdentifier"), p.get("MinimumOSVersion"))
print(p.get("NSAppTransportSecurity"))
print(p.get("CFBundleURLTypes"))
PY

# The same keys via ripgrep on the extracted tree
rg -n "NSAllowsArbitraryLoads|CFBundleURLSchemes|associated-domains" target_extracted/
```

Mode D only (a jailbroken or operator-supplied device): `scp root@{device}:/var/containers/Bundle/Application/{uuid}/{app}.app/Info.plist .`, `frida-ios-dump -l`, `frida-ios-dump {bundle}`.

**Binary Analysis (Mode S, for a decrypted binary the engagement provides)**
```bash
# Strings extraction: literals, endpoints, ObjC class names (no class-dump in the image)
strings -n 6 target_extracted/Payload/App.app/App | grep -iE "api[_-]?key|secret|token|password|https?://"
strings -n 6 target_extracted/Payload/App.app/App | grep -E '_OBJC_CLASS_\$_|__objc_classname' | head -50

# Mach-O header/imports: only where the BFD target reads Mach-O
objdump -f target_extracted/Payload/App.app/App   # "file format ... not recognized" -> use strings only

# Encryption check: cryptid is a Mach-O load-command field, not a string.
# App Store binaries are encrypted; parse LC_ENCRYPTION_INFO_64 (cmd 0x2c) with Python
# struct from the Mach-O header, or confirm from how the IPA was obtained.
```

PIE is a Mach-O header flag (`MH_PIE`, bit 0x200000 of `mach_header.flags`; arm64 is position-independent by default), so parse it with Python `struct` from the header. ARC and stack-protector use are not header flags: they show up as symbol imports (`_objc_release`, `___stack_chk_fail`) in the extracted strings or in `objdump` output. Without `otool`, report any of these you cannot read as unknown rather than guessing.

**Info.plist Analysis**
- URL schemes: `CFBundleURLSchemes` entries for custom scheme handlers
- Universal links: `com.apple.developer.associated-domains` entitlement
- ATS exceptions: `NSAppTransportSecurity` dictionary
- Exported UTIs and document types
- Background modes and capabilities
- Minimum OS version (affects available security features)

**Code Review Targets**
- Hardcoded credentials, API keys, certificates in binary or bundled resources
- Insecure data storage: NSUserDefaults for sensitive data, unprotected Core Data/SQLite
- Insecure crypto: CommonCrypto with ECB, static IVs, hardcoded keys
- WebView: WKWebView JavaScript bridges, message handlers accepting untrusted input
- Pasteboard usage: UIPasteboard for sensitive data (accessible by other apps pre-iOS 16)

### 2. Keychain Access (Mode D - operator environment only)

Keychain inspection needs a jailbroken device (or an operator-supplied keychain dump) plus a tool that this image does not ship; `keychain-dumper` and `objection` are both absent here. Without them, record blocked and keep the Mode S plist/string findings.

**Inspection (jailbroken device)**
```bash
# Using keychain-dumper
keychain-dumper -a      # Dump all keychain items

# Using objection
objection -g {bundle} explore
# Then: ios keychain dump
# Then: ios keychain dump --json
```

**Common Issues**
- Keychain items stored with `kSecAttrAccessibleAlways` (accessible even when locked)
- Tokens stored with `kSecAttrAccessibleAfterFirstUnlock` instead of `kSecAttrAccessibleWhenUnlocked`
- Missing `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` for high-value secrets
- Keychain sharing between apps via access groups (check entitlements)
- Keychain items surviving app uninstall (data persistence)

**Data Protection Levels**
| Level | Security | Use Case |
|-------|----------|----------|
| WhenUnlocked | Best | Active session tokens |
| AfterFirstUnlock | Moderate | Background refresh tokens |
| Always | Weakest | Avoid for sensitive data |
| WhenPasscodeSetThisDeviceOnly | Best + device-bound | Crypto keys, biometric secrets |

### 3. Plist and Local Storage Inspection (Mode D - operator environment only)

These paths are on the device. In this image, the Mode S equivalent is the unpacked IPA: `Info.plist` via Python `plistlib`, plus any program-supplied container copy parsed with `python3` (see `mobile-local-storage` for the fallback tooling).

```bash
# Application data directory (jailbroken)
ls /var/mobile/Containers/Data/Application/{uuid}/

# NSUserDefaults (plist)
cat /var/mobile/Containers/Data/Application/{uuid}/Library/Preferences/{bundle}.plist
plutil -convert xml1 {plist_file}

# SQLite databases
find /var/mobile/Containers/Data/Application/{uuid}/ -name "*.sqlite*"
sqlite3 {database} ".tables"
sqlite3 {database} "SELECT * FROM {table};"

# Cookies and web storage
cat /var/mobile/Containers/Data/Application/{uuid}/Library/Cookies/Cookies.binarycookies

# Cache and snapshots
ls /var/mobile/Containers/Data/Application/{uuid}/Library/Caches/
ls /var/mobile/Containers/Data/Application/{uuid}/Library/SplashBoard/Snapshots/
```

**Common Issues**
- Credentials, tokens, or PII stored in NSUserDefaults (plaintext plist)
- Unencrypted SQLite databases with sensitive records
- Application snapshots containing sensitive screen content
- Keyboard cache containing sensitive input (disable autocorrect for sensitive fields)
- HTTP response cache containing sensitive API responses

### 4. URL Scheme Testing (discovery Mode S, triggering Mode D)

Scheme discovery is static and works here (plist parsing above). Registering a competing scheme, opening a crafted URL, and observing handler behaviour need a device: Mode D only.

**Discovery**
```bash
# From Info.plist
/usr/libexec/PlistBuddy -c "Print :CFBundleURLTypes" Info.plist

# Test scheme handling
# On device: open URL in Safari or use "open" command
# Via objection: ios hooking generate scheme {scheme}
```

**Testing**
- Trigger URL scheme from Safari or other app: `{scheme}://action?param=value`
- Test for injection in URL scheme parameters (path traversal, command injection)
- Check for authentication bypass: does the scheme handler skip auth checks?
- Test for sensitive data in scheme responses (oauth tokens, session data)
- Universal link vs custom scheme precedence and hijacking

**Common Vulnerabilities**
- URL scheme hijacking: another app registers the same scheme
- Missing input validation on scheme parameters leading to injection
- Scheme handlers performing privileged actions without re-authentication
- OAuth callback via custom scheme susceptible to interception (use universal links instead)

### 5. ATS Configuration Review

**Check NSAppTransportSecurity in Info.plist**
```xml
<!-- Weak: allows all cleartext -->
<key>NSAllowsArbitraryLoads</key>
<true/>

<!-- Per-domain exceptions -->
<key>NSExceptionDomains</key>
<dict>
  <key>example.com</key>
  <dict>
    <key>NSExceptionAllowsInsecureHTTPLoads</key>
    <true/>
    <key>NSExceptionMinimumTLSVersion</key>
    <string>TLSv1.0</string>
  </dict>
</dict>
```

**Issues to Flag**
- `NSAllowsArbitraryLoads: true` disabling ATS globally
- Exceptions for first-party domains (should use HTTPS)
- `NSExceptionMinimumTLSVersion` set below TLSv1.2
- `NSAllowsArbitraryLoadsInWebContent` enabling cleartext in WebViews
- Missing certificate pinning for sensitive API connections

### 6. Certificate Pinning Bypass (Mode D - operator environment only)

Frida and objection are not installed in this image and no local device exists, so this section is un-runnable here; the Mode S half is naming the pinning implementation from `strings`/`objdump` output so an operator-environment run has a target.

```bash
# Objection
objection -g {bundle} explore
# Then: ios sslpinning disable

# Frida script
frida -U -l ios_pinning_bypass.js -f {bundle}

# SSL Kill Switch 2 (jailbroken)
# Install via Cydia/Sileo, toggle in Settings
```

### 7. App Attest and Hardware-Backed Authentication Binding

Use only when the server relies on App Attest, a Secure Enclave key, or an explicit device-authentication protocol. Capture an owned device's baseline enrollment and protected request. Hooking `LAContext` or bypassing jailbreak detection does not by itself defeat cryptographic authorization or prove a backend vulnerability.

**App Attest enrollment**

- Verify the attestation chain and nonce calculation from authenticator data plus the expected `clientDataHash`. The server must reconstruct/check the intended one-time challenge; accepting a client-chosen hash without binding it to pending enrollment defeats freshness.
- Check the RP/app identity hash against the expected Team ID and bundle ID, supported production/development AAGUID, key/credential identifier, and attestation format. Do not confuse development and production trust policies.
- Store the verified public key against the intended account/device registration. Test cross-account enrollment, key replacement, replayed challenges, and revoked registration using owned fixtures only.

**Protected request assertions**

- Verify each assertion signature with the registered public key, and verify the signed app identity/authenticator data and `clientDataHash` against server-reconstructed request data.
- Define a canonical representation for the action, important body fields, and a fresh server challenge or equivalent replay state. Change account, session, destination resource, or operation while retaining the assertion and check whether unauthorized state changes occur.
- Enforce assertion counter progression and replay handling atomically according to App Attest semantics. This is distinct from WebAuthn synced-passkey counters; do not transfer that exception to App Attest assertions.
- Inspect registration recovery, unsupported-device fallback, and alternate routes. DeviceCheck signals are not interchangeable with an App Attest signature over a particular request, and lack of App Attest is not automatically a finding if the operation does not promise that protection.

**Secure Enclave / biometric key use**

Inspect access-control flags and key operations, not just UI callbacks: `biometryCurrentSet`, `biometryAny`, user presence, device passcode alternatives, and Keychain access policy have different intended behavior. Determine whether `LAContext` success merely unlocks UI or gates a cryptographic operation. For server authentication, verify proof-of-possession freshness and binding to the intended account/action. A private key remaining non-exportable does not prevent misuse by an overly permissive signing interface.

Use a disposable owned key/device registration and verify rollback before deleting it. Report the baseline policy, verified app/key identity, replay or cross-binding mutation, and protected server result; redact assertions, account identifiers, and recovery material. Protocol basis: Apple App Attest server-side attestation/assertion validation and Security/LocalAuthentication access-control semantics.

## Key Commands

Mode D only: `ideviceinstaller`, `idevice_id`, `iproxy`, `objection` and `frida-ps` are NOT installed in this image, and there is no USB bridge or local device. Treat these as the operator-environment command reference, not a runnable block.

```bash
# Device interaction
ideviceinstaller -l                    # List installed apps
idevice_id -l                          # List connected devices
iproxy 2222 22                         # SSH port forwarding
ssh root@localhost -p 2222             # SSH to device

# Objection (non-jailbroken via repackaging, or jailbroken)
objection -g {bundle} explore
ios keychain dump
ios plist cat {path}
ios hooking list classes
ios hooking watch method "{class} {method}"

# Frida
frida-ps -Ua                           # List running apps
frida -U -l script.js {bundle}         # Run hook script
```

## Corpus-Derived Attack Patterns

### Mobile OAuth Redirect Mechanism Audit
For every OAuth flow in the iOS app: (1) identify the redirect mechanism: custom URL scheme (insecure -- any app can register the same scheme), Universal Link (better -- domain-verified), or in-app browser tab (best). If custom URL scheme is used for the OAuth callback, an attacker's app can register the same scheme and intercept the authorization code. Test scheme precedence and hijacking on the target device.

### Native-Mobile-Browser Bridge Attacks (3-Layer Audit)
For mobile browsers and WebView-based apps, audit the native-to-JS bridge in three layers, then compose: (1) JS bridge surface (page to native): enumerate every native function exposed via `webkit.messageHandlers`, `WKScriptMessageHandler`, or `JSContext` bridges, (2) Native handler surface: check what each handler can access (filesystem, keychain, network, other apps), (3) Composition: find any way to get attacker-controlled content into a context that can call bridge functions (XSS on a trusted origin, universal link to attacker page in privileged WebView, `javascript:` URI in deep link).

### Mobile Bundle Credential Audit
Systematically extract and search the IPA bundle for embedded credentials: (1) `Payload/<App>.app/Podfile` and `Podfile.lock` for private repo credentials, (2) `Payload/<App>.app/*.plist` for API keys and tokens, (3) embedded frameworks in `Payload/<App>.app/Frameworks/`, (4) `Assets.car` for embedded configuration, (5) binary strings for OAuth client secrets, Firebase configs, and cloud provider keys. Private git repo credentials in Podfile are a direct source code access vector.

### Mobile S3/Cloud Storage Upload Audit
For every upload flow in the app: (1) capture the upload destination URL (S3, GCS, Azure Blob), (2) test the bucket/container for public listing and read access, (3) test whether the pre-signed URL or upload policy can be manipulated to write to other paths or other users' directories, (4) check if uploaded files are served from a domain that shares cookies with the main application (stored XSS via file upload).

### Universal Link vs Custom Scheme Precedence Hijacking
If the app uses both Universal Links and custom URL schemes for the same flow: test what happens when Universal Link association fails (missing apple-app-site-association, domain unreachable). The OS falls back to the custom scheme, which may be hijackable. Also test whether a malicious app can claim the same Universal Link domain via an expired or misconfigured association file.

### Identity-Reuse Audit After Account Deletion
Test whether deleting an account and recreating one with the same identifier (email, phone, username) inherits any state from the deleted account: session tokens, push notification registrations, shared keychain items, cached data, or backend associations. If the identifier is reused but the internal user ID changes, orphaned references may grant the new account access to the old account's resources.

### Cross-Client Crypto Consistency Audit
For any multi-client E2EE product: enumerate all clients (desktop, web, mobile-iOS, mobile-Android). For each client pair, verify: (1) key exchange produces identical shared secrets, (2) public key verification (safety numbers, QR codes) uses the same derivation, (3) key rotation is synchronized across clients. If one client skips verification steps or trusts unverified keys, an attacker can MITM the E2EE session from that client.

### Real-Time API Participation Audit
For any synchronous communication feature (voice, video, chat rooms, screen share, collaborative editing): enumerate the join/subscribe mechanism and test whether an unauthorized party can join or eavesdrop by: (1) guessing or enumerating room/call IDs, (2) replaying a captured join token after session expiry, (3) calling the join API without the required invitation token but with a valid session.

### Sandbox/Privilege Classifier URL Scheme Confusion
For every sandbox or privilege classifier in the iOS app or browser: enumerate all URL schemes and origin types the classifier handles explicitly, then test schemes it does NOT handle. If an unrecognized scheme (e.g., `file:`, `blob:`, `data:`, custom app scheme) is treated as unprivileged by default, but the resource it loads runs in a privileged context, the classifier can be bypassed.

## Validation

- Demonstrate sensitive data extracted from Keychain, plists, or SQLite databases (Mode D for Keychain and on-device databases; a program-supplied container copy is Mode S evidence)
- Show URL scheme abuse leading to unauthorized actions or data leakage (Mode D for the trigger; Mode S proves the scheme exists and what it parses)
- Prove ATS bypass or certificate pinning bypass enables traffic interception (ATS is Mode S from `Info.plist`; pinning bypass is Mode D)
- Confirm insecure data protection levels on stored credentials (Mode D)
- Document exact commands, the mode that produced each result, device state (jailbroken/non-jailbroken) when a device was used, and observed results
