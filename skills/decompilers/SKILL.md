---
name: decompilers
category: tooling
description: Decompile compiled artifacts (JAR/WAR/APK/DEX/.class, .NET DLL/EXE) back to source, then apply source-grep sink hunting — turns opaque binaries into white-box review targets.
depends_on: []
---

# Decompilers — Compiled-Artifact Source Recovery

When a target ships **compiled** code instead of readable source — a Java
`.jar`/`.war`, an Android `.apk`/`.aar`/`.dex`, a `.class` file, or a .NET
`.dll`/`.exe` — decompile it back to source first, then hunt sinks with the
same patterns you would use on a normal repository. Decompilation converts an
opaque binary into a white-box review target. Artifact triage for Go, Rust, Electron and
desktop clients, and the honest stop rule, belong to **binary-client-reversing**. Cross-reference
the `insecure-deserialization` skill, the `command-injection` skill,
the `path-traversal-lfi-rfi` skill, and the `source-aware-sast` skill for the sink tables.

## When to Use

- A downloaded artifact, plugin, mobile app, firmware blob, or dependency is a
  compiled binary rather than source
- A file-upload, plugin, or update mechanism accepts compiled modules
- Source-grep / SAST has nothing to scan because the code is shipped compiled
- You need to confirm a sink (deserialization, command-exec, reflection) inside
  a third-party library you only have as a binary

## Tooling Matrix

| Artifact | Decompiler | Notes |
|----------|-----------|-------|
| Java `.jar` / `.war` / `.class` / `.aar` | **jadx** | `jadx <file> -d outdir`; ships in this image (pinned 1.5.1) |
| Android `.apk` / `.dex` | **jadx** | decompiles Dalvik to Java; also extracts resources; ships in this image |
| Android `.apk` (manifest/resources only) | **apktool** | `apktool d app.apk` - smali + decoded `AndroidManifest.xml`; ships in this image |
| Android `.apk` (badging / scripted parse) | **aapt** / **androguard** | `aapt dump badging app.apk`; androguard is the Python API parser; both ship in this image |
| Java (fallback / single class) | **cfr** / **procyon** | when jadx output is incomplete; NOT installed here, so use `--show-bad-code` |
| .NET `.dll` / `.exe` | **ilspycmd** (ILSpy) | needs the .NET SDK; NOT in this image, operator install only (below) |

## jadx (Java / Android - primary; ships in this image, pinned 1.5.1)

Canonical syntax: `jadx [options] <input> -d <output-dir>`

```bash
# Decompile a JAR/WAR/APK to a source tree
jadx target.jar -d /workspace/decompiled

# APK, code-only + deobfuscated (faster)
jadx --no-res --deobf app.apk -d /workspace/decompiled

# Single class
jadx Foo.class -d /workspace/decompiled
```

High-signal flags:
- `-d <dir>` output directory (always set an explicit path)
- `--no-res` skip resources (code-only, faster)
- `--deobf` rename obfuscated identifiers to stable names
- `-j <n>` parallel threads
- `--show-bad-code` emit partially-failed decompilation instead of dropping it

## .NET (ilspycmd / ILSpy - NOT in this image)

The image ships no .NET SDK, no `mono` and no `ilspycmd`, and the install command
needs the SDK that is missing, so .NET assembly decompilation cannot be done here.
An operator install on a host that has the SDK is the only route:

```bash
# Operator host only, not this image:
dotnet tool install -g ilspycmd
ilspycmd -p -o /workspace/decompiled target.dll   # -p = project, -o = output
```

In-image fallback, which yields literals and metadata but no method bodies:

```bash
# A CLR assembly starts with MZ and carries the BSJB metadata signature
head -c 2 target.dll; echo            # MZ
strings -n 4 target.dll | grep -m1 "^BSJB"
# Literals, endpoints, type and method names (real signal, no control flow)
strings -n 6 target.dll | grep -iE "https?://|api[_-]?key|secret|token|password|System\.|Microsoft\."
strings -n 6 target.dll | grep -iE "^(Get|Set|Validate|Login|Encrypt)" | head -50
```

Record an honest verdict with the partial result: `blocked: no .NET decompiler in
this image`, plus the strings extracted. Do not record "no secrets found" from a
method that cannot see method bodies.

## Decompile → Hunt Workflow

1. **Decompile** the artifact to `/workspace/decompiled` with the right tool.
2. **Map** the recovered source: entrypoints, routes, manifest, exported components.
3. **Grep the recovered source for sinks**, exactly as for normal source — the
   sink tables in the `insecure-deserialization` skill (Source-Level Grep Patterns),
   the `command-injection` skill, and the `path-traversal-lfi-rfi` skill apply unchanged:
   ```bash
   grep -rnE "readObject|ObjectInputStream|XMLDecoder|Runtime.getRuntime|ProcessBuilder|loadLibrary" /workspace/decompiled
   ```
4. **Trace source→sink**: connect an attacker-controlled entry (intent extra,
   exported component, deserialized field, CLI flag, file read) to the sink.
5. **Build + run a PoC** to confirm — decompiled output is often only 80–90%
   correct; verify exploitability by execution, not by reading alone.

## Install-If-Missing

The four APK/JAR tools this file teaches are baked into the image, so there is
nothing to install for them:

```bash
command -v jadx apktool aapt androguard; jadx --version   # jadx 1.5.1, pinned at build
```

- Do not run `apt-get install -y jadx`: bookworm has no jadx package. Do not fetch a
  different jadx release over the pinned binary either; the image pins 1.5.1 on
  purpose and a replacement makes results non-reproducible.
- For anything else (`ilspycmd` above, `cfr`/`procyon`), install is an operator
  action on a host that has the toolchain. In this image, record
  `blocked: tool not installed` and use the `strings`/metadata fallback, naming what
  the fallback cannot see.

## Failure Recovery

- jadx output has gaps -> re-run with `--show-bad-code`; `cfr`/`procyon` are not installed here, so cross-check the class against the `apktool` smali of the same APK.
- Heavily obfuscated code → `--deobf` for stable names; map by string constants and API calls, not identifiers.
- Large APK → `--no-res` to decompile code only.
- Decompiled code rarely recompiles cleanly — read it for sink analysis; build a separate minimal PoC, do not rebuild the whole artifact.

## Critical Rules

- Always set an explicit `-d`/`-o` output directory; never decompile in place.
- Decompiled source is a **hypothesis source**, not ground truth — confirm any sink with a runtime PoC (same guardrail as the `rce` skill).
- A binary you cannot read is **not** "out of scope" — decompile it and review it like any other source tree.

## Worked Deep-Dive: The APK Sink Hunt

jadx output in the work dir; the hunt is three greps deep:

1. **Sink grep** on the decompiled tree: `WebView.loadData|addJavascriptInterface|setAllowFileAccess|exec|Runtime.getRuntime|Cipher.getInstance("AES|SecretKeySpec|http://` — each hit's file names the surface.
2. **String/secrets grep**: `api[_-]?key|secret|token|password` against
   `res/values/strings.xml` and the resources tree (hardcoded keys,
   endpoint URLs).
3. **Trust-boundary grep**: the package's own namespace — where does it
   validate server responses (`JSONObject` handling without checks), and
   which native libs (`.so`) carry the crypto (move to `mobile-runtime-instrumentation` for runtime confirmation).

Each grep hit becomes a location-bound hypothesis; the runtime hooks and
API-side probes (the `mobile-*` skills) do the proving.

## Evidence Discipline

Decompiled-source findings are hypotheses until the runtime/API proves
them: the finding binds the decompiled location (file + line) as the
mechanism and the live request/hook transcript as the proof. Full-decompile
artifacts stay in the work directory; findings quote only the relevant
method, respecting the engagement's license/scope terms.
