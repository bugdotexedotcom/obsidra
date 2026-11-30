# Binary Triage Reference

The command-level depth behind Steps 1-4 of `SKILL.md`: one artifact, one fact, and a record of whether that fact is a hypothesis, verified server-side, or blocked. Everything here runs in the shipped image unless marked operator (a host with the tool installed). The image has `binutils`, `unzip`, `python3`, `node`, `java`, `jadx` 1.5.1 and `rg`; it lacks the Go toolchain, `ghidra`, `radare2`/`rizin`, the .NET SDK, ILSpy or dnSpy, `otool`, `protoc`, `grpcurl`, `wabt`, `upx`, `binwalk`, and reliably `file(1)`; each absent entry states its fallback and the verdict to record.

## Identify Without file(1)

Read the first 64 bytes with `xxd -l 64` and match the signature, then `unzip -l` for a ZIP-shaped container and a header read for asar.

| Signature | Artifact | First command |
|---|---|---|
| `7f 45 4c 46` | ELF (Go, Rust, C/C++, `.so`) | `readelf -h`, `readelf -S`, `nm -D` |
| `4d 5a` then `PE\0\0` at `e_lfanew` | PE (Go, Rust, C/C++, .NET) | `objdump -p`, `xxd` at the data directory |
| PE with CLR data directory set | .NET assembly | `rg 'BSJB\|mscorlib\|System\.Private\.CoreLib'` |
| `cf fa ed fe` / `ca fe ba be` | Mach-O thin or universal | `xxd -l 32`, then section reads |
| `50 4b 03 04` | ZIP: JAR, WAR, APK, IPA, `.crx` | `unzip -l` |
| 4-byte LE header size then JSON | Electron asar | header parse below |
| `00 61 73 6d` | WebAssembly | `node` to list imports and exports |
| `55 50 58 21` (`UPX!`) | UPX-packed | stop: no unpacker in image |
| no signature, high entropy | encrypted or obfuscated | stop: record blocked |

A `.crx` starts with `Cr24` before the ZIP, so unzip from the `PK\x03\x04` offset; an asar is not a ZIP and `unzip` on it prints garbage.

## Language Fingerprints

- Go: buildinfo magic `\xff Go buildinf:`, `go1.` strings, gopclntab data, `/usr/local/go/src/` paths, domain-shaped module paths. `-ldflags=-s -w` still leaves pclntab unless the binary was also stripped.
- Rust: `.comment` with `rustc`, `panicked at`, `src/*.rs` or `/rustc/<hash>/` paths, `_ZN...17h<hash>E` or `_R...` symbols, `core::panicking` strings.
- .NET: `MZ`, a CLR data directory, `BSJB` metadata, `#Strings` heap names, `mscorlib` or `System.Private.CoreLib`, plus `deps.json` and `runtimeconfig.json`.
- Java: ZIP with `META-INF/MANIFEST.MF`, `CAFEBABE` class magic, `BOOT-INF/` for Spring Boot, `WEB-INF/` for a WAR.
- Electron: `resources/app.asar`, `resources.pak`, a `package.json` with `main` and an `electron` dependency. Native C/C++: `libstdc++` symbols, `::` names, `.init_array`, JNI exports.

## Go In Image

The buildinfo blob is the whole `go version -m` answer for Go 1.18+ builds: after the 14-byte magic come a pointer-size byte and a flags byte, and when flag bit 2 is set the version and module info are stored inline as varint length-prefixed strings.

```python
import sys
d = open(sys.argv[1], "rb").read(); i = d.find(b"\xff Go buildinf:")
p, flags, j = d[i + 14], d[i + 15], i + 16
def uv(j):
    x = s = 0
    while True:
        b = d[j]; j += 1; x |= (b & 0x7f) << s
        if not b & 0x80: return x, j
        s += 7
if flags & 2:
    n, j = uv(j); ver = d[j:j + n].decode(); j += n
    n, j = uv(j); print(ver); print(d[j:j + n].decode())
else:
    print("pointer-form buildinfo; use strings and pclntab")
```

The module blob is tab and newline separated: `path` is the main package, `mod` the main module, `dep` each dependency with its exact version, and `build` lines carry `-trimpath`, `-buildmode`, `-ldflags` and `CGO_ENABLED`. `(devel)` means built from a source tree with no version, so no advisory pivot; a `=>` on a `dep` line is a replace and the right-hand version is what shipped.

`nm -D` lists only dynamic symbols. Go keeps names in pclntab even when the symbol table is stripped, sometimes in `.gopclntab`: scan for the magic, usually 16-byte aligned, `0xfffffffb` for 1.2 through 1.15, `0xfffffffa` for 1.16 through 1.17, `0xfffffff0` for 1.18 through 1.19, `0xfffffff1` for 1.20 and later. `GoReSym` (operator) automates stripped and UPX artifacts; a pclntab scan is not a decompilation.

Go string tables are ordered by length then alphabetically, and naive `strings` merges neighbours, so a hostname can arrive glued to its neighbour; grep with context. `go:embed` leaves embedded paths, and often the templates, in the data sections: dump `.rodata` and look for the path list. Garble-obfuscated builds randomize names and need GoResolver (operator); buildinfo and string constants still survive in image.

## Rust In Image

`readelf -p .comment` gives the rustc version. Panic locations survive `strip` in read-only data: `strings | rg 'panicked at|\.rs(:[0-9]+)?$|/rustc/'` recovers source layout and build paths. `nm` and `objdump -t` show mangled names; legacy is `_ZN...17h<hash>E`, v0 is `_R...`. `rustfilt` is absent: read mangled names directly or write a small demangler; a symbol name is a label, never decompiled code. `&str` literals are not NUL-terminated, so recover them from `.data.rel.ro` as pointer and length pairs, filtering pointers inside `.rodata` and lengths under a few hundred. Dependency versions usually appear as strings such as `serde-1.0.`, which is a lead, not a finding.

## .NET In Image

Confirm the CLR data directory before assuming managed code: read `e_lfanew` at `0x3c`, check `PE\0\0`, then optional-header data directory entry 14. Non-zero plus `BSJB` means managed metadata; `strings -el` recovers UTF-16 literals and `#Strings` heap names give namespaces and types.

No `dotnet`, `mono`, ILSpy or dnSpy exists here, so C# recovery is recorded blocked. In-image facts are `*.deps.json` NuGet versions, `runtimeconfig.json` framework versions, `appsettings*.json` and `*.config` beside the assembly, adjacent DLLs, and UTF-16 strings; each dependency version is a lead for `advisory-evaluation`. A large assembly with no CLR directory is NativeAOT: switch to the native branch and say so. ILSpy is operator (`ilspycmd app.dll -o out/`); `decompilers` owns install and flag detail.

## JAR And WAR In Image

`unzip -l app.jar` shows the layout; `META-INF/MANIFEST.MF` gives `Main-Class`, `Implementation-Version`, `Build-Jdk` and `Created-By`; Spring Boot dependencies are under `BOOT-INF/lib`, a WAR's under `WEB-INF/lib`, and the file names carry package and version as leads. `WEB-INF/web.xml` and JAX-RS annotations are the HTTP contract. `jadx` 1.5.1 reads `.class`, `.jar` and `.war`: `jadx -d out app.jar` produces a Java tree, so use it first and leave flags, deobfuscation and fallback engines to `decompilers`. Properties and XML beside the classes usually carry URLs, credentials and flags with no decompilation at all.

## Electron And asar In Image

An installed app has `resources/app.asar` next to the executable: mac `Contents/Resources/`, Windows `resources\`, Linux `resources/`. An asar is a 32-bit little-endian header size, a JSON pickle describing the file tree, then the file bytes; offsets count from the end of the header, not the file start.

```python
import json, struct, sys
d = open(sys.argv[1], "rb").read()
h = struct.unpack("<I", d[:4])[0]; tree = json.loads(d[8:8 + h]); base = 8 + h
def walk(node, pre=""):
    for name, m in node.get("files", {}).items():
        if "files" in m: walk(m, pre + name + "/"); continue
        raw = d[base + int(m["offset"]): base + int(m["offset"]) + m["size"]]
        print(pre + name, m["size"]); open(sys.argv[2] + "/" + name, "wb").write(raw)
walk(tree)
```

`npx @electron/asar extract app.asar out` does the same with egress. Read `package.json` `main`, the `build.publish` feed for the updater, and grep for `ipcMain`, `ipcRenderer`, `contextBridge`, `nodeIntegration`, `enableRemoteModule`, `setAsDefaultProtocolClient`, `protocol.register`, and hash checks; main-process logic is the privileged surface. `app.asar.unpacked/` holds native modules; a `.jsc` tree is bytenode bytecode and needs a runtime hook or an operator decompiler. Remote-debugging attach needs a display and a real app, so it is operator only here, and the platform browser tools refuse loopback. Electron classes, CDP usage and IPC findings belong to `electron-desktop-security` and `electron-app-testing`.

## Packed, Obfuscated, Encrypted

Signals: `UPX!` magic, section entropy near 8.0 over sizeable sections, random section names, almost no dynamic symbols or readable strings, and many failed functions in auto-analysis. The image has no `upx`, `binwalk` or native decompiler, so an unpacked view is not obtainable: record blocked with the exact missing tool (`upx -d`, a native decompiler), the fact it would have revealed, and the fingerprint that marks the artifact. A binary whose analysis reports clean functions is not packed; one that fights analysis is a different plan.

## Strings Sweep Pattern Set

Grep extracted strings and `.rodata` with these classes; each hit is a candidate until checked.

| Pattern | Evidence of | Common false positive |
|---|---|---|
| `https?://`, `wss?://`, `grpc` | hosts, API bases, streaming | docs, SDK samples, schemas |
| `/api/`, `/v[0-9]/`, `/internal/`, `/admin` | route surface | framework defaults |
| `X-[A-Za-z-]+` | client identity, signing headers | a bundled HTTP library's headers |
| `AKIA`, `AIza`, `ghp_`, `xox`, `-----BEGIN` | credential shapes | placeholders, fixtures |
| `eyJ` base64 prefix | JWT or JOSE blob | random base64 |
| `secret`, `salt`, `hmac`, `nonce`, `sign` | signing inputs | UI copy, config keys |
| `stage`, `stg`, `dev`, `test`, `localhost`, `10.`, `192.168.` | non-production hosts | dead hosts, docs |
| `enable_`, `feature_`, `debug`, `internal` | flags, hidden surface | library verbosity flags |
| `User-Agent`, `X-Client-*`, version strings | client gate the server may trust | dependency defaults |

The sweep produces candidates only. `traffic_search` each host, compare the path and header set with the web client, and register only what a live response proves.

## Protocol Decode Recipes

Protobuf without a schema: a message is a sequence of varint tags, each `(field_number << 3) | wire_type`, where wire type 0 is varint, 1 is 64-bit, 2 is length-delimited and 5 is 32-bit. Print fields and infer meaning from repeats and strings.

```python
def varint(d, i):
    x = s = 0
    while True:
        b = d[i]; i += 1; x |= (b & 0x7f) << s
        if not b & 0x80: return x, i
        s += 7
def decode(d):
    i = 0
    while i < len(d):
        t, i = varint(d, i); f, wt = t >> 3, t & 7
        if wt == 0: v, i = varint(d, i); print(f, "varint", v)
        elif wt == 2: n, i = varint(d, i); print(f, "bytes", d[i:i + n]); i += n
        elif wt == 1: print(f, "u64", d[i:i + 8]); i += 8
        elif wt == 5: print(f, "u32", d[i:i + 4]); i += 4
        else: print("wire", wt); return
```

gRPC: a compression flag byte, a four-byte big-endian message length, then the protobuf message, repeated per message; gRPC-Web base64-encodes the same frame under `application/grpc-web+proto`, so decode base64 first. Without `protoc` a descriptor set is the only schema: look for `FileDescriptorProto` bytes, `descriptor.proto` resources, `.pb` files and generated classes, and parse the descriptor with the same varint reader.

Custom framing: collect several bodies of one request and look for a small integer equal to the remaining length in either byte order, a fixed magic prefix, or a type tag whose values map to response shapes; confirm by mutating one byte and watching which field changes. Checksums and signatures are found the same way: mutate a field, resend through the capture proxy, and read the error string, which often names the check.

WebSocket: the first byte holds FIN and the opcode, the second holds mask and payload length, and a length of 126 or 127 means a 16-bit or 64-bit length follows. Client-to-server frames are masked. Reconstruct payloads per direction and test authorization per message.

## The Reversing-Artefact Record

One record per artifact, shared with `mobile-app-reversing`, written with `record_fact`:

```json
{"artifact": {"sha256": "...", "kind": "go-elf", "source": "...", "version": "..."},
 "decoded_path": "out/acme-cli",
 "extracted": {"type": "endpoint", "value_shape": "host+path", "file_line": "rodata"},
 "proof_state": "hypothesis"}
```

`proof_state` is `hypothesis` (recovered, not yet observed), `verified_server_side` (a live response or error confirms it), or `blocked` (tooling or scope prevents the test). Only the second supports a finding; `blocked` is a coverage statement. Blocked wording, used verbatim:

- "blocked: no Go toolchain in image; buildinfo parsed in python3, GoReSym and function recovery need an operator host with Go installed."
- "blocked: no .NET decompiler in image; BSJB confirms a managed assembly, C# recovery needs ILSpy on an operator host; deps.json and config facts recorded."
- "blocked: packed with UPX; no unpacker in image; fingerprint recorded, no protocol facts recoverable until an operator environment unpacks it."

## Fingerprint Sufficiency

| Question | Fingerprint enough | Next step |
|---|---|---|
| Is this version affected by an advisory? | yes, as a lead | `advisory-evaluation` with reachability |
| Which internal service is this? | yes | map package path to hostname, check scope |
| Is an internal host exposed? | yes | live check, then register the asset |
| Is a secret hardcoded? | only if a live key is proven | `source-secret-detection` liveness check |
| What does the endpoint accept? | no | protocol extraction against a capture |
| How are requests signed? | no | Step 4 reconstruction or blocked |
| Is the artifact exploitable as-is? | no | this skill never proves that |

## Command Sequences

Go CLI, from zero to a fact record:

```bash
xxd -l 16 acme-cli
readelf -h acme-cli
strings -a -n 6 -t x acme-cli | rg 'go1\.|/internal/|https?://'
python3 buildinfo.py acme-cli
objdump -s -j .rodata acme-cli | rg -i 'api|token|sign'
```

JAR, decompile the contract:

```bash
unzip -l acme-client.jar | rg 'MANIFEST|BOOT-INF/lib|classes'
unzip -p acme-client.jar META-INF/MANIFEST.MF
jadx -d out acme-client.jar
rg -n 'https?://|/api/|token|secret' out
```

Electron, unpack and read the privileged side:

```bash
xxd -l 8 app.asar
python3 asar_extract.py app.asar out
jq '.main, .build.publish' out/package.json
rg -n 'ipcMain|contextBridge|nodeIntegration|setAsDefaultProtocolClient' out
```

Rust and .NET in three lines each: `readelf -p .comment svc` and `strings -a svc | rg 'panicked at|/rustc/|serde-|tokio-'` then `nm svc | head -100`; for .NET, `xxd -l 64 App.dll`, `strings -a App.dll | rg 'BSJB|mscorlib'`, then read `*.deps.json` and `runtimeconfig.json`.

## Exit Gate

Before leaving the artifact, confirm each line is recorded and the verdict is continue, fingerprint, or blocked.

- Artifact kind, size, architecture, `sha256` and source are recorded.
- Language and build facts are recorded, including `(devel)` or trimpath when present.
- The strings sweep ran over the data section, not only the file, and UTF-16 was checked on PE.
- Every extracted host, path, header and secret candidate has a record and a proof state.
- Every absent tool that mattered is named in the blocked verdict with the fact it blocked.
- The go/no-go decision names why, and a stop says what would justify reopening it.
