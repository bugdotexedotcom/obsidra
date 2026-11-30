# JavaScript, WASM and Desktop-Client Deobfuscation

Mechanics for the extraction steps in `SKILL.md`. Collection phases, the
`js_pipeline` semantics, the source-map extraction script and the deobfuscation
handoff table are owned by `js-analysis`; runtime observation is `js-runtime-audit`.
This file is the depth those skills hand to: unpack the artifact, rebuild the
module graph, recover the string table, and decide when static work is finished.

Shipped: `node`, `python3`, `rg`, `binutils`, `java`, `unzip`. Not shipped:
`webcrack`, `asar`, `wabt`, any JS deobfuscator, any Hermes tooling. Every recipe
names the shipped path first and the install path second.

## 1. Inventory before you download

Enumerate by name, never by guess:

- `<script src>`, inline scripts, `<link rel="modulepreload">`,
  `<link rel="preload" as="script">`, `<link rel="prefetch">`.
- Framework manifests: Next.js `_buildManifest.js` and `app-build-manifest.js`,
  Vite `manifest.json`, webpack `asset-manifest.json`, Remix `manifest-*.js`,
  Angular `ngsw.json`.
- Service-worker precache lists (`self.__WB_MANIFEST`, workbox
  `precacheAndRoute`, `caches` entries): they name chunks the page never loads.
- Map targets: the per-file `sourceMappingURL` directive and any `SourceMap:` or
  `X-SourceMap:` header.

Hash each file and store `url`, `sha256`, `bytes`, `captured_at`, `etag`, `role`.
Re-fetch when a hash changes; a bundle that changed mid-test invalidates every
conclusion from the old bytes. One probe of the wayback or Common Crawl URL list
for the bundle path is worth it: an old build keeps old keys and old schemes, and
is usually more readable. Mark an archived build as not live.

## 2. The chunk-filename function

Lazy chunks are named by a function in the runtime chunk. Read it.

Webpack 5 inlines a mapping in `__webpack_require__.u`:

```js
__webpack_require__.u = function (e) {
  return "static/js/" + e + "." + {137: "a1b2", 214: "c3d4"}[e] + ".chunk.js";
};
```

Extract the object, generate every name, fetch what the client can fetch. Webpack 4
uses an id-indexed array plus a hash map; same approach. Vite emits
`__vite__mapDeps([...])` and literal `import("./assets/checkout-7f3c.js")` calls:

```bash
rg -o '"[^"]+\.js"' bundle.js | sort -u
rg -o '__vite__mapDeps\(\[[^]]*\]\)' bundle.js
```

Next.js exposes the graph in `_buildManifest.js` (route to chunks) and
`app-build-manifest.js`; both are plain JS and evaluate to objects.

If the function cannot be reconstructed, dump the loaded set at runtime: read
`Object.keys(__webpack_require__.m)` and the loaded chunk ids from the page context
through `browser_session`. That is partial coverage; record it as such.

## 3. Source maps: targets, then recovery

Check per file: trailing `//# sourceMappingURL=`, leading `//@`, the `SourceMap:`
and `X-SourceMap:` headers, and guessed siblings `<file>.map`, `<file>.js.map`,
the same name under `/static/`, `/assets/`, `/_next/static/chunks/`. The extraction
script is `js-analysis` Phase 2; this section is what to do when it half-works.

Map present, `sourcesContent` null: you still get the file tree, function names and
line mappings. The `mappings` field is base64 VLQ with per-field running deltas;
each segment is `[generatedColumn, sourceIndex, sourceLine, sourceColumn,
nameIndex]` and lines are `;`-separated. Walk it, tracking deltas, and print every
`sourceIndex:line:column name` to recover the identifiers the build kept. Resolve
`sourceRoot` and strip `webpack://` prefixes before writing files.

A 404 map is not proof no map exists: check the vendor license file beside the
bundle for a build id, check archived snapshots, and check the framework manifest
for a second bundle path.

## 4. Webpack 4/5 unpack

The runtime pushes module factories into one array and requires ids. Static unpack:
find the bootstrap (`(self.webpackChunk... = ...).push([[ids], {modules}, runtime])`),
write each module of the object literal to its own file with a Node script that
slices by bracket matching (respect strings and comments), and keep runtime, vendor
and app chunks separate. Follow the entry id at the bottom of the runtime through
`__webpack_require__(id)` calls to the HTTP client and its interceptors.

Shortcut when egress exists: `npx webcrack bundle.js -o out/` unpacks webpack and
Browserify, deobfuscates obfuscator.io output and transpiles. It needs a build
toolchain for `isolated-vm` on some platforms; when that fails, use the script.

Runtime shortcut: load the page and read `__webpack_require__.c` (module cache)
and `__webpack_require__.m` (factories) from `browser_session`. The cache holds the
loaded modules as live objects, so the signer can be called directly instead of
read.

## 5. Vite, Rollup and other shapes

Vite and Rollup preserve ESM, so unpacking is mostly beautification. Three things
are not obvious: `import.meta.env` was replaced by literals at build time (grep the
values, not the names); the `__vitePreload` helper maps dynamic imports to their
dependency chunks and is the lazy manifest; `manifest.json`, when emitted, is the
only authoritative source-to-built-file route table (`isEntry`, `imports`).

Other shapes worth recognising: Browserify `(function e(t,n,r){...})`; esbuild's
flat module list with a banner; SystemJS `System.register([...], fn)`; RequireJS
`define(["a","b"], fn)`; single-file bundles that are a webpack runtime inlined with
all modules.

## 6. AST-based extraction instead of regex

Regex drops query parameters, loses method evidence and misses concatenation. The
canonical failure: `document\.location = "[^"]+"` captures `/login?redirect=` and
loses `method=oauth`.

Cost order: the platform analyzer (`js_pipeline`) already parses, so use its
records and treat the local pass as the deep follow-up; then a local `node` script
with `npx acorn` or a bundled `@babel/parser` that walks `CallExpression` nodes,
resolves `Literal` and simple `+` concatenations, and emits
`{callee, url, params, method}` JSON; then `jsluice` when the operator can install
Go tooling (`go install github.com/BishopFox/jsluice/cmd/jsluice@latest`), the best
structural extractor, which marks unresolved expressions as `EXPR`.

Minimum viable pass without a parser: every `fetch`, `XMLHttpRequest.open`,
`axios.*`, `$.ajax`, `navigator.sendBeacon` and `new WebSocket` call, plus every
object literal with a `url`, `endpoint`, `baseURL` or `path` key.

## 7. String-array deobfuscation

One function returns a big array, a rotate IIFE shifts it, and every reference is
`_0xabc(0x1f3)`. Recover it once; do not read call sites.

```js
const vm = require("node:vm"), fs = require("node:fs");
const sandbox = {window: {}, document: {}, navigator: {}, location: {},
  atob: (s) => Buffer.from(s, "base64").toString()};
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync("prelude.js", "utf8"), sandbox, {timeout: 2000});
const decode = sandbox._0xabc;
```

Extract only the array function and the rotate IIFE, run with a timeout and no
`require`, `process` or network. Stub and freeze `window`, `document`, `navigator`,
`location`, `Date` and `Math.random` so output is stable. Replace call sites with
literals, re-parse, repeat; stop after two passes with no new identifier.

RC4 and base64 tables: rebuild `rc4(key, base64(chunk[index]))` from observed
`(index, key)` pairs and validate against one known plaintext (a URL, a header
name). A wrong shift yields partially printable garbage that looks plausible;
printable is not proof. Hex and unicode arrays decode with one transform. JSFuck
and jjencode are pure encodings: run the decoder or reverse the mapping table.

## 8. Control flow, dead code and proxies

- Flattening looks like `while (!![]) { switch (_0x1a2b[_0x3c4d++]) { ... } }`.
  Find the dispatch array and state variable, then either reconstruct case order or
  instrument: wrap the interpreter in `node:vm` with logging and record the
  executed order for the input you care about. You need one path, not the graph.
- Opaque predicates (`if (0x1a2b > 0x1a2b)`) and dead branches: fold the obvious
  ones by hand while tracing; no full cleanup.
- Proxy wrappers return their argument or call one method through a computed name:
  inline them at the signer call site only.
- `eval`/`Function`: substitute the evaluated source and iterate, inside a sandbox
  with a timeout. A decoder that checks `Function.prototype.toString` refuses after
  any edit; that is the signal to switch to runtime.

## 9. VM-based obfuscation and the stop rule

A JSVMP bundle holds an opcode array and one interpreter loop; the call graph is
gone. Recognise it by a large numeric array consumed by `switch(read())` inside a
function with no readable strings.

Do not rewrite the VM. Two cheaper routes to a reproducible signed request: keep
the client running and call its signer with arbitrary input (section 15), or patch
the interpreter's read function in the live page to log opcodes and operands for
one request, which reveals the primitive and key source without understanding the
VM. If neither is available, record `blocked: JSVMP` with the input shape, output
length and whether the key is per-session, and stop.

## 10. Lazy chunks and framework data blobs

Route to chunk: read the route table and the preload helper. The signer usually
lives in the chunk the authenticated area loads, not in the entry.

Loading a chunk standalone: it is a module factory that expects the runtime.
Evaluate it with `__webpack_require__` present, or stub a minimal `webpackChunk`
array so the pushed module registers.

Framework blobs: Next.js `self.__next_f.push([1,"..."])` flight data is chunked and
escaped, so concatenate the string segments and parse; it carries server-rendered
props and sometimes server config. `__NEXT_DATA__`, `window.__NUXT__`, SvelteKit's
`__sveltekit` bootstrap and Astro island props are JSON in the HTML; grep the
document, extract, and read `config`, `runtimeConfig`, `env`, `publicRuntime`
first. Server-rendered props can contain anonymous-session tokens: treat them as
captured data, not as a finding.

## 11. WASM

`wabt` is absent. In `node`:

```js
const mod = new WebAssembly.Module(fs.readFileSync("signer.wasm"));
console.log(WebAssembly.Module.imports(mod), WebAssembly.Module.exports(mod));
```

Exports give the callable surface and its signature; imports show the host state the
module expects. `strings -n 6 signer.wasm` finds embedded endpoints, keys and error
text in data segments. Instantiate with stubbed imports and call the export: for
emscripten output the glue (`_malloc`, `stringToUTF8`, `HEAPU8`) is the ABI, so
allocate, copy, call, read back. That is a working signer without reading the
module. When text output is needed the operator install is `brew install wabt`; if
the key is baked in and the export is callable, the key never has to be extracted.

## 12. Electron asar

`@electron/asar` is absent; the format parses in Python:

```python
import json, struct
buf = open("app.asar", "rb").read()
size = struct.unpack("<I", buf[:4])[0]
header = json.loads(buf[8:8 + size].decode("utf-8", "replace"))
def walk(node, prefix=""):
    for name, meta in node.get("files", {}).items():
        if "files" in meta:
            yield from walk(meta, prefix + name + "/")
        else:
            yield prefix + name, 8 + size + int(meta["offset"]), int(meta["size"])
```

Header offsets are relative to the end of the header. If strict parsing fails, find
the first `{` in the header slice. Read `package.json` and `main` first, then
`main.js`, `preload.js` and `protocol.register*`. Native modules live in
`app.asar.unpacked/`; bytecode-only builds ship `.jsc`, which needs runtime
(`Module._compile` patch) or a blocked state.

## 13. Browser extension unpack

`.crx` is a ZIP with a prefix: skip `Cr24`, the version and the two length fields,
then find `PK\x03\x04` and unzip from there. If the store id is known, the update
endpoint serves the same archive. Read `manifest.json` first: `background`,
`content_scripts`, `host_permissions`, `externally_connectable`,
`web_accessible_resources`, `nativeMessaging`. The service worker is where an
extension client's signer usually lives, and it is ordinary JS once unpacked.

## 14. Hermes and React Native

`file assets/index.android.bundle` separates plain JS from Hermes bytecode; magic
`c6 1f bc 03` means Hermes, with the version in the header. Without `hbctool` or
`hermes-dec`, the static yield is `strings` plus pattern mining: endpoints, header
names, salt-shaped constants and flag names usually survive in the string table,
which is enough to name the protocol. If the signer is inside the bytecode, record
the boundary (disassembler is an operator install, the app is dynamic-only) and
move to runtime. Older React Native builds ship plain minified JS, so a version
downgrade is cheaper than bytecode tooling.

## 15. Driving the client as an oracle

Use the oracle when the signer is inside a VM, inside WASM with a runtime key, or
guarded by anti-tamper that makes extraction a project. It is also the right answer
when the budget is one round.

Browser route: load the app with `browser_session`, then evaluate a wrapper in the
page that calls the client's own builder and exposes it:

```js
window.__sign = (payload) => {
  const req = buildRequest(payload); // the client's builder, found by name
  return {url: req.url, headers: req.headers, body: req.body};
};
```

Call it with a mutated body, capture the header, replay. Keep the session alive and
rate-limit yourself; the oracle dies with the tab. Breakpoint route: pause where the
canonical string is built, read it from scope, compute locally and compare; one
breakpoint usually resolves a reproduction mismatch. Node route: load the extracted
module in `node:vm` with stubs and call the signer directly, which is fastest and
fails exactly when the signer reads browser-only state (canvas, WebGL, `navigator`,
timing), which is the signal to go back to the browser.

Record the oracle in the artefact: the function called, what it accepted, what the
server did with the result. An oracle proves reproduction, never the signed set;
the tamper loop still has to run.
