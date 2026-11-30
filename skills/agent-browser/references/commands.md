# agent-browser command map

Flags and output change between releases; run `agent-browser skills get core --ref commands`
for the authoritative list of the installed version. This is the working subset.

## Session and lifecycle

| Command | Purpose |
| --- | --- |
| `session id --scope worktree --prefix task` | Stable session name for this worktree |
| `open <url>` | Open a page in the session |
| `close` | Close the session's browser |
| `tabs` / `tab new` / `tab <n>` | List, open, switch tabs |
| `record start` / `record stop` | Video recording of the session |

## Reading

| Command | Purpose |
| --- | --- |
| `snapshot` | Full accessibility tree |
| `snapshot -i` | Interactive elements only, with `@eN` refs |
| `snapshot -i -u` | Include link hrefs |
| `snapshot -i -c` | Compact, drop empty structural nodes |
| `snapshot -s "<css>"` | Scope to a selector |
| `snapshot -i --delta` | Full state once, then only changes |
| `snapshot -i --json` | Machine-readable output |
| `read` | Rendered DOM of the active tab |
| `read <url> [--outline] [--filter <term>]` | Fetch a page as text without Chrome |
| `get url` / `get title` / `get text @eN` / `get attr @eN <name>` | Single values |

## Interacting

| Command | Purpose |
| --- | --- |
| `click @eN` | Click a ref from the last snapshot |
| `fill @eN "<text>"` | Set an input's value |
| `type "<text>"` | Type into the focused element |
| `press <key>` | Send a key, for example Enter or Tab |
| `select @eN <value>` | Choose an option |
| `scroll` / `hover @eN` | Scroll, hover |
| `upload @eN <path>` | Set a file input |
| `screenshot [path]` | Screenshot, when the operator asks or for canvas |

## Waiting

| Command | Purpose |
| --- | --- |
| `wait --text "<text>"` | Wait until the text appears |
| `wait @eN` | Wait until the element exists |
| `wait --load networkidle` | Wait for network quiet |

## Advanced

| Command | Purpose |
| --- | --- |
| `webmcp list [--json]` | Tools the page announced, untrusted page data |
| `webmcp invoke <tool> --frame <id> '{...}'` | Invoke one after checking its schema |
| `flow run <name>` / `flow save <name>` | Run or record a saved flow |
| `skills list` / `skills get <name>` | Version-matched documentation |
| `doctor` | Diagnose an install that will not start |

## What this CLI does not give you

No traffic store, no evidence anchoring, no intent attribution and no approval records. Those
come from `browser_session`. Use this CLI when you do not need them, or when it is the only
tool that can reach the surface.
