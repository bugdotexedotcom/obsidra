# Instance credentials

`scripts/import-obsidra-credentials.sh` configures this instance with the
credentials of the source obsidra deployment. Everything it writes lives in the
gitignored `.secrets/` directory or in `.env`; nothing is stored in git.

## What the script imports

| Credential | Source | Lands in |
| --- | --- | --- |
| LLM provider (DashScope/OpenAI-compatible) | `$OBSIDRA_REPO/.env` | `.env`: `OPENAI_API_KEY`, `OBSIDRA_LLM_PROVIDER/MODEL/BASE_URL/PROXY` |
| OpenRouter key | `~/.obsidra/openrouter.env` | `.secrets/runtime.env`, LLM profile |
| Program poller proxy | `$OBSIDRA_REPO/.env` | `.env`: `OBSIDRA_PROGRAMS_PROXY` (host tunnel rewritten to `host.docker.internal`), `OBSIDRA_PROGRAMS_PROXY_EXCLUDE` |
| Test-email provider | source deployment env | `.env`: `OBSIDRA_TEST_EMAIL_PROVIDER=mailtm`, `OBSIDRA_MAILTM_BASE` |
| HackerOne user + token | `~/.dsh/mcp/recon-mcp/env/.env` + token file | `.secrets/runtime.env` (`H1_*`), `/root/.config/hackerone/tokens`, program settings |
| Shodan, VirusTotal, Chaos, GitHub, Firecrawl, SerpAPI, Scrape.do, InstaBox, AbuseCH, grizzly, 2captcha | `~/.obsidra/*.env`, recon env | `.secrets/runtime.env`, `~/.obsidra/*.env` |
| AWS profiles (4) | `~/.aws` | `.secrets/aws/` -> `/root/.aws` and the executor home |
| Test-account vault (83 accounts) | `~/.obsidra/test_accounts.json` | `/root/.obsidra/test_accounts.json` |
| Intel provider keys (Shodan, VirusTotal) | recon env / `~/.obsidra` | DB `settings` (`shodan_api_keys`, `virustotal_api_keys`) |

The executor environment allowlist (`server/execenv_unix.go`) lets those
integration credentials cross into agent processes, the way the upstream
obsidra deployment hands them to agents. The instance's own secrets stay
sealed: PostgreSQL DSN/password, `OBSIDRA_SECRET_KEY`, JWT material and LLM
provider keys are scrubbed and never allowed through. AWS stays file-based
because `ScrubSecretEnv` deletes the `AWS_*` variables before any agent runs;
the profiles are copied into `/app/data/exec-home/.aws`.

## State verified after import

- vault: 83 accounts loaded from the source vault
- mail provider: `mailtm` with `https://api.mail.tm`
- LLM: the source DashScope and OpenRouter keys are stored as profiles but both
  are rejected upstream (401: invalid key / user not found), so the working
  OpenRouter profile remains the default
- program pollers: HackenProof 333 programs / 865 scopes; HackerOne 988
  programs (API reached through the SOCKS tunnel); Bugcrowd in public-only
  mode 515 programs
- MCP servers: 2captcha, grizzly-sms, obscura-mcp and browser tools enumerate

## Gaps

- Bugcrowd: no session cookie for this account was found on the machine, so
  only the public program list is polled (515 programs); private/invited
  programs need a `_bugcrowd_session` cookie.
- DigitalOcean: no operator-owned API token was found; nothing was imported
  (the only match was a leaked-credential validation dump, not this account's).
- The `service_intel` host tool that reads the stored Shodan/VirusTotal keys is
  not ported yet; the keys are stored under the source deployment's setting
  names and take effect when that tool lands.
