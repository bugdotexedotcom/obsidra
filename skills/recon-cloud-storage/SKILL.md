---
name: recon-cloud-storage
category: reconnaissance
description: Find and validate exposed object storage - name-space construction, provider-by-provider existence and access probes for S3, GCS, Azure, Spaces, B2, Wasabi, Linode and R2, listing versus object access, region redirects, ownership and authorization validation, content triage, false-positive traps, and the asset plus fact handoff
depends_on: [recon-plan, recon-subdomains]
---

# Cloud Storage Discovery

Object storage holds what an organization never meant to serve: backups, database dumps, build artifacts, logs, uploads, and Terraform state. The bucket name is usually predictable, the ACL was set once and forgotten, and the bucket outlives the feature that created it. A bucket that lists is a data exposure; a bucket that accepts anonymous writes is worse.

A guessed name is a candidate. Only a live response from a provider endpoint, read against that provider's own miss signature, turns a candidate into a fact.

## When to Use

- The program scope names cloud storage, bucket names, or storage hostnames.
- A confirmed in-scope host CNAMEs or resolves to a storage endpoint (`recon-subdomains` gives you the chain).
- A JS bundle, mobile client, CI config, IaC file, archive snapshot, or paste references a storage URL (`js-analysis`, `recon-code-leaks`, `recon-archive-intel`).
- An upload flow returns or requests a presigned URL; the destination bucket is the target.
- Hunting data exposure, backup and dump exposure, or source and CI state rather than an application bug.
- Not for the provider's IAM layer after a credential is found (`aws`, `gcp`, `azure`) or for path fuzzing a bucket mounted at a web path (`recon-content-discovery`).

## Inputs and Preconditions

| Input | Source | Why it decides the probe |
|---|---|---|
| In-scope apex and host list | task scope, `list_assets` | A bucket is only in scope through a scope line or an in-scope host that maps to it |
| Org tokens and product names | program page, marketing, `recon-passive-intel` | Half of the name space |
| Storage references | `js-analysis`, `recon-code-leaks`, `recon-archive-intel`, captured traffic (`traffic_search`) | Referenced names beat guessed names; a dead reference is a takeover lead |
| DNS chains and region hints | `recon-subdomains` (`httpx -cname`), CDN and cloud IP ranges, `recon-asn-network-mapping` | Which host serves from which endpoint, and which regional form to probe |
| Probe budget | `recon-plan` phase share | Caps requests before the first one is sent |
| Authorization stance | program policy | Whether anonymous read, anonymous write, and infra claiming are allowed at all |

Preconditions before the first request:

1. Write down the per-bucket scope decision rule (Phase 5). An out-of-scope bucket is a fact, not an asset.
2. Confirm anonymous requests are allowed and state the rate; storage endpoints rate-limit and block per-IP.
3. Confirm whether a write probe is authorized; public-write confirmation is state-changing, so without authorization it stays unprobed and recorded as a candidate.
4. The allowed toolset is `curl`, `jq`, `python3`, `httpx`, `dnsx`, `nuclei`, `ffuf`. No cloud CLI is assumed; every probe below is plain HTTPS.

## Phase 1 - Build the Name Space

**Goal.** Produce one candidate file per provider, ordered by likelihood, before probing anything.

```bash
OUT=names
printf '%s\n' example examplecorp example-corp exampleinc example-app > "$OUT/tokens.txt"
printf '%s\n' backups backup logs data assets uploads media static dist artifacts builds dumps tfstate state ci images files public private > "$OUT/suffixes.txt"
printf '%s\n' prod dev staging qa test uat us-east-1 eu-west-1 us-west-2 ap-southeast-1 > "$OUT/envs.txt"

awk 'NR==FNR{o[NR]=$0;n=NR;next}{for(i=1;i<=n;i++)print o[i]"-"$0}' "$OUT/tokens.txt" "$OUT/suffixes.txt" > "$OUT/a.txt"
awk 'NR==FNR{e[NR]=$0;n=NR;next}{for(i=1;i<=n;i++)print e[i]"-"$0}' "$OUT/envs.txt" "$OUT/a.txt" > "$OUT/b.txt"
cat "$OUT/a.txt" "$OUT/b.txt" | sort -u > "$OUT/candidates.txt"; wc -l "$OUT/candidates.txt"

# Deterministic names services create themselves; these outrank guesses
awk '{print $0"-terraform-state"; print $0"-deploy"; print $0"-tfstate"; print $0"-backups"}' "$OUT/tokens.txt" \
  | sort -u >> "$OUT/candidates.txt"
wc -l "$OUT/candidates.txt"
```

Add, in this order of evidence: storage URLs in JS, CI and IaC; archive URLs; CNAME targets; then the generated list. Extract referenced names mechanically:

```bash
grep -rhoE '[a-z0-9][a-z0-9.-]*\.(s3[.-][a-z0-9-]+\.amazonaws\.com|s3\.amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net|digitaloceanspaces\.com|backblazeb2\.com|wasabisys\.com|linodeobjects\.com|r2\.cloudflarestorage\.com)' \
  bundles/ ci/ captures/ 2>/dev/null | sed -E 's/^([a-z0-9][a-z0-9.-]*)\.(s3.*|storage.*|blob.*|digitaloceanspaces.*|backblazeb2.*|wasabisys.*|linodeobjects.*|r2.*)$/\1/' | sort -u
```

**Decision gate.** Do not probe until the candidate list has both referenced names and generated names, and until each candidate maps to a provider endpoint form from Phase 2. A name that no provider owns in that form is not a candidate.

**Failure modes.** Token list too narrow (brand only): the backup bucket is usually `org-backups` or `org-tfstate`, not `org`. Over-generating: the cartesian product explodes; cap by ordering, not by deleting the long tail.

**Fallback.** With no org tokens, run only referenced names from JS, archives and code. Referenced names are worth more than any generated list.

**Artifact.** `names/candidates.txt` plus `names/referenced.txt`; record the generator command line and the count per source.

## Phase 2 - Provider Probes

**Goal.** For each candidate, decide: does the bucket exist, can it be listed, can an object be read. Never infer existence from one provider's status alone.

Run the control probe first, once per provider endpoint, using a random 32-character name this org cannot own:

```bash
CTRL="zz$(date +%s)$RANDOM"
curl -s -o /dev/null -w 'control %{http_code}\n' "https://${CTRL}.s3.amazonaws.com/"
```

The control response is that endpoint's miss signature; a candidate is distinguishable only when its response differs in status, error code, or headers.

### AWS S3

```bash
B=mybucket; R=us-west-2
# HEAD is the sweep: global then regional; path-style survives dotted names; GET is for the error code
curl -sI "https://${B}.s3.amazonaws.com/" | grep -iE '^(HTTP/|x-amz-bucket-region)'
curl -sI "https://${B}.s3.${R}.amazonaws.com/" | head -1
curl -sI "https://s3.${R}.amazonaws.com/${B}/" | head -1
curl -s "https://${B}.s3.amazonaws.com/?list-type=2&max-keys=5" | head -c 500
```

| Response | Meaning | Next action |
|---|---|---|
| `200` + `ListBucketResult` | Exists, publicly listable | Mine it (Phase 3) |
| `200` + body with no `ListBucketResult` | Website index or catch-all page, not a listing | Read body; go to the website endpoint |
| `403 AccessDenied` | Exists, listing denied | Probe a known key; nothing else anonymous |
| `404 NoSuchBucket` | Name unclaimed at this partition | Candidate stays a name; takeover lead only if an in-scope host points at it |
| `301 PermanentRedirect` + `x-amz-bucket-region` | Exists in another region | Re-run region and path-style probes against that region |
| `400`/`403` for every name including the control | Endpoint or proxy is not answering S3 | Record endpoint unavailable; move provider |

Website endpoint (a bucket can serve a site while listing is denied). The form is `s3-website-<region>` in some regions and `s3-website.<region>` in others; try both:

```bash
for EP in "s3-website-${R}.amazonaws.com" "s3-website.${R}.amazonaws.com"; do
  printf '%s -> ' "$EP"; curl -sI "http://${B}.${EP}/" | head -1
done
```

If listing works, probe deleted-key history: `curl -s "https://${B}.s3.amazonaws.com/?versions&max-keys=10"` returns `ListVersionsResult` when version listing is also anonymous. Paginate listing with `&continuation-token=` from `NextContinuationToken`.

Object access without listing (fine-grained object ACLs):

```bash
K="uploads/config.json"
curl -sI "https://${B}.s3.amazonaws.com/${K}" | grep -iE '^(HTTP/|content-length)'
curl -s -r 0-1023 "https://${B}.s3.amazonaws.com/${K}" | head -c 1024   # samples without downloading
```

Anonymous write (only when authorized): one zero-byte marker under a random key, confirm, never overwrite or delete existing keys.

```bash
K="obsidra-probe-$(date +%s)"
curl -s -o /dev/null -w 'put %{http_code}\n' -X PUT --data-binary 'probe' "https://${B}.s3.amazonaws.com/${K}"
curl -s -o /dev/null -w 'get %{http_code}\n' "https://${B}.s3.amazonaws.com/${K}"
```

### GCS

```bash
B=mybucket
curl -sI "https://storage.googleapis.com/${B}" | sed -n '1p'
curl -s "https://storage.googleapis.com/${B}?max-keys=5" | head -c 500   # XML API: ListBucketResult when public
curl -s "https://storage.googleapis.com/storage/v1/b/${B}/o?maxResults=5" \
  | jq -r 'if .items then .items[] | [.size,.name] | @tsv else .error.message end'
curl -sI "https://storage.googleapis.com/${B}/<object>"                    # XML object read
curl -sI "https://storage.googleapis.com/download/storage/v1/b/${B}/o/<url-encoded-object>?alt=media"
# Object version history when listing works
curl -s "https://storage.googleapis.com/storage/v1/b/${B}/o?versions=true&maxResults=5" | jq -r '.items[]?.name'
```

GCS tells: `404` with `The specified bucket does not exist` is a miss; `403` with an authorization message means the bucket exists but the anonymous principal lacks `storage.objects.list`; a `200` JSON list with `items` means public list. Fine-grained ACLs can expose one object while listing stays denied, so always probe a known key as well as the list call.

### Azure Blob Storage

```bash
A=myaccount; C=uploads
# WARNING: *.blob.core.windows.net resolves for every name, so DNS proves nothing
curl -s -D /tmp/az.hdr -o /tmp/az.xml \
  "https://${A}.blob.core.windows.net/${C}?restype=container&comp=list&maxresults=5"
sed -n '1p;/^x-ms-error-code/Ip' /tmp/az.hdr
grep -oE '<Code>[^<]*</Code>' /tmp/az.xml | head -1
curl -sI "https://${A}.blob.core.windows.net/${C}/<blob>" | sed -n '1p'
```

Read the error code, never the status alone: `AccountNotFound` (no such account), `ContainerNotFound` (account exists, container does not), `AuthenticationFailed`/`AuthorizationPermissionMismatch` (exists, access denied), or `200` `EnumerationResults` (public list). Because a private container and a missing container can share a status code, run the same request with a random container name against the same account and treat the response difference as the signal. Public access levels matter: `container` allows list plus read, `blob` allows read of a known object but not list, `none` denies both. Static website endpoints are `<account>.z<NN>.web.core.windows.net`; the zone number is region-specific, so take it from an in-scope host's CNAME instead of guessing.

### S3-Compatible Providers

| Provider | URL form | Notes |
|---|---|---|
| DigitalOcean Spaces | `https://<space>.<region>.digitaloceanspaces.com/` | Regions such as `nyc3`, `sfo3`, `ams3`, `sgp1`, `fra1`; DNS is per-space, so NXDOMAIN is a real miss |
| Backblaze B2 | `https://s3.<region>.backblazeb2.com/<bucket>` and native `https://f<NNN>.backblazeb2.com/file/<bucket>/` | Region codes look like `us-west-004`; the native host needs the account's cluster number |
| Wasabi | `https://s3.<region>.wasabisys.com/<bucket>` | Regions such as `us-east-1`, `eu-central-1` |
| Linode / Akamai | `https://<bucket>.<region>.linodeobjects.com/` | Regions such as `us-east-1`, `eu-central-1`, `ap-south-1` |
| Cloudflare R2 | `https://<account-id>.r2.cloudflarestorage.com/<bucket>` | Requires SigV4; anonymous access only through a public custom domain or `pub-<hash>.r2.dev` URL |

They answer the S3 API, so `?list-type=2`, `?versions`, and object GETs work as shown above. The essential difference: **on S3-compatible endpoints a `403` does not prove existence**. Several providers answer `403` for every name, including the control, to prevent enumeration. Only a response that differs from the provider's control response, or a provider whose DNS is per-bucket (Spaces, Linode), is an existence signal.

```bash
# S3-family sweep with a control gate per endpoint
BASE="https://s3.eu-central-1.wasabisys.com"
CTRL=$(curl -s -o /dev/null -w '%{http_code}' "${BASE}/zz$(date +%s)$RANDOM")
while read -r B; do
  S=$(curl -s -o /dev/null -w '%{http_code}' "${BASE}/${B}?list-type=2&max-keys=1")
  [ "$S" != "$CTRL" ] && echo -e "${S}\t${B}"
done < names/candidates.txt
```

**Decision gate.** Per bucket, exactly one of: does not exist (name only), exists but access-denied, listable, object-readable, writable. A `403` counts as "exists" only when the control probe rules out the blanket-403 case. A `301` is not a verdict; it is an instruction to re-probe in the named region.

**Failure modes and fallbacks.** Dotted bucket names fail wildcard TLS: use path-style or the HTTP website endpoint. TLS and SNI blocks: try HTTP where the provider permits it. CDN in front: a CloudFront or other CDN hostname is not a bucket name, so do not infer bucket names from CDN aliases; take names from references. Rate limits and WAF blocks: two consecutive timeouts or `429`/`503` on one endpoint means record it unavailable and spend the budget elsewhere.

**Artifact.** `probes.tsv` with columns `provider, endpoint, candidate, status, error_code, region_header, control_status`.

## Phase 3 - Classify Access and Mine the Listing

**Goal.** Turn a listable bucket into a content inventory without downloading it.

```bash
B=mybucket
curl -s "https://${B}.s3.amazonaws.com/?list-type=2&max-keys=1000" > list1.xml
TOK=$(grep -oE '<NextContinuationToken>[^<]*' list1.xml | sed 's/.*>//')
[ -n "$TOK" ] && curl -s "https://${B}.s3.amazonaws.com/?list-type=2&max-keys=1000&continuation-token=${TOK}" > list2.xml
grep -ohE '<Key>[^<]*</Key>' list*.xml | sed -e 's#</\?Key>##g' | sort -u | tee keys.txt | wc -l
grep -ohE '<LastModified>[^<]*</LastModified>' list*.xml | sed -e 's#</\?LastModified>##g' | sort | tail -5
```

Metadata before bodies: keys, sizes and last-modified dates answer most of "what is this bucket" without a byte of object content. Object class tells, ranked:

1. Infrastructure and CI state: `tfstate`, `kubeconfig`, `docker/config.json`, `id_rsa`, `*.pem`, `*.key`, `.env`, `docker-compose`, `secrets`.
2. Data dumps and backups: `*.sql`, `*.dump`, `*.sqlite`, `*.db`, `*.bak`, `*.tar.gz`, `*.zip`, `*.7z`, `backup-*`, `*-backup`.
3. Logs and exports: `*.log`, `access-*`, `cloudtrail`, `*.csv`, `export-*`.
4. Documents and media: `*.pdf`, `*.docx`, `*.xlsx`, `*.jpg`, `*.mp4`; customer data lives here too.
5. Application artifacts: JS/CSS/images. Normal static hosting unless a reference says otherwise.

Then sample exactly one object per high-value class, smallest first, range-read instead of download:

```bash
curl -sI "https://${B}.s3.amazonaws.com/<key>" | grep -iE '^(HTTP/|content-length|last-modified)'
curl -s -r 0-2047 "https://${B}.s3.amazonaws.com/<key>" | head -c 2048
```

**Decision gate.** A bucket is evidence of exposure when the listing response shows at least one object key and the response is a real listing. It is evidence of data exposure when one object read returns target data. A bucket with only static assets referenced by the site is intentional hosting until a reference shows otherwise.

**Failure modes and fallbacks.** Truncated or paginated listings: always follow the continuation token and `IsTruncated`. Object listing denied but one object readable: the reference that named the key is the evidence; record the key path, not the body. Encrypted or opaque dumps: stop at the sample and hand to `recon-information-disclosure` rather than downloading a multi-gigabyte file; downloading is not proof you lack otherwise.

**Artifact.** `objects.tsv` with `bucket, key, size, last_modified, class, sampled`.

## Phase 4 - Content Triage

**Goal.** Decide what the content proves and which skill receives it, not to collect data.

| What you see | What it proves | Handoff |
|---|---|---|
| Terraform state, kubeconfig, CI env vars | Full infrastructure map, possible plaintext credentials | `recon-information-disclosure`, `iac-misconfiguration` |
| `.env`, keys, tokens, service-account JSON | Credential material | `source-secret-detection`, then `public-credential-disclosure`; provider skill (`aws`, `gcp`, `azure`) only to test scope, never to expand it |
| Database dump, customer CSV, export files | Data exposure, a finding | Finding path with request and response, counts and classes only |
| Application JS and source maps | Additional paths and hosts | `js-analysis`, `recon-content-discovery` |
| Static assets that byte-match the live site | Ownership evidence, not a finding | Fact, ownership evidence for Phase 5 |

Never put object contents into a fact. Record key names, counts, sizes, classes, and a redacted excerpt. The contents go to the evidence artifact the finding needs, not to the graph.

## Phase 5 - Validate Ownership and Authorization

**Goal.** Decide whether this bucket is the target's asset, and whether the scope authorizes testing it.

Ownership evidence, strongest first:

1. **Mapping evidence**: an in-scope host CNAMEs to the provider endpoint, or an in-scope host serves objects out of that bucket (`dnsx -cname`, `httpx -cname`).
2. **Byte identity**: an object hashes identically to an asset the live site serves (same file, target-owned hosting).
3. **First-party reference or content evidence**: the target's JS, CI config, IaC, docs, or mobile client names the bucket, or its documents reference the target's own products and internal systems.
4. **Naming proximity only**: `org-backups` exists and the org is `org`. This is a lead, not ownership.

Scope decision, per bucket:

| Situation | Decision |
|---|---|
| Program scope names storage, bucket names, or the provider account | In scope; enumerate and triage |
| In-scope hostname maps to the bucket and content proves target ownership | In scope as a target asset; still record the mapping as the justification |
| Bucket carries target branding but belongs to a customer, reseller, or former vendor | Out of scope as a target asset; record a fact and escalate to the program |
| Bucket name is target-suggestive but unclaimed | Never register it; it is a takeover lead only when an in-scope hostname points at it (`subdomain-takeover`) |
| Bucket exists under the target's namespace but is held by a third party | Not a target asset; fact only, no probing beyond what you already did |

Two platform consequences follow. First, `insert_assets` auto-scopes the exact host it is given, so registering a bucket that is not target-owned silently widens the task's authorization boundary; the scope decision comes before the write. Second, ambiguity is a stop: record an `inferred` fact and let the planner decide.

**Decision gate.** No content mining beyond what produced the ownership evidence until the scope row is decided. A scope question that cannot be answered from the program page or the host mapping goes to the planner as a fact.

## Phase 6 - False-Positive Traps

- **Blanket 403 on S3-compatible providers.** `403` for every name is an anti-enumeration behavior, not existence. The control probe is the only way to tell.
- **Azure wildcard DNS.** `<anything>.blob.core.windows.net` resolves; only a service response with an error code proves an account.
- **CDN alias mistaken for a bucket.** `cdn.example.com` pointing at a CloudFront distribution tells you nothing about a bucket name, and an origin behind an origin access identity is not anonymously readable. Do not fuzz bucket names off CDN hostnames.
- **Website index document at 200.** A bucket root can return `200` with an HTML index page while listing is denied. Check the body: `ListBucketResult` is a listing, HTML is not.
- **Dotted bucket name.** `my.bucket.s3.amazonaws.com` fails the wildcard certificate. The miss looks like a dead bucket; use path-style and the HTTP website endpoint.
- **Cached 404 or cached 403.** CDN or proxy caching hides a change. Add a cache-busting query string and probe the regional endpoint directly.
- **Stale aggregator entries.** A bucket index from a previous scan can name a bucket that is gone or now owned by someone else. Only a live response is evidence.
- **Squatted or parked buckets.** A bucket whose name matches the org but whose content is a parking page or another company's data is not the target's. Content decides, naming does not.
- **Global namespace confusion.** Bucket names are global per provider (S3 and GCS); a `NoSuchBucket` on one endpoint can still exist in another partition, so read the region header and re-probe.
- **Taking `403` as "not exposed".** On AWS S3 a `403` on the list call plus a successful object GET is a real object exposure. Probe one referenced key whenever a reference exists.

## Dedup Rules

- One row per bucket identity: `(provider, canonical bucket name, region when the endpoint is regional)`. The same bucket reached at `s3.amazonaws.com`, its regional endpoint, and its website endpoint is one bucket.
- Dedup candidate names before probing (`sort -u`); dedup results before writing by bucket identity, keeping the strongest outcome (writable > listable > object-readable > exists).
- Dedup against prior work: `list_assets` with `type=service` and a DSL like `url=amazonaws` or `url=storage.googleapis`, and `type=subdomain` for the mapping host, so a re-run does not register the same bucket twice. `list_assets` only sees the task's scope, so prior assets outside scope are not a dedup source.

## Handoff

- `insert_assets`, after the scope decision: `type=service`, `url` = the provider endpoint you actually probed, `status_code`, `technologies` = `["s3"]`, `["gcs"]`, or `["azure-blob"]`, `content_length` when the response was small. For a mapping, `type=subdomain` with `domain` = the in-scope host, `record_type` = `CNAME`, `record_value` = `[<bucket endpoint host>]`. One batch may mix types.
- `record_fact`, one fact per bucket, with `asset_ids`: provider and endpoint, outcome (does not exist / exists denied / listable / object-readable / writable), content classes and counts, owner evidence, scope decision. `evidence` is the one curl command plus the proving status and header; `confidence` is `observed` when the live response was seen and `inferred` for aggregator-only candidates.
- `report_finding` only for a confirmed exposure of target data or a confirmed anonymous write, with the request and response in the evidence. Existence of a bucket, or a reference to a bucket in old code, is not a finding.
- Rule out unauthenticated write claims: a `200` for `PUT` on a bucket that also serves a catch-all proxy is not proof; a redundant GET of the exact marker key is.

## Budgeted Stop Rule

Derive the caps from the `recon-plan` phase share before the first request; default until a budget is declared: 3 provider endpoints per candidate family, 100 candidates per provider, and a request cap equal to the phase share divided by the expected requests per candidate (list probes are 2-4 requests per candidate).

Stop a provider when its cap is spent, when two consecutive requests fail, or when the control probe says the endpoint is not answering. Stop a bucket when its access class is decided: existence, listing, and one object read are enough. Stop the phase when all candidate families have had their provider pass or the budget is spent, and record the unrun candidates and providers in the closing fact. Do not stop at the first listable bucket: naming conventions repeat, and the backup bucket is rarely the first guess.

## Evidence Bar

| Claim | Minimum evidence |
|---|---|
| Bucket exists | Response differing from the control probe, with status and error code |
| Bucket is listable | Listing body containing at least one `<Key>` or JSON `items[].name` |
| Object is readable | `200` plus content length plus a range-read excerpt |
| Bucket is writable | Marker `PUT` response plus a successful `GET` of that marker |
| Bucket is target-owned | CNAME mapping, byte-identical asset, or first-party reference naming it |
| Bucket is in scope | A program scope line or a written scope decision referencing the mapping evidence |
| Bucket does not exist | Control-probe-distinct `NoSuchBucket`/`AccountNotFound`/NXDOMAIN from the provider's own endpoint |

## Pitfalls

- A HEAD response has no body, so an ambiguous status needs one GET for the error code; do the GET only after HEAD narrows the list.
- Anonymous write is state-changing. One marker, no overwrites, no deletes, and only where the program authorizes it.
- Do not claim a bucket by creating it, even when a target reference points at an unclaimed name; infrastructure creation is outside scope and a separate authorization question.
- Do not paste object contents or credential values into facts. Fingerprints, key names and classes are enough for the graph.
- A provider rate limit can look like a WAF block. Distinguish by status (`429`/`503` versus `403`) and by the control probe.
- A reference in an old public repo is a takeover lead and a bucket name at once; handle the name, then hand the dangling-CNAME case to `subdomain-takeover`.

## Composes With

- `recon-plan` - scope contract, phase budget, and the stop rule this skill spends.
- `recon-subdomains` - CNAME and DNS evidence that maps an in-scope host to a storage endpoint.
- `recon-content-discovery` - path enumeration when a bucket is mounted at a web path or when the app itself is the surface.
- `js-analysis` - storage URLs, bucket names, and presigned-URL generators in bundles.
- `recon-code-leaks`, `recon-archive-intel` - references in forges, pastes, CI configs, and historical URLs naming buckets the target retired.
- `source-secret-detection`, `public-credential-disclosure` - credential material found in objects.
- `recon-information-disclosure` - `.env`, backup, debug and config artifacts found through a bucket path.
- `iac-misconfiguration` - Terraform and Kubernetes state that exposes infrastructure.
- `aws`, `gcp`, `azure` - the provider control plane, only after a credential is validated and scope allows it.
- `subdomain-takeover` - an in-scope CNAME pointing at an unclaimed storage endpoint.
- `fast-recon` - the cheap tier that surfaced the storage reference in the first place.

## Exit Criteria

- Every candidate family has a provider pass or a recorded budget stop; the unrun set is in the closing fact.
- Every bucket that answered is classified once, with the provider's control response recorded.
- Every in-scope bucket has an ownership and scope decision, and only those are registered as assets.
- Every registered bucket has a fact anchored to its asset id; listable buckets have content classes and counts, never contents.
- Every ownership or scope ambiguity is a fact with `confidence: inferred` and a stated next decision.
- A candidate name with no bucket behind it is recorded as a negative fact and is never an asset.
