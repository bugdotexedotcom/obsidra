# Metadata and Token Walk: per-provider reference

Deep companion to `skills/cloud-credential-path/SKILL.md`. The skill carries the decision: this
file carries the request lines, the field tables, the conversion calls and the honesty notes, so
the walk can be executed without guessing.

Read the AWS card first because it is the only provider with a staged gate (IMDSv1 vs IMDSv2),
then the provider your hypothesis names. Every statement here was written against provider
documentation as of 2026 and must be re-verified on the target: a 401, 403 or 404 is the target
telling you the truth, and it wins over this file.

Sections marked INF are operator judgement, not a provider claim. Sections marked VERIFY are
behaviours that have changed before and must be confirmed with a live probe before a report
claims them.

## 0. How to read a card

Each provider card has the same five parts:

1. Reach: the address and the minimal request that proves you can talk to it.
2. Gate: the header, method or version the service requires. The gate is the decision the sink
   must clear; if the sink cannot clear it, the path is closed and that is the finding.
3. Identity, before secret: the fields that name the environment and principal with no secret
   in the transcript.
4. Credential: the endpoint that returns secret material, with the field names to expect.
5. Convert and prove: the provider API that resolves the credential to a role, and the one
   bounded read that shows over-reach.

## 1. AWS EC2: IMDSv1 and IMDSv2

Reach: `http://169.254.169.254` over IPv4 only on port 80, or `http://[fd00:ec2::254]` for IPv6
hosts. There is no TLS listener: a client or sink that forces `https` fails the handshake and
that is a scheme error, not absence of metadata.

Gate: none for v1. For v2, a session token must be minted with
`PUT /latest/api/token` and the request header `X-aws-ec2-metadata-token-ttl-seconds: 21600`
(valid range 1 to 21600 seconds, six hours maximum). Every later request carries
`X-aws-ec2-metadata-token: <token>`.

Identity, before secret:

| Path | Fields | Meaning |
|---|---|---|
| `/latest/meta-data/` | newline-delimited child names | reachability and version proof |
| `/latest/dynamic/instance-identity/document` | `accountId`, `instanceId`, `region`, `availabilityZone`, `privateIp`, `imageId`, `instanceType` | account and region attributed with no secret |
| `/latest/meta-data/iam/info` | `InstanceProfileArn`, `InstanceProfileId`, `Code` | a role exists on the instance, and its profile ARN |
| `/latest/meta-data/placement/availability-zone` | zone string | region from the zone name |
| `/latest/meta-data/network/interfaces/macs/` then `/<mac>/vpc-id`, `/subnet-id`, `/security-group-ids`, `/owner-id` | network layout | blast-radius context, still no secret |
| `/latest/user-data` | free text | often bootstrap secrets, join tokens, deploy keys |

Credential:

| Path | Fields |
|---|---|
| `/latest/meta-data/iam/security-credentials/` | one role name per line, empty when no role |
| `/latest/meta-data/iam/security-credentials/<role>` | `Code`, `LastUpdated`, `Type`, `AccessKeyId`, `SecretAccessKey`, `Token`, `Expiration` |

Convert: the document is already the role's temporary credentials. `sts:GetCallerIdentity` needs
no IAM permission and returns `Arn` as `arn:aws:sts::<account>:assumed-role/<role>/<session>`,
plus `UserId` and `Account`. If it denies, the signature is wrong: clock skew, wrong region, or a
missing `X-Amz-Security-Token` header.

Proof and control: one name-level read (bucket or queue or function names) plus the same call
with `Authorization` removed, which must return 403. `iam:ListAttachedRolePolicies` and
`iam:ListRolePolicies` give the permission quote when allowed; a denial there bounds only the
policy read.

Closed by default and why: `HttpTokens=required` makes v1 return 401. The v2 PUT is a write
method, so a GET-only sink cannot mint a token. `HttpPutResponseHopLimit` defaults to 1 on many
images, so a token request forwarded from a container is refused with 401 even where the host
can read v2. All three are recorded as closed paths, not as unexploitable instances.

## 2. AWS container and workload identities

| Identity | Address | Gate | Fields |
|---|---|---|---|
| ECS task role | `http://169.254.170.2` + the path in `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` (`/v2/credentials/<uuid>`) | none, but the uuid is not guessable | `AccessKeyId`, `SecretAccessKey`, `Token`, `Expiration`, `RoleArn` |
| ECS with full URI | value of `AWS_CONTAINER_CREDENTIALS_FULL_URI` | `Authorization: <AWS_CONTAINER_AUTHORIZATION_TOKEN>` | same as above |
| EKS Pod Identity | `http://169.254.170.23/v1/credentials` (`fd00:ec2::23` for IPv6 clusters) | `Authorization: <contents of AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE>`, default file `/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token` | same as above |
| IRSA | no HTTP endpoint: a projected JWT at `AWS_WEB_IDENTITY_TOKEN_FILE`, default `/var/run/secrets/eks.amazonaws.com/serviceaccount/token` | file read; `AWS_ROLE_ARN` names the role | exchange yields temporary credentials |
| Lambda | no metadata service | none | credentials are environment variables |

Notes that decide the walk:

- SSRF alone cannot reach ECS or Pod Identity: both need a value that lives in the environment
  or a file. Reaching `169.254.170.2` without the uuid returns 404; an empty Pod Identity
  `Authorization` returns an explicit "Service account token cannot be empty" style error, which
  proves the endpoint exists. Both are reachability evidence, not credentials.
- IRSA is the only path here that becomes usable without a metadata read: an arbitrary-file-read
  or a job-env leak yields the JWT, and the exchange is an unsigned call (see
  `references/no-cli-execution.md`).
- App Runner, Batch and CodeBuild reuse the container credential endpoint. SageMaker notebooks
  behave like an EC2 instance for the role but are reached only by the notebook's own request.
- The token audience for IRSA defaults to `sts.amazonaws.com`. A mismatch between the token's
  `aud` and the trust policy's condition is the whole IRSA misconfiguration class; the policy
  analysis is `ci-oidc-trust`.

## 3. GCP Compute Engine, GKE and Cloud Run

Reach: `http://metadata.google.internal/computeMetadata/v1/` or `http://169.254.169.254` with the
same path. Port 80 only.

Gate: `Metadata-Flavor: Google` on every request. Without it the server returns 403 with a body
that names the required header. That 403 is a reachability proof and a negative control; it is
not a credential.

Identity and credential:

| Path | Fields |
|---|---|
| `/project/project-id`, `/project/numeric-project-id` | project identity |
| `/instance/name`, `/instance/id`, `/instance/zone` | instance identity, zone as `projects/<num>/zones/<zone>` |
| `/instance/service-accounts/` | SA emails, one per line, `default` first when it is the assigned one |
| `/instance/service-accounts/default/scopes` | OAuth scopes, bounding what the token can do |
| `/instance/service-accounts/default/token` | `access_token`, `expires_in`, `token_type` |
| `/instance/service-accounts/default/identity?audience=<a>&format=full` | an ID token (JWT) for a chosen audience |
| `/?recursive=true&alt=json` | whole tree as JSON, still gated by the header |

Header bypasses, stated honestly: the old `v1beta1` endpoint that needed no header was shut down
in 2020, so probing it can only produce a false negative. Two techniques were reported against
the v1 service and must be re-verified before use: an extra slash in the path
(`/computeMetadata//v1/instance/name`) and a raw HTTP/1.0 request with no headers. The
semicolon trick truncates the attacker's own URL tail and is not a header bypass. If the sink
cannot pass a header and cannot be made to send a raw request, GCP is closed.

Requests carrying `X-Forwarded-For` are ignored by the metadata server, so a forward proxy that
adds the header can convert a successful probe into nothing. Check the proxy's headers before
concluding the network blocked you.

GKE with Workload Identity and metadata concealment: the pod reaches the GKE metadata server,
which serves only the pod's Kubernetes service account identity through Workload Identity and
hides node-level metadata. A pod-level SSRF therefore yields a narrow, audience-scoped identity,
not the node's. Cloud Run behaves like a VM with one service account.

Convert: the access token is opaque, so the no-permission read is
`https://oauth2.googleapis.com/tokeninfo?access_token=<token>` (scope, expiry, audience) and the
SA email already read from metadata names the principal. The ID token can be decoded locally for
`iss`, `aud`, `sub` and `email` when a JWT is what you have.

Bounded read: `cloudresourcemanager.googleapis.com/v1/projects` (project names) or
`storage.googleapis.com/storage/v1/b?project=<id>&maxResults=5` (bucket names only). The
permission names are `resourcemanager.projects.list` and `storage.buckets.list`. Denials are
recorded as denials, not as scope.

## 4. Azure

| Surface | Address and gate | Notes |
|---|---|---|
| VM and VMSS IMDS | `http://169.254.169.254/metadata/instance?api-version=2021-02-01` with `Metadata: true` | `compute.name`, `vmId`, `location`, `subscriptionId`, `resourceGroupName`, `resourceId` |
| VM token | `/metadata/identity/oauth2/token?api-version=2018-02-01&resource=<urlencoded>` with `Metadata: true` | `access_token`, `client_id`, `expires_on`, `resource`, `token_type`; user-assigned identities selected with `&client_id=` or `&object_id=` or `&msi_res_id=` |
| App Service, Functions, Container Apps | `IDENTITY_ENDPOINT` env URL with header `X-IDENTITY-HEADER: <IDENTITY_HEADER value>`, `api-version=2019-08-01` | both values are environment variables; no header, no token |
| Arc-enabled server | `IDENTITY_ENDPOINT` (usually `http://localhost:40342/metadata/identity/oauth2/token`), `Metadata: true`, plus a secret file under `/var/opt/azcmagent/tokens/` | a 401 challenge points at the file; root-only |
| AKS workload identity | projected token at `AZURE_FEDERATED_TOKEN_FILE` with `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_AUTHORITY_HOST` | exchange at `login.microsoftonline.com/<tenant>/oauth2/v2.0/token` with `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer` and `client_assertion=<jwt>` |

Gate reality: the `Metadata: true` header is the whole gate on IMDS. A header-less sink cannot
read Azure IMDS at all, and there is no equivalent of the GCP path tricks; the honest conclusion
is closed. The App Service and Arc surfaces are worse for an SSRF: they need a secret the
attacker cannot supply from the URL alone, so they are reachable only after a separate env or
file disclosure.

Convert: the access token is a JWT. Base64url-decode the payload for `oid` (object id), `appid`
or `azp` (client id), `idtyp` (app versus user), `tid` (tenant), `aud`, `exp`, `groups`, `roles`.
That names the principal with zero calls and zero permission. The `aud` values that matter:
`https://management.azure.com/` for the control plane, `https://storage.azure.com/` for blobs,
`https://vault.azure.net` for Key Vault, `https://graph.microsoft.com` for directory data.

Bounded read: `GET https://management.azure.com/subscriptions?api-version=2022-12-01` (needs
Reader at tenant or subscription scope) or a data-plane container list with the storage
audience. The first names subscriptions; the second names containers, not objects.

## 5. Alibaba, Oracle and the no-header providers

| Provider | Address | Gate | Credential path |
|---|---|---|---|
| Alibaba ECS | `http://100.100.100.200/latest/meta-data/` | none where the IMDS token is not enforced; otherwise `PUT /latest/api/token` with `X-aliyun-ecs-metadata-token-ttl-seconds` and the `X-aliyun-ecs-metadata-token` header on reads | `/latest/meta-data/ram/security-credentials/<role>` returns `AccessKeyId`, `AccessKeySecret`, `SecurityToken`, `Expiration`, `LastUpdated` |
| Oracle Cloud | `http://169.254.169.254/opc/v2/instance/`, `/opc/v2/identity/` | `Authorization: Bearer Oracle` | instance principal: `cert.pem`, `key.pem`, `intermediate.pem` under `/opc/v2/identity/`, then OCI API signing |
| DigitalOcean | `http://169.254.169.254/metadata/v1.json` | none | `interfaces`, `droplet_id`, `region`, `vendor_data`, `user_data`; no cloud role |
| Hetzner Cloud | `http://169.254.169.254/hetzner/v1/metadata` | none | `instance-id`, `hostname`, `availability-zone`, `public-keys`, `user-data`; no cloud role |
| Linode | `http://169.254.169.254/v1/` | none | instance and network facts; no cloud role |
| Scaleway | `http://169.254.42.42/conf?format=json` | none | instance facts and tags |

VERIFY: Alibaba token enforcement is per instance and rolled out over time. Oracle's legacy
`/opc/v1/` path no longer serves data. Both need a live probe before a report claims them.

These providers matter for two reasons. First, a header-less sink that fails on AWS v2, GCP and
Azure can still succeed here, which proves the sink reaches a cloud metadata service and turns a
blind SSRF into an attributed finding even with no credential. Second, the secret-bearing
metadata (`user_data`, `vendor_data`) is often the real prize on hosts with no cloud role.

## 6. The conversion and proof table

| Provider | Credential shape | Identity call, no data | Permission quote | Bounded read |
|---|---|---|---|---|
| AWS | `AccessKeyId` + secret + session token | SigV4 `sts:GetCallerIdentity` (never denied) | `iam:ListAttachedRolePolicies`, `iam:ListRolePolicies`, `iam:GetRolePolicy` | `s3:ListAllMyBuckets`, or one describe/list call |
| GCP | opaque `access_token` | `oauth2.googleapis.com/tokeninfo` | scope list from tokeninfo, plus one `testIamPermissions` call | project list or bucket-name list |
| Azure | JWT access token | local decode of `oid`, `appid`, `tid`, `aud` | `Microsoft.Authorization/roleAssignments` read when allowed | subscription list or container-name list |
| Alibaba | AccessKeyId + secret + SecurityToken | `sts:GetCallerIdentity` equivalent, signed | RAM policy list | one describe call |
| Oracle | instance principal certificates | OCI identity API signed with the certificate | policy list | one list call |

Rules that apply to all rows: the identity call costs nothing and touches no customer object, so
it is always first. The permission quote is better evidence than a data read because it explains
why the read was allowed. The bounded read returns names or metadata, never object bodies.

## 7. Negative controls per provider

| Provider | Control | Expected failure |
|---|---|---|
| AWS v1 open | same request with `X-aws-ec2-metadata-token` removed on a v2-required instance | 401, proving the version |
| AWS credential | same signed call with one character changed | `SignatureDoesNotMatch` |
| AWS token | same signed call without `X-Amz-Security-Token` for a role session | signature error naming the header |
| GCP | same request without `Metadata-Flavor` | 403 naming the header |
| Azure | same request without `Metadata: true` | 400 naming the required metadata header |
| Azure token | same call with a wrong `resource` audience | token error, not data |
| Any provider | the same API call with no credential | 401 or 403 |

The control is what turns "I read something" into "this credential read something". Record the
failure with the same care as the success.

## 8. Staleness register

Anything below has changed at least once and must be re-probed, not quoted:

- GCP `v0.1` and `v1beta1` metadata endpoints: shut down 2020-09-30. Never a live rule.
- GCP header edge cases (`//`, HTTP/1.0): reported historically, re-verify per target.
- Oracle `opc/v1`: retired in favour of `opc/v2` with the `Bearer Oracle` header.
- Alibaba IMDS token enforcement: per instance, current state unknown until probed.
- EKS Pod Identity address: `169.254.170.23`; some IPv4-only Auto Mode clusters listen on that
  address only, so an IPv6 probe can fail while the v4 one works.
- Kubernetes service-account token audiences: projected tokens have a bounded lifetime and an
  audience; an expired token fails the exchange with an explicit error.
- GitHub `sub` claim format changed for repositories created after 2026-07-15 to include
  repository IDs; that class belongs to `ci-oidc-trust`, not here.
- GKE metadata concealment and Workload Identity change what a pod-level SSRF can read.

## 9. Stop, redaction and reporting notes

- One role, one bounded read, one control per finding. A second read is a new decision.
- Fingerprint, never secret: `AccessKeyId` (an identifier), role ARN, account or project id,
  expiry, and a SHA-256 of the secret material. Session tokens and secret access keys are
  equivalent to passwords; they never enter a note, a report or a tool call.
- Treat the credential as compromised the moment it is read, and say so with the read timestamp.
- The report states which paths were open, which were closed, and the failing artefact for each
  closed path. A claim with no artefact is deleted, not softened.
- Impact language stays at the demonstrated level: name-level enumeration is not data theft, and
  the bucket contents are an impact ceiling, not a demonstrated impact.
