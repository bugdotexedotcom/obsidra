---
name: traffic-to-client
category: tooling
description: Derive a replayable client from traffic you already captured, so a flow tested once by hand can be repeated as direct HTTP instead of driving a browser again. Covers picking the real API endpoints out of the noise, extracting request shapes and auth material, generating one function per flow, verifying each call against the recording, and the credential handling that keeps captured sessions out of the report.
depends_on: [js-analysis]
---

# From recorded traffic to a client

Driving a browser is right for the first visit and wrong for the hundredth. Once a flow is recorded
in the traffic store, its requests can be replayed as plain HTTP, which is faster, cheaper and far
easier to fuzz than clicking through the UI again.

Use this when a flow will be repeated, when a parameter needs systematic fuzzing, or when a
vulnerability needs a clean reproducible request. Do not use it to avoid understanding the flow: if
the request cannot be explained in one sentence, the client will just be a faster way to be wrong.

## 1. Get the exchange

Recorded traffic is already in the store, so there is usually nothing to capture. Find the flow with
`traffic_search`, then read the exchange with `traffic_get`. It returns `{req, resp}`: two raw HTTP
messages, request and response, head and body as text. That text is everything a client needs, and
it is what the rest of this skill parses.

There is **no HAR export** here. A HAR can only come in: the `browser_session` tool's `har` action
imports an externally captured HAR into recorded traffic, after which the same `traffic_search` and
`traffic_get` path reads it like any other exchange.

Exercise the flow at least twice with different inputs before deriving anything. Two exchanges of the
same endpoint are what separates a parameter from a constant.

## 2. Find the real endpoint

The first line of `req` is the request line, and the first line of `resp` is the status line. Pull
them out, then read the headers:

```bash
# request line, host, and any header that might carry credentials
head -1 req.txt | awk '{print $1, $2}'
grep -i '^host:' req.txt | tr -d '\r'
grep -iE '^(authorization|cookie|x-csrf-token|x-api-key):' req.txt | tr -d '\r'

# status line, content type, and the body after the first blank line
head -1 resp.txt
grep -i '^content-type:' resp.txt | tr -d '\r'
awk 'f{print; exit} /^\r?$/{f=1}' resp.txt
```

Among the exchanges you collected, the endpoint you want is first-party, returns a document or JSON
you care about, and correlates with the action you took. Ignore telemetry (`/collect`, `/track`,
`/beacon`, `/log`), third-party analytics and static assets. A request that repeats identically on
every page is a heartbeat, not an API.

Record for each flow: method, path, the query parameters that varied between the two recordings, the
body with its real field names, and the status codes seen.

## 3. Extract the shapes

- **Request**: required headers, the body with its real field names, and which fields were optional
  across the two recordings.
- **Response**: only the fields the flow needs, not the whole payload. A client built on three fields
  survives a schema change better than one built on thirty.
- **Auth**: compare the credential headers across endpoints. Keep the ones that matter and drop the
  rest; step 5 is how you find out which those are. A `x-*` header that is identical on every request
  is usually a site-wide requirement, and one that changes per request is usually a token.
- **CSRF**: a token that is per-session or per-form has to be fetched first. If it is per-form, that
  flow stays browser-driven and only the read paths become client calls.

## 4. Generate one function per flow

Name the functions after the user action (`search(query)`, `get_order(id)`), type the return from
the observed body, and keep the pagination and filter parameters you actually saw as options.

Auth material loads at runtime from a file or an environment variable, never from source. When it
expires the client must say so plainly, naming the step to repeat, instead of failing with a bare
401. Some APIs refuse without a matching `user-agent`, `referer` or `x-requested-with`; reproduce
the headers that were required, not the ones that were merely present.

## 5. Verify every call for real

Call each function against the live target and compare the response shape with the recording. The
four failures worth knowing:

| Symptom | Cause | What to do |
| --- | --- | --- |
| 401 or 403 | Session expired or a required header was dropped | Re-authenticate, re-export, and re-test the header you removed |
| 403 or 419 on writes | CSRF token is per-session or per-form | Fetch the token endpoint first, or keep that flow browser-driven |
| Works, then breaks | Signed or expiring request parameters | Fall back to the browser for that step and derive the rest |
| Shape differs from the recording | A/B test, locale or permission difference | Record again and treat the union as optional fields |

A client that has not been called is not a client. Verify before using it for fuzzing, because a
client that is subtly wrong produces findings that are subtly wrong.

## Caveats

- Internal APIs are unversioned and change without notice. Keep the original recording so the
  client can be re-derived rather than debugged.
- Recorded traffic contains live credentials: cookies, bearer tokens, and POST bodies with secrets.
  Keep exports out of the report, out of version control and out of anything you paste into a chat.
- Respect the target's rate limits and the program's rules. Deriving a client is not permission to
  hammer an endpoint.
- A derived client is evidence tooling, not evidence. The finding still needs the response that
  proves it, bound through the normal evidence path.
