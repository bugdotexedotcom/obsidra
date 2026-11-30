---
name: captcha-solving
category: security
aliases: captcha, 2captcha, recaptcha
description: Clearing CAPTCHAs on authorized in-scope targets for your own test accounts; try free methods first (client-side-only check, existing session, audio/accessibility path, browser automation); use paid 2Captcha only when free methods fail or the flow is gated.
---

# Captcha solving

Use this when a CAPTCHA blocks a flow you must test on an **in-scope, authorized** target with **your own test account**. Do not use it to defeat anti-abuse on third-party services, to mass-register accounts, or anywhere the program forbids automation of that flow.

## Free first (cost 0)
Try these in order; stop as soon as the flow proceeds:

1. **Check the CAPTCHA is actually enforced server-side**: submit the form/API call without the token (or with a stale token). Client-side-only gates are common and cost nothing to pass.
2. **Reuse an existing session**: a logged-in, trusted browser context (Browser skill / Playwright) often skips the challenge; drive the real page instead of an API replay.
3. **Use the free alternative surface**: mobile/API endpoints, older API versions, GraphQL, or an email/OTP flow that does not require the challenge.
4. **Interactive/accessibility path**: solve it in the browser as a user would (click/type), or use the audio challenge/accessibility alternative if offered and permitted.
5. **Simple image captchas**: try OCR locally (`tesseract` via Bash) before paying a solver.

Only if all of the above fail or the flow is hard-gated (e.g. DataDome/Turnstile with server validation), use the paid solver below.

## Paid fallback: 2Captcha (only when free methods fail)
Costs money. Do not use 2Captcha's `scrape_page`/`search_web`/`discover_urls` tools here; they are not captcha tools and burn balance.

1. `detect_captcha` with the page URL and HTML: returns the CAPTCHA type and the exact `solve_captcha` call.
2. Preferred: `solve_captcha_on_page` with URL and HTML. It detects, solves, and returns the answer plus an `apply.javascript` expression that injects the token into the page.
   `solve_captcha` and `solve_captcha_on_page` return a `job_id` while the solve runs: poll `mcp__2captcha__get_job` with that id until `state` leaves "running", then read the token/cost from the finished item. Do not re-call solve for the same job.
   - `run apply.javascript` in your browser session (the Browser skill / Playwright), then continue the flow.
3. For a CAPTCHA outside a page (mobile API, raw sitekey), call `solve_captcha` directly. `list_captcha_types` tells you the parameters each type needs.
4. Submit the form, verify acceptance, then call `captcha_report` with the returned `captcha_id` and whether it worked. Reporting failed solves protects the balance.
5. `captcha_balance` shows remaining 2captcha balance and solve budget.

## Rules

- Only in-scope assets, only your own accounts, only flows the program permits testing.
- Never solve a CAPTCHA as the goal itself: it is a step to reach the real test (auth, IDOR, business logic).
- Record the solved token's use in the finding evidence if the bypass is part of the reported issue.
- If solving fails twice, stop and record the flow as blocked instead of burning the balance.
- Record in the intent/fact which free methods were tried and why they failed before the paid call.
