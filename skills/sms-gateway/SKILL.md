---
name: sms-gateway
category: security
aliases: sms-gateway, sms-gate, android-sms-gateway, free-sms
description: Receive SMS verification codes for your own test accounts through a free self-hosted sms-gate.app gateway running on an Android phone with your own SIM. Use this before any paid virtual-number MCP; it costs nothing beyond the SIM.
---

# Free SMS gateway (own SIM, self-hosted)

Use this when a flow needs an SMS/OTP you can actually receive, on an **in-scope, authorized** target, for **your own test account**, and the program permits self-registration. This is the free path; paid virtual-number services are the fallback, not the first choice.

Upstream: https://github.com/minstn/sms-gateway (skill/scripts) and https://github.com/capcom6/android-sms-gateway (the Android app, **v1.55.0+**).

## Setup (operator, once)
1. Install `app-release.apk` from android-sms-gateway v1.55.0+ on an Android phone with a SIM that can send and receive SMS.
2. Enable **Local server** in the app; keep it on the LAN/VPN, not the public internet. Note the gateway URL, basic-auth user and password.
3. Provide the agent with the gateway URL and credentials through the workspace environment: `SMS_GATE_URL`, `SMS_GATE_USER`, `SMS_GATE_PASS` (or a local `.env`). If they are absent, the gateway is not provisioned - stop and record it; do not fabricate a number.
4. Clone the helper skill on the host if not present: `git clone https://github.com/minstn/sms-gateway.git` and run its scripts with Python 3 (stdlib only).

## Workflow
1. Health: `python3 scripts/health.py` (device battery, connection, failed messages).
2. Check the number is usable and the gateway can receive: send a test SMS from the phone or use `list_messages.py 5`.
3. Register the test account on the target with the phone's number.
4. Wait for the code. Incoming content is **not stored** by the gateway API; it is delivered to webhooks:
   - Run `python3 scripts/webhook_server.py 8787` in the workspace.
   - Register the callback once: `python3 scripts/manage_webhooks.py add sms:received http://<host>:8787/sms-received` (LAN IP; use a tunnel if the target/gateway must reach it remotely).
   - Or poll `python3 scripts/check_incoming.py` if the device is on the same LAN and no webhook is needed.
5. Extract the OTP from the received message and complete the flow. Note the number and timestamp in the test-account record.
6. Clean up: remove the webhook if it was for this run; do not leave the gateway publicly exposed.

## Rules
- Own device/SIM and own test accounts only; never receive SMS for another person.
- A SIM-based number may be blocked by programs that require postpaid/bought lines; check the program policy first.
- Never publish the gateway URL or credentials; local network or tunnel only.
- If the SIM cannot receive the expected code (carrier filtering, shortcode blocks), record the failure - that is when the paid fallback may be considered.
