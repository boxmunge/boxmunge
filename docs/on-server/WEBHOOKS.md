# Outbound webhook signatures

A configured webhook may sign every POST with HMAC-SHA256. Generate a different secret for each
receiver with `openssl rand -hex 32` and put the resulting **64 lowercase hex characters** in that
entry's `secret` in `config/boxmunge.yml`. Supply the same secret to the receiver through its
protected configuration. The secret is never sent in a request or logged. Keep using HTTPS;
signing authenticates the payload but does not encrypt it.

```yaml
webhooks:
  - url: https://hooks.example.com/boxmunge
    events: [deploy, promote, rollback]
    secret: <output of openssl rand -hex 32>
```

Replace the placeholder; it is deliberately not a usable shared secret. `events` can also be one
event name. Supported events are deploy, stage, promote, unstage and rollback. Webhooks remain
best-effort, outside the project lock, with redirects refused. Failed delivery does not undo the
operation that emitted it.

## Exact signing contract

| Header | Value |
|---|---|
| `Boxmunge-Webhook-Timestamp` | Integer Unix seconds at delivery, canonical decimal |
| `Boxmunge-Webhook-Signature` | `v1=` followed by 64 lowercase hexadecimal characters |

Let `body` be the exact bytes POSTed, before any JSON parsing or reserialization. Let `timestamp`
be the ASCII bytes of the timestamp header. Decode the configured secret from hexadecimal into
32 key bytes. The signature hex is:

```text
HMAC-SHA256(key, timestamp + b"." + body).hexdigest()
```

The payload fields (event, project, timestamp, hostname and details) are unchanged. The ISO payload
timestamp describes the event; the header timestamp describes this delivery and is covered by
the signature. The signature does not cover the URL, so separate secrets per receiver matter.

## Receiver verification (Python standard library)

Read the **raw** request body with a limit suitable for your app before calling this function.
Require exactly one copy of each signing header; do not accept combined/duplicate header values.
Store the secret in protected receiver configuration, not source code. Do not accept an unsigned
request on a receiver that is configured to expect signatures.

```python
import hashlib
import hmac
import json
import re
import time


def verified_webhook(body, timestamp, signature, secret_hex, claim_once):
    if not re.fullmatch(r"0|[1-9][0-9]{0,11}", timestamp):
        raise ValueError("Invalid webhook timestamp")
    if not re.fullmatch(r"v1=[0-9a-f]{64}", signature):
        raise ValueError("Invalid webhook signature header")
    if not re.fullmatch(r"[0-9a-f]{64}", secret_hex):
        raise ValueError("Configure the receiver's 64-character webhook secret")
    sent = int(timestamp)
    if abs(int(time.time()) - sent) > 300:
        raise ValueError("Expired/future webhook; check both clocks")
    expected = hmac.new(bytes.fromhex(secret_hex),
                        timestamp.encode("ascii") + b"." + body,
                        hashlib.sha256).hexdigest()
    if not hmac.compare_digest("v1=" + expected, signature):
        raise ValueError("Webhook signature does not match")
    # Atomically claim this verified signature BEFORE performing any action.
    # Keep it until sent + 301, and reject if it was already claimed.
    if not claim_once(expected, sent + 301):
        raise ValueError("Webhook replay refused")
    return json.loads(body)
```

`claim_once(key, expires_at)` must use a shared, durable store with an atomic unique insert (for
example a database unique key or Redis SET NX with expiry). It returns true only for the first
claim and must fail closed if its store is unavailable/full. A per-worker dictionary is not
sufficient: another worker or a restart would accept a replay. Delete entries only after expiry.
Perform application actions only after verification and claim. A malformed body can consume its
claim; it must not make the receiver perform an action.

The five-minute clock window limits age; it does not prevent a replay by itself. For a receiver
that needs retryable business processing, persist the claimed event and its processing status in
one transaction and make the business operation idempotent. Do not blindly execute the same POST
a second time after a receiver timeout.

## Existing receivers and key rotation

An existing entry **without** `secret` keeps delivering its original unsigned JSON. Doctor and
health checks warn once per unsigned entry and explain how to configure signing. There is no
automatic key generation or receiver change. Add verification at the receiver first, then set the matching sender secret
and require signatures. A present but empty, wrong-type or malformed secret refuses that hook,
logs the setting to fix and never sends an unsigned replacement. Other valid hooks still fire.

To rotate, arrange a short explicit old/new verification overlap at the receiver, replace this
entry's secret, verify a genuine deployment event, then remove the old receiver key. The sender
uses one key per entry and never retries an old key silently. Downgrading to 0.12 removes signing;
a receiver requiring signatures will refuse those unsigned POSTs. Pause delivery or deliberately
reconfigure the receiver if downgrading; do not silently disable verification.
