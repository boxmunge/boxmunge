# App events through boxmunge

Use events for timely notifications and small state updates. Keep long history
and authoritative snapshots behind paged admin data endpoints. Plugins remain
without outbound network access: the ordinary project does the work.

A project opts in on its existing private admin listener:

```yaml
admin:
  service: admin
  data:
    checks:
      path: /admin/checks
  events:
    path: /admin/events
    max_event_bytes: 4096
    max_rate: 10
```

Apid opens one signed GET per provider while authorized subscribers exist. It
uses the provider's `project:<name>` principal because that upstream is shared,
and keeps it open for 30 seconds after the last subscriber leaves. A subscriber
returning during that grace period reuses the same connection. Its contents are available to
every plugin authorized to observe this project. Do not personalize this stream
for an individual plugin. Events are read-only; they cannot request actions.

Verify the GET exactly as any other admin request, including durable nonce
claiming and the currently published keys. See the
[signing specification](APP_REQUEST_SIGNING.md). After admission, answer HTTP
200 with `Content-Type: text/event-stream`. Redirects and compressed responses
are refused. Send an initial state snapshot on every connection, then updates.
An admitted stream may outlive the request signature's admission window and
key removal; keys authenticate admission, and removing a key does not terminate
an already open event stream.

Each event needs a lowercase name matching `[a-z][a-z0-9_]{0,62}` and JSON data.
The names `snapshot` and `dropped` are reserved for relay markers:

```text
event: changed
data: {"check":"homepage","status":"up"}

```

The relay handles UTF-8, an optional leading BOM, LF/CRLF/CR line endings and
multiple `data` lines as described by the
[SSE framing standard](https://html.spec.whatwg.org/multipage/server-sent-events.html#parsing-an-event-stream).
It requires an explicit valid name and valid, bounded JSON, and discards
provider `id` and `retry` fields. Apid assigns its own resume IDs. Send a comment
such as `: heartbeat` followed by a blank line every 15–30 seconds while idle;
90 seconds without bytes causes reconnection. HTTP headers are bounded to
32 KiB and 100 header fields with a two-second admission deadline. Send exactly
one `Content-Type`; repeated framing headers, `Content-Length` together with
`Transfer-Encoding`, and transfer encodings other than `chunked` are refused.
Chunk-size lines are at most 1024 bytes and trailers at most 32 KiB; chunked framing follows
[HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112.html#section-7.1).

JSON nesting is limited to 16 levels for app arguments, replies and event data.
Object member names must be unique, strings must be valid UTF-8, and numbers
must be finite. An SDK writer successfully encoding a frame does not guarantee
relay admission; refused event frames produce a counted `dropped` marker.

## SDK writers

Python WSGI, after verification:

```python
from boxmunge_admin import event_bytes, SSE_HEADERS

start_response("200 OK", list(SSE_HEADERS))
yield event_bytes("state", current_state())
for update in changes():
    yield event_bytes("changed", update)
```

ASGI uses the same headers and encoded bytes in its streaming response. An idle
producer should also send heartbeat comments. The one-call WSGI/ASGI listeners
remain private; do not mount an admin handler on public HTTP.

Node, after `verifyRequest`, preserving backpressure:

```js
import {once} from "node:events";
import {writeEvent} from "./boxmunge-admin.mjs";

if (!writeEvent(response, "state", await currentState())) await once(response, "drain");
for await (const update of changes()) {
  if (!writeEvent(response, "changed", update)) await once(response, "drain");
}
```

Go, after `admin.VerifyHTTP`:

```go
if err := admin.WriteEvent(w, "state", currentState()); err != nil {
    return
}
for update := range changes {
    if err := admin.WriteEvent(w, "changed", update); err != nil {
        return
    }
}
```

All helpers encode complete JSON frames and refuse reserved or invalid names
and JSON bodies above 16 KiB. The relay also applies your manifest's
`max_event_bytes`, which defaults to 4 KiB and may be smaller than the writer's
limit; match your writer's payloads to that declared limit. A write or
flush error ends that handler; let apid reconnect. Dev controls fixtures emit
`changed` examples through the same relay and `/v1/events` output.

## Plugin subscription and recovery

The existing `GET /v1/events` stream carries `app.<project>.<event name>`. Its
JSON envelope has `api_version`, `ok` and `data`, just like the other API events.
Subscribe to names your provider documents:

```js
// Add these listeners to your existing EventSource("/api/live") in the starter.
source.addEventListener("app.uptime.changed", (event) => {
  const update = JSON.parse(event.data).data;
  renderCheck(update); // use textContent for app-supplied text
});
source.addEventListener("app.uptime.snapshot", () => reloadPagedChecks());
source.addEventListener("app.uptime.dropped", (event) => {
  showMissedCount(JSON.parse(event.data).data.count);
  reloadPagedChecks();
});
```

A browser EventSource sends its last ID on reconnect. Other clients should
persist that opaque string and send one `Last-Event-ID` header; do not parse or
construct IDs. Fleet snapshots and approval changes do not overwrite app IDs.
Jobs keep their separate numeric resume IDs on their own job stream.

A fresh connection, an unavailable cursor, an upstream reconnect or a provider
scope change may emit `app.<project>.snapshot` with `reload: true`. Reload that
project's paged data. Prefer `state` for the provider's own initial snapshot;
`snapshot` and `dropped` are reserved for relay markers. Apid
checks current grants before copying a delivery batch; losing project access
prevents pending payloads from being delivered. Idle subscriptions reconcile
provider membership with the existing fleet refresh.

## Delivery guarantees

| Property | Contract |
|---|---|
| Relay delay target | Under 250 ms after the app emits a complete frame, under normal operation |
| Measured functional path | Signed SDK WSGI Unix listener → apid → plugin `/v1/events`: 5 samples, median **11.087 ms**, maximum **18.541 ms**, Python 3.11 on macOS |
| Qualification of that measurement | Local functional test, not a load, Caddy/HTTPS, user-namespace or systemd qualification |
| Rate | 10 events/s default, configurable up to 50; token bucket with a one-second burst allowance |
| JSON event size | 4 KiB UTF-8 default, configurable up to 16 KiB; multiline data separators count |
| Invalid or excessive events | Dropped individually; never merged and never used to close a subscriber stream |
| Drop indication | `app.<project>.dropped` with `count`, at most one counted marker per second; connection continues |
| Ordering | Preserved within each project; no application ordering guarantee across projects |
| Resume | Per-project ring of up to 256 records or 5 minutes, whichever is smaller; shared 64 MiB replay memory ceiling |
| Replay pressure | Evict the globally oldest replay record, for payloads and control markers alike; older cursors then require a snapshot |
| Cursor unavailable | Scoped `snapshot` marker requests a paged state reload; the buffer is transient and resets on apid restart |
| No subscribers | Upstream stays open for a 30-second reconnect grace period, then closes; data generated while disconnected needs a state reload when it reconnects |
| Upstream reconnect | Backoff starts at 250 ms and grows to 30 s; resets only after staying connected for at least 5 seconds; a state reload control record accompanies each new upstream connection and replays in cursor order |
| Host capacity | At most 128 concurrent providers; new over-capacity subscriptions receive 503 without closing existing subscriptions |
| Host resources | One shared I/O loop, at most four kernel-connect workers; each provider yields I/O-loop time at 2 MiB/s of input; existing systemd memory/task ceilings stay in force |

This is a bounded notification channel. Use project storage and paged data for
durable history. Connection lifecycle and drop totals are logged; individual
app event payloads are not written to the action audit log.

## Streaming through the UI proxy

Plugin UI routes explicitly use `flush_interval -1`. Their Caddy stream and
backend read timeouts are disabled; the first-party API adapters allow 310
seconds of idle response time after admission. API heartbeat/rotation events
still operate normally. The gate's forward-auth step adds a request proof;
it does not add its CSP, COOP or other security headers to the plugin response.
Plugins set their own response policy. Existing Cookie/Authorization/proxy
request stripping, Set-Cookie/Service-Worker-Allowed response stripping and
service-worker refusal remain in force. Custom `plugin install --host` routes
use the same behavior. See [Caddy's streaming documentation](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#streaming).

Caddy can observe an abandoned browser at the next response write; send regular
heartbeat comments on quiet plugin streams. The API's heartbeat and rotation
also bound abandoned API subscriptions. Use an external probe to determine
Internet reachability; an ordinary project can separately probe its own or a
sibling's HTTPS hostname through Caddy with normal certificate verification.
The targeted Docker qualification exercises these URLs using isolated DNS and
a test CA trusted explicitly by the probe, without disabling hostname checks
or installing trust on the host.
