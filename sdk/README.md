# Verify private app requests

Only apid signs requests. Apps receive a read-only file with their public key
and project ID. Private keys stay outside app and plugin containers. The
platform mounts a private socket directory only into the declared app service.
Plugins call named endpoints through apid; they cannot reach this socket.

Install `sdk/python` in your Python app, or copy `sdk/node/boxmunge-admin.mjs`
into a Node app. Python needs `cryptography`. Node uses only built-in modules.
The [signing spec](../docs/plugins/APP_REQUEST_SIGNING.md) is the normative contract.
The official `vectors.json` suite uses synthetic keys and covers Python, Node and Go.

Start an existing server with one line:

```python
from boxmunge_admin import listen_asgi, listen_wsgi
listen_asgi(app)  # ASGI: uses your installed Uvicorn; proxy headers are disabled
# Or: listen_wsgi(app)
```

```javascript
import {listenAdmin} from './boxmunge-admin.mjs';
await listenAdmin(server); // your existing node:http server
```

The helpers read `BOXMUNGE_ADMIN_SOCKET`, bind a Unix socket with mode 0600,
refuse a live listener and remove a stale socket before restarting. Run this
listener separately from any public app server. The admin directory is private;
do not change its permissions or expose a TCP listener for it.

Verify the raw request **before app code changes anything**:

```python
from boxmunge_admin import load_project_keys, verify_request, SQLiteReplay
replay = SQLiteReplay('/data/admin-replay.sqlite')
# Run inside the request handler; reload BOXMUNGE_ADMIN_KEYS for key rotation.
def verified_identity(method, path, body_bytes, header_pairs):
    return verify_request(method, path, body_bytes, header_pairs,
                          **load_project_keys(), claim_nonce=replay)
```

```javascript
import {loadProjectKeys, verifyRequest} from './boxmunge-admin.mjs';
const identity = await verifyRequest({method: req.method, path: req.url, body: bodyBuffer,
  headers: req.rawHeaders, ...loadProjectKeys(), claimNonce: async (keyId, nonce, expires) => {
    // Use a shared durable database with UNIQUE(keyId, nonce).
    // Atomically insert only while unexpired. Return true only if inserted.
    return database.claimNonce(keyId, nonce, expires);
  }});
```

The Node callback is required. An in-memory Set does not protect multiple workers
or restarts. Keep claims through their expiry and fail closed if storage fails
or fills. Python's supplied SQLite store does this with a bounded table and a
transaction. All workers must use the same durable database path.

Signatures bind the exact method, path and body bytes, the project UUID, plugin,
job/approval ID, key ID, expiry and nonce. Requests expire within 60 seconds.
Unknown keys, duplicate signature headers, changed bodies, wrong audiences,
expired requests and reused nonces fail. Do not decode and re-encode the body
before verification. See `app_envelope.message` for the precise newline format
and `vectors.json` for its hex bytes. The raw query is signed too; do not decode
or reorder it before verification.

App actions accept a closed JSON object of at most 16 KiB. Use strings for
large IDs and decimal fractions; integer arguments must fit JavaScript's exact
range. Data and action responses are bounded JSON. An app timeout can leave an
unknown outcome: inspect the job and app state before asking again. Make the
business operation idempotent as well when possible.

See [the example app](../sample-project/admin/README.md) and
[the dashboard guide](../docs/plugins/BUILD_A_DASHBOARD.md).


Replay storage also receives approval claims for POST requests. The callback's first argument
is either a signing key id (a request nonce) or `approval:<project UUID>` (an approval id).
Both kinds must use the same durable, atomic unique-insert operation across all app workers.
Keep approval claims until their supplied expiry, even after key rotation. Python's SQLiteReplay
handles both kinds in its existing table. A repeated approval is refused even when its request
has a different nonce.

Node versions with the built-in `node:sqlite` module can use the supplied helper:

```javascript
import {sqliteReplay} from "./boxmunge-admin.mjs";
const claimNonce = await sqliteReplay("/data/admin-replay.sqlite");
```

Pass `claimNonce` to `verifyRequest`. It uses the same bounded SQLite table as the Python
helper, including approval claims. Call `claimNonce.close()` during orderly shutdown.

Python `SQLiteReplay(path, capacity=8192)` and Node
`sqliteReplay(path, {capacity: 8192})` limit retained nonce and approval claims
together. Approval claims remain for 24 hours, so size capacity for daily action
volume plus active nonce claims; a full store refuses new requests. Keep all
workers on the same durable store and inspect capacity before treating a refusal
as duplicate delivery.


## Go

The module `github.com/boxmunge/boxmunge/sdk/go` uses only the standard library.
Go app builds require Go 1.24 or newer. It supports Linux and macOS Unix listeners
and file locking. It adds no Go
requirement to a boxmunge server installation.

Add and pin the SDK in your app's Go module. For laptop development against a
checkout, run the following in your app directory, replacing the absolute path:

```sh
go mod init example.com/my-admin-app # once, if the app has no go.mod
go mod edit -require=github.com/boxmunge/boxmunge/sdk/go@v0.0.0
go mod edit -replace=github.com/boxmunge/boxmunge/sdk/go=/absolute/path/to/boxmunge/sdk/go
```

For a published app, remove that local `replace`, then use
`go get github.com/boxmunge/boxmunge/sdk/go@COMMIT_SHA` with the exact source
commit you intend to ship; commit the resulting module pin. Run `go mod tidy`
after adding your imports.

```go
import admin "github.com/boxmunge/boxmunge/sdk/go"

replay, err := admin.NewFileReplay("/data/admin-replay", 8192)
if err != nil { log.Fatal(err) }
handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    keys, err := admin.LoadProjectKeys("") // BOXMUNGE_ADMIN_KEYS; reload on each request
    if err != nil {
        log.Printf("Admin verification key loading failed: %v", err)
        http.Error(w, "Admin verification keys are unavailable", 503)
        return
    }
    identity, err := admin.VerifyHTTP(r, keys, replay, time.Now())
    if err != nil {
        log.Printf("Admin request verification failed: %v", err)
        http.Error(w, "Admin request refused", 403)
        return
    }
    _ = identity // apply your business rules, then read data or run the action
    w.Header().Set("Content-Type", "application/json")
    io.WriteString(w, `{"ok":true}`)
})
log.Fatal(admin.ListenAdmin(handler)) // reads BOXMUNGE_ADMIN_SOCKET; mode 0600
```

Add the standard `io`, `log`, `net/http` and `time` imports to this example.
`VerifyHTTP` preserves the body for your handler. For a framework with its own
request adapter, use `admin.Verify` with the exact raw target, body and header
pairs. `OpenAdminListener` also returns a listener for an app that manages its
own HTTP server and shutdown.

Log the verifier's reason in the private admin service logs before returning
403, without logging request bodies, signed headers or session proofs. For clock
errors, synchronize the host clock; for unknown keys, reload
`BOXMUNGE_ADMIN_KEYS`; for replay-storage failures, inspect the durable store
before retrying. Report missing or broken key/database configuration separately
from malformed requests, as the Python sample does.

Every app worker must share the same private replay directory. A stable lock
serializes updates across processes. Claim data is replaced atomically, with
file and directory fsync before success. A corrupt, linked, full or unreadable
store refuses requests. `ReplayStore` is an interface; an app can supply its
own durable unique-insert implementation, including pure-Go SQLite.
The file store targets low-volume admin traffic: each claim rewrites the complete
live set and fsyncs both file and directory; POST makes two claims. Latency and
throughput depend on the storage and live claim count. Use a transactional
shared database store for sustained or latency-sensitive traffic. Lowering
capacity preserves live claims and blocks new claims until enough expire.

## Run conformance checks

Run conformance checks from a repository checkout with its
[development dependencies installed](../CONTRIBUTING.md#development-setup).
The selected Python command below needs only Python; the full
`tests/test_app_sdk.py` file also runs cross-SDK/listener tests and requires Node
with `node:sqlite`. The Node command requires that module too. Go needs 1.24 or
newer.

Suite version 2 has `keys`, `rules`, request `cases` and `key_files`.
Key-file cases contain either a `document` to serialize or `raw` JSON text to
write verbatim; raw cases cover duplicate fields and numeric spellings. Each request
case has an `expected` array. Apply any matching `attempts` override and keep
replay state across those attempts. Reset state for the next case. The `claim`
mode exercises storage refusal, failure and a truthy non-boolean result; Go's
boolean interface cannot return the last kind and treats it as refusal.

```sh
python -m pytest tests/test_app_sdk.py::test_python_shared_vectors tests/test_app_sdk.py::test_python_shared_key_files -q
node sdk/node/test-vectors.mjs
go -C sdk/go test ./...
```

`python sdk/generate_vectors.py` reproduces the fixture with synthetic test-only
keys. It also writes the identical `go/testdata/vectors.json` copy needed when
the Go module is downloaded on its own. CI checks that both copies match.
Do not edit the JSON by hand or use these keys for a deployed app.


Paged data endpoints return a JSON object with an optional `next_cursor` string.
The consumer sends it back as the `cursor` query parameter, without interpreting
it. Cursors are limited to 512 UTF-8 bytes; omit `next_cursor` on the final page.
Verify the raw target including that query before parsing it. Python WSGI's
one-call listener supplies `environ["boxmunge.raw_target"]` and
`environ["boxmunge.headers"]`; Node uses `req.url` and `req.rawHeaders`, and Go's
`VerifyHTTP` preserves `RequestURI`. For a working two-row page example, see
[`sample-project/admin`](../sample-project/admin/README.md). Keep each page
under the declared `max_bytes` (64 KiB default, 1 MiB maximum).


For a verified admin event request, Python `event_bytes(name, value)` plus
`SSE_HEADERS`, Node `writeEvent(response, name, value)` and Go
`admin.WriteEvent(w, name, value)` encode a complete JSON SSE frame. The helpers permit up to 16 KiB of JSON,
but the relay applies the manifest's `max_event_bytes` (4 KiB by default).
Keep events below that declared limit. Names `snapshot` and `dropped` are
reserved for relay control records. An open verified stream continues after
its signing key is removed; key removal is checked on the next request.
Node returns
its writable backpressure signal; Go flushes before returning. Always verify
before starting the response, send an initial state on reconnect, and send
heartbeat comments while idle. Full examples and relay limits are in
[App events](../docs/plugins/APP_EVENTS.md).


The Python WSGI listener serves at most 16 concurrent requests and advertises
`wsgi.multithread`. One private SSE response leaves room for data/actions;
additional requests receive HTTP 503 while all handlers are occupied. Keep app
state thread-safe, use database transactions, and stop streaming when the
client leaves. ASGI and Node/Go retain their stacks' normal concurrency models.
