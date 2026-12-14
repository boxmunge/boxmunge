# Add a private admin listener

This optional example adds a signed data read and a counter action. It does not
change the sample's default public services. Run `app.py` as a separate service
in your image, install the Python SDK, and mount a durable `/data` directory that
already exists and is writable by the service's numeric UID/GID, for example
`1000:1000`. The sample creates `/data/admin.sqlite` there for replay claims,
its counter and history. It explains the directory/ownership remedy if database
initialization fails.

Add that service to Compose and to the manifest's `services`. Give it no public
route. Add this block to the same manifest (replace `admin` with its service name):

```yaml
admin:
  service: admin
  data:
    stats:
      path: /admin/stats
    history:
      path: /admin/history
  actions:
    increment:
      path: /admin/increment
      description: Add to the counter
      risk: low
      params_schema:
        type: object
        properties:
          amount: {type: integer, minimum: 1, maximum: 10}
        required: [amount]
        additionalProperties: false
```

Use this order: prepare the manifest above locally, provision the key and mapped
socket identity over SSH with explicit `--uid` and `--gid`, then deploy the app
with its `admin:` block:

```sh
sudo boxmunge-server ui app-keys provision sample --uid 1000 --gid 1000
```

**Implementation pending:** this first-admin order needs the CLI bootstrap change
that permits explicit UID/GID provisioning before a server-side `admin:` block
exists. The current CLI still loads that block first; changing only the source
manifest does not satisfy it. Apply that CLI change before using this first-admin
recipe.

The platform adds the private socket mount, public key mount and environment
variables. The private signing key is never mounted. `listen_wsgi(app)` starts
the socket listener; use `listen_asgi(app)` or Node's `listenAdmin(server)` for
other stacks. SDK usage and shared test vectors are in `sdk/README.md`.

Omitting `risk: low` makes an action require a fresh passkey. Only mark an action
low when it is safe to run during any active operator session. A compromised
plugin can call low-risk actions while that session is active. A successful
signature identifies the approved caller; your app must still validate its own
business rules and use transactions where needed.

The sample logs the verifier's reason in the private admin service before
returning a bounded refusal. For clock errors, synchronize the host clock; for
unknown keys, reload `BOXMUNGE_ADMIN_KEYS`; for replay-storage failures, inspect
the durable store before retrying. Missing keys or an unavailable database
return 503, separately from malformed requests (400) and refused signatures or
replay claims (403). Keep these logs private and never log signed headers,
request bodies or session proofs.

Rotate with `sudo boxmunge-server ui app-keys rotate sample`, then redeploy if
needed. The project ID stays the same. Old-key signatures remain valid until
request expiry or removal of that key from the published file; rotation retains
the previous key for at least 65 seconds. Queued actions pinned to the previous
key must be requested again after rotation.

**Rotation message pending:** `ui app-keys rotate` still ends with "Rotation
revokes old requests and queued plans." Until that message is updated, rely on
the overlap described here: requests signed with the previous key stay valid
until they expire, and only queued actions pinned to it need requesting again.
Reload the public file for every request, as the example does. After a timeout,
inspect the app database and job outcome before requesting another increment.

The history read serves two rows at a time. Call `app.data` with `name: history`;
when the result contains `next_cursor`, send that exact string as `cursor` on
the next call. The dashboard kit provides a **Load more** button. Apid passes
cursors through unchanged and limits them to 512 UTF-8 bytes. Omit
`next_cursor` on the final page. Empty strings are valid cursors if your app
uses them. The app chooses cursor meaning and must validate it itself.

Signatures cover the raw query as well as the path. The WSGI helper supplies
`environ["boxmunge.raw_target"]` and `environ["boxmunge.headers"]` for verification;
use these instead of reconstructed, decoded WSGI fields.
