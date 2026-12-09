# Add a private admin listener

This optional example adds a signed data read and a counter action. It does not
change the sample's default public services. Run `app.py` as a separate service
in your image, install the Python SDK, and give it a durable `/data` directory.
Use a non-root numeric service user, for example `1000:1000`.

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

Over SSH, provision its key and mapped socket identity before deploying:

```sh
sudo boxmunge-server ui app-keys provision sample --uid 1000 --gid 1000
```

The platform adds the private socket mount, public key mount and environment
variables. The private signing key is never mounted. `listen_wsgi(app)` starts
the socket listener; use `listen_asgi(app)` or Node's `listenAdmin(server)` for
other stacks. SDK usage and shared test vectors are in `sdk/README.md`.

Omitting `risk: low` makes an action require a fresh passkey. Only mark an action
low when it is safe to run during any active operator session. A compromised
plugin can call low-risk actions while that session is active. A successful
signature identifies the approved caller; your app must still validate its own
business rules and use transactions where needed.

Rotate with `sudo boxmunge-server ui app-keys rotate sample`, then redeploy if
needed. The project ID stays the same; old signatures and queued plans fail.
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
