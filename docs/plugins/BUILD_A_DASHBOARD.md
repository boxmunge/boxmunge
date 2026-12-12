# Build a dashboard with your coding agent

For a separate plugin that ports an existing frontend, read
[Custom dashboard plugins](CUSTOM_DASHBOARDS.md). It covers
custom frontends, the layout editor and installed theme packages.

Read [the API contract](../PLUGIN_API.md), [the starter](../../plugins/README.md)
and [the app SDK](../../sdk/README.md). Keep the browser on its UI host. The
plugin's small HTTP server calls apid through its private Unix socket. Apid
checks the plugin's grant and project scope. It then calls named app endpoints;
the plugin never receives an app signing key or a direct app connection.

## Try it on a laptop

Use an installed repository Python environment. Choose unused temporary paths.

```sh
python3 -m boxmunge.api.apid --make-fixture /tmp/bm-demo
python3 -m boxmunge.api.apid --dev --dev-controls --root /tmp/bm-demo --socket /tmp/bm-demo.sock --plugin dashboard
```

In another terminal, from the repository root:

```sh
python3 -m plugins.dev_server --plugin dashboard-starter --fixture-root /tmp/bm-demo --socket /tmp/bm-demo.sock --controls
```

Open `http://127.0.0.1:47413`. Choose **Project operations**, then `shop` in the
project picker. Its app data panel shows a
synthetic counter. Increment uses the simulated login. Reset opens a modal and
then a popup. The popup shows apid's pinned plan and asks you to approve the
synthetic action. A clear fixture notice stays visible. This is a UI demo, not
passkey authentication. It changes no real app or Docker service.

Without `--dev-controls` and `--controls`, the preview stays observe-only.
Never expose either preview through a tunnel, a public bind address or Caddy.
Ctrl-C stops each process. The optional `--exit-on-stdin-eof` on apid also stops
it when a supervising process closes its input.

## Find the pieces

| File | Purpose |
|---|---|
| `dashboard-starter/index.html` | Page structure, status region and confirmation dialog |
| `dashboard-starter/app.js` | Project notes, fleet stream and resumable job events |
| `dashboard-starter/controls.js` | App panels, action forms, modal and approval popup |
| `dashboard-starter/style.css` | Shared fixed component rules, without theme selectors |
| `dashboard-starter/tokens.css`, `themes.json` | Generated built-in theme values and ids |
| `dashboard-starter/layouts/*.json`, `layout.schema.json` | Built-in overview and project-scoped layouts, with their format |
| `dashboard-starter/panels/` | Fixed panel renderers with declared options and source kinds |
| `routes.py` | Fixed browser routes and closed request bodies |
| `dev_server.py` | Bounded socket requests, same-origin checks and SSE forwarding |
| `server.py` | Installed container listener, behind Caddy and the gate |

Installed dashboards also offer platform buttons from the action catalog. Their
risk comes from the registry. The fixture deliberately runs only synthetic app
actions; it cannot deploy, pause or scan a real project.

The four built-in themes share one markup structure. The default is graphite
in dark mode; auto follows the device and a browser can override the mode or
switch glass off. Themes, fonts, fixed icons, protected text markers and public
states are documented in [THEMES.md](THEMES.md). Do not load plugin assets on
the gate's origin. Run `python3 scripts/generate-ui-assets.py` after changing the
canonical `src/boxmunge/theme_tokens.json`; `--check` verifies generated assets.

The starter reads the box preference through `appearance.get` and writes
`appearance.set` with its current gate session proof. The API permits a UI-role
plugin to make this cosmetic change without a passkey or all-project coverage.
The preference is stored by apid, so the gate reads the same value independently.
Local browser mode and glass overrides stay in that browser.

Screens are rendered from the shipped layout files. A `/data/layouts/<id>.json`
file overrides the shipped layout with the same id and is marked as different
from the shipped copy. Loading never rewrites it. Project-scoped layouts show a
picker containing only granted projects; `@scope` is replaced before the normal
grant check. Unknown panel types and refused sources remain visible as broken
panels. Use Edit layout to save, duplicate, download or revert layouts; see the
[editor guide](CUSTOM_DASHBOARDS.md#4-customisation-in-0131).

## Browser contract

| Local route | apid request | Use |
|---|---|---|
| GET `/api/live` | GET `/v1/events` | Fleet snapshots, own approval changes and app events through SSE |
| GET `/api/approvals` | GET `/v1/approvals` | Current own approval states after SSE reconnect |
| GET `/api/job-stream?id=…` | GET `/v1/jobs/ID/events` | Job progress; resume with Last-Event-ID |
| GET `/api/project?project=…` | `project.get` | Release and lifecycle notes |
| GET `/api/security?project=…` | `security.project` | CVE results as plain text |
| GET `/api/app-catalog?project=…` | `app.catalog` | Named app data and actions, schemas and trusted risk |
| GET `/api/app-data?project=…&name=…[&arguments=…][&cursor=…]` | `app.data` | A bounded JSON result in a `json` string; arguments is one JSON object string validated against the declared schema |
| GET `/api/catalog` | GET `/v1/actions` | Current action definitions and trusted risk |
| POST `/api/platform-action` | Fixed platform action | `action` and `params` object containing `project`; optional `approval_id`. A project-only body may instead use `action` and `project`. |
| POST `/api/app-action` | `app.action` | Project, name, JSON argument string, optional approval_id |
| POST `/api/approval` | POST `/v1/approvals` | Prepare a high-risk action's pinned plan |
| GET `/api/ui` | GET `/v1/ui` | The trusted gate origin or explicit fixture mode |
| GET `/api/appearance` | `appearance.get` | Current box theme and mode |
| POST `/api/appearance` | `appearance.set` | Store the UI-role plugin's choice with a live-session proof |
| GET `/api/layouts` | Local files only | Loaded layouts and visible override errors |
| GET `/api/session` | POST `/v1/session` | Current session, with the gate proof forwarded by the backend |
| GET `/api/security/{sessions,passkeys,signins,audit}` | GET `/v1/security/…` | Opt-in security views; only log views accept `limit` and `cursor` |
| POST `/api/session-end` | `sessions.end` | `id` and `approval_id`; requires fleet operate and security-view permission |

The fixed platform actions are `project.pause`, `project.resume`, `project.backup`,
`project.unstage`, `project.rescan`, `project.deploy`, `project.stage`,
`project.promote`, `project.rollback` and `project.restore`. The adapter refuses
other platform action names even if apid catalogs them. Browser POSTs require
an exact same-origin `Origin`, `Content-Type: application/json`, one
`Content-Length` and a body no larger than 64 KiB; unknown fields are refused.

The adapter admits two reads and two controls concurrently, with at most six
reads running or waiting and four open streams. Reads wait up to 15 seconds for
their lane; the adapter limits JSON replies to 8 MiB. Each browser connection
has a five-second socket timeout; apid JSON calls have a 20-second timeout.
Capacity refusals and upstream failures remain visible to the browser.

Check both HTTP status and `ok`. Parse an app result's `json` string once.
Show loading, empty, missing and failed states. Unknown enum values mean Other;
ignore unfamiliar result fields. Build elements with `textContent`, never
`innerHTML`. Keep errors visible when a stream disconnects; old data is stale.

## Add an app data panel

1. In the app manifest, declare `admin.service` and one named `admin.data`
   endpoint. Choose a simple GET path, a timeout and a response size limit.
   The optional response schema lets apid check the reply.
2. Implement a separate private listener in that service. The Python and Node SDKs
   offer one-line listeners. Verify the exact request bytes and claim the nonce
   in a shared durable store before reading private app data.
3. Over SSH, provision app keys with explicit `--uid` and `--gid` matching the
   service's numeric user, then deploy the manifest with its `admin:` block.
   The platform mounts only its socket directory and public verification files.
   See [the sample](../../sample-project/admin/README.md).
4. Grant the plugin access to this project. Discover its `app.catalog`, then
   fetch the named data through apid. Do not add an arbitrary URL proxy.
5. Render the result as text. Test no admin block, absent listener, invalid JSON,
   wrong schema, timeout, over-large response and another project's name.

For the first deployment, run
`sudo boxmunge-server ui app-keys provision PROJECT --uid UID --gid GID`.
Explicit ids let provisioning run before an admin declaration is installed.
Without them, provisioning reads the installed admin service and its recorded
numeric user. Deployment refuses a service user that differs from those ids.

Before deploying, check the declaration without Docker from a repository
environment. For the laptop fixture above, after starting its controls:

```sh
python -m boxmunge.admin_manifest /tmp/bm-demo/projects/shop/manifest.yml
```

Use your own manifest path. See the [complete admin field reference](../PLUGIN_API.md#admin-declaration).

## An uptime panel

Put the prober in an ordinary `uptime` project. Its worker schedules checks,
uses outbound HTTPS and stores history in its own database. Its private admin
listener verifies signed requests and returns a bounded result such as:

```json
{"checks":[{"site":"https://shop.example.com","healthy":true,"checked_at":"2026-12-09T10:00:00Z"}]}
```

Declare `admin.data.checks` at `/admin/checks`, as shown in the
[API example](../PLUGIN_API.md#plugins-display-projects-do-work), and grant the
dashboard observe access to `uptime`. The starter discovers the endpoint and
adds a data panel in the project's **Project operations** layout. A custom panel can use the same local route:

```javascript
const response = await fetch("/api/app-data?" + new URLSearchParams({
  project: "uptime", name: "checks"
}), {cache: "no-store"});
const reply = await response.json();
if (!response.ok || !reply.ok) throw new Error(reply.error?.message || "Checks are unavailable.");
document.querySelector("#uptime").textContent = JSON.stringify(JSON.parse(reply.data.json), null, 2);
```

Use a `<pre id="uptime"></pre>` for this small example. Keep loading and error
messages visible. The plugin only displays results: it gets no outbound network,
probe credentials or access to another project's database. Use a declared app
action if the operator needs to request an extra check.

Probing this box's own or a sibling's public HTTPS hostname from an ordinary
project is supported. The request goes through Caddy and TLS. Use the public
hostname and normal certificate verification; do not bypass TLS checks. Such a
probe checks local service behavior. Use an outside probe too when you need to
measure Internet reachability.

## Add an app action

1. Declare `admin.actions.NAME` with a POST path, a short description and a
   closed `params_schema`. Arguments cannot contain secrets. Configure app
   credentials inside the app instead. Missing or unknown risk means high.
2. For a safe routine action, explicitly set `risk: low`. It may then run any
   time the operator's login is active. The plugin may call it throughout
   that session. Keep destructive changes high-risk.
3. Verify the signed request and durable replay claim before business code.
   Use transactions and make the operation idempotent when possible. Return
   bounded JSON. Never return HTML to be inserted into the dashboard.
4. For low risk, send the call directly. The installed plugin server passes
   the gate's fresh session proof to apid. Neither browser nor app supplies risk.
5. For high risk, show the action and project in a confirmation modal. On the
   user's click, open a blank popup, request an approval, and check its returned
   URL against `/v1/ui`'s exact gate origin and the returned approval ID. The
   gate shows apid's plan and performs the passkey step. If you supply
   `return_to`, its page must accept a top-level GET document navigation from
   another site: the gate sends the browser back from its own host. Keep
   same-origin checks on API, stream, asset and mutation routes.
6. Wait for the exact approval ID to become `approved` on the dashboard's existing
   SSE stream. A single GET of `/api/approvals` catches up after reconnect. The gate
   uses COOP and has no opener result channel. Publish the identical call once with
   `approval_id`, then follow its job through SSE. Show failed or expired states clearly.

In an installed plugin backend, read the gate-injected
`X-Boxmunge-Session-Proof` request header and forward its value as top-level
`session_proof` when making that request's apid action, approval or session call.
Treat it as a short-lived, single-use secret: do not return it to JavaScript,
log it, cache it or reuse it for another call. The fixture injects this
automatically, so verify forwarding separately in the installed adapter.
The supported example is [`relay_api` and its handler callers](../../plugins/dev_server.py).

Retrying a published high-risk call returns the same job. It never starts a
terminal job again. A stale plan requires a new request. An app timeout may
mean the action already happened: inspect the app and job over SSH before
asking for a new action. Never retry an unknown app outcome automatically.

## Install a signed image

The starter Dockerfiles build a private plugin image from the repository root.
Its manifest lives at `/boxmunge/manifest.yml` in the image. A publisher must sign
that exact image. Installation verifies its digest and the operator's chosen
publisher identity before starting it. No image is published by these examples.

The local build is only a build check. To distribute it, publish an explicit
`X.Y.Z` registry tag, resolve and keylessly sign that exact image digest, and
record the signing workflow's issuer, certificate subject and source repository
for operator inspection. Follow the [publishing example](PUBLISHING.md), then
the operator's [plugin installation instructions](../on-server/OPERATIONS.md#plugin-installation).

Before running `ui enable AUTH_HOST`, prepare two DNS names pointing only at the
box: `AUTH_HOST` and `ui.<box-hostname>`, using the `hostname` in `boxmunge.yml`
(for example, `ui.box.example.com`). The starter host is independent of the auth
host's parent domain. Enable checks both before changing anything and reports
all DNS failures together. An installed starter keeps its existing host, which
enable checks instead of the default. Public DNS is not required when the box
uses Caddy's `local_certs`.

For the shipped starter, releases publish
`ghcr.io/boxmunge/dashboard-starter:<version>`; `ui enable AUTH_HOST` selects the
running release's version, including `X.Y.Z-rc.N` candidates, and keeps a publisher pin for the
`boxmunge/boxmunge` release workflow, verifying each image at exactly its release tag; rerun it after
a platform upgrade to move the starter to the running version. Allow HTTPS to `ghcr.io` and
`pkg-containers.githubusercontent.com`, plus the signature-verification hosts
in the egress table of `docs/on-server/SECURITY.md`. The release signature binds the image to its
`ghcr.io` repository, so a copy in another registry does not verify; the box needs
those hosts. A 401/403/404 means the release image isn't available; enable refuses
before any changes.

Wait for the platform upgrade to finish its health probation before enabling
plugins or app admin keys. Remove plugins and app admin opt-ins before a forced
downgrade to a version that does not support them.

The operator runs `plugin install` over SSH with the image, version, publisher
issuer and subject. On first installation, `--auth-host` creates the gate's
host identity. The published starter requests only `observe: all`; it requests
no operate access. Take operate only where an action is needed.

For example, this complete plugin release manifest requests that grant; `project` must equal
`plugin.name`. If `services` is present, its only allowed value is
`ui: {port: 8000, internal: true}`.

```yaml
schema_version: 3
project: dashboard
plugin:
  name: dashboard
  api: ">=1.0,<2.0"
  role: ui
  routes: {host: ui}
  grant:
    observe: all
services:
  ui: {port: 8000, internal: true}
```

Serve HTTP on `0.0.0.0:8000`; the platform assigns a numeric UID and supplies
`BOXMUNGE_API_SOCKET` and `BOXMUNGE_UI_HOST`. Support the assigned UID without
requiring an entry in `/etc/passwd`. Keep the root filesystem read-only; write
persistent data to `/data` and temporary files to the bounded 16 MiB `/tmp`.
See the [complete starter manifest](../../plugins/dashboard-starter/manifest.yml)
and [Dockerfile](../../plugins/dashboard-starter/Dockerfile).

Plugin names use 1–63 lowercase letters, digits or hyphens, starting with a
letter or digit. `caddy`, `system`, `boxmunge`, names beginning `boxmunge-`,
and names ending `-staging` are reserved. Validate a release without Docker:

```sh
python -m boxmunge.plugin_manifest plugins/dashboard-starter/manifest.yml
```

Use `plugin install ... --operate shop --observe all` to override the request,
or `plugin grants dashboard --operate shop --observe all` to change it later.
For a starter enabled with `ui enable`, grant a chosen project deliberately over SSH:

```sh
sudo boxmunge-server plugin grants dashboard --operate PROJECT --observe all
```

Replace `PROJECT` with the project name. This command replaces the installed
grant; include every project that should retain operate access. `ui enable`
accepts no `--operate` flag; use the existing `plugin install` override above
if operate is needed during a manual first install.

Any operate install prints the full grant and prompts (`--yes` for unattended
confirmation). `operate: all` also needs `--confirm-all-projects`; an observe
fleet default does not. Updates keep the lower tier per project and drop projects
outside either side; widening needs `--accept-requested-grant`. Only one tier may
be all; named lists cannot overlap. Assistant plugins can request observe only.
The separate `projects` field and scalar grant are refused.

`ui enable` starter updates never change the grant. Updates and retries preserve
the installed project grants exactly, including grants from an earlier release
candidate. They do not add operate access or remove an existing operate grant. Existing operate grants
still require confirmation when reinstalling; existing fleet operate access
keeps its prior all-project confirmation. An ordinary manual `plugin install`
uses the intersection rule above; use `ui enable` to retain starter grants.

`GET /v1/actions` reports effective per-project tiers. The starter keeps data
panels readable and disables action buttons for observe projects. A named-only
scope receives per-project SSE snapshots; box-wide reads require all coverage.
Do not infer authorization from a visible button: apid checks the live grant
again for approvals, queued jobs, app actions, backups and event batches.
`plugin grants`, `plugin remove` and `plugin heal` are SSH-only operations.

Enroll a real passkey with `ui enroll` over SSH and open the printed enrollment
link. The gate uses a separate HTTPS host and its own static assets. Keep a
second passkey for recovery. Removing a key also revokes its login sessions.
Changing the auth host with `ui auth-host set HOST` requires removing every
passkey first and enrolling them again.

## Check your changes

Run the dashboard route tests, API contract tests and SDK vectors. Open the UI
in a browser at desktop and phone widths. Check keyboard cancellation, unknown
fields, long results, both risk tiers, unexpected popup messages, closed popups,
expired/stale approvals, stream reconnects and visible failures. Tests of the
synthetic approval flow do not replace a real passkey/browser check on HTTPS.

| Problem | Fix |
|---|---|
| No app panel | Check the admin declaration, project grant and private listener |
| Signature or nonce refused | Reload public keys; share durable replay storage across all workers |
| Low-risk action needs login | Sign in again; the plugin server needs the gate's fresh proof |
| High-risk action runs without a passkey | Fix the declaration and API checks; never let the plugin choose risk |
| Popup gives no result | Allow popups; check the SSE connection and matching approval ID |
| Job says stale approval | Inspect the changed release, key or manifest; request a new action |
| App timed out | Inspect the app's state and job log before asking again |
| Stream disconnected | Keep a stale notice visible and let EventSource reconnect |
| Another project's data appears | Fix apid's scope check; hiding a panel is not authorization |


App notifications can be pushed through the existing plugin SSE stream. See
[app event declarations, SDK writers, resume and measured delivery guarantees](APP_EVENTS.md).


For slow app data, page it, or declare a longer `timeout_ms` on that data
endpoint (2000 ms default, up to 15000 ms). The timeout applies to the connect
phase and the response phase separately, so a call can take up to about twice
the declared value end to end. The two-read limit per plugin still
applies while a long read is running. Render a loading state and keep page
sizes bounded; action deadlines remain at most 5000 ms.


For local browser automation, use the separate [loopback dev gate and signed local apps](DEV_TESTING.md). It is excluded from the production gate image and always displays TEST MODE.
