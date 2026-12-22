# Build a dashboard with your coding agent

For a separate plugin that ports an existing frontend, read
[Custom dashboard plugins](CUSTOM_DASHBOARDS.md). It covers
custom frontends, the layout editor and installed theme packages.

Read [the API contract](../PLUGIN_API.md), [the starter](../../plugins/README.md)
and [the app SDK](../../sdk/README.md). Keep the browser on its UI host. The
plugin's small HTTP server calls apid through its private Unix socket. Apid
checks box policy and project consent. It then calls named app endpoints;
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

Open `http://127.0.0.1:47413`. The Box screen lists the fixture projects; open
`shop` from the rail. Its App section shows a synthetic counter. Increment is
low risk and runs on click with the simulated login. Reset asks for a passkey:
the click opens a popup that shows apid's pinned plan, and you approve the
synthetic action there. The popup is the only confirmation. A clear fixture
notice stays visible. This is a UI demo, not
passkey authentication. It changes no real app or Docker service.

Without `--dev-controls` and `--controls`, the preview stays observe-only.
Never expose either preview through a tunnel, a public bind address or Caddy.
Ctrl-C stops each process. The optional `--exit-on-stdin-eof` on apid also stops
it when a supervising process closes its input.

## Find the pieces

| File | Purpose |
|---|---|
| `dashboard-starter/index.html` | Page shell: rail, top bar, the Box and Project views, and the Settings and sheet overlays |
| `dashboard-starter/core.js`, `store.js`, `strings.js` | Helpers and router; one HTTP client, cache, live stream and metrics history; the owner's vocabulary |
| `dashboard-starter/shell.js`, `home.js`, `share-model.js`, `share.js`, `project.js`, `appdata.js` | Rail and top bar; the Box screen; its by-project donuts (pure model, then drawing); the Project screen; app data and app actions |
| `dashboard-starter/actions.js`, `sheets.js` | Action runner (low-risk on click, passkey through the gate popup, job polling); job, jobs, logs and action sheets |
| `dashboard-starter/charts.js` | Live canvas charts fed by the store's metrics history |
| `dashboard-starter/settings.js`, `screens.js`, `views.js`, `customise.js`, `main.js` | Settings modal; status screens; the Views menu and view page; view editing; boot and routing |
| `dashboard-starter/app.css`, `home.css`, `share.css`, `project.css`, `settings.css`, `sheets.css`, `screens.css`, `views.css` | Owner-screen rules, token-only, without theme selectors |
| `dashboard-starter/tokens.css`, `themes.json` | Generated built-in theme values and ids |
| `dashboard-starter/layouts/*.json`, `layout.schema.json` | Built-in overview and project-scoped layouts, with their format |
| `dashboard-starter/layout.js`, `panels/`, `editor*.js`, `style.css`, `wall.*` | Layout renderer, panel modules and editor; used by Customise and status screens only |
| `routes.py` | Fixed browser routes and closed request bodies |
| `dev_server.py` | Bounded socket requests, same-origin checks and SSE forwarding |
| `server.py` | Installed container listener, behind Caddy and the gate |

Installed dashboards also offer platform buttons from the action catalog. Their
risk comes from the registry. The fixture deliberately runs only synthetic app
actions; it cannot deploy, pause or scan a real project.

The four built-in themes share one set of owner screens. The default is graphite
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

The owner screens (Box and Project) are designed pages, not rendered from
layouts. Custom **views** are layouts the owner designs: the **Views** menu in the
top bar opens one (`#/v/<id>`), status screens on a TV or tablet show them, and
**Edit** (or **Settings > Layout > Customise**) changes them (desktop only). A
`/data/layouts/<id>.json` file overrides the shipped layout with the same id
and is marked as different from the shipped copy. Loading never rewrites it.
Each panel names its own project, and the project must be one the plugin may
read. Project-scoped layouts are templates: **New view** copies one and asks
which project. Unknown panel types and refused sources remain visible as broken
panels. Customise can save, duplicate, download or reset views; see the
[editor guide](CUSTOM_DASHBOARDS.md#4-customisation-in-0131).

## Browser contract

| Local route | apid request | Use |
|---|---|---|
| GET `/api/live` | GET `/v1/events` | Fleet snapshots, own approval changes and app events through SSE |
| GET `/api/approvals` | GET `/v1/approvals` | Current own approval states after SSE reconnect |
| GET `/api/job-stream?id=…` | GET `/v1/jobs/ID/events` | Installed requests currently get 403 `forbidden`; the starter does not use it |
| GET `/api/job?id=…` | `job.get` | Job status; the starter polls it while a job it started runs |
| GET `/api/status`, `/api/health`, `/api/jobs[?project=…]` | `status.get`, `health.get`, `jobs.list` | Fleet state, host checks and recent jobs |
| GET `/api/metrics`, `/api/traffic`, `/api/shield` | `metrics.get`, `traffic.get`, `shield.get` | Live charts, traffic and the edge shield |
| GET `/api/usage?window=24h` (`7d`, `30d`) | `usage.get` | Each project's share of CPU and traffic over the window |
| GET `/api/project?project=…` | `project.get` | Release and lifecycle notes |
| GET `/api/backups?project=…` | `backups.list` | Snapshots and their status |
| GET `/api/logs?project=…[&service=…][&tail=…]` | `project.logs` | Read-only logs; runs on the passkey sign-in session, needs the root sensitive-read entry |
| GET `/api/security?project=…` | `security.project` | CVE findings; runs on the passkey sign-in session, needs the root sensitive-read entry |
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
| GET `/api/security/{sessions,passkeys,signins,audit,shield}` | `/v1/security/…` | Without `approval_id`, runs on the sign-in session; with one, GET carrying that approval. Only `signins` and `audit` accept `limit` and `cursor`; needs the root security flag |
| POST `/api/settings`, `/api/settings/test-alerts` | `settings.get`, `settings.test_alerts` | Empty body; run on the sign-in session |
| POST `/api/settings/test-alert-channel` | `settings.test_alert_channel` | `{name}` of one alert channel; run on the sign-in session |
| POST `/api/settings/{set-offsite,clear-offsite,set-alerts,clear-alerts,set-alert-channel,clear-alert-channel}` | `settings.*` | Closed `params` and a fresh `approval_id`; passkey approved |
| POST `/api/status-screens[/{create,extend,allow,link,end}]` | `walls.list`, `walls.*` | List, then closed `params` and a fresh `approval_id` for changes |
| POST `/api/session-end` | `sessions.end` | `id` and `approval_id`; requires the root security flag and a passkey |

The sign-in session also unlocks the read-only `/api/logs` and `/api/security`
routes, so the starter's logs sheet and Vulnerabilities section need no extra
passkey. Nothing else is unlocked: every change, including `sessions.end`, box
settings changes and status screens, still needs its own passkey approval. The
starter's `/api/approval` allowlist covers platform and app actions, status
screens, box settings, `sessions.end` and the sessions view only. See [Opt-in
security views](../PLUGIN_API.md#opt-in-security-views). Installed job streams
currently fail the `job.events` check, so the starter polls `job.get` for final
status. See the [API limitations](../PLUGIN_API.md#live-event-streams).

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

Deploy sets up app keys and the private socket directory automatically for a
manifest with `admin:`. The service needs a numeric non-root container user
(UID 1..65535, GID 0..65535), from Compose, the manifest or the image's `USER`.
The platform adds the verified host remap offset. The box must be remapped and
outside upgrade health probation.

1. In the app manifest, declare `admin.service` and one named `admin.data`
   endpoint. Choose a simple GET path, a timeout and a response size limit.
   The optional response schema lets apid check the reply.
2. Implement a separate private listener in that service. The Python and Node SDKs
   offer one-line listeners. Verify the exact request bytes and claim the nonce
   in a shared durable store before reading private app data.
3. Deploy the manifest with its `admin:` block. Deploy creates the key and
   socket identity, repairs a missing socket directory and updates changed IDs
   while keeping the same key.
   The platform mounts only its socket directory and public verification files.
   See [the sample](../../sample-project/admin/README.md).
4. Deploy observe consent for the plugin in this project. Discover its `app.catalog`, then
   fetch the named data through apid. Do not add an arbitrary URL proxy.
5. Render the result as text. Test no admin block, absent listener, invalid JSON,
   wrong schema, timeout, over-large response and another project's name.

The root commands `ui app-keys provision`, `rotate`, `remove` and `heal` are
for repair and rare maintenance. If deploy reports a partial key setup, inspect
it and use its printed repair command. Projects choosing the same UID share a
host UID but never a mounted directory.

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

Declare `admin.data.checks` at `/admin/checks`, as shown in the [API
example](../PLUGIN_API.md#plugins-display-projects-do-work), and expose `uptime`
to the dashboard with observe consent. The starter discovers the endpoint and
adds a data panel in the project's **Project operations** layout. A custom panel
can use the same local route:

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
5. For high risk, do not add your own confirmation dialog: the gate's plan
   page is the confirmation. On the user's click, open a blank popup, request
   an approval, and check its returned URL against `/v1/ui`'s exact gate origin and the returned approval ID. The
   gate shows apid's plan and performs the passkey step. If you supply
   `return_to`, its page must accept a top-level GET document navigation from
   another site: the gate sends the browser back from its own host. Without it,
   the gate closes the popup after approval (or links back, in a tab it cannot close). Keep
   same-origin checks on API, stream, asset and mutation routes.
6. Wait for the exact approval ID to become `approved` on the dashboard's existing
   SSE stream. A single GET of `/api/approvals` catches up after reconnect. The gate
   uses COOP and has no opener result channel. Publish the identical call once with
   `approval_id`, then follow its job: the starter polls `job.get`, because installed
   job SSE is refused. Show failed or expired states clearly.

The starter lists app actions in the project's App section. A low-risk action
runs on click; a passkey action carries a passkey mark and opens the gate popup
from the click. An action with parameters first asks for them in a sheet. If
the app catalog provides a `label` or `help` for an action, the starter shows
it; otherwise it shows a humanised name, with the description in the tooltip.
The platform manifest does not accept those two fields yet.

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

A plugin install also scans the Dockerfile's build bases, builder stages included.
Use lean builders (`golang:<v>-alpine`) and check a base first with
`trivy image <base@digest>`; see [Publishing](PUBLISHING.md).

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
`boxmunge/boxmunge` release workflow, verifying each image at exactly its release tag. Each platform upgrade
(and rollback) moves the starter to the running version by itself. Allow HTTPS to `ghcr.io` and
`pkg-containers.githubusercontent.com`, plus the signature-verification hosts
in the egress table of `docs/on-server/SECURITY.md`. The release signature binds the image to its
`ghcr.io` repository, so a copy in another registry does not verify; the box needs
those hosts. A 401/403/404 means the release image isn't available; enable refuses
before any changes.

Wait for the platform upgrade to finish its health probation before enabling
plugins or app admin keys. Remove plugins and app admin opt-ins before a forced
downgrade to a version that does not support them.

For your own dashboard, use [Private plugins from source](PUBLISHING.md#private-plugins-from-source)
first: it covers a schema-4 selected tree, private Git credentials, bundles,
`--path`, builds, redeploy/status and rollback. The runtime listens on
`0.0.0.0:8000` as the platform-assigned numeric UID, with
`BOXMUNGE_API_SOCKET`, `BOXMUNGE_UI_HOST`, persistent `/data` and a bounded
16 MiB `/tmp`; the root filesystem is read-only.

A plugin cannot request access in schema 4. Deploy the app project's own
`plugins: {allow: {dashboard: observe}}` for app catalog/data, `operate` for app
actions, or `manage` for project platform actions. Each level includes the
previous one. The key is the registered plugin name: for an app named `shop`, a
plugin might be `shop-ui`; the names share one namespace and cannot collide. A
manifest `"*"` can be observe only. Root box entries can separately expose
projects, capped by policy.

`GET /v1/actions` reports coverage per operation. Default platform visibility
does not imply access to an app's data or actions. Apid checks current consent
at admission and execution; source redeploys cannot expand it. `ui enable`
(from the deploy shell, no sudo) installs the signed starter without an access
question and lets it view every project, including later ones and their app
data (only logs and security findings need separate grants). If nobody signs in
with a passkey on any dashboard within 24 hours, sign-in switches off for every
dashboard plugin on the box (see
[How dashboards share the box](CUSTOM_DASHBOARDS.md#how-dashboards-share-the-box)). Root access controls
are described in [operations](../on-server/OPERATIONS.md#plugin-access-in-0131).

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
| No app panel | Check the admin declaration, project consent and private listener |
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
