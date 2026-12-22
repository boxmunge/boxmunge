# Custom dashboard plugins

You can build and install a fully custom dashboard plugin, or customise the
starter with the layout editor, chart panels and installed theme packages in
0.13.1. This guide covers both paths. The [plugin API](../PLUGIN_API.md)
remains the authority for installed behaviour.

## How dashboards share the box

A box has one sign-in gate. It has one sign-in host (the auth host) and one
set of passkeys. Every dashboard plugin (manifest `role: ui`) sits behind that
gate, each on its own host. The built-in dashboard is just the first one.

| | Built-in dashboard | Custom dashboard plugin | Shared by all |
|---|---|---|---|
| Set up by | `ui enable HOST` | `plugin install`, with `--auth-host HOST` the first time | The gate: installed with the first plugin (either command above) |
| Host, data volume, permissions | Its own | Its own | Never shared |
| Project access | View access to every project, granted at enable | From its project manifest, from root, or both | Capped by box policy |
| Updates | With each platform upgrade | Through your own deploy or install | |
| Sign-in | A passkey tap on its host | A passkey tap on its host | The same passkeys work everywhere |
| Box settings, status screens, appearance | Yes | Yes, any `role: ui` plugin | |
| 24-hour claim window | Counts | Counts | One window for the whole box |

**Choosing a route.** `ui enable HOST` sets up the gate and installs the
built-in dashboard. It opens the claim window and, the first time (or with
`--all-projects`), gives the built-in dashboard view access to every project.
A box that only runs a custom dashboard doesn't need that. Use
install your plugin as root with `--auth-host HOST`:

```console
sudo boxmunge-server plugin install ... --auth-host HOST
ui enroll
```

The first plugin install creates the sign-in keys and host and installs the
gate. Then run `ui enroll` to get a link and add your first passkey. There is
no built-in dashboard and no claim window. (`ui setup --auth-host HOST` alone
only creates the sign-in keys and host. It doesn't install the gate.)

**Several at once.** A custom plugin doesn't need the built-in dashboard. You
can run several together, up to 128 plugins of any kind. The limit counts every plugin, the built-in
dashboard included. Each has its own host,
data volume and permissions. The built-in dashboard and your plugins never
touch each other's data or permissions.

**Signing in.** Sign-in is per host. The same passkeys work on every
dashboard, but signing in on one doesn't sign you in to another. Each
dashboard needs one passkey tap.

**Access for a custom plugin.** A plugin starts with no access to your
projects. It gets access from either or both of these:

- the project manifest, `plugins: allow: {<plugin>: observe|operate|manage}`,
  which takes effect when you deploy the project;
- root's `plugin access add <plugin> --project P|* --level L`.

The highest level wins, capped by box policy. A manifest `"*"` wildcard gives
observe only. An allow entry can exist before the plugin is installed. It
takes effect on install. Installing or removing a plugin needs root.

**What any `role: ui` plugin can do.** Change box settings (each change needs
a passkey), show status screens (root can switch them off for a plugin with
`plugin wall NAME on|off`) and set appearance. These are not reserved for the
built-in dashboard.

**What only the built-in dashboard has.** View access to every project,
granted automatically at enable. Self-updating on platform upgrade. The claim
window.

**The 24-hour claim window.** It works at the gate, not at one dashboard. If
nobody signs in with a passkey on any of the box's dashboards within 24 hours
of `ui enable`, sign-in is switched off for all dashboard plugins on the box,
custom ones too, and their sessions are refused. Settings, passkeys, layouts and
grants are kept. A sign-in on any dashboard claims the box. `ui enable`
switches sign-in back on. Paired status screens wait, showing a temporary 503,
and carry on after re-enable; they are not unpaired. Boxes set up with
`ui setup` or `--auth-host` alone, and boxes enabled before 0.13.5, are never
switched off.

**What is kept.** Reinstalling or updating over an installed plugin keeps its
data, host, permissions and identity. Remove is different. It ends sessions and
drops root grants, flags and the host entry. The data volume stays unless you
give `--purge`. Access from a project manifest comes back when you reinstall
under the same name. Root grants and the host must be set again, so don't count
on the same host or identity after a remove. `ui teardown` removes the gate, so
remove plugins first.

**Status screens** show health by function, not by product: firewall,
intrusion blocking, login protection, file integrity and so on. Checks of the
same function merge at the worst status. Project names are shown. Check
details never are.

## 1. Which path to take

| Path | Choose it when | What you own |
|---|---|---|
| Templated dashboard using the starter | Project health, app data panels and action buttons cover most of the job. | App admin declarations, layout JSON and any added panel modules. Adapt the starter in your own image. |
| Fully custom dashboard plugin | You are porting an existing frontend, need different navigation, or have workflows that do not fit panels. | Your frontend, its browser adapter, packaging and release. Use the same gate, API, consent and app bridge. |

The starter uses vanilla JavaScript and CSS without a frontend build step.
That is the starter's design, not a required frontend stack for every plugin.
A custom plugin can bundle a compiled frontend in its image. Serve all runtime
scripts, fonts and images locally. Keep network clients, scheduled collectors
and long histories in ordinary projects.

A custom plugin has its own name, image, hostname, consent scope and `/data` volume.
It does not have to run inside, or extend, `dashboard-starter`. Neither the
starter's layout JSON nor its panel system is required for a custom UI.
Use them if you want the layout editor to understand your panels.

See [Build a dashboard](BUILD_A_DASHBOARD.md) for the starter walkthrough.

## 2. Building a fully custom dashboard plugin

### Manifest and runtime in 0.13.1

Start with [Private plugins from source](PUBLISHING.md#private-plugins-from-source)
for a private Git subtree or bundle; public signed images remain supported.
Use a complete schema-4 manifest (also placed at `/boxmunge/manifest.yml` when
packaging a registry image):

```yaml
schema_version: 4
project: ops-dashboard
plugin:
  name: ops-dashboard
  api: ">=1.0,<2.0"
  role: ui
  routes: {host: ops}
```

`project` must equal `plugin.name`. The minimal example omits `services`; the
compatibility-only optional value is exactly `ui: {port: 8000, internal: true}`.
Do not add ordinary project hooks, mounts, an `admin:` block or `plugin.grant`.
The platform generates the runtime. Ordinary app projects remain schema 3.

The app project's own `plugins: {allow: {ops-dashboard: observe}}` exposes its
catalog and data; `operate` includes those reads and adds app actions; `manage`
also permits project platform actions within box policy. Publish consent by
deploying the app. A manifest wildcard `"*"` can only be `observe`. Root may add
box-side consent independently; see the [access model](../PLUGIN_API.md#project-consent-and-box-policy-in-0131).

Serve HTTP on `0.0.0.0:8000` as the assigned numeric UID. Do not require an entry
in `/etc/passwd`. Read `BOXMUNGE_API_SOCKET` and `BOXMUNGE_UI_HOST` from the
environment. Keep persistent UI settings in `/data` and temporary files in
`/tmp`; the root filesystem is read-only.

### Serving your own frontend: available in 0.13

```text
browser -> HTTPS on plugin host -> Caddy and gate check -> plugin backend
plugin backend -> private Unix socket -> apid -> signed private app request
```

Serve your frontend and a small, same-origin browser API from that backend.
The browser never opens the apid socket. The backend uses HTTP/JSON on
`BOXMUNGE_API_SOCKET`; its socket fixes the `plugin:<name>` identity.
Keep routes bounded and explicit. A browser request must not select an
arbitrary upstream URL, header, signing identity or filesystem path.

An operator can choose a custom UI hostname with `plugin install --host`.
The gate has a separate hostname and serves only its own assets. Plugin
responses set their own security policy; the gate's CSP is not copied onto
them. Start with a same-origin CSP for scripts, styles, connections, fonts
and images, and disable framing, objects and base URL changes.

Caddy forwards plugin streams without buffering or a backend read timeout.
Send heartbeat comments on quiet SSE streams. Reconnect when apid rotates a
stream, and keep stale or disconnected state visible.

### Auth and session: available in 0.13

Replace your dashboard login with the passkey gate. Enrollment and passkey
recovery stay with the operator over SSH. Do not collect passkeys, reproduce
the gate's approval page, or put plugin HTML, JavaScript or CSS on its origin.

The installed backend receives `X-Boxmunge-Session-Proof` after the gate admits
the browser request. It does **not** receive the browser's login cookie or
Authorization header. Plugin `Set-Cookie` responses are stripped, and service
workers are refused. Remove any dependency on your old cookie-based login.

Forward that request's proof as top-level `session_proof` when apid needs it:

```text
POST /v1/actions/project.backup
{"params":{"project":"shop"},"session_proof":"<fresh gate proof>"}
```

The proof is plugin-bound, single-use and valid for at most 60 seconds. Keep it
inside the backend request. Never send it to JavaScript, log it, cache it or
reuse it for another call. A consumed proof does not extend the login session.
Sessions end after 12 idle hours or seven days, or when their passkey is removed.

Use `POST /v1/session` with `{"session_proof":"<fresh gate proof>"}` if you
need the current session's `id`, `host`, `created`, `last_used` and `expires`.
This consumes the proof too. Make a separate browser request for another
operation. Do not invent multiple operators or roles: 0.13 has one operator
with several possible passkeys.

Protect backend mutations and data routes with exact Host and Origin checks,
same-origin request checks and closed, bounded JSON bodies. The HTML page itself
must still open from a top-level navigation; see the approval flow below.
Keep CSRF protection when adding a local save route. The gate's own forms use
its browser-bound CSRF
token; that token is not an app credential or an apid session proof.

### Sign-out and local backend setup

Use the gate's same-origin CSRF GET then logout POST, checking a 2xx response
before navigating. The [complete sign-out
contract](../PLUGIN_API.md#sign-out-of-the-current-browser) includes response
bodies, cookie lifetime and token reuse. This ends the current browser session
without a security flag. Ending other sessions requires the root security flag
and a passkey on each use.

Installed routed plugins receive the registered `BOXMUNGE_UI_HOST`. For a custom
local server, explicitly configure its expected Host and loopback origin; do not
assume the local gate sets that environment variable. The loopback gate's
`--dashboard-origin` chooses where to return after its demonstration approval;
it does not proxy your backend or forward installed proofs. Implement the
bounded browser adapter above and test real gate proof forwarding separately.
The existing controls fixture supplies proofs automatically; its successful
requests do not prove missing, expired, reused or wrong-plugin proofs are refused.

Controls inject a default `admin:` contract into unmapped fixture projects at
startup. To retain a real contract, edit that fixture project's manifest before
starting apid and map its actual project name with `--dev-app
PROJECT=/absolute/socket`. To add a fixture project, put its ordinary project
manifest in the fixture's `projects/<name>/manifest.yml` before startup, then
map it. The current demo's operate scope is `shop`; the [local test
guide](DEV_TESTING.md) describes that workaround. The controls fixture injects
proofs rather than checking browser-supplied proofs. It does not provide
project-consent snapshots, root-flag setup or the installed logout routes. Test
those contracts separately against installed apid and the gate.

### Bound app reads and render partial results

Apid admits two concurrent app reads per plugin. Both a third read and project
lock contention return HTTP 409 `busy`. Retry reads with bounded backoff and
jitter without parsing the message; never automatically retry an action.
Other tabs and background refreshes share the budget, so a two-worker queue
still needs to handle refusals. Keep the queue itself bounded too:

```javascript
async function renderPanels(panels, loadRead, render, renderError) {
  if (panels.length > 64) throw new Error("Too many panels in one refresh.");
  let next = 0;
  async function worker() {
    while (next < panels.length) {
      const panel = panels[next++];
      try {
        let value;
        for (let attempt = 0; ; attempt++) {
          try { value = await loadRead(panel); break; }
          catch (error) {
            if (error.code !== "busy" || attempt === 2) throw error;
            await new Promise(resolve => setTimeout(resolve,
              200 * 2 ** attempt + Math.random() * 100));
          }
        }
        render(panel, value);
      } catch (error) { renderError(panel, error.message); }
    }
  }
  await Promise.all([worker(), worker()]);
}
```

`loadRead` checks HTTP status and `ok`, parses `data.json` once, and raises an
error with apid's `code`/message. Render each completed panel immediately and
keep stale results visibly dated. Coalesce refreshes so queues do not overlap.
Use bounded pages for histories: `max_bytes` counts HTTP payload bytes, and
repeat the same schema-valid arguments on every cursor page. Changing filters
starts a new read without the old cursor. See [paging and failure semantics](../PLUGIN_API.md#persistent-plugin-storage-and-paged-app-data).

### Calling project actions: available in 0.13

Read `GET /v1/actions` for action names, parameter schemas, risk and effective
project tiers. Check both the HTTP status and the envelope's `ok`. Ignore
unknown result fields, display unknown enum values as Other, and treat unknown
error codes as failed. Do not infer permission from a visible button.

`project.get` carries both `backup_type` (the manifest label) and
`backup_available` (whether the backup action accepts the configuration).
Disable backup buttons when `backup_available` is `false`.

| Action family | Admission |
|---|---|
| Backup, resume and smoke checks | Manage consent and a fresh session proof. |
| Deploy, rollback, signed restore, pause | Manage consent and a fresh passkey approval of the pinned plan. |
| Declared app action | Operate consent; passkey by default, session only for declared `risk: low`. |

Installed job SSE currently returns 403 `forbidden` because its internal
`job.events` read is unavailable to plugins. Poll `job.get` for completion, as
the starter does. The passkey sign-in session unlocks the read-only sensitive
reads (`project.logs`, `security.project`, and the security views for plugins
with the root flag): the starter's `/api/logs` and `/api/security` routes
forward the gate's session proof, so its logs sheet and Vulnerabilities section
need no extra passkey. Changes still need their own approval. A custom backend
can implement the [apid read ceremony](../PLUGIN_API.md#opt-in-security-views)
the same way.

For a high-risk call:

1. Do not add a confirmation dialog of your own: the gate's plan page is the
   confirmation. On the operator's click, open a popup and
   request `POST /v1/approvals` with `action`, identical `params`, and the fresh
   `session_proof`. Optional `return_to` is a local path on your plugin host.
   After approval, the gate navigates the popup to `return_to` on your plugin
   host; without `return_to` it closes the popup instead (a tab the operator
   opened gets a link back to your dashboard). The navigation starts on the gate's host and may carry
   `Sec-Fetch-Site: same-site` or `cross-site`, depending on the hostnames. The page at `return_to` must accept a
   top-level GET document navigation (`Sec-Fetch-Mode: navigate`,
   `Sec-Fetch-Dest: document`) from another site, or it gets a 403.
   Keep strict same-origin checks on your API, stream, asset and mutation
   routes, and keep `frame-ancestors 'none'` on the page.
2. Check the returned `approve_url` against the exact `auth_origin` from
   `GET /v1/ui` and `/approve/<approval_id>`. Navigate to the trusted gate.
3. Wait for that approval ID to become `approved` on `GET /v1/events`.
   After reconnect, use one `GET /v1/approvals` for catch-up. Gate pages use
   COOP and do not send approval results through popup messages.
4. Invoke `POST /v1/actions/<name>` with the same `params` and
   `"approval":{"approval_id":"..."}`. Follow the returned HTTP 202 job
   using `/v1/jobs/<id>` and `/v1/jobs/<id>/events`.

An approval lasts two minutes and binds one exact call and plan. Repeating
that approved call returns its existing job; it does not start the job again.
A changed plan needs a new approval. Never automatically retry an action after
a timeout or a lost response. Inspect the job and app state first.

The catalog does not promise that every target can run through a plugin.
Release operations need complete pinned plans and locally available images.
Policy changes, unpinned build inputs and host deployment hooks can require
SSH. Govern and platform powers, secrets and plugin management stay outside
the plugin. See the API contract for the full release-plan restrictions.

### Signed requests into your own apps: available in 0.13

Provision keys **before merging or deploying `admin:`**; deployment refuses an
admin declaration without keys. Use the service's non-root numeric container UID
and GID, never host IDs with a remap offset added.

Add private admin endpoints to each ordinary app project. For example, merge
this into a project manifest that already declares the `web` service:

```yaml
admin:
  service: web
  data:
    summary:
      path: /admin/summary
      timeout_ms: 2000
      max_bytes: 65536
  actions:
    refresh_cache:
      path: /admin/refresh-cache
      description: Refresh the page cache
      risk: low
      params_schema:
        type: object
        properties: {}
        additionalProperties: false
  events:
    path: /admin/events
    max_event_bytes: 4096
    max_rate: 10
```

Use `app.catalog` with `{"project":"shop"}` to discover the declarations.
Use `app.data` with `{"project":"shop","name":"summary"}` for a read.
Its `json` field is JSON text; parse it once. For an action, `app.action` takes
`project`, `name` and `arguments` as a JSON object string, using the session or
approval flow above. Only the app declaration can choose low risk. Missing or
unknown risk means high.

The app listens privately on `BOXMUNGE_ADMIN_SOCKET` and loads public keys from
`BOXMUNGE_ADMIN_KEYS`. Use the Python, Node or Go SDK to verify the exact signed
method, raw target and body, project audience, principal, expiry and replay
claims **before** reading private data or running business code. Nonce and
POST approval-ID claims must be durable and shared by all app workers. The app
must still validate business inputs. Keep credentials and database access there.

Apid owns the signing keys; neither your plugin nor your app receives them.
See [request signing](APP_REQUEST_SIGNING.md) and [the SDK](../../sdk/README.md).

### App events: available in 0.13

The declared `admin.events` route serves SSE after verifying a signed GET.
Apid shares one upstream per provider using `project:<name>`, not an individual
plugin identity. Send initial state on each connection; use a provider name
such as `state`, since `snapshot` and `dropped` are reserved relay markers.
Send heartbeat comments while idle. Do not personalise the shared stream.

Your existing `/v1/events` subscription receives `app.shop.changed`, for
example. Preserve its opaque resume ID as `Last-Event-ID`. A scoped
`app.shop.snapshot` with `reload: true` means reload paged state.
`app.shop.dropped` gives a missed-event count; show it and reload state as
needed. Events are notifications, not durable history or authorization to run
actions. The job stream uses numeric sequence IDs for operator callers.
Installed plugins currently get 403 on that stream; poll `job.get` for
completion. See [app events](APP_EVENTS.md) for framing and recovery.

### Theming tokens: available in 0.13

The four built-ins are `graphite` (default), `fathom`, `sodium` and `phosphor`.
Each has dark and light values. Modes are `dark` (default), `light` and `auto`.
`auto` follows the browser's colour preference.

`appearance.get` or `GET /v1/appearance` returns `{"theme":"graphite","mode":"dark"}`.
Every plugin can read it without an all-project grant. A UI-role plugin can
write `appearance.set` with `{theme, mode}` and a fresh session proof, even
with observe-only project grants. This cosmetic write is recorded, synchronous
HTTP 200, creates no job and needs no passkey. Unknown theme IDs are refused.
The gate reads the stored preference independently.

You may reuse the starter's generated token CSS and shared components in your
own image. Tokens use `--bm-*`; the root is
`<div class="bm" data-theme="graphite" data-mode="dark">`.
Keep font and image assets local. Follow [the token and markup contract](THEMES.md)
if you want shared themes. Browser mode and glass overrides are local settings
in the starter; a custom frontend implements its own application of them.
The gate never loads your plugin's CSS or JavaScript. Custom-theme installation is described in section 4 and [THEMES.md](THEMES.md).

### Layout JSON: available in 0.13

**Decided and already available in 0.13.** The format is
`boxmunge.layout/1`, with the starter's published `layout.schema.json`.
A layout is either a **view** or a **template**. A view is a layout you made
or changed: any stored layout without `scope`. It is shared on the box (every
signed-in owner sees every view), the starter's Customise mode edits it, and
status screens show it. A template is a shipped layout or a layout with
`scope: "project"`; templates are read-only, and **New view** copies one. A
matching `/data/layouts/<id>.json` overrides a shipped file; loading never
rewrites it. Invalid overrides remain visible as errors instead of falling back
silently. A view never has `scope` and never contains `@scope`: the box refuses
such a save with a 422 whose first reason names the problem. Each panel names
its own project, or the box.

| Field | Shape |
|---|---|
| Root | Required `format`, `id`, `title`, `grid`, `panels`; optional `scope: "project"` and object `ext`. The ID matches the filename. |
| `grid` | `columns` integer 1–12; `density` is `compact` or `regular`. |
| Panel | Required `id`, `type`, `title`, `at: {x,y,w,h}` and exactly one `source` or `action`. IDs are unique. |
| Position | Zero-based `x`, `y`; positive `w`, `h`. Width fits the columns; `y` is 0–255 and `h` is 1–64. |
| Source | `{box: "project.get", project: "shop"}` or `{app: "shop", data: "summary"}`. Box `project` is optional when the read needs none. A template may use `@scope` in place of the project name. |
| Action | Platform action string with `params`, or `{app: "shop", name: "refresh_cache"}` with app arguments in `params`. |
| Display | Optional `show` field path; `format`: `number`, `bytes`, `duration`, `percent`, `time` or `text`. The panel module must support the option. |
| Live/extension | Optional `live` event name and object `ext`. `live` refreshes the layout in the current starter. |

For example, a project-scoped layout can show one app value and a platform
backup button:

```json
{
  "format": "boxmunge.layout/1",
  "id": "site-ops",
  "title": "Site operations",
  "scope": "project",
  "grid": {"columns": 12, "density": "regular"},
  "panels": [
    {
      "id": "orders", "type": "stat", "title": "Orders today",
      "at": {"x": 0, "y": 0, "w": 6, "h": 1},
      "source": {"app": "@scope", "data": "summary"},
      "show": "orders_today", "format": "number",
      "live": "snapshot", "ext": {"team": "operations"}
    },
    {
      "id": "backup", "type": "action", "title": "Back up project",
      "at": {"x": 6, "y": 0, "w": 6, "h": 1},
      "action": "project.backup", "params": {"project": "@scope"}
    }
  ]
}
```

The chosen project must declare `summary` returning `orders_today`. Its backup
action also needs manage consent, and `project.get` must report
`backup_available: true`. `backup_available` uses the same rule the action
checks: a manifest with `backup: {type: none}` is unavailable unless the project
is a plugin with a data volume. `backup_type` is the manifest label only.
Disable the button when `backup_available` is `false`. The picker contains only
projects available to that operation. `@scope` is substituted in box source
projects, app sources/actions and platform `params.project` before permission
checks. It is not substituted in titles, `ext`, literal app arguments or `live`
event names.

A view uses a literal project name in each panel instead. **New view** from a
project template asks which project, and the copy keeps it:
`POST /api/layouts/<template>/duplicate` takes an optional `project`, which
replaces every `@scope` and drops `scope`. Status screens bound to a project
template before 0.13.6 keep running as **legacy** screens until they end; the
`@scope` path goes in 0.14.

Layouts are data. Titles render as text. No URLs, markup, CSS or scripts are
allowed, including in metadata. Files are at most 256 KiB and contain at most
64 panels; duplicate fields, unsafe links and positions outside the grid are
refused. Unknown types and refused sources/actions show a broken panel with
a remedy. A layout cannot widen consent or choose an action's risk.

The current renderer supports `health-strip`, `status-grid`, `timeline`, `table`,
`feed`, `stat`, `chart`, `sparkline`, `donut`, `heading`, `action` and `app-panels`. Each module registers
`name`, `optionsSchema`, accepted `sources` (`box`, `app`, `action`) and a fixed
`render` function. A module must be loaded by the frontend to register it.
A heading still needs a source binding. The catalogue also includes
`sparkline` and `chart` (line, area, bar); see section 4 for their options.

The schema does not make every API read or parameter available as a layout
binding. The starter maps a fixed set of box reads. Simple app source bindings
carry only `app` and `data`; use the existing app-panels controls or your custom
adapter for parameterised reads and Load more pagination. Do not assume that
the generic `table` renderer implements those controls.

Use this format unchanged, validate files, keep stable panel IDs and preserve
`ext` as JSON data. Keep custom panel code separate from layout data. On narrow
screens, panels stack full-width in `y`, then `x` reading order, with no separate
mobile positions. The reference container breakpoint is 720px.

### Browser support

The starter and gate require these minimum browsers:

| Browser | Minimum | Feature setting the floor |
|---|---|---|
| Chrome / Edge | 111 | `color-mix()` in the shared component CSS. |
| Safari (including iOS) | 16.4 | Range query syntax, used by the editor's `@container bm (width < 720px)` rule. |
| Firefox | 113 | `color-mix()` in the shared component CSS. |

These versions also cover size container queries, native modal `dialog` and
`inert` action panels. The shipped starter and gate do not require CSS nesting,
`:has()`, popovers or `structuredClone`. See MDN compatibility data for
[color mixing](https://github.com/mdn/browser-compat-data/blob/main/css/types/color.json),
[query ranges](https://github.com/mdn/browser-compat-data/blob/main/css/at-rules/media.json)
and [inert](https://github.com/mdn/browser-compat-data/blob/main/html/global_attributes.json).
Passkey sign-in also needs a supported authenticator and HTTPS. Browser versions
here are feature floors, not a promise about every device's passkey setup.

### Limits to design around: available in 0.13

| Resource | Current limit or rule |
|---|---|
| Plugin runtime | No outbound network, app connection, Docker socket or project secrets. Container: 256 MiB memory, 0.5 CPU and a PID limit of 64. |
| Writable storage | Persistent `/data`, 256 MiB default; operator can raise it. At most 100,000 entries. These are measured admission limits, not hard disk or inode quotas. `/tmp` is a bounded 16 MiB tmpfs. |
| API concurrency | Four concurrent API connections per plugin; a fifth is refused at once (503, or occasionally a closed connection). Apid does not queue it. Queue in your backend and reserve capacity for controls: the starter splits two read and two control connections so a burst of reads cannot block a button. Retry refused reads after a short delay; never retry mutations automatically. Four SSE streams per plugin daemon. Two concurrent app reads (catalog or data) per plugin. |
| API request body | 64 KiB, with Content-Length; no chunked requests. |
| App contract | At most 32 data endpoints and 32 actions. Arguments up to 16 KiB; schemas are closed and contain no secret fields. |
| App replies | JSON, 64 KiB default, up to 1 MiB per reply or page. No redirects or compressed responses. |
| App deadlines | 2000 ms default; data 100–15000 ms, actions 100–5000 ms. |
| Pagination | Opaque UTF-8 `cursor`/`next_cursor`, up to 512 bytes. Omit `next_cursor` on the final page. |
| App events | 10/s and 4 KiB default; configurable up to 50/s and 16 KiB. Bounded replay: up to 256 records or five minutes per provider, under a shared 64 MiB ceiling. |
| Approvals | Four unexpired approvals per plugin, including completed or failed ones. Each approval is valid for two minutes. |

Keep large collections in app storage and page them through `app.data`.
Display API error messages and preserve failures visibly. Retry reads with
care; do not automatically repeat mutations.

## 3. Porting an existing admin dashboard: available in 0.13

Use this checklist for an existing operations dashboard for a family of sites.

1. **Map pages and endpoints.** Keep the frontend routes and interaction design
   you need. Map health, releases, backups and jobs to platform actions. Map
   business summaries and lists to each project's `admin.data`. Map controls to
   `admin.actions`, and live notifications to `admin.events`. Move collectors
   and cross-site aggregation that need credentials into ordinary projects.
2. **Create a separate plugin.** Give it its own manifest, image and UI host.
   Build its frontend into that image. Start with observe consent while porting
   reads; use operate for app actions and manage for platform actions.
3. **Replace your login.** Remove the old login form and cookie middleware.
   Let Caddy and the gate admit browser requests. Forward each fresh proof
   only inside the backend call that consumes it. Keep gate approval navigation
   and approval-state SSE separate from your UI; the gate's plan page replaces
   any confirmation dialog of your own.
4. **Replace direct DB and HTTP calls.** Keep database queries in the apps.
   Implement SDK-backed private listeners and bounded JSON replies. Deploy the
   manifest with `admin:` and a numeric non-root service user. Deploy sets up
   the key, private socket and public verification files automatically; later
   deploys repair the socket or update changed IDs without rotating the key.
   The box must be remapped and outside upgrade health probation. Use root
   `ui app-keys provision|rotate|remove|heal` only for repair or rare maintenance.
   Projects choosing the same UID share a host UID but never a mounted directory.
   Test signatures and durable replay.
5. **Build the multi-project view.** Use default `status.get` snapshots for
   fleet visibility and targeted `project.get` for details. Consult each
   operation's catalog coverage before app calls; general visibility does not
   imply app exposure. Keep refused actions visibly disabled with their reason.
   Apid checks current policy/consent again on every call. Use one fleet stream
   for authorised app events. Durable deploy/release notifications are deferred;
   five-second fleet snapshots and targeted details remain the current route.
6. **Develop and test locally.** Follow [local browser testing](DEV_TESTING.md)
   for the marked fixture API, loopback test gate and optional
   `--dev-app shop=/private/socket/path` mapping to a real local app. Plain
   `--dev` is observe-only. Controls simulate the operator and grant operate
   on fixture `shop`; they do not test production passkeys. The supplied
   `plugins.dev_server` CLI selects only the starter or badge. For your own
   assets and routes, adapt its adapter or supply your own loopback backend;
   it must preserve the same origin, proof and test-mode boundaries.
7. **Exercise the failure paths.** Check projects without consent, expired proofs,
   stale approvals, missing listeners, invalid JSON, pagination, app timeouts,
   stream gaps and reconnects. Test keyboard use, phone width, both colour
   modes, reduced motion and visible stale data. Run the SDK vectors. Qualify
   real passkey login and approvals separately on installed HTTPS hosts.
8. **Deliver and install.** Follow [source delivery](PUBLISHING.md#private-plugins-from-source)
   for a private Git subtree or self-contained bundle. Root chooses the host on
   first install, and the deploy user uses the registered source runner for
   redeploy/status/rollback. Public signed images remain an alternative with a
   stable publisher pin. `/data` survives normal removal; `--purge` removes it.
   Backups include plugin data.

#### Box readings and the donut

Three box reads can feed panels: `metrics.get` (live box and per-project
CPU, memory, network and disk), `traffic.get` (requests, status classes and
bytes, box-wide and per project) and `usage.get` (each project's CPU time,
requests and data sent over `24h`, `7d` or `30d`). The editor offers them as
ready-made **Box readings** with a suitable value field and format. A source
is `{"box": "metrics.get"}`; `project` is optional for `metrics.get` and
`traffic.get`, and `params` carries `limit` (`metrics.get`, 1–200) or `window`
(`usage.get`, required, no `project`).

A panel's `show` is a dotted path. A number indexes a list and `-1` is the
last item (`samples.-1.box.cpu_pct` is the latest CPU reading). A name after a
list reads that field of every item, which makes a series for a chart or
sparkline (`samples.box.cpu_pct`, with each point's time taken from the item's
`at`). The series of `traffic.get` and `metrics.get` are spread across the whole
window, so label a chart by that window, such as "Requests, last 24 hours".

The `donut` panel shows each project's share of `usage.get`. Its `show` is
`cpu_seconds` (default), `requests` or `bytes_out`; its `params` is
`{"window": "24h"}`. The model is the starter's `share-model.js`, the one
behind the Box page donuts. It draws once per read and never animates, so a
status screen repaints it only when it polls.

On a status screen these reads pass through closed projections: at most 50
rows, fixed fields, plain reason words, no firewall or shield counts, and
staging folded into the `other` figures. A panel the screen cannot show is
reported per panel by the box (`screen` on `GET /api/layouts`) and the editor
shows it beside the panel.

Do not add `shareable` fields from early previews. Project-to-project reads
are not part of the current admin declaration. A multi-project plugin reads
each authorised project through apid; it does not need that future feature.

## 4. Customisation in 0.13.1

### Design mode and layout editing

Customise is the starter's view editor. The **Views** menu in the top bar,
next to the box name, lists Overview (the Box screen), Projects, your views and
**New view**. A view opens at `#/v/<id>` with live data, an **Edit** button and
a label saying how many status screens show it. The Box and Project screens are
designed pages and do not render layouts. Edit opens `#/customise/<id>` (**Settings >
Layout** opens `#/customise`, on the first view). Customise needs a window at
least 900px wide and otherwise returns you to Settings. It opens full screen with
editing on, a view picker, an editable title, **New view**, **Reset** (or
**Delete**) and **Done** (which saves, then opens the view). There is no project
picker: each panel names its own project. Status screens follow every save
within seconds, so the label "On 2 screens" is the warning that a half-finished
edit is live. The editor offers a
grid of up to 12 columns, drag and resize handles, and an **Add a panel** tray
with plain names and visible instructions. Disabled buttons explain why beside
the control. Panel settings and Remove stay visible while editing and identify
their panel to assistive technology. Panels show real data, but their inner
controls are inert while editing. Focus a panel or its handle and use arrow
keys to move it; Shift + arrow keys resizes it. Moves stay within the grid and
cannot overlap panels. Position messages identify the column and row beside
the panel; refused moves explain the overlap there. Scrolling panel content
has a visible continuation cue and leaves room for the resize handle.

The source picker groups **Box readings**, **Box reads**, **App data** and
**Actions**, with plain names. Each panel also shows what a status screen does
with it: shown, label only (an action), hidden with the box's reason, or "checked
when you save" while the change is unsaved. The box computes that with the code
that enforces it. The picker offers sources suited to the panel type.
There is no default source: choose one before Add. One failed project catalogue
does not block the form: available projects remain selectable and failed ones
are listed with a plain reason, without server paths. Actions requiring higher
consent stay disabled. A current binding that is no longer allowed or available
requires a new choice before Apply changes.

Each add form names the panel type, starts with a blank title, explains its
display fields, scrolls into view and takes focus. Choosing a data source reads
it and shows its fields or array size. Add waits for that read and validates
chart, sparkline, stat and timeline data. A stat bound to an object requires a
**Value field** selecting one value; charts and sparklines require an array of
numbers or consistently shaped `{t, v}` points. An unavailable source must be
changed, or the form reopened to retry. Settings use the same checks. Escape
closes the form and returns focus to its panel or invoking control.

Adding or changing a panel selects it, focuses it and scrolls it into view.
Removing one focuses a remaining panel. Dialog cancellation returns focus to
the panel or invoking control. The editor uses one announcement region next
to its bar; confirmations clear after six seconds. Editing needs a container
at least 720px wide. Narrowing pauses editing, retains the draft and mentions
unsaved changes only when present. Widening resumes editing and clears the
width message. Switching view with unsaved changes offers Cancel,
Discard changes and **Save and exit**; a failed save keeps editing open.
Leaving Customise by another route keeps the changes and says so; open
Customise again to finish.

Shipped files live in `layouts/`. Saving writes the plugin's own
`/data/layouts/<id>.json`; loading never rewrites files. **Duplicate** creates a
local copy with a view name and title, suggesting `<name>-copy` and
“Title copy”. Editing the title derives a layout name until you edit that name
directly; validation appears beside the fields. Successful duplication names
the copy. Save changes before duplicating. The layout picker lists layout titles and marks unreadable files.
**Download** retrieves the saved effective file, including a safely readable
invalid file. **Reset** removes a view that shadows a shipped layout and restores the
original. It deletes the view's changes, and the confirmation says so and how
many screens will show the original. A view with no original instead offers
**Delete**, which permanently deletes it after confirmation, naming the screens
that will then show "removed".
Revert is disabled when there are no saved or unsaved changes to remove, with
a visible reason. Download a layout first to keep a copy.

Damaged layouts explain how to Download and Delete a local layout or Revert
to restore a shipped layout. Unsafe or unreadable files cannot be downloaded;
Download is disabled with a visible reason. Unknown panel modules offer
**Change type** and **Remove** in editing. Files containing overlapping panels
remain editable, identify both panels, and invite moving or removing one;
Save refuses any overlap still present. Reading never rewrites these files.

To keep a layout in source control, download it, commit the file into your
image's `layouts/` directory and redeploy. Revert the local override to use the
new shipped copy. Whitespace is not preserved on save.

For an agent working over SSH, `plugin-layouts NAME` fetches saved overrides
from that plugin's own data volume. Deploy can fetch source plugins; root can
fetch any plugin with `sudo boxmunge-server plugin-layouts NAME`. Stdout is a
normalised tar containing only `layouts/<id>.json`, sorted with fixed metadata;
`--id ID` instead returns that file's unchanged UTF-8 JSON bytes. Sizes, SHA256
hashes and a count go to stderr. Shipped layouts without overrides are not
included. Nothing is extracted on the server.

Run these commands locally, adjusting the host, installed plugin name and
source directory. Check the SSH exit status before extracting or replacing files:

```sh
ssh deploy@box plugin-layouts dash > /tmp/dash-layouts.tar &&
  tar -xf /tmp/dash-layouts.tar -C plugins/dash
# Or fetch one edited layout, even if another entry refuses the full fetch:
ssh deploy@box plugin-layouts dash --id ops > /tmp/ops.json &&
  cp /tmp/ops.json plugins/dash/layouts/ops.json
git diff -- plugins/dash/layouts/
git add plugins/dash/layouts/
git commit -m "Keep edited dashboard layouts"
# Push the source commit or upload a rebuilt bundle before redeploying:
ssh deploy@box plugin-deploy dash --ref main
```

Run the source repository's layout/schema checks before committing. After
redeploying, use **Reset** for each override to select its new shipped copy.
An absent or empty override directory succeeds with an empty tar. A missing
`--id` file fails. The fetch refuses the whole result, names the entry on
stderr and leaves stdout empty for links (including hard-link archive members),
devices, subdirectories, unexpected names or invalid
JSON. A regular `.layout-*` file left by a save that crashed midway is skipped and
named on stderr; it is not a layout. Each document must be an object with `format: "boxmunge.layout/1"` and
an `id` matching its filename. Limits are 64 files, 256 KiB per file and 17 MiB
of helper output. Full schema validation remains with the source repository.
The operational action log records `plugin.layouts_fetch` with the plugin, the
layout id when `--id` is given, and file and byte counts, never layout contents.

The editor saves with `merge: true`. It owns root `title` and `grid`, panel
membership, and panel `type`, `title`, `at`, `source`, `action`, `params`, `show`,
`format`, `live`, `kind` and `y`. Root `format`, `id`, `scope`, root/panel `ext`
and unknown fields are kept from the stored document. Surviving panels keep
stored order; new panels append in edited order. Removing an optional owned
field removes it from the result. Validation still applies: preserving unknown
fields does not make a field refused by the current schema valid.

### Editor routes and conflicts

These routes belong to the plugin backend, not apid; there is no `/v1/layouts`.
They use the starter's exact Host/Origin and same-origin request checks.
Mutations require one `Content-Type: application/json` and a bounded body with
Content-Length, without Transfer-Encoding. They change plugin-local storage
and do not invoke an apid action or need a separate passkey approval.

In the table, `L` means a complete layout and `R` means its exact byte revision,
`sha256:` followed by 64 lowercase hex digits. JSON successes have
`{"ok":true,"data":...}`; errors have `{"ok":false,"error":...}`.

| Route | Request body | Success `data` (HTTP 200) |
|---|---|---|
| `GET /api/layouts` | None | `{layouts:[...]}`; records include `id`, `kind` (`view` or `template`), `document`, `screen`, `error`, `override`, `status`, `differs`, `revision`. `screen` maps each panel id to `{shown:true}` or `{shown:false, reason}`, and is absent when `document` is null. |
| `PUT /api/layouts/<id>` | `{layout:L, base_revision:R, merge:true}`; `merge` is optional, defaults false. A body with `scope` or `@scope` is refused (422); a stored template cannot be saved. | `{revision:R}` |
| `POST /api/layouts/<id>/duplicate` | `{new_id:"copy", title:"Copy", project?:"shop"}`. A scoped template requires `project`; any other layout must omit the key. | `{id:"copy", revision:R}` |
| `GET /api/layouts/<id>/download` | None | Raw effective file bytes, JSON attachment named `<id>.json`, without an envelope. |
| `DELETE /api/layouts/<id>` | `{base_revision:R}` | `{revision:R}` after revert, or `{revision:null}` after local-only deletion. |

Routes accept no query parameters. IDs match `[a-z][a-z0-9_-]{0,62}`.
Status is `repo`, `override` or `local-only`; `override` is true for the last
two. A local-only layout has no repo comparison, so `differs` is false.
Invalid safely readable files have `document:null`, a plain error with a
dashboard recovery action and a revision; unreadable files have a visible
error and `revision:null`. Overlap is the exception: a structurally valid
document stays available with `warnings` so the editor can repair its geometry.

A stale save or revert returns **409** with `error.message` and the current
`error.revision` (possibly null). The editor keeps your draft and offers
**Download yours**, **Reload layout** or **Save mine anyway**. The conflict
lists the latest saved title and panels added, changed or removed, plus grid
changes. While a dirty editor receives snapshots, it checks saved layouts at
most once every 15 seconds and warns about a changed revision before Save.
Save mine anyway requires confirmation, fetches the latest revision, and makes
one revision-checked save; another concurrent change is still refused. Saves
are never retried automatically. A DELETE with no override returns 409 with
“Already the shipped layout; nothing to revert”.
An existing duplicate ID also returns 409. Invalid layouts return **422** with
`error.reasons`; the editor displays them beside the affected panels. Use a null
base revision only for a new PUT or an unreadable override being removed.
A plain PUT without merge replaces the complete document.

Each layout is limited to 256 KiB (262144 bytes) and 64 panels. At most 64 local
override files are allowed, including local-only layouts; exceeding either
storage limit returns **413**. The request envelope cap is 270336 bytes to allow
room for a full layout and its revision. Writes are atomic and revision-checked.

### Chart and sparkline panels

Handwritten bindings may use box or app data; the editor offers app data and a
**Value field** (`show`) path selecting an array of points. Use either finite numbers (index supplies the x value)
or objects `{t, v}` throughout. `v` is finite numeric data; `t` is a finite
number or a date string the browser can parse. Empty arrays say **No data yet**.
Charts and sparklines display the newest 1,000 array entries and say when older
points are omitted. Invalid shapes show a broken panel with a remedy. Keep
complete history in the app. Stale panels visibly say how long ago their last
successful update occurred. Stat panels require a field containing one number
or text value rather than an object or array.

| Panel | Options |
|---|---|
| `chart` | `show`; `kind`: `line` (default), `area`, `bar`; `y`: `zero` (default) or `auto`; `format`: `number`, `bytes`, `duration`, `percent`, `time`, `text`. |
| `sparkline` | `show` and the same `format` choices; compact line plot with automatic y range, no `kind` or `y` option. |

Options are panel-level fields. Charts include axis labels; both provide a
text description of minimum, maximum and last value. Load `panels/chart.js`
before `panels/sparkline.js` when reusing the modules in a custom frontend.

### Themes and custom-theme installation

Custom themes share fixed markup, icons and JavaScript. From the deploy shell,
install a package with `ui theme install - --yes < theme.tar` (or
`ui theme install <dir>` for a directory already on the box), inspect it with
`ui theme list`, and remove an unselected theme with `ui theme remove <id>`.
The package envelope is
`boxmunge.theme/1`; its `tokens` field follows the dark/light model of
`boxmunge.theme-tokens/1`. See [THEMES.md](THEMES.md) for the complete package,
validation, confirmation and output contract.

Installed valid themes appear in the starter's **Settings > Appearance** picker. Saving uses
the existing session-only `appearance.set`. The gate receives compiled tokens
and local fonts only; it never loads `theme.css`. The starter receives tokens,
fonts and checked dashboard CSS through same-origin routes. A custom frontend
can use the same apid reads through its own adapter.

A missing or broken selected theme shows graphite, leaves the stored selection
intact, and produces a health ERR with a repair command. The gate logs the
failure once; the starter shows a warning toast. A transient gate refresh
failure retains the last successful theme for the same selection. Font or
texture load failures alone do not raise that toast.

## 5. Work outside 0.13.1

Project-to-project reads and long-lived status-wall sessions remain outside
this workflow. Use the plugin's existing project consent for reads and normal
interactive sessions. SSH layout retrieval is described under
[Design mode and layout editing](#design-mode-and-layout-editing).

### Starter screens and flows

The starter has two screens. **Box** (`#/`) shows the verdict, what needs the
owner, a live box strip, projects, activity, traffic and the edge shield.
**Project** (`#/p/<project>`) shows a grouped action bar, live CPU and memory,
App, Releases, Backups, Vulnerabilities and Activity. A custom **view** (`#/v/<id>`) renders a layout full width. Settings, the job, jobs
and logs sheets and Customise are overlays appended to the hash, so browser
Back and approval return reuse them.

Screens render from the store's cache at once and patch changed sections in
place. One event stream is the only idle traffic; a job is polled only while it
runs. Reads share a two-wide lane, and a 403 is not asked again until access is
refreshed (**Settings > Account**). The **Live** button pauses the charts, which
hold 15 minutes at two-second samples. When the stream stops, a banner offers
Retry. App events refresh the project's App section at most once every five
seconds while it is on screen.

Project rows carrying explicit `kind: plugin|system|fixture` or `fixture: true`
are hidden until **Settings > Projects > System** is on. Unclassified rows
remain visible. The current core status API does not supply that metadata, so
complete production classification needs a core contract addition; the starter
never guesses from project name prefixes.

**Settings** holds appearance (box theme and mode for everyone; this browser's
mode and transparency), the system-project toggle, off-site backups, alerts,
status screens, Customise, per-project access and the account. Off-site backup
and alert changes ask for a passkey, and their secrets are write-only: the
form never shows a saved secret. Reading the settings and sending a test alert
use the sign-in session. The access list shows what the dashboard may do in each
project and, where it may not act, the manifest line that grants it.

App actions show the manifest `label` and `help` when the app catalog provides
them; the platform manifest does not accept those fields yet, so otherwise the
starter shows a humanised name with the description in the tooltip.

Platform buttons come from the action catalogue. Restore asks for a snapshot in
a sheet. A button the grants refuse stays visible and disabled, with "Needs
access: Settings → Access" in its tooltip. Low-risk actions run on click; a
passkey action carries the passkey mark and opens the gate popup from the
click. The gate's plan page is the only confirmation. A pending approval is
settled by its platform state (live `approval` events, then a read of
`/api/approvals` once its lifetime passes), never by the approval window's
handle: the gate's COOP header makes that window look closed to the dashboard
while it is still open. Clicking the button again stops waiting locally; a
gate approval can remain until expiry. A job action resolves when its job ends,
and progress shows in the job pill and the jobs sheet.

The session controls use the plugin-origin gate CSRF/logout routes. See
[local testing](DEV_TESTING.md#strict-custom-backend-test-gate) for the strict
harness, its current fixture-bootstrap prerequisite and the legacy fake.
