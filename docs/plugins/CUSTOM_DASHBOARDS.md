# Custom dashboard plugins

You can build and install a fully custom dashboard plugin, or customise the
starter with the layout editor, chart panels and installed theme packages in
0.13.1. This guide covers both paths. The [plugin API](../PLUGIN_API.md)
remains the authority for installed behaviour.

## 1. Which path to take: available in 0.13

| Path | Choose it when | What you own |
|---|---|---|
| Templated dashboard using the starter | Project health, app data panels and action buttons cover most of the job. | App admin declarations, layout JSON and any added panel modules. Adapt the starter in your own image. |
| Fully custom dashboard plugin | You are porting an existing frontend, need different navigation, or have workflows that do not fit panels. | Your frontend, its browser adapter, packaging and release. Use the same gate, API, grants and app bridge. |

The starter uses vanilla JavaScript and CSS without a frontend build step.
That is the starter's design, not a required frontend stack for every plugin.
A custom plugin can bundle a compiled frontend in its image. Serve all runtime
scripts, fonts and images locally. Keep network clients, scheduled collectors
and long histories in ordinary projects.

A custom plugin has its own name, image, hostname, grant and `/data` volume.
It does not have to run inside, or extend, `dashboard-starter`. Neither the
starter's layout JSON nor its panel system is required for a custom UI.
Use them if you want the designer to understand your panels.

See [Build a dashboard](BUILD_A_DASHBOARD.md) for the starter walkthrough.

## 2. Building a fully custom dashboard plugin: available in 0.13

### Manifest and runtime: available in 0.13

Put a complete release manifest at `/boxmunge/manifest.yml` in your image:

```yaml
schema_version: 3
project: ops-dashboard
plugin:
  name: ops-dashboard
  api: ">=1.0,<2.0"
  role: ui
  routes: {host: ops}
  grant:
    observe: [blog]
services:
  ui: {port: 8000, internal: true}
```

`project` must equal `plugin.name`. The optional `services` block permits only
the value shown. Do not add ordinary project hooks, mounts or an `admin` block
to the plugin manifest. The platform generates the container configuration.
The manifest requests a grant; the operator chooses the installed grant.
The published dashboard starter requests only `observe: all`, with no operate
confirmation. This custom example narrows reads to `blog`. To grant a chosen
project operate access to the starter later, run over SSH:

```sh
sudo boxmunge-server plugin grants dashboard --operate PROJECT --observe all
```

Replace `PROJECT` with the chosen project name; include every project that
should retain operate because this command replaces the grant. For this custom
plugin, use `ops-dashboard` as the plugin name and choose its observe scope.
A manual first install can use the existing `plugin install ... --operate PROJECT
--observe all` override. `ui enable` accepts no `--operate` flag and preserves
installed starter grants during updates, including grants from earlier release
candidates.
Use `observe: all` instead of `[blog]` only if you need every other project,
including future projects. Named lists cannot overlap, and only one tier may
be `all`. Updates keep or narrow grants unless the operator explicitly accepts
the requested widening.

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
| Resume, backup, stage, unstage, re-scan | Operate grant on the project and a fresh session proof. |
| Deploy, promote, rollback, signed restore, pause | Operate grant and a fresh passkey approval of the pinned plan. |
| Declared app action | Operate grant; passkey by default, session only for declared `risk: low`. |

For a high-risk call:

1. Show a confirmation in your UI. On the operator's click, open a popup and
   request `POST /v1/approvals` with `action`, identical `params`, and the fresh
   `session_proof`. Optional `return_to` is a local path on your plugin host.
   After approval, the gate navigates the popup to `return_to` on your plugin
   host. The navigation starts on the gate's host and may carry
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

Your existing `/v1/events` subscription receives `app.shop.changed`, for example.
Preserve its opaque resume ID as `Last-Event-ID`. A scoped
`app.shop.snapshot` with `reload: true` means reload paged state.
`app.shop.dropped` gives a missed-event count; show it and reload state as needed.
Events are notifications, not durable history or authorization to run actions.
Use a separate job event stream for job progress and its numeric sequence IDs.
See [app events](APP_EVENTS.md) for framing and recovery.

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
Overview and Project operations already render from files. A matching
`/data/layouts/<id>.json` overrides a shipped file; loading never rewrites it.
Invalid overrides remain visible as errors instead of falling back silently.

| Field | Shape |
|---|---|
| Root | Required `format`, `id`, `title`, `grid`, `panels`; optional `scope: "project"` and object `ext`. The ID matches the filename. |
| `grid` | `columns` integer 1–12; `density` is `compact` or `regular`. |
| Panel | Required `id`, `type`, `title`, `at: {x,y,w,h}` and exactly one `source` or `action`. IDs are unique. |
| Position | Zero-based `x`, `y`; positive `w`, `h`. Width fits the columns; `y` is 0–255 and `h` is 1–64. |
| Source | `{box: "project.get", project: "@scope"}` or `{app: "shop", data: "summary"}`. Box `project` is optional when the read needs none. |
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
action also needs operate access, and `project.get` must report
`backup_available: true`. `backup_available` uses the same rule the action
checks: a manifest with `backup: {type: none}` is unavailable unless the project
is a plugin with a data volume. `backup_type` is the manifest label only.
Disable the button when `backup_available` is `false`. The picker contains
only granted projects. `@scope` is substituted in box source projects, app
sources/actions and platform `params.project` before permission checks. It is
not substituted in titles, `ext`, literal app arguments or `live` event names.

Layouts are data. Titles render as text. No URLs, markup, CSS or scripts are
allowed, including in metadata. Files are at most 256 KiB and contain at most
64 panels; duplicate fields, unsafe links and positions outside the grid are
refused. Unknown types and refused sources/actions show a broken panel with
a remedy. A layout cannot widen a grant or choose an action's risk.

The current renderer supports `health-strip`, `status-grid`, `timeline`, `table`,
`feed`, `stat`, `heading`, `action` and `app-panels`. Each module registers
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
| Approvals | Four pending approvals per plugin. Each approval is valid for two minutes. |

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
   Build its frontend into that image. Start with observe grants while porting
   reads, then request operate only for projects whose actions it will run.
3. **Replace your login.** Remove the old login form and cookie middleware.
   Let Caddy and the gate admit browser requests. Forward each fresh proof
   only inside the backend call that consumes it. Keep gate approval navigation
   and approval-state SSE separate from your UI's confirmation dialog.
4. **Replace direct DB and HTTP calls.** Keep database queries in the apps.
   Implement SDK-backed private listeners and bounded JSON replies. For first
   provisioning, the supervisor runs
   `sudo boxmunge-server ui app-keys provision shop --uid 1000 --gid 1000`,
   replacing both IDs with the admin service's numeric user. Explicit IDs work
   before an installed admin declaration exists. Then deploy the manifest with
   `admin:` to mount its private socket and public keys. The box must be remapped
   and outside upgrade health probation. Test signatures and durable replay.
5. **Build the multi-project view.** With named-only grants, derive names from
   the catalog's `project_tiers` or authorised per-project fleet snapshots,
   then call `project.get` and `app.catalog` for each. `projects.list` accepts
   no project parameter and needs an all-project default. Named-scope snapshots
   do not provide box-wide health. Keep actions disabled on observe projects;
   apid rechecks grants on every request. Use one fleet
   stream for all authorised app events, rather than a stream per panel.
6. **Develop and test locally.** Follow [local browser testing](DEV_TESTING.md)
   for the marked fixture API, loopback test gate and optional
   `--dev-app shop=/private/socket/path` mapping to a real local app. Plain
   `--dev` is observe-only. Controls simulate the operator and grant operate
   on fixture `shop`; they do not test production passkeys. The supplied
   `plugins.dev_server` CLI selects only the starter or badge. For your own
   assets and routes, adapt its adapter or supply your own loopback backend;
   it must preserve the same origin, proof and test-mode boundaries.
7. **Exercise the failure paths.** Check out-of-grant projects, expired proofs,
   stale approvals, missing listeners, invalid JSON, pagination, app timeouts,
   stream gaps and reconnects. Test keyboard use, phone width, both colour
   modes, reduced motion and visible stale data. Run the SDK vectors. Qualify
   real passkey login and approvals separately on installed HTTPS hosts.
8. **Publish and install.** Follow [publishing](PUBLISHING.md): publish an
   explicit version, sign the exact image digest and record the publisher pin.
   The operator installs it over SSH with the chosen host and grants. Keep
   the publisher pin stable across versions. `/data` survives normal removal;
   `--purge` explicitly removes the volume. Backups include plugin data.

Do not add `shareable` fields from early previews. Project-to-project reads
are not part of the current admin declaration. A multi-project plugin reads
each authorised project through apid; it does not need that future feature.

## 4. Customisation in 0.13.1

### Design mode and layout editing

The starter offers an **Edit layout** toggle, a grid of up to 12 columns,
drag and resize handles, and a tray of registered panel types. The source picker
lists granted box reads, app data and actions; panel forms follow the registered
option schemas. Panels show real data while editing, but action buttons are
inert. Focus a panel or its handle and use arrow keys to move it; Shift + arrow
keys resizes it. Positions stay within the grid and moves cannot overlap panels.
Editing needs a container at least 720px wide. Narrowing the window pauses
editing and keeps unsaved changes.

Shipped files live in `layouts/`. Saving writes the plugin's own
`/data/layouts/<id>.json`; loading never rewrites files. **Duplicate** creates a
local copy with a new ID and title. Save changes before duplicating.
**Differs from repo** means an override's bytes differ from the shipped copy.
**Download** retrieves the saved effective file, including a safely readable
invalid file. **Revert** removes an override and restores the shipped layout.
A local-only layout instead offers **Delete**, which permanently deletes that
layout after confirmation. Download it first to keep a copy.

To keep a layout in source control, download it, commit the file into your
image's `layouts/` directory and redeploy. Revert the local override to use the
new shipped copy. Whitespace is not preserved on save.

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
| `GET /api/layouts` | None | `{layouts:[...]}`; records include `id`, `document`, `error`, `override`, `status`, `differs`, `revision`. |
| `PUT /api/layouts/<id>` | `{layout:L, base_revision:R, merge:true}`; `merge` is optional, defaults false. | `{revision:R}` |
| `POST /api/layouts/<id>/duplicate` | `{new_id:"copy", title:"Copy"}` | `{id:"copy", revision:R}` |
| `GET /api/layouts/<id>/download` | None | Raw effective file bytes, JSON attachment named `<id>.json`, without an envelope. |
| `DELETE /api/layouts/<id>` | `{base_revision:R}` | `{revision:R}` after revert, or `{revision:null}` after local-only deletion. |

Routes accept no query parameters. IDs match `[a-z][a-z0-9_-]{0,62}`.
Status is `repo`, `override` or `local-only`; `override` is true for the last
two. A local-only layout has no repo comparison, so `differs` is false.
Invalid safely readable files have `document:null`, an error and a revision;
unreadable files have a visible error and `revision:null`.

A stale save or revert returns **409** with `error.message` and the current
`error.revision` (possibly null). The editor keeps your draft and offers
**Download yours** or **Reload layout**; it never retries a save automatically.
An existing duplicate ID also returns 409. Invalid layouts return **422** with
`error.reasons`; the editor displays them beside the affected panels. Use a null
base revision only for a new PUT or an unreadable override being removed.
A plain PUT without merge replaces the complete document.

Each layout is limited to 256 KiB (262144 bytes) and 64 panels. At most 64 local
override files are allowed, including local-only layouts; exceeding either
storage limit returns **413**. The request envelope cap is 270336 bytes to allow
room for a full layout and its revision. Writes are atomic and revision-checked.

### Chart and sparkline panels

Both panels accept box or app data sources and a `show` field path selecting an
array of 1–1000 points. Use either finite numbers (index supplies the x value)
or objects `{t, v}` throughout. `v` is finite numeric data; `t` is a finite
number or a date string the browser can parse. Invalid or oversized data shows
a broken panel with a remedy; it is not truncated. Keep history in the app.

| Panel | Options |
|---|---|
| `chart` | `show`; `kind`: `line` (default), `area`, `bar`; `y`: `zero` (default) or `auto`; `format`: `number`, `bytes`, `duration`, `percent`, `time`, `text`. |
| `sparkline` | `show` and the same `format` choices; compact line plot with automatic y range, no `kind` or `y` option. |

Options are panel-level fields. Charts include axis labels; both provide a
text description of minimum, maximum and last value. Load `panels/chart.js`
before `panels/sparkline.js` when reusing the modules in a custom frontend.

### Themes and custom-theme installation

Custom themes share fixed markup, icons and JavaScript. Install a package over
SSH with `sudo boxmunge-server ui theme install <dir>`, inspect it with
`sudo boxmunge-server ui theme list`, and remove an unselected theme with
`sudo boxmunge-server ui theme remove <id>`. The package envelope is
`boxmunge.theme/1`; its `tokens` field follows the dark/light model of
`boxmunge.theme-tokens/1`. See [THEMES.md](THEMES.md) for the complete package,
validation, confirmation and output contract.

Installed valid themes appear in the starter's Appearance picker. Saving uses
the existing session-only `appearance.set`. The gate receives compiled tokens
and local fonts only; it never loads `theme.css`. The starter receives tokens,
fonts and checked dashboard CSS through same-origin routes. A custom frontend
can use the same apid reads through its own adapter.

A missing or broken selected theme shows graphite, leaves the stored selection
intact, and produces a health ERR with a repair command. The gate logs the
failure once; the starter shows a persistent banner. A transient gate refresh
failure retains the last successful theme for the same selection. Font or
texture load failures alone do not raise the starter's theme banner.

## 5. Work outside 0.13.1

SSH layout retrieval commands, project-to-project reads and long-lived status-wall
sessions are not part of this release. Their interfaces are not specified. Use
Download for layouts, the plugin's existing project grants for reads and normal
interactive sessions.

### Starter diagnostic flows

Layouts remain JSON documents. The shipped project layout binds its deploy
timeline to `project.get` release history; a custom timeline bound to
`jobs.list` with a project requests project-scoped jobs before the twelve-row
limit. Job panels identify that recent window and point to CLI history.
Overview tiles open the project and contributing section. Host checks open
an explanation with focus. Project, layout, section and job destinations are
stored in the URL fragment; browser Back and approval return reuse them.
The project picker checks the current grant before restoring a destination.

The top status area separates connection state, last received snapshot and
last displayed snapshot. Editing defers refresh; leaving the field or closing
a confirmation catches up. Panels retain input drafts when replaced and
resolve independently. App tables offer Load more and retain loaded extra
pages across layout refreshes; dropped/reload events reset those cached pages.
Automatic app reads freeze their arguments while paginating and require a new
Read data after editing filters. Event panels identify their visit-only,
100-event boundary and expose complete payloads on demand.

Project rows carrying explicit `kind: plugin|system|fixture` or `fixture: true`
are hidden until Include fixture, plugin and system projects is selected.
Unclassified rows remain visible. The current core status API does not supply
that metadata, so complete production classification needs a core contract
addition; the starter never guesses from project name prefixes.

Platform controls use the action catalogue's parameter schemas, show trusted
snapshot choices for Restore and known release references for deploy/stage,
and explain lifecycle or permission refusals beside the controls. Pending
approvals can be abandoned locally; a gate approval can remain until expiry.
A queued job is reported as accepted, with its eventual result in job detail.
The session controls use the plugin-origin gate CSRF/logout routes. See
[local testing](DEV_TESTING.md#strict-custom-backend-test-gate) for the strict
harness, its current fixture-bootstrap prerequisite and the legacy fake.
