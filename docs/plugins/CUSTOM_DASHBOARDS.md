# Custom dashboard plugins

> Preview. Only sections marked 'available in 0.13' are stable; everything under section 4 may change.

You can build and install a fully custom dashboard plugin with 0.13 today.
The visual editor and custom-theme installation are later work. They do not
block a port of an existing operations dashboard for a family of sites.

This guide separates the current contract from the 0.13.1 customisation preview.
The [plugin API](../PLUGIN_API.md) remains the authority for installed behaviour.
Items previously described as 0.13.x are previewed here for 0.13.1; their exact
release placement remains open where stated.

## 1. Which path to take: available in 0.13

| Path | Choose it when | What you own |
|---|---|---|
| Templated dashboard using the starter | Project health, app data panels and action buttons cover most of the job. | App admin declarations, layout JSON and any added panel modules. Adapt the starter in your own reviewed image. |
| Fully custom dashboard plugin | You are porting an existing frontend, need different navigation, or have workflows that do not fit panels. | Your frontend, its browser adapter, packaging and release. Use the same gate, API, grants and app bridge. |

The starter uses vanilla JavaScript and CSS without a frontend build step.
That is the starter's design, not a required frontend stack for every plugin.
A custom plugin can bundle a compiled frontend in its image. Serve all runtime
scripts, fonts and images locally. Keep network clients, scheduled collectors
and long histories in ordinary projects.

A custom plugin has its own name, image, hostname, grant and `/data` volume.
It does not have to run inside, or extend, `dashboard-starter`. Neither the
starter's layout JSON nor its panel system is required for a custom UI.
Use them if you want the future designer to understand your panels.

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
   host. The browser sends that navigation as `Sec-Fetch-Site: same-site`
   (it starts on the gate's host). The page at `return_to` must accept a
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
with observe-only project grants. This cosmetic write is audited, synchronous
HTTP 200, creates no job and needs no passkey. Unknown theme IDs are refused.
The gate reads the stored preference independently.

You may reuse the starter's generated token CSS and shared components in your
own image. Tokens use `--bm-*`; the root is
`<div class="bm" data-theme="graphite" data-mode="dark">`.
Keep font and image assets local. Follow [the token and markup contract](THEMES.md)
if you want shared themes. Browser mode and glass overrides are local settings
in the starter; a custom frontend implements its own application of them.
The gate never loads your plugin's CSS or JavaScript. Custom-theme installation
is preview work, described below.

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
A heading still needs a source binding. The planned panel catalogue includes
`sparkline` and `chart` (line, area, bar); their option schemas remain open.

The schema does not make every API read or parameter available as a layout
binding. The starter maps a fixed set of box reads. Simple app source bindings
carry only `app` and `data`; use the existing app-panels controls or your custom
adapter for parameterised reads and Load more pagination. Do not assume that
the generic `table` renderer implements those controls.

**Code now:** use this format unchanged, validate files, keep stable panel IDs
and preserve `ext` as JSON data. Keep custom panel code separate from layout
data. For narrow screens, the design calls for full-width stacking in `y`,
then `x` reading order, with no separate mobile positions. The current renderer
stacks in file order; this is a known starter bug. Keep your panel array in
`y`, then `x` order today. The settled browser baseline is 2023 browsers:
Chrome/Edge 111, Safari 16.4 and Firefox 113. The reference narrow-container
breakpoint is 720px.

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
   apid rechecks grants even if a client sends a forged request. Use one fleet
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

## 4. Customisation items: 0.13.1 preview

### Design mode and layout editing: 0.13.1 preview

**Decided design; implementation deferred.** The editor belongs in the starter
dashboard, with an Edit layout toggle, a 12-column drag/resize grid, a tray of
registered panel types, source bindings and real-data previews. Action buttons
are inert while editing. It does not belong in the trusted gate or a separate
plugin with access to another plugin's files.

Shipped files live in `layouts/`. Editable copies live in the plugin's own
`/data/layouts/<id>.json`. Duplicate to edit copies a shipped layout there.
Save validates before writing and refuses invalid input with a reason. An
override shows Differs from repo, with planned Download and Revert controls.
The intended round trip is download, commit the file into `layouts/`, and
redeploy. The designer preserves panel order and `ext`, changing only fields
it owns. Do not depend on byte-for-byte preservation of JSON whitespace.

**Shape still open:** save/duplicate/download/revert HTTP routes, request and
response bodies, conflict handling and the exact editor controls. The save
route is a plugin-local mutation under session, CSRF and origin checks, not a
new apid action. No such route ships in 0.13. Do not invent `/v1/layouts`.

**Code now:** ship validated layout files and keep storage behind a small
interface. If your custom plugin needs editing immediately, implement and test
its own protected save route, without presenting that route as a platform API.
Using the starter format and panel metadata makes later editor adoption easier;
a fully custom frontend can also keep its own layout system.

### Themes and custom-theme installation: 0.13.1 preview

**Decided:** one fixed markup/JavaScript structure for shared themes, token
values for dark and light, optional dashboard CSS, and local fonts/textures.
Icons are fixed structure and can be recoloured, not swapped by a theme.
The built-in tokens, shared component CSS, appearance preference, local browser
mode/glass controls and welcome panel already ship. They are not new 0.13.1 APIs.

**Deferred:** explicit `boxmunge ui theme install <dir>`, token validation,
font checks, the gate contrast floor and dashboard CSS checks. The planned
directory is provisional:

```text
my-theme/
  theme.json
  theme.css       # optional dashboard CSS
  fonts/          # local woff2 files and licences
  tex/            # optional local textures
```

The token model is `boxmunge.theme-tokens/1`: themes contain `dark` and `light`
objects, mapping names without the `--bm-` prefix to values. For example,
`dark.text` might be `"#eeeeee"` and `light.text` `"#202020"`. This is a field
example, not a complete installable theme. All 82 tokens need both variants;
derived spacing follows `density`. Token families cover colours, backgrounds,
fonts, sizes, weights, spacing, radii, borders, blur, glow, shadows and motion.
Use [THEMES.md](THEMES.md) for the full list.

The gate will accept only validated token values and checked local fonts,
through root-held state. It will never load a theme's dashboard CSS. Decided
grammar includes bounded scalars, up to four shadows, constrained gradients,
font families tied to bundled files, fixed animation names and blend enums.
Exact bounds and several allowlists remain open. No remote `url()`, `@import`
or arbitrary executable strings are accepted as tokens.

Installation will reject token sets that fail the gate's WCAG AA contrast
floor on approval text, danger colours and passkey prompts. The dashboard CSS
check will refuse words in `content:`, hiding/shrinking/moving protected
elements, remote URLs and imports. This CSS check is best-effort hygiene;
the token-only gate is the structural protection. Review a pack's CSS before
installing it. These installer checks are not present in 0.13.

**Open shape:** final package metadata and ID rules, token bounds/allowlists,
and how read-only theme CSS reaches each UI plugin. A mount and an apid delivery
route were alternatives, not decisions. Custom IDs cannot yet be registered
with `appearance.set`.

**Code now:** use the documented `--bm-*` tokens and `.bm-*` states if adopting
the shared design system. Keep theme values separate from component rules and
asset loading behind one interface. Bundle assets locally; include font
licences. Mark action labels, risk, project names and parameter values with
`data-protected`. Honour reduced motion and solid-surface glass fallback.
Do not make the gate depend on plugin-provided assets. A custom frontend can
style its own pages today, but that does not install a box-wide theme.

### Other deferred work and release boundaries: 0.13.1 preview

| Item | Status and shape | How to code now |
|---|---|---|
| Additional panels | The planned catalogue includes `sparkline` and `chart` (line, area, bar); option schemas remain open. Registration metadata is already present. | Load and register your own fixed modules; declare supported options and source kinds. |
| Layout file retrieval over SSH | Optional later command, not specified or promised for 0.13.1. | Keep files portable; use the existing operator file workflow. |
| Always-on status wall | Backlog, needs a new long-lived view-only session kind and separate layout. No token format is decided. | Use normal interactive sessions; do not extend proof or session lifetimes yourself. |
| Project-to-project reads | Early heads-up proposal; no supported `shareable` or consumer declaration in 0.13, and no settled 0.13.1 contract here. | Read each project through your plugin's grants, or keep aggregation in app code. |

## 5. Open questions: 0.13.1 preview

- **Q1 — decided:** every deferred customisation piece in this section ships in
  0.13.1: the layout editor, theme packages, chart and sparkline panels, the
  token limits and the CSS checker, and theme delivery to UI plugins.
- **Q2 — planned (may still change):** the editor's routes are plugin-local.
  `GET /api/layouts` gains status, differs and revision fields. `PUT
  /api/layouts/<id>` takes `{layout, base_revision}` and answers 200, 409 on a
  conflicting save, or 422 with reasons. There are also `POST …/duplicate` and
  `GET …/download`, and `DELETE` reverts (with `base_revision`). `ext` and panel
  order are preserved.
- **Q3 — partly settled:** the catalogue includes `stat`, `sparkline` and `chart`
  (line, area, bar). Chart and sparkline option schemas are still open.
- **Q4 — planned (may still change):** a theme package is a `theme.json` with
  `id`, `name`, `version`, an SPDX licence, `fonts[]` and `tokens` for `dark` and
  `light`, plus optional `theme.css` and `woff2` fonts within size caps. It is
  managed with `boxmunge ui theme install|list|remove`, and removing the
  selected theme is refused.
- **Q5 — planned (may still change):** per-token bounds live in one limits file.
  The CSS checker refuses anything it cannot parse, and contrast is checked at
  WCAG AA in both modes.
- **Q6 — planned (may still change):** installed themes are served read-only by
  the platform API, with an asset allowlist, and the starter proxies them
  same-origin. The gate uses theme tokens and fonts only, never theme CSS.
- **Q7 — settled:** the 2023 browser baseline is Chrome/Edge 111, Safari 16.4
  and Firefox 113, and 720px is the reference container breakpoint. Mobile `y`,
  then `x`, sorting is a known starter bug, not an open design question.
- **Q8 — decided:** SSH layout retrieval, project-to-project reads and
  status-wall sessions are not in 0.13.1. Their interfaces are not decided.

Build against the current manifest, gate, API, app-signing and event contracts
now. Keep editor storage and theme delivery behind small interfaces so the
remaining decisions affect a small part of your plugin.
