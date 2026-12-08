# Build a dashboard with your coding agent

Start with [PLUGIN_API.md](../PLUGIN_API.md) and [the starter](../../plugins/README.md).
The starter works now against the observe-only fixture. Production plugins, app data and app
actions are planned; the API does not currently serve their endpoints. Do not deploy this local
preview publicly or add fake success paths for control buttons.

## First run

Follow the two-terminal commands in plugins/README.md. Check that the API catalog reports
`mode: dev`, the dashboard shows five projects, and the quarantine and pause states differ from
ordinary failures. Open project notes and a recent job. Change the palette and light/dark mode.
Stop apid and refresh: the preview must explain that data is stale and how to restart it.

The files are deliberately small: index.html owns semantics; style.css owns themes/layout; app.js
owns rendering; plugins/dev_server.py owns local-only, fixed observe routes to the Unix socket.
The daemon still validates every parameter and derives the plugin principal from its socket.
The browser never chooses an arbitrary API action or sends a grant.

## Current contract

| UI | Local route | apid action | Notes |
|---|---|---|---|
| Collection | GET /api/status | status.get | Healthy, paused, quarantined and unknown are different states |
| Host checks | GET /api/health | health.get | Reads stored/fixture checks; do not poll project.health |
| Release notes | GET /api/project?project=myapp | project.get | Missing refs/dates remain missing, never guessed |
| CVE notes | GET /api/security?project=myapp | security.project | Render identifiers/dispositions as plain text |
| Recent jobs | GET /api/jobs | jobs.list | 12 most recent; show unreadable record failures |
| Job events | GET /api/job-stream?id=… | GET /v1/jobs/<id>/events | Resumable SSE, closes on terminal complete |

The browser consumes /api/live (GET /v1/events) while visible and reconnects automatically; job streams resume by Last-Event-ID. Refresh opens a fresh snapshot stream.
Unknown result fields are ignored, unfamiliar enum values are displayed as Other, and API failures
show the daemon's actionable message. Rendering uses textContent/createElement, never innerHTML.
Use the catalog for exact schemas rather than copying example responses into a parser.

## Add a platform data panel today

1. Choose an existing observe action from GET /v1/actions and read its schema. Avoid actions that
   actively run smoke checks for a periodic panel.
2. Add a fixed route to ROUTES in dev_server.py and validate exactly the query parameters it needs.
   Do not add a browser-controlled action/URL passthrough or let the browser supply a principal.
3. Fetch that route in app.js, check both HTTP status and `ok`, and retain a visible failure state.
4. Create elements with textContent. Display missing data explicitly and tolerate future fields.
5. Exercise the panel against a fixture with missing, paused and quarantined projects. Test that
   the local route refuses unknown parameters, duplicate parameters and cross-origin access.

## Prepare an application data panel (planned)

This cannot be connected to the current daemon yet. Keep it out of the working UI until the
platform advertises the app bridge in its catalog/capabilities.

On the app side, choose a bounded, read-only JSON result such as `{count: 12}`. Declare a named
GET endpoint in the future manifest `admin.data` block, its response schema and limits. Serve it
on the app's dedicated admin transport, without a public route. Verify the platform's per-project
Ed25519 signed request with the future SDK, including exact audience/method/path/body, expiry
and atomic replay claim. Do not invent local bearer tokens or bypass verification in production.

On the plugin side, the operator grants explicit project scope. Discover only the scoped endpoint
catalog, fetch named data through apid, and render the validated result as text. Never contact
project apps from the plugin or mount application files/secrets into it. Define loading, empty,
unavailable and schema-error states before wiring the UI. Limits and signing are platform
responsibilities; the app remains responsible for authorizing and safely handling the request.
The proposed endpoint shape is GET /v1/apps/{project}/data/{name}; it is **not implemented**.

## Prepare an application action (planned)

On the app side, declare one named POST action with a closed argument schema and a short plain
English description. Make its own business transaction idempotent where possible. Verify the
signed request/replay protection before entering business code; return bounded JSON, not HTML.
An action timeout can leave an unknown business outcome, so never automatically retry it.

On the plugin side, the planned flow is: request an approval for app.action with project, name
and arguments; open the returned approve_url on the gate origin; after the operator confirms,
invoke the identical call with its approval_id; follow the returned job. The gate renders apid's
pinned plan and requires a fresh passkey, while the plugin never sees credential material.
Require a user click for the popup, check postMessage origin/source if used, and never accept
an arbitrary approval URL from app data. A same-id retry returns the original job. A stale plan
requires a new approval after the operator inspects the new project state.

The current local adapter refuses every POST. Leave action buttons out until this flow is
implemented and tested; do not turn a disabled button into a direct HTTP call to an app.

## Local checks and common mistakes

Run `python3 -m pytest -n 6 tests/test_dashboard_starter.py tests/api/test_plugin_api_doc.py`
and `node --check plugins/dashboard-starter/app.js`. Then open the preview in a browser at desktop
and phone widths. Check all six appearances, keyboard navigation, visible failures and long names.
Real-browser qualification remains necessary even when the socket/route tests pass.

| Symptom | Cause / fix |
|---|---|
| Import of boxmunge fails | Activate the repository Python environment and install the editable package as CONTRIBUTING.md describes |
| API socket does not answer | Start apid --dev with exactly the socket path passed to the preview |
| Port is occupied | Pick an unused --port between 47000 and 47999 |
| Cross-origin refused | Open the printed numeric loopback URL directly; no tunnel/alternate hostname |
| Operate call refused | Approvals are not served yet; do not weaken the grant checks |
| Events URL returns JSON | Use GET /v1/jobs/<id>/events for SSE; the job.events action remains JSON |
| CVE/app text changes the page | Use textContent; never render API data with innerHTML |
| A panel silently looks healthy | Distinguish null/unknown/unreadable from healthy and retain the error message |
| Another project's data appears | Filter at apid authorization/collector boundaries before disclosure; frontend hiding is insufficient |
| App asks for a signing secret | Only apid signs with its private key; apps get public verification keys |

Gate themes will be separate first-party static assets. Never load this plugin's JS or CSS on
the gate origin: that origin is where the operator's passkey approvals happen.
