# Reference plugins

Porting an existing frontend into its own plugin? See the
[custom dashboard guide](../docs/plugins/CUSTOM_DASHBOARDS.md).

These plugins share the box's one sign-in gate with any custom dashboard you
add. See [How dashboards share the box](../docs/plugins/CUSTOM_DASHBOARDS.md#how-dashboards-share-the-box)
for which features are open to every dashboard and which belong to the starter.

`dashboard-starter/` shows project health, releases, CVE results, app data and
actions, and jobs with live server-sent events (SSE) for progress. `badge/` is the smallest example: one
status read and a badge. Both use vanilla JavaScript, CSS and a Python standard
library adapter. There is no frontend build step. The starter ships four built-in
themes, each with dark and light variants: graphite, fathom, sodium and phosphor.
See the [theme guide](../docs/plugins/THEMES.md) for the fixed markup and tokens.

Start a local synthetic demo from the repository root, using the repository's
Python environment:

```sh
python3 -m boxmunge.api.apid --make-fixture /tmp/bm-fixture
python3 -m boxmunge.api.apid --dev --dev-controls --root /tmp/bm-fixture --socket /tmp/bm-dev.sock --plugin dashboard
```

In another terminal:

```sh
python3 -m plugins.dev_server --plugin dashboard-starter --fixture-root /tmp/bm-fixture --socket /tmp/bm-dev.sock --controls
```

Open `http://127.0.0.1:47413`. Choose **Project operations**, select `shop`,
increment its counter, then reset it.
Reset opens a confirmation modal and a synthetic approval popup. A fixture notice
stays visible: this is not real authentication and changes no real app.
The explicit controls fixture registers operate on `shop` and observe on all
other projects; it does not take its grant from the published starter manifest.

Omit `--dev-controls` and `--controls` for an observe-only preview. For the badge,
pass `--plugin badge --port 47414` to the preview. Use the numeric loopback URL;
other hosts and origins are refused. Never tunnel or publicly expose a preview.
Ctrl-C stops each process. Choose unused fixture paths and ports for each run.

Each plugin also has a Dockerfile and a manifest for installation behind the
platform gate. Build from the repository root, for example:

```sh
docker build -f plugins/dashboard-starter/Dockerfile -t my-dashboard .
```

This builds locally. A production publisher must sign the exact image, and the
operator must explicitly pin that publisher during `plugin install`. The
platform supplies a read-only root filesystem, mapped UID, private API socket
and private ingress network. It grants no app or Docker connection or secrets.
The published starter requests only `observe: all`, with no operate confirmation.
A first `ui enable` gives it view access to every project, including projects
added later (root's `"*"` observe entry, origin `ui enable`): status, health and
app data. Only logs and security findings need separate grants. Grant operations on a
chosen project deliberately, in that project's manifest, and redeploy it:

```yaml
plugins:
  allow:
    dashboard: operate
```

Use `manage` for platform actions (pause, backup, deploy, rollback, restore).
`plugin access show dashboard` lists what applies and why. Starter updates
through the platform upgrade never change access.
Use a project list in a custom plugin to narrow observe scope.

The local build is only a build check. To distribute it, publish an explicit
`X.Y.Z` registry tag, resolve and keylessly sign that exact image digest, and
record the signing workflow's issuer, certificate subject and source repository
for operator inspection. The [publishing example](../docs/plugins/PUBLISHING.md)
shows a complete release and publisher-pinned install. See also
[plugin installation](../docs/on-server/OPERATIONS.md#plugin-installation).

Keep the [complete release manifest](dashboard-starter/manifest.yml) in the
image at `/boxmunge/manifest.yml`: its root `project` equals `plugin.name`, and
the optional `services` block allows only `ui: {port: 8000, internal: true}`.
Serve `0.0.0.0:8000` as the assigned numeric UID; read `BOXMUNGE_API_SOCKET`
and `BOXMUNGE_UI_HOST` from the environment. Write persistent data to `/data`
and temporary data to the bounded 16 MiB `/tmp`; the root is read-only.
Check a release manifest without Docker from the repository environment:

```sh
python -m boxmunge.plugin_manifest plugins/dashboard-starter/manifest.yml
```

With named-only grants, `projects.list` is unavailable because it requires an
all-project default and accepts no project parameter. Use the catalog's
`project_tiers` names or per-project fleet snapshots, then call `project.get`.

Read [the dashboard guide](../docs/plugins/BUILD_A_DASHBOARD.md) before adapting
it. Keep the browser adapter's routes fixed, render app text with `textContent`,
check the approval URL's origin, path and ID, wait for that ID on SSE, and keep
the gate's assets separate from plugins. The gate sends no popup result messages.
