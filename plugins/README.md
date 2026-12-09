# Reference plugins

`dashboard-starter/` shows project health, releases, CVE findings, app data and
actions, and jobs with live server-sent events (SSE) for progress. `badge/` is the smallest example: one
status read and a badge. Both use vanilla JavaScript, CSS and a Python standard
library adapter. There is no frontend build step. The three themes and their
light/dark modes are placeholders for a later design pass.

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

Open `http://127.0.0.1:47413`. Open shop, increment its counter, then reset it.
Reset opens a confirmation modal and a synthetic approval popup. A fixture notice
stays visible: this is not real authentication and changes no real app.

Omit `--dev-controls` and `--controls` for an observe-only preview. For the badge,
pass `--plugin badge --port 47414` to the preview. Use the numeric loopback URL;
other hosts and origins are refused. Never tunnel or publicly expose a preview.
Ctrl-C stops each process. Choose unused fixture paths and ports for each run.

Each plugin also has a Dockerfile and a manifest for installation behind the
platform gate. Build from the repository root, for example:

```sh
docker build -f plugins/dashboard-starter/Dockerfile -t my-reviewed-dashboard .
```

This builds locally. A production publisher must sign the exact image, and the
operator must explicitly pin that publisher during `plugin install`. The
platform supplies a read-only root filesystem, mapped UID, private API socket
and private ingress network. It grants no app or Docker connection or secrets.
The starter requests all projects; installation requires explicit confirmation.
Use a project list in a custom plugin to narrow that scope.

Read [the dashboard guide](../docs/plugins/BUILD_A_DASHBOARD.md) before adapting
it. Keep the browser adapter's routes fixed, render app text with `textContent`,
check popup origin/source/ID, and keep the gate's assets separate from plugins.
