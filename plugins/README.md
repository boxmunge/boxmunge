# Reference plugins (local development)

`dashboard-starter/` is a responsive multi-project overview with project health, release and CVE
notes, recent jobs and event logs, and Grove, Paper and Tide palettes in light and dark.
`badge/` is the smallest example: one status read and a badge. Both use vanilla JS/CSS, system
fonts and a Python standard-library socket adapter. There is no build step or frontend dependency.

These are **fixture previews**, not installable production plugins. The platform gate, production
plugin lifecycle, app bridge and approvals are planned. The previews perform only
observe calls against `boxmunge-apid --dev`; they never simulate successful approvals or display
invented app metrics. Status snapshots and job progress use SSE with resumable job events. No production manifest or Docker image
is supplied until production isolation and authentication can be enforced.

From the repository root, using the Python environment from CONTRIBUTING.md:

```sh
python3 -m boxmunge.api.apid --make-fixture /tmp/bm-fixture
python3 -m boxmunge.api.apid --dev --root /tmp/bm-fixture --socket /tmp/bm-dev.sock --plugin dashboard
```

In another terminal, also from the repository root:

```sh
python3 plugins/dev_server.py --plugin dashboard-starter --fixture-root /tmp/bm-fixture --socket /tmp/bm-dev.sock
```

Open `http://127.0.0.1:47413`. Use the numeric host as printed; other hosts/origins are refused.
For the badge, pass `--plugin badge --port 47414`. Ctrl-C stops each process; remove the fixture
and socket only after stopping apid. Choose unused paths when running more than one preview.
Never expose the preview through a tunnel, a public bind address or Caddy: it has no authentication.

Read [BUILD_A_DASHBOARD.md](../docs/plugins/BUILD_A_DASHBOARD.md) before adapting the code.
