# SPDX-License-Identifier: Apache-2.0
"""Usage text of the internal commands: what install.sh, the shim, a timer or the job runner runs."""

INTERNAL_USAGE: dict[str, str] = {
    "_discover-update": """\
Usage: boxmunge _discover-update --json [--auto]

Internal: report an available release as JSON (used by the upgrade shim).
Without --auto, the newest release of any class. With --auto, what
auto-update would apply under this box's auto_update policy.""",
    "_audit-seal": """\
Usage: boxmunge _audit-seal

Make logs/audit.jsonl deploy's, mode 0640 and append-only (chattr +a),
creating it if it is missing; a log that is so already is left alone. It
also gives logs/ back if a rotation or seal was stopped while it had logs/
closed. install.sh runs it; run it again when health reports the audit log
missing or not append-only, or logs/ left closed. On a host that cannot set
the attribute it records why and warns. Operator-only: run it as root, as
boxmunge-server.""",
    "_supply-chain-caddy-seed": """\
Usage: boxmunge _supply-chain-caddy-seed <floor>

Internal: approve the release floor <floor> (the bundle's
caddy/floor/compose.yml) for Caddy when nothing is approved for its tag, then
write caddy/compose.override.yml with the approved digest (install.sh, as
root, before it starts Caddy).""",
    "_supply-chain-grandfather": """\
Usage: boxmunge _supply-chain-grandfather [--no-render]

Internal: record what each running registry service (Caddy's and every
project's) runs, for each its ledger lacks (install.sh, as root, before the
Caddy seed). Nothing is pulled, stopped or restarted. A service the box
cannot identify without the registry stays not yet identified until that
night's container-update. Then render the overlay of each project whose
ledger changed (nothing is started).

Options:
  --no-render   Do not render the overlays (the upgrade shim's apply does)""",
    "_caddy-trust-apply": """\
Usage: boxmunge _caddy-trust-apply

Internal: make Caddy and CrowdSec follow the `cdn` block of boxmunge.yml
(trusted_proxies and client_ip_header; OPERATIONS.md): the Caddyfile's trusted
proxies, and a CrowdSec allowlist of the CDN's ranges. Run by install.sh, as
root; run it again after editing the block. Exit 3: the Caddyfile has no
global options block it can edit.""",
    "_caddy-metrics-apply": """\
Usage: boxmunge _caddy-metrics-apply

Internal: turn on Caddy's per-host traffic metrics, served on a unix socket in
Caddy's /config volume only (never a port), for traffic.get. Run by
install.sh, as root, after Caddy is recreated. Refused, the Caddyfile left as
it was, when the running Caddy has no /config mount; any failure to reload
puts the old Caddyfile back. With no Caddy container yet, or a stopped one,
the file is written and Caddy loads it when it starts. Exit 3: the Caddyfile
has no global options block it can edit.""",
    "_caddy-sites-check": """\
Usage: boxmunge _caddy-sites-check

Internal: exit 1, naming the file, while a site file in caddy/sites names the
UI sign-in host or a plugin's UI host (or what reserves them cannot be read).
Run by install.sh before it recreates or reloads Caddy itself. Reads only.""",
    "_caddy-ingress-restore": """\
Usage: boxmunge _caddy-ingress-restore

Internal: put the UI's ingress networks (the gate's and each installed plugin's)
back into caddy/compose.yml after install.sh replaces it from the release.
Writes the Compose file only. Run by install.sh, as root, before it recreates Caddy.""",
    "_aide-rebaseline": """\
Usage: boxmunge _aide-rebaseline

Internal: rebuild AIDE's database under boxmunge's rules, once, when that is
safe. Checks the old database against the new rules; if every difference is
in Docker or containerd data or in boxmunge's own files it rebuilds the
database, otherwise it leaves it and records why (health's aide row shows
it). Started by install.sh as a background unit, as root, the first time the
rules take effect.""",
    "_kev-prime": """\
Usage: boxmunge _kev-prime

Internal: fetch the known-exploited (KEV) catalog once, as the KEV watch does,
when the box has no fresh one, so the first deploy is not refused for want of
it. Run by install.sh, as root; silent when a fresh catalog is cached. A fetch
that fails (no network) is a warning, exit 0: the KEV watch retries within
about 30 minutes.""",
    "_crowdsec-apply": """\
Usage: boxmunge _crowdsec-apply

Internal: make CrowdSec follow the `crowdsec` block of boxmunge.yml (an
allowlist of your own addresses never banned for what it detects here;
OPERATIONS.md) and boxmunge's gentler
generic 401/403 tuning (10-minute ban, 30-event bucket). Reloads CrowdSec only
if something changed. Run by install.sh, as root; run it again after editing
the block.""",
    "_audit-rotate": """\
Usage: boxmunge _audit-rotate

Internal: copy the audit log to a sealed archive, audit.jsonl.<date>, and
start a new sealed one, keeping 12 archives (the monthly
boxmunge-audit-rotate timer, as root).""",
    "_run-job": """\
Usage: boxmunge _run-job <job-id>

Internal: run one queued action API job (used by the job runner). Exits 0
once the job has finished, 75 when an upgrade held the jobs gate and the
job was left queued for the new code, 1 when the job is not queued.""",
    "_job-runner": """\
Usage: boxmunge _job-runner

Internal: run every queued action API job, one worker each (used by
boxmunge-jobs.service). Fails and alerts jobs whose worker was lost or
crashed before starting, and exits 0 once the queue is empty, or after an
upgrade so the service restarts on the new code.""",
}
