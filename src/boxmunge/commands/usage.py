# SPDX-License-Identifier: Apache-2.0
"""Static per-command usage text.

`help <command>`, `<command> --help` and every usage error print from this
table, so showing help never needs to call a command's handler. Each entry
must describe exactly the arguments the handler accepts; the handler rejects
anything else. A test keeps the keys in step with `cli.COMMANDS`.
"""

from boxmunge.commands.usage_hold import HOLD_USAGE
from boxmunge.commands.usage_identity import IDENTITY_USAGE
from boxmunge.commands.usage_plugins import PLUGIN_USAGE
from boxmunge.commands.usage_project import PROJECT_USAGE
from boxmunge.commands.usage_retention import RETENTION_APPLY_USAGE
from boxmunge.commands.usage_supply_chain import SUPPLY_CHAIN_USAGE

USAGE: dict[str, str] = {
    **PLUGIN_USAGE,
    **PROJECT_USAGE,
    **IDENTITY_USAGE,
    "security": """\
Usage: boxmunge security [--json]
       boxmunge security <project> [--json]
       boxmunge security scan [project]
       boxmunge security scan --apply-held
       boxmunge security kev-watch
       boxmunge security suppress <CVE>|--current (--project <name>|--host)
                                  --until <YYYY-MM-DD> --reason <text>
       boxmunge security unsuppress <CVE> (--project <name>|--host)
       boxmunge security resume <project> [--accept-stale-kev]

Container security and CVE policy: fleet or per-project view, scan,
suppressions, and lifting a quarantine. --until is at most 90 days ahead.
--accept-stale-kev lifts a quarantine although there is no usable CISA KEV
catalog; it is logged and alerted. It never overrides a stale catalog that
lists a CVE still in the images: deploy a release without it instead.
Operator only (refused by the deploy shell): --host suppressions, and
scan --apply-held, which applies quarantines the CVE circuit breaker held.""",
    **SUPPLY_CHAIN_USAGE,
    "bundle": """\
Usage: boxmunge bundle <project-dir> [--output PATH] [--validate]

Build a validated project bundle (normally run by the client).""",
    "upgrade": """\
Usage: boxmunge upgrade [--dry-run | --apply] [--skip-self-test]
       boxmunge upgrade --target VERSION   (deploy shell only)
       boxmunge upgrade --repair-deps      (deploy shell only)
       boxmunge upgrade --clear-blocklist VERSION   (deploy shell only)

Upgrade the boxmunge platform. From the deploy shell, plain `upgrade`,
`upgrade --target`, `upgrade --repair-deps` and `upgrade --clear-blocklist`
go through the root upgrade shim; there only those and --dry-run are
accepted. --target refuses a version older than the installed one.
--repair-deps installs the installed release's hash-pinned dependencies (MCP
among them) into the live environment from its signed bundle; it works during
probation. --clear-blocklist forgets that an upgrade to VERSION failed on this
box, so auto-update or `upgrade` may try it again once the cause is fixed (a
newer release is installed without it). As root, run the shim itself:
boxmunge-upgrade target VERSION, repair-deps or clear-blocklist VERSION.
  --dry-run         Check migrations and config regeneration; change nothing
  --apply           Migrate/regenerate/restart only (called by the shim)
  --skip-self-test  Skip the self-test, which only a direct run without
                    --apply makes; an upgrade through the shim runs none""",
    "upgrade-howto": """\
Usage: boxmunge upgrade-howto [--version X.Y.Z] [--json]

What to change before and after a platform upgrade, on the box and in each
project, from the target release's signed upgrade notes. Exit 0 a guide was
printed (also when the box is up to date), 1 the notes could not be fetched
or verified, 2 usage.
  --version X.Y.Z  The release to upgrade to (default: the newest; required
                   when version_check.enabled is false)
  --json           One JSON object: the sections as data, and the guide text""",
    "upgrade-check": """\
Usage: boxmunge upgrade-check [--version X.Y.Z] [--json]

Run the target release's own readiness check against this box and every
project, through the root upgrade shim. It can take several minutes, and a
check starts at least 10 minutes after the last one ended. Exit 0 PASS, 1
BLOCKED or CAN'T VERIFY, 2 usage or nothing to check. Do not upgrade unless
the result is PASS.
  --version X.Y.Z  The release to check (default: the newest; required when
                   version_check.enabled is false)
  --json           The check's JSON verdict""",
    "upgrade-readiness": """\
Usage: boxmunge upgrade-readiness [--json]

Check this box and every project against the rules of the release this code
is: what blocks an upgrade to it, and what each project's next deploy needs,
each with its fix. Exit 0 pass, 1 blocked.
  --json  One JSON object, the stable contract the upgrade check reads
It takes no lock and changes nothing, but run unconfined, resolving a
project's compose.yml may briefly create, then remove, an empty placeholder
for an env file the file names and the project lacks.
Not in the deploy shell: there, upgrade-check runs the target release's own
copy as the deploy user, confined so it can write nothing. By hand, run it as
boxmunge-server (as root, or as the deploy user).""",
    "userns": """\
Usage: boxmunge userns {check|migrate|rollback|commit}
       (on the server: boxmunge-server userns ..., as the shim runs it)

Root only, through the upgrade shim: sudo /opt/boxmunge/bin/boxmunge-upgrade
userns-migrate [--check] | userns-rollback | userns-commit.
Rollback exits 0 when complete without failed projects, 4 when complete with
failed projects, and 1 when refused or interrupted. Repeating a completed rollback
only reports its saved result and failures with the same exit code. See OPERATIONS.md,
"User-namespace remapping".""",
    "auto-update": """\
Usage: boxmunge auto-update

Check for a platform update and apply it under this box's auto_update policy,
as the auto-update timer does. Operator-only: run it as root, as
boxmunge-server (the deploy shell's equivalent is upgrade).""",
    "container-update": """\
Usage: boxmunge container-update [target] [--force] [--dry-run]

Pull and recreate Caddy and project image: containers. A service that also
declares build: is not pulled: its image: names the local build. --dry-run
pulls and reports what would change without recreating anything.
Operator-only: run it as root, as boxmunge-server (its daily timer does).""",
    "docker-patch": """\
Usage: boxmunge docker-patch [--now | --status]

Patch Docker Engine, containerd (with runc) and the Docker CLI plugins, each
within its installed major version (packages held with apt-mark are left alone). With no flag, as its timer runs it: once
a night inside host_patching.window, when host_patching.docker is window (the
default). The daemon restart stops every container; projects come back through
their checked start, and paused, quarantined and monitor-stopped ones stay down.
A failure alerts, and a failed daemon is rolled back.
--now patches now, whatever the setting and the time. --status shows the
setting, what is pending and the last run, and changes nothing.
From the deploy shell: `docker-patch --status` shows root's docker-patching
health result (its age included), and `docker-patch --now` runs root's fixed
boxmunge-docker-patch helper, which starts the patch as its own system unit
(a dropped SSH session does not stop it) and prints the state afterwards.
The scheduled run (no flag) is the timer's.""",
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
    "retention": """\
Usage: boxmunge retention [--json]

Where the box keeps data about visitors (Caddy and container logs, journal,
CrowdSec, boxmunge's log, local and off-site snapshots): who owns each bound,
the bound now, logging.max_age as the target, and the oldest line present.
A source whose oldest line is past the setting shows EXCEEDS, or, for whole-file
removal (retention-apply), "kept" with the day the file becomes removable. Read-only, as
root: sudo boxmunge-server retention. Does not contact the network.""",
    **RETENTION_APPLY_USAGE,
    **HOLD_USAGE,
    "unban": """\
Usage: boxmunge unban <ip>

Remove the active CrowdSec decisions (bans) for one IP address, as root:
sudo boxmunge-server unban <ip>. A single address only: no ranges. Exit 1 if
the address has no active decision, or if a range ban contains it (a range is
never lifted implicitly; the error gives the command to lift it knowingly). To
keep an address from being banned for what CrowdSec detects here, add it to
the `crowdsec` allowlist in boxmunge.yml.""",
    "access": """\
Usage: boxmunge access import-keys
       boxmunge access render

deploy's SSH keys, as root: sudo boxmunge-server access <verb>. sshd reads them
from files rendered from the access file, not from ~deploy/.ssh/authorized_keys.
import-keys enrols each key in ~deploy/.ssh/authorized_keys that is not enrolled
yet as the owner's, then renders. render writes sshd's files again, for when
health says they are out of date.""",
    "_audit-rotate": """\
Usage: boxmunge _audit-rotate

Internal: copy the audit log to a sealed archive, audit.jsonl.<date>, and
start a new sealed one, keeping 12 archives (the monthly
boxmunge-audit-rotate timer, as root).""",
    "job": """\
Usage: boxmunge job run <action> [<params-json>] [--detach]
       boxmunge job show <id> [--events] [--json]

job run queues a job action (project.backup, project.deploy, ...) with its
params as one JSON object, e.g. '{"project":"myapp"}', prints
`job <id> queued`, then follows it: its output and steps as they come.
Exits 0 when it succeeds, 1 when it fails (ERROR: <code>: <message>) or is
refused, 2 on a usage error. --detach queues it and returns. Ctrl-C stops
following, never the job. A job that waits for the project lock gives up
after 2 minutes (busy) and names the command that retries it.
job show prints one job's record; --events adds its events; --json prints
the record (with --events: {"job": ..., "events": [...]}).""",
    "jobs": """\
Usage: boxmunge jobs [--project P] [--running] [--json]

Recent jobs (the newest 50), newest first. --running lists every queued
and running job instead. --project P: only that project's. Exits 1 if a job
record cannot be read (named on stderr). Read-only.""",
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
    "mcp-serve": """\
Usage: boxmunge mcp-serve

Run the MCP server on stdio for AI agent integration.""",
    "stash": """\
Usage: boxmunge stash create
       boxmunge stash restore --latest
       boxmunge stash list

Platform state stashes the upgrade shim takes before changing the box. Operator-only:
run it as root, as boxmunge-server, when the shim's recovery text names it.""",
}


def usage_for(command: str) -> str:
    """Return the usage text for a registered command.

    Raises KeyError for an unknown command: a handler asking for usage it
    does not have is a programming error, not something to paper over.
    """
    from boxmunge.cmd_hint import surface_text
    return surface_text(USAGE[command])
