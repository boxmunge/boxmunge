# SPDX-License-Identifier: Apache-2.0
"""Static per-command usage text.

`help <command>`, `<command> --help` and every usage error print from this
table, so showing help never needs to call a command's handler. Each entry
must describe exactly the arguments the handler accepts; the handler rejects
anything else. A test keeps the keys in step with `cli.COMMANDS`.
"""

from boxmunge.commands.usage_access import ACCESS_USAGE
from boxmunge.commands.usage_hold import HOLD_USAGE
from boxmunge.commands.usage_identity import IDENTITY_USAGE
from boxmunge.commands.usage_internal import INTERNAL_USAGE
from boxmunge.commands.usage_plugins import PLUGIN_USAGE
from boxmunge.commands.usage_project import PROJECT_USAGE
from boxmunge.commands.usage_retention import RETENTION_APPLY_USAGE
from boxmunge.commands.usage_supply_chain import SUPPLY_CHAIN_USAGE

USAGE: dict[str, str] = {
    **PLUGIN_USAGE,
    **PROJECT_USAGE,
    **IDENTITY_USAGE,
    **ACCESS_USAGE,
    **INTERNAL_USAGE,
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
keep your own address from being banned here again: trust-ip add <ip>.""",
    "trust-ip": """\
Usage: boxmunge trust-ip add <ip>
       boxmunge trust-ip remove <ip>
       boxmunge trust-ip list
       boxmunge trust-ip apply

The addresses this box never bans by itself, as root: sudo boxmunge-server
trust-ip add <ip>. The list is crowdsec.allowlist in boxmunge.yml; CrowdSec and
fail2ban both follow it. add takes a single address and also lifts a ban already
on it. apply makes both tools follow the list after you edited it by hand.
Everyone behind a trusted address is exempt, password guessing over SSH
included: add only your own, and remove it when it changes (a home address can).
Bans from CrowdSec's community blocklist, and bans added by hand, still apply.
Exit 1 if either tool does not follow the list or the address is still banned.""",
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
