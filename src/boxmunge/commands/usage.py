# SPDX-License-Identifier: Apache-2.0
"""Static per-command usage text.

`help <command>`, `<command> --help` and every usage error print from this
table, so showing help never needs to call a command's handler. Each entry
must describe exactly the arguments the handler accepts; the handler rejects
anything else. A test keeps the keys in step with `cli.COMMANDS`.
"""

from boxmunge.commands.usage_hold import HOLD_USAGE
from boxmunge.commands.usage_plugins import PLUGIN_USAGE
from boxmunge.commands.usage_retention import RETENTION_APPLY_USAGE
from boxmunge.commands.usage_supply_chain import SUPPLY_CHAIN_USAGE

USAGE: dict[str, str] = {
    **PLUGIN_USAGE,
    "app-keys": """Usage: boxmunge app-keys ensure <project>

Root's deploy helper sets up app keys from the registered project's deployed
admin service and recorded numeric user. No UID/GID, path or unit arguments
are accepted. Internal: deploy runs it through the installed boxmunge-app-keys
sudoers helper; nothing to run by hand. For explicit repair, use
sudo boxmunge-server ui app-keys.""",
    "plugin-consent": """Usage: boxmunge plugin-consent publish <project>
       boxmunge plugin-consent remove <project>

Internal: deploy, rollback and delete run it through the installed
boxmunge-consent-snapshot sudoers helper; nothing to run by hand. Root
publishes consent from the project's recorded active release, or removes its
snapshot and project box-consent entries. No release, path or consent can be
supplied.""",
    "help": """\
Usage: boxmunge help [command]

Show the command overview, or the usage of one command. Never runs the
command.""",
    "agent-help": """\
Usage: boxmunge agent-help [topic]

AI agent orientation. Topics: architecture, operations, conventions, rules,
security, supply-chain, archetypes, cve, cve-incident, writable, images,
upgrade.""",
    "init-host": """\
Usage: boxmunge init-host

Not a server command. Host provisioning is done once, as root, by
bootstrap/init-host.sh (or `boxmunge server-setup` from the client).""",
    "version": """\
Usage: boxmunge version

Show the installed boxmunge version.""",
    "doctor": """\
Usage: boxmunge doctor [--json]

Verify host health and configuration. Read-only.""",
    "status": """\
Usage: boxmunge status [--json]

Dashboard of all projects: status, last check, deployed-at. Read-only.
Exits 1 if any project's state could not be read (shown as ERROR).""",
    "health": """\
Usage: boxmunge health [--json]

Run platform-wide health checks. Read-only.""",
    "self-test": """\
Usage: boxmunge self-test [--json]

Deploy the canary project and verify the platform end to end.""",
    "handshake": """\
Usage: boxmunge handshake

Print server version and client compatibility info as JSON.""",
    "test-alert": """\
Usage: boxmunge test-alert

Send a test Pushover notification.""",
    "add-git-project": """\
Usage: boxmunge add-git-project <name> <repo-url> [--ref REF] [--manifest PATH]

Register a git-backed project. --manifest names the project's manifest in the
repository (default manifest.yml): a manifest.yml in a subdirectory, such as
deploy/uat/manifest.yml, whose directory also holds the project's compose.yml
and boxmunge-scripts/. The path is recorded at registration: up to 8
components of ASCII letters, digits, '.', '_' and '-', none of them empty,
'.' or '..', starting with '-' or ending in '.'. Relative paths in that
compose.yml resolve against the project directory, where the checkout is
./repo: write ./repo/deploy/uat/conf, not ./conf. The repository's
project.env is not read.""",
    "stage": """\
Usage: boxmunge stage <project> [--ref REF] [--no-pull] [--dry-run] [--dns-pending]
                     [--public-staging] [--allow-security-regression --reason TEXT]

Deploy alongside production on the staging hostname for verification.
Build services are built on their base images' current registry digests;
--no-pull builds from the base images in this box's local image store.
Every image the release would start is scanned first; a release carrying a
known-exploited CVE (CISA or EU KEV; under paranoid, VulnCheck's too) is
refused: fix it in the repo. --allow-security-regression --reason "<why>"
deploys it anyway; the reason is logged and alerted.
The DNS preflight checks the staging hosts (staging.<host>) first; see
`help promote`. Staging never uses caddy.override.conf: a project that has one
is refused unless staging has STAGING_AUTH_USER and STAGING_AUTH_PASS (both),
or a caddy.staging.override.conf, or --public-staging says it may be public.""",
    "promote": """\
Usage: boxmunge promote <project> [--no-pull] [--dry-run] [--dns-pending]
                       [--allow-security-regression --reason TEXT]

Promote the staged build to production. Build services are built again on
their base images' current registry digests: normally the ones the stage
pulled, so the build is cached. A base image that moved since the stage
reaches production untested; stage again to test it. --no-pull builds from
the base images in this box's local image store, which can be older than
the stage's.
Every image the release would start is scanned first; a release carrying a
known-exploited CVE (CISA or EU KEV; under paranoid, VulnCheck's too) is
refused: fix it in the repo. --allow-security-regression --reason "<why>"
deploys it anyway; the reason is logged and alerted.
The DNS preflight runs first: every host (A and AAAA, at three public
resolvers and every authoritative server) must point only at this box, and
CAA must let Let's Encrypt issue; otherwise it is refused, naming each record.
--dns-pending goes ahead anyway: the site has no valid certificate until DNS
is right, and Caddy keeps retrying (tls-log watches, certs retry nudges).
--dry-run runs the preflight too.""",
    "unstage": """\
Usage: boxmunge unstage <project> [--dry-run]

Tear down staging.""",
    "prod-deploy": """\
Usage: boxmunge prod-deploy <project> [--ref REF] [--no-snapshot] [--no-pull] [--dry-run]
                                     [--accept-stale-kev] [--dns-pending]
                                     [--allow-security-regression --reason TEXT]
       boxmunge prod-deploy <project> --redeploy [--no-snapshot] [--no-pull] [--dry-run]
                                     [--accept-stale-kev] [--dns-pending]
                                     [--allow-security-regression --reason TEXT]
       boxmunge prod-deploy <project> --abandon

Deploy directly to production (skips staging). Build services are built on
their base images' current registry digests; --no-pull builds from the base
images in this box's local image store. With no new bundle in the inbox,
prod-deploy refuses; --redeploy deploys the installed release again (as
strictly checked as a new deploy).
--abandon undoes an install that stopped before its pre-deploy hook ran:
the replaced release's files go back; containers and data are not touched.
--accept-stale-kev lets a release through although there is no usable CISA
KEV catalog (the deploy guard, and a CVE-quarantined project's fix); it is
logged and alerted. It never overrides a stale catalog that lists a CVE
still in the release's images.
Every image the release would start is scanned first; a release carrying a
known-exploited CVE (CISA or EU KEV; under paranoid, VulnCheck's too) is
refused: fix it in the repo. --allow-security-regression --reason "<why>"
deploys it anyway; the reason is logged and alerted.
The DNS preflight checks the release's hosts first, --redeploy too; see
`help promote`. A redeploy never retries a certificate (an unchanged Caddy
config's reload is a no-op): `certs retry` does.""",
    "install-txn": """\
Usage: boxmunge install-txn <project> --drop

Remove a stale install record (.releases/install.json): one the files no
longer match, after a platform rollback or a hand edit, or one that cannot
be read. Check first that production is what .releases/live.json says. A
record that still matches is refused: rerun, --abandon, rollback or deploy
a fix instead. Operator-only: run it as root, as boxmunge-server.""",
    "staging-teardown-all": """\
Usage: boxmunge staging-teardown-all --reason platform-rollback

Tear down every project's staged release and alert to re-stage it. Run by
the upgrade shim before a platform rollback swaps back (an older release
does not know the staged slot); a failure is alerted with that project's
manual commands and never blocks the rollback. Operator-only: run as root.""",
    "rollback": """\
Usage: boxmunge rollback <project> [--yes] [--allow-security-regression --reason TEXT]

Restore the previous deployment. Does not support --dry-run.
Every image the release would start is scanned first; a release carrying a
known-exploited CVE (CISA or EU KEV; under paranoid, VulnCheck's too) is
refused: fix it in the repo. --allow-security-regression --reason "<why>"
deploys it anyway; the reason is logged and alerted.""",
    "pause": """\
Usage: boxmunge pause <project> [--reason TEXT] [--no-snapshot] [--yes]

Take a project offline behind a styled maintenance page. A data snapshot is
taken first (the pre-deploy snapshot of a deploy that ends the pause);
--no-snapshot pauses without one. Does not support --dry-run.""",
    "resume": """\
Usage: boxmunge resume <project> [--skip-security-checks] [--yes]
       boxmunge resume <project> --no-start

Bring a paused project back online on its approved digests (pulled by
digest first; --skip-security-checks skips that pull). Does not
support --dry-run. --no-start starts nothing: the project stays down behind
its maintenance page until the next prod-deploy, promote or rollback starts it, which
ends the pause (for a project resume refuses to start and only a deploy can
repair).""",
    "recover": """\
Usage: boxmunge recover <project> [--yes]

Restart a production stack the health monitor stopped (same build). Does not
support --dry-run.""",
    "diff": """\
Usage: boxmunge diff <project> [--ref REF]

Preview what a deploy would change. Read-only.""",
    "project-add": """\
Usage: boxmunge project-add <name>

Register a project name in the allowlist.""",
    "project-list": """\
Usage: boxmunge project-list [--json]

List registered project names.""",
    "project-forget": """\
Usage: boxmunge project-forget <project>

Drop a registry entry whose project directory is gone (a removal that did
not finish): the name leaves the registry and its leftover state files are
deleted. Refused while the project directory or any container of the
project exists; use project-delete then. Operator-only: run it as root, as
boxmunge-server.""",
    "project-delete": """\
Usage: boxmunge project-delete <project> [--yes] [--force]

Destructive: stop the project, remove its files, and deregister it. Asks for
confirmation unless --yes. If container teardown fails, nothing is deleted
and the command exits 1; --force deletes anyway. Does not support --dry-run.""",
    "data": """\
Usage: boxmunge data adopt <project> <service>:<path> <name>
       boxmunge data chown <project> <service> <uid>:<gid> [--no-snapshot | --staging]

adopt copies the service's anonymous volume at <path> into a new named volume
<project>_<name> that the next deploy adopts. Stops the service's containers
for the copy and starts them again. Then add <name>:<path> to the service's
volumes and <name>: {} to the top-level volumes, and deploy (for a
writable.persistent entry instead, adopt as <project>_<entry name>). A deploy
refused for this leaves its install open: prod-deploy <project> --abandon
first. The anonymous volume is kept until you remove it.

chown first takes the project's backup snapshot (kind prechown) while the
service still runs (when the backup service is stopped, the dump runs over
its data at rest in a one-off container of its image, offline), then stops
the service, gives its read-write binds and named volumes, and staging's
copies of them, to <uid>:<gid>, records the user and regenerates the
overlay, and leaves it stopped (its restart policy held) until you deploy,
which runs it as that user. When the service is the backup service, that deploy
uses the snapshot as its pre-deploy snapshot (its own dump could not run)
while Docker shows the service has not run since, so its rollback restores
the data from before the change; a rollback does not revert the ownership.
A failed snapshot refuses and changes nothing. --no-snapshot goes on without
one: a rollback of the next deploy then cannot restore data. A project with
backup.type: none has no snapshot to take, and says so. --staging gives
staging's copies alone to <uid>:<gid> (no snapshot; production unchanged),
as a stage refused for their owner asks (a stage with staging.copy_data
gives the stores it copies to the staged users itself).""",
    "inbox": """\
Usage: boxmunge inbox [project] [--json]
       boxmunge inbox clean [project] [--yes]

List uploaded bundles, or remove them from the inbox.""",
    "secrets": """\
Usage: boxmunge secrets set (<project>|--host) KEY
       boxmunge secrets set (<project>|--host) KEY=VALUE
       boxmunge secrets get (<project>|--host) KEY
       boxmunge secrets list (<project>|--host)
       boxmunge secrets unset (<project>|--host) KEY

Manage project or host secrets. Does not support --dry-run. 'set KEY' asks
for the value without echo at a terminal, or reads it from stdin (one line),
so it is in no command line; KEY=VALUE puts it in this command's argv.""",
    "check": """\
Usage: boxmunge check <project> [--json]

Run one project's health checks (smoke tests). Read-only.""",
    "check-all": """\
Usage: boxmunge check-all [--read-only]

Check every project. Without --read-only this is the timer-driven mutator:
it writes health state, sends Pushover alerts, and stops a project's
containers on a critical result. --read-only prints the same report with no
side effects. Any other argument is an error and nothing runs. Exits with
the worst status (0 ok, 1 warning, 2 critical), and at least 1 if any
project could not be checked.""",
    "validate": """\
Usage: boxmunge validate <project> [--json]

Validate manifest, env files and compose without deploying. Read-only.""",
    "log": """\
Usage: boxmunge log [--project P] [--component C] [--level L] [--since DUR]
                    [--tail N | --all] [--containers] [--json]

Query the structured operational audit log: the last 50 matching entries
from every project, unless --project, --tail N or --all (every match) says
otherwise. DUR is e.g. 30m, 2h, 7d. --containers adds the project's
container logs and needs --project.""",
    "logs": """\
Usage: boxmunge logs <project> [service] [--staging] [--tail N] [--follow]
       boxmunge logs --host
       boxmunge logs --boxmunge

Show container logs (production's, or with --staging the staged
release's), host journal for boxmunge units, or the boxmunge service log.""",
    "backup": """\
Usage: boxmunge backup <project>

Back up, encrypt, and store locally.""",
    "backup-all": """\
Usage: boxmunge backup-all

Back up every configured project.""",
    "backup-sync": """\
Usage: boxmunge backup-sync [project]

Copy encrypted backups to the off-box remote (backup_remote in boxmunge.yml).
Then expires old ones there if backup_remote_max_age is set (OPERATIONS.md).""",
    "backup-key": """\
Usage: boxmunge backup-key show [--json]
       boxmunge backup-key rotate [--distrust-old]   (root: sudo boxmunge-server ...)

show: the box's backup signing key (public), its fingerprint, the box ID and
retired keys: the lines to keep in your recovery notes beside backup.key.
rotate (root): a new signing key under the same box ID. The old key stays
trusted at restore, unless --distrust-old (after a deploy compromise).""",
    "backup-remote": """\
Usage: boxmunge backup-remote show    (remote, retention, last sync; key ID's last 4 characters)
       boxmunge backup-remote set [--backend b2|s3] [--bucket B] [--key-id ID] [--key-file F |
           --key-stdin] [--path P] [--max-age 35d | --lifecycle-external] [--region R]
           [--provider P] [--endpoint E] [--remote-name N] [--yes]   (root: sudo boxmunge-server)
set asks for what no flag gives (the key without echo), probes the bucket, then writes both files.""",
    "_backup-key-ensure": """\
Usage: boxmunge _backup-key-ensure

Internal: make the backup signing key and its public record on a box that has
neither (install.sh, as root). Both present and matching: nothing to do.
Anything else is refused, naming both files and the fix.""",
    "restore": """\
Usage: boxmunge restore <project> [snapshot] [--yes] [--no-safety-snapshot]
                        [--allow-unsigned] [--trust-key <key>]

Restore from a backup snapshot (if none is given: the newest with a trusted
signature, never an unsigned one or one dated in the future).
Before anything stops, the snapshot's signature, project, name, size and
contents are checked, then it is decrypted and checked to unpack, and the
current data is saved as a pre-restore safety snapshot unless
--no-safety-snapshot is given. A snapshot that fails the check is refused
(exit 3), naming why and what to do. For this run only:
  --allow-unsigned    accept the named snapshot though it has no .sig file
                      (one taken elsewhere, or a copy fetched back from
                      before backups were signed)
  --trust-key <key>   trust another box's signing key, as 'backup-key show'
                      prints it there. To trust it for good, root adds it to
                      backup_signing.trusted in boxmunge.yml.
Does not support --dry-run.""",
    "test-restore": """\
Usage: boxmunge test-restore <project> [snapshot] [--allow-unsigned] [--trust-key <key>]

Check a snapshot (if none is given, as restore picks it) as restore does,
and that it decrypts. Restores nothing. Exit 3 when it is refused; the
flags are restore's, for this run only.""",
    "caddy-status": """\
Usage: boxmunge caddy-status [--json]

Caddy's container, its site files, and each served host's certificate as a
client sees it on 127.0.0.1:443: issued (issuer, expiry), obtaining (Caddy
holds the issue lock), missing (no certificate yet), invalid (expired, for
another name, untrusted) or unreachable. For a host without a valid
certificate, the last obtain error from its project's TLS log (24h) is
shown with its time. Never reads a certificate or key file. Exits 1 when a
host has no valid certificate or something could not be read.""",
    "certs": """\
Usage: boxmunge certs retry <project> [--dns-pending]

Ask Caddy again, now, for the project's hosts that have no valid
certificate. Caddy retries on its own (after 1, 2, 2, 5, 10 minutes, ...);
this skips the wait, e.g. once DNS points here. A redeploy does not: an
unchanged config's reload is a no-op. Steps: the DNS preflight (refused
unless --dns-pending), at most one retry per 15 minutes on this box, for
any project (each forced reload gives every name without a certificate an
attempt, and Let's Encrypt allows 5 failed validations per name per hour;
a reload that fails does not count), a forced Caddy
reload, then up to 2 minutes watching for the certificates. Exits 0 when
every host has one.
The forced reload restarts in-flight issuance for every name on this box
that has no certificate yet, other projects' too; sites that have a
certificate are untouched (no new issuance, no restart).""",
    "domains": """\
Usage: boxmunge domains [project] [--json]

Every domain this box serves, with the project serving it and whether it is
production or staging (staging.<host>, while a staged release is up). With
a project, just that project's. A project whose domains cannot be read is
named with the reason, and the command exits 1.""",
    "domain": """\
Usage: boxmunge domain <name> [--json]

Which project serves <name>. Case and a trailing dot are ignored; an exact
host beats a wildcard host, which matches one label below it. Exits 1 when
no project on this box serves it.""",
    "tls-log": """\
Usage: boxmunge tls-log <project> [--domain D] [--since DUR] [--json]

The project's certificate entries (obtain, renew, ACME challenges) from
Caddy's runtime log, newest 500 at most. Only entries naming the project's
domains alone are shown; text naming another domain is withheld. --domain
narrows to one of the project's domains. DUR is e.g. 30m, 6h, 7d (default
24h, at most 90d).""",
    "console": """\
Usage: boxmunge console

Open the boxmunge terminal UI.""",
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
  --skip-self-test  Skip the post-upgrade self-test""",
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
