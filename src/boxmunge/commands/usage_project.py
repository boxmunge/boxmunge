# SPDX-License-Identifier: Apache-2.0
"""Usage text for the project, data, backup, domain and host-operation commands
(the first part of USAGE; see commands.usage)."""

PROJECT_USAGE: dict[str, str] = {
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
upgrade, identity.""",
    "init-host": """\
Usage: boxmunge init-host

Not a server command. Host provisioning is done once, as root, by
bootstrap/init-host.sh (or the client's server-setup command).""",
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
Usage: boxmunge self-test [--json] [--scheduled]

Deploy a small built-in project, back it up, wipe it and restore it, then
remove it. Your own projects are not touched. It also runs by itself every
week; `self_test: {weekly: false}` in boxmunge.yml turns that off.

  --json       print the result as JSON
  --scheduled  the weekly timer's run, as root: skips during an upgrade or
               before a reboot, tries again, and alerts on failure""",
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

Prepare the box for the release a platform rollback goes back to. Run by
the upgrade shim before it swaps back. It writes the plugin access and the
owner's keys in the form a release before 0.14.1 reads, then tears down
every project's staged release and alerts to re-stage it (an older release
does not know the staged slot). A failure is alerted, for a project with its
manual commands, and never blocks the rollback. Operator-only: run as root.""",
    "rollback": """\
Usage: boxmunge rollback <project> [--yes] [--leave-realm] [--allow-security-regression --reason TEXT]

Restore the previous deployment. Does not support --dry-run.
A rollback never changes a project's realm: one that would is refused.
--leave-realm lets a rollback to a release without identity: leave its realm
once the rollback is live (the last member of a realm cannot leave this way).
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
    "rehearse": """\
Usage: boxmunge rehearse <project> [--snapshot <name>]
       boxmunge rehearse schedule [on|off [<project>]]
       boxmunge rehearse --scheduled

Fetch the project's newest off-site backup (or the one named), restore it
into a separate copy of the project and run the project's smoke tests and
container health checks there. The copy has its own empty volumes and
networks with no way out, publishes nothing, and is removed afterwards. The
live project is only read. Each check is listed, with what the run did not
show; an app without a smoke test is only shown to restore. Takes up to 30
minutes; one runs at a time.

Exit 0: passed. 1: the backup did not restore or check out, or is missing
off-site. 75: nothing was shown either way (short of disk or memory, an
upgrade, or the run could not be made).

One project is rehearsed each week when an off-site backup is set up.
'schedule' shows whether that is on and whose turn is next; 'schedule off'
turns it off, and 'schedule off <project>' for that project alone: its turn
is skipped and health gives no warning about it, but says it is off. It can
still be rehearsed by hand. --scheduled is for the timer.""",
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
}
