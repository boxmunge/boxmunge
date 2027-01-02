# boxmunge Architecture

How boxmunge is structured -- components, layout, networking, privilege model, and data flows.

---

## Overview

boxmunge is a minimalist VPS hosting framework for running multiple Docker Compose web projects on a single server. It provides a managed platform layer without the overhead of a full PaaS.

Key features:

- **Restricted deploy shell** -- agents connect as `deploy` and can only run boxmunge commands; no filesystem browsing, no raw docker, no shell utilities (a project's own `pre_deploy` hook does run on the host, as deploy)
- **Standard project layout and manifest** -- every project declares its services, routing, backup strategy, and health checks in `manifest.yml`
- **Staging environment** -- `stage` deploys alongside production at `staging.<host>` (each manifest host) for verification before `promote`
- **CLI-managed secrets** -- `secrets` manages project-level and host-level secrets; no manual file editing
- **Caddy reverse proxy in Docker** -- automatic HTTPS via Let's Encrypt, containerised for blast-radius containment
- **Python CLI** -- `boxmunge` command covers the full lifecycle: deploy, stage, promote, backup, restore, health check
- **Encrypted backups with mandatory restore** -- all backups encrypted with age; `restore_command` required if backup type is not `none`
- **Health checking with Pushover alerting** -- per-service smoke tests run inside the containers, with graduated alert logic
- **Optional application identity** -- passkey sign-in, a route gate and OIDC for a project's own users, started only when a manifest declares `identity:` (IDENTITY.md)
- **On-server docs via agent-help** -- documentation accessible via `agent-help <topic>` so agents can orient without filesystem access

---

## Directory Layout

```
/opt/boxmunge/
  bin/                        # boxmunge CLI and helpers (root:root 755)
  env-a/, env-b/              # the two venv slots an upgrade switches between
  env-active -> env-a         # the live slot
  config/                     # host-level config (root:deploy 750)
    boxmunge.yml              # main host configuration
    backup.key                # backup encryption key (root:deploy 640)
    secrets.env               # host-level secrets (deploy 600)
    identity/                 # only with identity in use: realms.json (derived membership, root 0600)
    identity-auth-hosts.json  # the auth hosts the deploy user may see (derived, root:deploy 0640)
    gate-probe.json           # the last gate probe result
    rclone/                   # rclone.conf for backup-sync (root:deploy 750)
  identity/                   # only with identity in use: the identity service's data, config, journal, witness,
                              #   keys and export directories (owned by its remapped service users)
  system/                     # boxmunge-system container: compose.yml, Dockerfile, .env
  caddy/                      # Caddy container config (root:deploy 750)
    compose.yml               # Caddy's own compose file
    idp/                      # only with identity in use: proxy-token (Caddy reads it as a root-only mount)
    Caddyfile                 # main Caddyfile, imports ui-sites/*.conf, then sites/*.conf (root:deploy 644)
    ui-sites/                 # the dashboard's sign-in and plugin host sites (root:root 755, files root 644)
    sites/                    # generated per-project Caddy configs (root:deploy 1775: sticky)
    .site-journal/            # site files written since Caddy last accepted its config (deploy 700)
    maintenance/              # the maintenance page (root:deploy 755)
  upgrade-state/              # upgrade slots, probation, blocklist (root:deploy 770)
  upgrade-root/               # root-only (0700): upgrade.lock, userns-migration.json, installer.sha256,
                              #   the probation's expiry, counts and health baseline, the upgrade's stash record,
                              #   rollback-stash/ (the root-only copy a rollback restores)
  stashes/                    # pre-upgrade stashes, for an upgrade rollback (root:deploy 770)
  canary/                     # the self-test canary project (root:root)
  projects/                   # project directories (deploy:deploy 755)
    <project-name>/
      manifest.yml            # project manifest (includes id, source)
      compose.yml             # project-authored Docker Compose file
      compose.boxmunge.yml    # generated overlay (networking, env, limits)
      project.env             # ships with bundle (non-secret config)
      secrets.env             # CLI-managed secrets (boxmunge secrets)
      identity.env            # OIDC client settings (only with identity.oidc; root-written, injected by the overlay)
      identity-staging.env    # the staging client's equivalent
      caddy.override.conf     # optional: verbatim Caddy config escape hatch (operator-placed)
      boxmunge-scripts/       # project's integration scripts
        smoke.sh
      backups/                # encrypted local backup archives
      data/                   # persistent volume mounts
      repo/                   # git clone (source: git projects only)
      .releases/              # release workspace (managed by boxmunge)
        incoming/             # a bundle being validated (transient)
        previous/             # code of the release the last deploy replaced (rollback target)
        previous.json         # its bundle name and pre-deploy data snapshot
        install.json          # the open install transaction (only while an install runs)
        previous.superseded/  # the rollback target an open install replaced, until it closes
        staged/               # the slot: the staged release (release/), its compose files, meta.json
        live.json             # bundle name of the installed release
  inbox/                      # uploaded bundles awaiting deployment (deploy:deploy 755)
    .tmp/                     # uploads in progress
    .consumed/                # bundles a deploy installed
  state/                      # operational state (deploy:deploy 755)
    health/                   # per-project health state JSON
    deploy/                   # per-project deploy state; <p>.binds.json, <p>.users.json (who each service runs as),
                              # <p>.paused.json, <p>.quarantined.json
    scans/                    # per-project CVE scan state
    jobs/                     # jobs (OPERATIONS.md, Jobs): finished records <id>.json, events
                              # <id>.events.jsonl, queue/ of queued and running jobs; `jobs` lists them
      rejected/               # queue entries the job runner set aside as not job records (alerted)
    projects.txt              # the project registry (allowlist of project names)
  docs/                       # on-server documentation (root:root 755)
  logs/                       # boxmunge operational logs (deploy:deploy 755)
    boxmunge.log              # today's entries (UTC); writers rotate it under a lock
    boxmunge.log.YYYY-MM-DD   # one archive per earlier day, 90 kept
    .boxmunge.log.lock        # rotation lock (0660, deploy group only)
```

For project-level conventions (manifest format, script contracts, env file conventions), run `agent-help conventions`.

---

## Networking Model

### Caddy in Docker

Caddy runs as a Docker container, not as a host process. This contains the blast radius: a misconfigured Caddy cannot modify the host filesystem or escalate privileges.

The Caddy container is configured with:

- Read-only filesystem (`read_only: true`)
- All capabilities dropped (`cap_drop: ALL`), with only `NET_BIND_SERVICE` re-added
- Ports 80 and 443 bound on the host
- Config files mounted read-only

### Shared Proxy Network

The Docker network `boxmunge-proxy` connects Caddy to project containers that need external access. Caddy and every service with `routes` in the manifest join this network.

Traffic flow:

```
Internet
  -> :443 (host)
  -> Caddy container (boxmunge-proxy network)
  -> project container (boxmunge-proxy network, alias: <project>-<service>)
```

Project containers are reachable from Caddy using project-scoped network aliases, for example `myapp-frontend` or `myapp-backend`. A service without routes (one declared `internal: true`, or one only `compose.yml` defines) is not attached to the proxy network, so neither Caddy nor other projects can reach it; it stays on the project's own default network.

Projects publish no host ports: the compose validator refuses `ports:`. A port that must be published is declared in the manifest's `security.published_ports` with a reason, and is bound to `127.0.0.1` unless the entry widens `host_ip`, in production only (SECURITY.md, "Published ports").

### Staging Network

When a project is staged, its containers run alongside production as compose project `<project>-staging`, on its own networks with its own volumes, image tags and `-staging` data directories; `stage` proves with `docker compose config` that the two environments share none of them before starting anything. With the manifest's `staging.copy_data`, `stage` copies production's data into staging's own stores first, stopping production while it copies. Caddy routes `staging.<host>` (each manifest host) to the staged containers. Promoting deploys the staged release to production (its containers are recreated), then tears down staging. Unstaging tears down staging without affecting production.

### Config Generation

`deploy` (and `stage`) reads the `services` block in `manifest.yml` and generates two files:

1. Caddy site config -- reverse proxy rules, ordered by route specificity
2. `compose.boxmunge.yml` -- Docker Compose overlay that attaches routable services to `boxmunge-proxy` with their aliases, injects env_files, and applies resource limits

The project's own `compose.yml` does not need to reference boxmunge networking at all. The overlay is the platform's concern.

If a project contains `caddy.override.conf`, boxmunge uses it verbatim instead of generating config. A notice is logged when this escape hatch is active. Only an operator places it, directly on the server: a bundle that carries one is refused, and deploys never remove it.

Caddy validates the whole configuration before every reload. If it rejects the new config, boxmunge puts back each site file (production or staging) written since Caddy last accepted a config (kept in `caddy/.site-journal/`) and the operation fails with an `ERROR` naming the rejected site, so one bad site file cannot stop Caddy reloading or restarting for every other project. A `prod-deploy` that fails this way leaves the new release's containers running behind the restored previous routing: fix the site config and deploy again, or `rollback` when a previous release exists. A `stage` that fails this way is cleaned up like any failed stage. If Caddy is not running, nothing can be validated and the new files stay in place until it starts. `unstage` deletes the staging site and drops its journal entry, so a later restore never brings back routing to torn-down staging containers.

The journal is writable by `deploy`, and restoring runs as root, so its entries are not trusted. An entry may only name the site file in `caddy/sites/` that its own file name names (`<site>.conf.json` for `<site>.conf`), neither may be a symlink, and it must hold exactly what boxmunge writes. Any other entry is refused and left in place: the other entries are still restored, and the error names the refused entry. Delete it as root, then check the site files in `caddy/sites/`.

The dashboard's own sites (its sign-in host and each plugin's dashboard host) are not project sites: root writes them to `caddy/ui-sites/boxmunge-ui.conf`, which `deploy` cannot change or remove, and puts the file back itself when Caddy rejects a new one (SECURITY.md, "The dashboard's Caddy sites are root's").

---

## Privilege Model

boxmunge uses two users with distinct access levels:

### deploy (restricted shell)

The `deploy` user runs a restricted boxmunge shell. Agents connect as `deploy`.

- Can **only** run `boxmunge` commands -- no `ls`, `cat`, `cd`, `docker`, or any other shell command
- Cannot browse the filesystem or read files directly
- Cannot run `sudo` itself. The shell's `upgrade`, `upgrade --target <version>` and
  `upgrade --repair-deps` commands reach the root upgrade shim through a sudo rule that permits
  exactly `boxmunge-upgrade auto`, `boxmunge-upgrade target <version>` and
  `boxmunge-upgrade repair-deps`, nothing else
- Documentation is accessed via `agent-help <topic>`, not by reading files
- Gets no SSH forwarding, tunnels or client environment beyond the locale and colour settings, so
  nothing bypasses the shell (TRUST_MODEL.md, "What We Isolate", SSH access)

This is the complete interface for agents, apart from the `pre_deploy` hook a project ships,
which runs on the host as deploy.

### supervisor (bash + sudo)

The `supervisor` user has a standard bash shell with sudo access, intended for human administrators performing tasks that require filesystem access or system-level operations.

- Full shell access
- Can run `sudo` for administrative tasks, and is in the `docker` and `deploy` groups
- Used for troubleshooting that requires inspecting files, Docker state, or system configuration

### Filesystem Ownership

**root** owns the control plane:

| Path | Permissions |
|------|-------------|
| `/opt/boxmunge/bin/` | root:root 755 |
| `/opt/boxmunge/config/` | root:deploy 750 |
| `/opt/boxmunge/caddy/` | root:deploy 750 |
| `/opt/boxmunge/upgrade-root/` | root:root 700 |
| `/opt/boxmunge/docs/` | root:root 755 |

**deploy** owns the data plane:

| Path | Permissions |
|------|-------------|
| `/opt/boxmunge/projects/` | deploy:deploy 755 |
| `/opt/boxmunge/inbox/` | deploy:deploy 755 |
| `/opt/boxmunge/state/` | deploy:deploy 755 |
| `/opt/boxmunge/logs/` | deploy:deploy 755 |

---

## Deploy Flow

### Source Resolution

boxmunge supports two project sources, declared in `manifest.yml` via the `source` field:

- **`bundle`** -- project files uploaded as a tar.gz bundle via scp to the inbox
- **`git`** -- project cloned from a git repo specified by `repo` and `ref` in the manifest

### Deploy Steps

`prod-deploy <project>` executes these steps in order:

1. Resolve source -- locate the bundle in the inbox, or fetch the git repo and resolve the ref to a full commit SHA (checked out, detached, once the snapshot below is taken)
2. Unpack -- a bundle is extracted into `projects/<project>/.releases/incoming/`, not over the live project
3. Validate -- manifest schema and required fields (`id`, `source`, `project`, `hosts`, services), project identity (ULID), the user `compose.yml` against the hardening floor, and the bundle's contents against the server's data directories. For a bundle all of this runs on the unpacked copy: a rejected bundle never touches the live project files, so no later timer or restart can start it
4. Pre-deploy snapshot -- encrypted backup of the current data, taken with the outgoing release's own backup configuration (unless `--no-snapshot`); a `prechown` snapshot that `data chown` took before it stopped the backup service is used instead while Docker shows that service has not run since
5. Keep the outgoing release -- its code is copied to `.releases/previous/` and paired with that snapshot, for `rollback`
6. Install -- only a release that passed every check replaces the live project files
7. Decide users -- build the release's images (`build --pull` unless `--no-pull`; a rollback never pulls) and pull missing registry images, read each image's `USER`, and decide who every service runs as (refusing a registry image that would run as root without a declaration, and data the new user could not own); a refusal leaves the install open and starts nothing
8. Pre-deploy command -- run `deploy.pre_deploy` from manifest if defined, on the host in the project directory, without a shell, as deploy (PROJECT_CONVENTIONS.md, TRUST_MODEL.md)
9. Generate configs -- write Caddy site config and compose overlay (networking, env_files, resource limits)
10. Start containers -- prepare storage (the data helper creates or chowns fresh volumes and bind sources a numeric non-root or remapped service needs), re-validate the installed files, check every bind source without following symlinks and record its kind (creating missing ones as directories), then `docker compose up -d` with overlay. Every later start (upgrade, container update, `recover`, `resume`, `restore`) repeats the check against that record first, and runs only the local images the deploy built and pulled: no start pulls or builds (`--pull never --no-build`); a missing image refuses the start; see TRUST_MODEL.md, "Container Escape and Root Restarts"
11. Reload Caddy -- a graceful reload (the containers were recreated in step 10, so the project restarts). A config Caddy rejects fails the deploy (see "Config Generation"); a reload that fails for another reason, such as Caddy not running, is only a warning
12. Smoke test -- first wait (90 s at most) for the containers that declare a healthcheck, then run each service's smoke script inside its containers; while it fails and some service has no healthcheck it is retried for about 60 s (PROJECT_CONVENTIONS.md, "When the smoke test runs after a start"). A failure fails the deploy, except on a project's first deploy, where it is only a warning
13. Record state -- write deploy state JSON atomically
14. Log the deployment -- append to boxmunge operational log

A bundle that fails validation stays in the inbox (it is not moved to `.consumed/`) and the command exits non-zero: 3 for a compose hardening rejection, 1 otherwise. `stage` uses the same unpack and validate steps, then moves the release into its own tree, `.releases/staged/`, instead of installing it; it takes no snapshot.

If any step fails, the deploy stops and reports the failure. No automatic rollback -- the operator or agent decides what to do next.

A CVE-quarantined project still takes a deploy, a stage or a promote, because that is how a fix ships. Before anything starts, every image the release would run is scanned; a quarantine-level finding refuses the release, and a production release that passes its smoke test lifts the quarantine (CVE_POLICY.md).

Steps 5 to 10 of a bundle deploy, and every bundle rollback, run inside an install transaction (`release_txn`, `.releases/install.json`). It records the release being installed, the one it replaces, the snapshot that pairs with it, and the phase reached: `committed`, `previous_kept` (the keep moves the old rollback target to `previous.superseded/` rather than deleting it), `installed`, `hook_started` and `switching` (a rollback has `data_restored` instead of `previous_kept`). Each phase is written durably before or after the step it names, so a rerun resumes from it with the same snapshot; `prod-deploy <project> --abandon` undoes it before `hook_started`, through its own durable checkpoints so a rerun after a crash finishes it; a different deploy fixes forward and inherits the rollback pairing and what the attempts it replaced may have done (a hook that ran, containers that started), so it cannot be abandoned once data may have changed. While it is open, `compose_guard` refuses every production start except the one passing the transaction's id, so an upgrade restart or `resume` cannot start a half-installed release. The record also holds the hashes of `live.json` and `previous.json`; a mismatch none of its own steps explains marks it stale, and nothing is resumed automatically.

### Staging Flow

`stage <project>` uses the same unpack, validate, user and config steps on its own tree and starts staging at `staging.<host>` for each manifest host; it takes no snapshot, opens no install and runs no pre-deploy hook (promote does, as a full install). After verification:

- `promote <project>` -- deploys the staged release to production, then tears down staging
- `unstage <project>` -- tears down staging and drops the staged release; production is not touched

The staged release lives in its own tree, the slot `.releases/staged/`: `release/` is the staged
release, staging's compose files sit beside it, and `meta.json` records the stage (its ref, an id,
and whether it is `starting`, `ready`, or `retired` once promoted). Staging containers run from `release/`
(`--project-directory`); production's project directory is never written by a stage. A stage that
fails after the slot is in place is torn down the same way unstage does it, and a re-stage that
fails tears everything down too.

---

## Secrets Storage

Secrets are managed via `secrets` and stored in env files:

- **Project-level secrets** -- stored in `projects/<project>/secrets.env`, injected into containers via the compose overlay
- **Host-level secrets** -- stored in `config/secrets.env`, available to all projects, managed with `secrets --host`

Secrets are never edited manually. The CLI handles file creation, permissions, and format.

`project.env` (which ships with the bundle) is for non-secret configuration. `secrets.env` (CLI-managed) is for credentials and sensitive values. Both are injected via the generated compose overlay.

---

## State Management

Operational state is stored as JSON files under `/opt/boxmunge/state/`:

- `state/health/<project>.json` -- last check time, status, consecutive failure count, alert state, failure reason
- `state/deploy/<project>.json` -- current ref (the bundle name, e.g. `myapp-2026-10-13T101500123456`, or the git commit), deploy timestamp, pre-deploy snapshot filename, recent history, a `data chown` snapshot pending for the next deploy, and the restart policies `data chown` holds at "no" until boxmunge starts the service again
- `state/backup/<project>.json`, `state/backup-sync.json` -- what the snapshots on disk do not show: a continuing backup or sync failure and its cause, a night a project was rightly skipped, the last off-site copy, and which alerts the operator was sent (freshness itself is read from the snapshot names in `backups/`)
- `state/recovery/<project>.json`, `state/rehearsal-schedule.json` -- what the project's off-site backup rehearsals showed (the last result, the last pass, a failure that stands), and whether the weekly run is on, for the box and for each project. `state/rehearsal/<project>/<id>/` exists only while a rehearsal runs or is still to be cleared up
- `state/self-test.json` -- the self-test's last result, the last pass, a failed restore that stands, and the run in progress
- `<project>/.releases/staged/meta.json` -- the staged release (id, ref, state); there is none while nothing is staged

All state writes are atomic: the new content is written to a temporary file in the same directory, then renamed into place with `os.rename()`. This prevents partial reads if a check or deploy runs concurrently.

---

## Backup Model

Projects declare their backup type in `manifest.yml`:

The type is a free-form label (a non-empty string). Examples: `postgres`, `mysql`, `files`, `db-dump`, `custom`. `none` means no backup; no other value changes behaviour.

For every type other than `none`, boxmunge runs the manifest's own `dump_command` and `restore_command` inside the `backup.service` container, and both are mandatory (`backup.service` too, unless the manifest has exactly one service). boxmunge refuses a manifest with a backup type but no restore command -- a backup you cannot restore is not a backup.

Backup flow:

1. Run the dump command from the manifest, with a 10-minute limit (on overrun or interruption its processes are killed inside the container). Its output goes to a private (0600) `.dump-*` file in the project's `backups/` directory: the plaintext touches disk until step 2 finishes
2. Encrypt with age using the backup key, then remove the plaintext dump (also on any failure or timeout)
3. Publish as `<project>/backups/<project>-<YYYY-MM-DDTHHMMSS>-<unique>-<kind>.tar.gz.age` (UTC; `<unique>` is eight random hex digits), by linking the finished file to that name, which fails rather than replace a stored snapshot. Kind is `nightly`, `predeploy`, `preupdate`, `manual`, `prerestore` (restore's safety snapshot), `premigrate` (before a user-namespace migration) `prechown` (`data chown`, before it stops the service) or `prepause` (`pause`, before it stops the project)
4. Prune local archives of the same kind beyond that kind's retention count (see OPERATIONS.md)
5. Log the backup

Off-box sync uses `rclone copy` to push encrypted archives to the configured remote. It never mirrors local deletions, so the remote is an archive rather than a mirror of local retention; with `backup_remote_max_age` set, it expires snapshots older than that after a successful copy (keeping each present project's newest, and expiring a project this box deleted fully). Since archives are encrypted before leaving the box, the remote is untrusted storage.

---

## Health Checking

`check <project>` (and `check-all`, which the health timer runs) judges a project by its smoke tests: each service that declares `smoke:` has its script run inside every one of its running containers (`docker exec ... sh <script> <service>`, 60-second limit). The exit codes are graduated:

| Exit code | Meaning | boxmunge response |
|-----------|---------|-------------------|
| 0 | Healthy | Clear any failure state; send a recovery alert if a failure alert was sent |
| 2 | Critical failure | Alert immediately (priority 1), remove the project's containers (`compose down`), enter `critical_stopped` state |
| any other (including a timeout) | Warning | Alert after `health.alert_threshold` consecutive failures (default 3, in `boxmunge.yml`); re-alert if the message changes |

Every container is checked: a warning in one does not skip the rest, and the check reports the most severe result, a critical one ending it at once. A smoke that cannot be run at all (no running container, a container that is gone or stopped, a script that is missing from the container or unreadable there, a `docker exec` that cannot start it) counts as a warning, never as critical. That is told by whether the script was started: the command boxmunge runs in the container prints a marker on stdout just before it hands over to the script, so a failure without the marker is "could not run" whatever the exit status (`docker exec` exits 1 for a gone or stopped container, 126 or 127 when it cannot start the command), and what the script writes on stderr never changes the verdict. A script that was started and itself exits 126 or 127 is an ordinary warning that names the status as the script's own. A script that passes its limit, or whose check is interrupted, is killed inside the container with every process it started (`service_exec`), and the warning says so if that could not be confirmed. In a container run without an init process, the killed processes' entries stay listed until the container restarts (nothing collects them, and they count toward the pids limit); the warning says that as well. A warning within 60 seconds of a deploy or resume is logged but not counted.

A project in `critical_stopped` state will not restart automatically. It stays down until `recover <project>` (the same build), or a later deploy, rollback or resume starts it again.

`health` is the platform-wide audit (Docker, Caddy, timers, permissions, CVE and update state); it is separate from the per-project checks.

---

## Automation

Recurring operations run via systemd timers:

| Timer | Schedule | Command |
|-------|----------|---------|
| `boxmunge-health.timer` | Every 5 minutes | `check-all` |
| `boxmunge-backup.timer` | Daily at 02:00 | `backup-all` |
| `boxmunge-backup-sync.timer` | Daily at 03:00 | `backup-sync` |
| `boxmunge-maintenance.timer` | Daily at 02:30 (up to 30 min jitter) | `security scan`, then `container-update`, in one unit |
| `boxmunge-kev-watch.timer` | Every 30 minutes (up to 2 min jitter) | `security kev-watch` |
| `boxmunge-docker-patch.timer` | Every 15 minutes; acts once a night inside `host_patching.window` (default 05:00-06:00) | `docker-patch` |
| `boxmunge-auto-update.timer` | Every 4 hours (up to 30 min jitter) | `auto-update` |
| `boxmunge-audit-rotate.timer` | Monthly, 00:15 on the 1st | `_audit-rotate` (as root: rotates the append-only audit log) |
| `boxmunge-rehearsal.timer` | Thursdays at 13:30 (up to 1 h jitter) | `rehearse --scheduled` (one project a week, once `backup_remote` is set) |
| `boxmunge-log-retention.timer` | Daily at 04:30 | `retention-apply` (as root: bounds the box's logs by `logging.max_age`; nothing while it is unset) |
| `boxmunge-self-test.timer` | Tuesdays at 13:30 (up to 1 hour jitter) | `self-test --scheduled` (as root: backs up, wipes and restores a built-in test project; nothing with `self_test: {weekly: false}`) |

Three units have no timer. `boxmunge-autofix.service` (`security autofix-queue`) patches the urgent known-exploited findings a scan queued. The nightly scan, the KEV watch and a supervisor's single-project scan start it when they queue a patch, without waiting for it. It runs as root with a 6-hour limit, outside the scans' own units, and takes no lock beyond each project's own.

`boxmunge-access-render.service` (`access render`, as root) writes deploy's SSH keys from the access file. The gate starts it after a request for access is approved with a passkey, and waits up to 10 seconds for it, because the gate's own unit cannot write in a release slot. If it fails, the approval stands, and the page and a notice name the command that writes the keys: `sudo boxmunge-server access render`.

The third is the job runner, `boxmunge-jobs.service` (`boxmunge-server _job-runner`, as deploy), which runs the jobs the action API queues. `boxmunge-jobs.path` starts it whenever `state/jobs/queue/` holds a record (`DirectoryNotEmpty=`), and at boot; the service has no `[Install]` of its own. The runner starts each queued job as its own worker process (`boxmunge-server _run-job <id>`). It exits once the queue is empty, and systemd checks the directory again when it stops, so a job queued while it was exiting starts it again. It also exits once a worker exits 75: an upgrade held the jobs gate, and the job was left queued so that the restarted runner runs it on the newly installed code. A worker that exits with any other code without claiming its job has that job failed by the runner, never retried. One unit, not a template, keeps two runners from running at once. A stop signals every worker (the default `control-group` kill mode), with 5 minutes to finish (`TimeoutStopSec=300`). A runner that keeps failing to start is rate-limited at 20 starts in 10 minutes (`StartLimitBurst=20`, `StartLimitIntervalSec=600`). The path unit then fails, and the `jobs-runner` health check reports it as an error with the commands that start it again. Install makes `state/jobs/` and `state/jobs/queue/` (deploy, 0750) and the jobs gate `state/jobs/gate.lock` (deploy, 0660) before it installs the units (`bootstrap/jobs-dirs.sh`). Each slot's record of its release's units includes its path units, so a rollback by the 0.12 shim to a release without the job runner disables and removes `boxmunge-jobs.path` (and stops and removes `boxmunge-jobs.service`). 0.11.11's shim knows only `.service` and `.timer` units, so a rollback it runs, or a downgrade (`force-target 0.11.11`: `target` refuses an older release), leaves `boxmunge-jobs.path` behind. After such a rollback the 0.12 shim's heal removes it at its next `check-probation`; after a downgrade nothing does. To downgrade:

1. Clear the job queue. The upgrade waits for running jobs, but a queued job is left in `state/jobs/queue/`, and 0.11.11 has no runner, so it never runs. Stop queueing jobs, and wait until `boxmunge jobs --running` prints `No queued or running jobs.`
2. Run the downgrade as `supervisor`: `sudo /opt/boxmunge/bin/boxmunge-upgrade force-target 0.11.11`.
3. Check that `state/jobs/queue/` is empty. A record still there was queued after step 1 and will never run, and 0.11.11 has no `job` command. Read it (`sudo cat /opt/boxmunge/state/jobs/queue/<id>.json`: its `action` and `params`), remove it (`sudo rm` the same path), and run its action with the matching direct command (`backup`, `prod-deploy` and the rest).
4. Remove the path unit: `sudo systemctl disable --now boxmunge-jobs.path; sudo rm /etc/systemd/system/boxmunge-jobs.*`. Nothing on 0.11.11 writes the queue, so once it is empty the unit is inert, but nothing removes it.

The other autofix findings are patched in the maintenance window. These are fixable OS-package findings that are not known exploited and that the posture alerts on (`relaxed` patches at `balanced`'s threshold). `container-update` visits every deployed project with `security.autofix` on, whether or not its container updates are switched on, and even when its own run stops early (a failed Caddy update, a configuration error) or finds another `container-update` running. It patches what that night's scan stored, with the site up and 30 minutes per project, after the project's own container update and under the same project lock (`commands/autofix_nightly.py`). When the update brought in an upstream image that already fixes a CVE, the digest says so. A failed update holds the patch back only when it may have left the project on other images: a recreate that was not rolled back healthy (the update pulls by digest, so no tag moves). No patch starts in the last 40 minutes of a 3-hour window counted from the start of `container-update`; the projects it does not reach are deferred to the next night. Nothing is patched during upgrade probation (even on a forced run). Nothing is patched for a project that is quarantined, paused, migrating or stopped by the health monitor. Nothing is patched for a project with an urgent patch queued or an interrupted run's journal left, since the autofix unit handles those. A paused project, or one another operation holds, is listed as skipped. Each run sends one quiet digest, with one line per project: patched, already fixed, could not patch, skipped (and why), or deferred. A failed patch whose rollback did not finish is alerted at high priority instead.

Container update leaves a service that runs a patched image alone, so before patching, the nightly run catches each such service up with its upstream (`commands/autofix_upstream.py`). This happens for a project whose container update ran to the end, under the same lock and inside the same window. The image the release names for the service is pulled: its approved digest, which container update may just have moved after the cooldown. If it is still the image the patch was built from, the patch stays and nothing is reported. A new image is scanned as the deploy guard scans a release. Before anything changes, the pre-update backup is taken when the project declares one. If the new image is free of every CVE the patch fixed and brings no new quarantine-level finding, the patch is dropped, the service runs the upstream image, and the project must come back healthy (otherwise the patch is put back). The switch is journalled like a patch, so if it is killed, the autofix unit undoes it. If the new image still needs patching, it is patched again from that new image, never from the old patched one. The digest lists services switched to upstream, re-patched on new upstream, and those that could not be caught up. A service built from the project's own Dockerfile is not caught up this way: only a deploy brings a new build. The deploy guard also refuses any release, a rollback included, whose images carry a CVE autofix patched in the running release, until the fix is in the repo.

All timers but the KEV watch, the Docker patch check, the rehearsal and the self-test use `Persistent=true` so a missed run (e.g., server was rebooted) executes on next start rather than being silently skipped. A missed KEV watch tick is not replayed: the next one comes within half an hour. Nor is a missed rehearsal or self-test, which would otherwise start at boot. A new `Persistent=true` timer with no record of a last run fires as soon as it starts, so a platform upgrade only enables the timers before its slot swap, and `upgrade --apply` starts them last, on the new release's code.

Host security patching is handled by unattended-upgrades, configured to install security updates automatically and reboot during a configurable maintenance window (default 04:00). Because an enabled service proves nothing about updates arriving, the `auto-updates` health check and every `auto-update` run look for evidence (a recent successful `apt-get update`, a recent successful `unattended-upgrade` run, successful apt-daily runs), and `auto-update` sends a Pushover alert when it is missing. unattended-upgrades covers the OS's packages only: Docker Engine, containerd/runc and the Docker CLI plugins come from Docker's repository and are patched by `docker-patch` in the nightly window, each within its installed major version, with the daemon restart sequenced around the projects and verified afterwards (OPERATIONS.md, "Docker patching"). The operator can hold them (`host_patching.docker: manual`, with `accept_unpatched_docker: true`); `health` warns while an update is pending.

`doctor` and the `timers` health check verify that every timer above is active; the `jobs-runner` health check verifies the job runner's path unit.

---

## System Container

The `boxmunge-system` container encapsulates risky tooling:

- `age` — backup encryption/decryption
- `rclone` — off-box backup sync

This provides blast-radius containment — a compromised tool binary can't touch the host filesystem beyond its bind mounts. The container runs read-only, with no capabilities, as the `deploy` user's uid:gid. `install.sh` writes them to `/opt/boxmunge/system/.env` from `id -u deploy` and `id -g deploy`; boxmunge refuses to use a container running as any other uid.

Its mounts are fixed: `projects/` read-write at `/projects`, `config/backup.key` read-only at `/config/backup.key`, and `config/rclone/` read-only at `/config/rclone`. Every path boxmunge hands to age or rclone must sit under one of these mounts, or the operation fails before the tool runs.

There is no host fallback. If the system container is missing, stopped, or mounted for a different boxmunge root, backups, restores, `test-restore` and `backup-sync` fail with an error saying how to start it, and `health` reports an error.

## Per-Project Container Hardening

Beyond the platform containers above, boxmunge applies a silent hardening layer to every user service at deploy time.

The `default` profile (applied when no `security:` block is present) injects into the generated `compose.boxmunge.yml`:

- `security_opt: ["no-new-privileges:true"]` — blocks setuid / file-cap escalation inside the container
- `init: true` — Tini for signal handling and zombie reaping
- `pids_limit: 512` — caps fork bombs and exec storms
- `cap_drop` of 14 dangerous Linux capabilities (`NET_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `SYS_RAWIO`, `SYS_TIME`, `SYS_BOOT`, `MAC_ADMIN`, `MAC_OVERRIDE`, `MKNOD`, `AUDIT_WRITE`, `WAKE_ALARM`, `BLOCK_SUSPEND`, `LEASE`, `NET_RAW`). Docker already withholds most of them; three (`MKNOD`, `AUDIT_WRITE`, `NET_RAW`) are in its default grant and are removed only by this list
- `read_only: true` and a `/tmp` tmpfs, for services the manifest declares
- the decided `user:` (10001:10001 for a `build:` service whose image sets no non-root `USER`)

A project whose registry images run as root needs `security.user` declarations (or a compose `user:`, or `profile: off`) before its next deploy (`boxmunge doctor` lists them); everything else applies with no edits.

### Relaxation

Projects that need a specific protection eased declare a `security:` block in `manifest.yml`. Project-level applies to every service; per-service blocks override. Strongly preferred is keeping `profile: default` and tweaking the single field that needs relaxing (e.g. `cap_add: [NET_RAW]`, `pids_limit: 2048`).

A last-resort `profile: "off"` requires a non-empty `reason` and triggers repeated `[WARNING] SECURITY OFF` deploy-time output.

### compose_validate

Before configs are written, `compose_validate.py` (added in v0.5) inspects the project's user-authored `compose.yml` and rejects any keys that would defeat the hardening floor — e.g. `privileged: true`, `cap_add: [SYS_ADMIN]`, `security_opt` overrides that re-enable privilege escalation — or reach another project. It checks the resolved model from `docker compose -p <project> config` (interpolation, `.env`, `extends`, `include` applied), and the literal files for `include`/`extends`/`env_file` paths leaving the project. This runs at stage, deploy and upgrade time and before every start (`compose_guard`: resume, recover, restore, container-update, security resume, promote), so the floor cannot be silently sidestepped from the user side. The overlay generator reads the same resolved model, so services that arrive through `include:` are hardened too.

### Where it fits in the deploy flow

At step 3 of the deploy flow above, and again before every start, boxmunge runs `compose_validate` on the user's `compose.yml`. At step 9 it resolves the effective security posture per service (profile + project overrides + service overrides + cap_add subtraction) and the decided user, and emits them into `compose.boxmunge.yml` so `docker compose up -d` applies them.

See `TRUST_MODEL.md` for the threat model and `agent-help security` for the runtime introspection command.

### Writable surface abstraction (v0.9, schema v3)

The v0.8 read-only-rootfs default left operators reaching into compose syntax (`tmpfs:`, `volumes:`, named-volume top-level blocks) whenever an app needed writable paths beyond `/tmp`. v0.9 lifts that into the manifest as a `writable:` block, so operators describe *what their app writes to* rather than *how docker should mount it*.

Two new pure modules carry the logic:

- `src/boxmunge/writable.py` — schema validation, three-state classification (`default` / `manifest-managed` / `externally-managed`), translation helpers, display helpers (`describe_state`, `writable_json`).
- `src/boxmunge/writable_diagnostics.py` — read-only-fs log scanner + hint formatter + post-deploy orchestration (`run_post_deploy_diagnostics`, `enrich_failure_with_writable_hint`).

Hard cutover, no coexistence layer. Compose-side `tmpfs:` or named-volume references for a non-external service are rejected at deploy time by `compose_validate` with a three-option migration message. The boxmunge overlay generator (`compose.py:_build_service_override`) reads the manifest's `writable:` block, translates to compose tmpfs/volumes, and emits top-level named-volume declarations.

Three deploy-time visibility signals fire whenever relevant:

- `[WARNING]` per service for `read_only: false` in user compose (no more silent v0.8 override)
- `[INFO]` per service for `writable.external: true` in manifest
- `[HINT]` per service for read-only-fs errors in the first 8s of container logs after `compose up`

The 8s post-up scan runs from `commands/deploy_steps.py` via a module-level `_sleep_fn` indirection that the test conftest replaces with a no-op to keep the unit suite fast. Smoke-failure messages are similarly enriched via `enrich_failure_with_writable_hint`. `boxmunge logs <project>` (non-follow) appends a one-block postscript when the captured buffer contains matching errors.

See `agent-help writable` and `PROJECT_CONVENTIONS.md` for the schema reference.

## Platform Validation

- `self-test` — deploys a canary project, exercises backup/restore, tears down. Proves the pipeline works. Also runs weekly by itself.
- `health` — non-destructive audit of Docker, Caddy, containers, permissions, config drift, hardening state, and recent errors.
- `upgrade` — stash current state, migrate manifests, regenerate configs (paused and quarantined projects keep
  their maintenance page and get a new overlay, but are not restarted), restart, health check. It does not run the
  self-test, which has its weekly run; only `boxmunge upgrade` called directly, not through the upgrade shim, does.
  `upgrade --dry-run` renders all of this in memory and writes nothing.
  A failed gate (config regeneration, Caddy reload, restart) fails the upgrade; it is never reported
  as a warning followed by "Upgrade complete".
  The apply first rewrites the latest stash without the symlink members an older release wrote (a git
  project's links into `repo/`), so a rollback's `stash restore` cannot abort on them: it writes a verified copy
  beside the original and renames it over it, and on any failure leaves the original and alerts. Before a
  rollback swaps back, the release being rolled back from tears down every staged release
  (`staging-teardown-all`), since an older release does not know `.releases/staged/`. The same command first
  writes the access files a release before 0.14.1 reads (`access/downgrade.py`).

## CVE Policy Module

Beyond per-container hardening, boxmunge runs a CVE policy engine that scans deployed images and quarantines projects whose findings meet their posture's quarantine gate (under the default `balanced`, only a CVE on CISA KEV); a `balanced` quarantine is lifted at the first scan that finds nothing quarantine-level and nothing on KEV.

- **Where it sits** — runs first in the nightly `boxmunge-maintenance.timer` unit at 02:30 (up to 30 min jitter), ahead of the container update, on demand with `security scan [<project>]`, and in `security resume`, which re-scans before lifting a quarantine. An ordinary deploy, stage or promote does not scan; only a quarantined project's release is scanned before it starts (see "Deploy Flow"). Lives in `src/boxmunge/cve/` (scanner, policy, quarantine, suppressions, alerting, scan_state, kev, relevance, breaker) plus the orchestrating `commands/security_*.py`.
- **Inputs** — Trivy's vulnerability DB (refreshed before each scan), the CISA KEV catalog (fetched from an ordered list of sources, CISA's feed and then its GitHub mirror by default, and cached in `state/kev/` with the source that answered), the project's `manifest.yml` (`security.posture`, `dangerously_disable_quarantine`, hardening fields), the project's `security/suppressions.yml` if present, and the host-scope `config/suppressions.yml`.
- **Outputs** — per-project `state/scans/<project>.json` (the durable record), quarantine actions (maintenance Caddy fragment, then `compose stop`, with a critical Pushover alert) and their lifts (`commands/quarantine_lift.py`, shared with `security resume`), alerts for findings that do not quarantine, and structured `log_operation` entries under `cve-scan` / `cve-suppress` / `cve-quarantine` components. A circuit breaker holds new non-KEV quarantines when one scan would quarantine a large share of the fleet at once, alerting instead, until the operator runs `security scan --apply-held` (state in `state/cve-breaker.json`). Suppression expiry warnings are sent once each, recorded in `state/cve/suppression-notices.json`.
- **Per-project scan budget** — each project gets a 600-second wall-clock budget across its image scans. Exceeding it skips remaining images (logged at WARNING) and resumes on the next tick.

See `agent-help cve` (CVE_POLICY.md) for posture tiers, hardening penalty, suppression schema, recovery flow, and alerts.

---

## Jobs and the audit log

An operate action through the action API (`project.deploy`, `project.backup`, `project.stage` and the rest) is a job: `invoke` checks the call, writes the `accepted` audit record with the job's id, and publishes the job durably into `state/jobs/queue/`, then returns at once (202 over HTTP). `boxmunge job run`, `job show` and `jobs` are the operator's front end to the same path. `boxmunge-jobs.path` starts the runner (`boxmunge-jobs.service`) whenever the queue holds a record; it starts one `_run-job` worker per job, at most 4 at once and one per project. The worker holds the jobs gate shared, claims the job, waits up to 2 minutes for the project lock, runs the action with its output captured as the job's events (`state/jobs/<id>.events.jsonl`), then finishes the record into `state/jobs/<id>.json` and writes the outcome audit record. Publish, claim and finish each sync before returning, so a crash leaves one of three states, each with one recovery: a queued job runs once; a claimed job whose worker is gone fails `worker_lost` and is never re-run (its alert names the way out); a finish cut off mid-move is completed. An upgrade takes the gate exclusively, so it waits for running jobs and new jobs are refused while it runs. See OPERATIONS.md, [Jobs](OPERATIONS.md#jobs) and [Upgrades and jobs](OPERATIONS.md#upgrades-and-jobs).

Every call through the action API that changes something, job or not, is recorded in `logs/audit.jsonl`. Install seals the log append-only (`chattr +a`), root rotates it monthly (`boxmunge-audit-rotate.timer`, 12 archives kept), and the `audit-log` health check reports an unsealed log as an error, or a warning on a host recorded as unable to set the attribute. See OPERATIONS.md, [The action audit log](OPERATIONS.md#the-action-audit-log).

---

## Application Identity

Opt-in. A box where no manifest has an `identity:` block has none of the following: no containers, no Caddy site, no timers' work and no state. IDENTITY.md is the user guide; this is the structure.

### Components

One signed, digest-pinned image runs as three containers (compose project `boxmunge-idp`), started in order:

| Container | Role | Network | Can write |
|---|---|---|---|
| `signer` | Holds the realms' signing keys and signs tokens on request | none (a Unix socket) | its own `keys` directory |
| `admin` | The only writer of configuration, journal and witness; applies realm changes; the only thing that opens the admin socket | none (a Unix socket) | `config`, `journal`, `witness`, `data`, `export` |
| `front` | Serves sign-in pages, OIDC endpoints and the gate check | `boxmunge-idp-ingress` only | `data` (users, sessions) |

All three run read-only, with every capability dropped, no new privileges and fixed memory and process limits. On amd64 each also runs under a seccomp profile measured for its role, which allows only the system calls that role makes; on arm64 they run under Docker's default profile. Caddy and `front` are the only members of `boxmunge-idp-ingress`; project containers cannot reach the identity service.

### Where each concern lives

| Concern | Mechanism |
|---|---|
| Realm changes | Only through a root helper, run by deploy with `sudo` and validated verbs. The helper reads the release's manifest, which deploy can write. It validates every field (D-I), derives everything else itself, and refuses `auth_host` and realm moves. Within those rules a deploy user can join a named realm on its auth host, declare roles, declare redirect paths on the project's own hosts, and gate routes. It cannot reach the admin socket any other way, and the action layer only calls the helper. |
| Gate | Caddy `forward_auth` to `front`, generated per gated route into the project's site (production and staging). Caddy removes client-supplied forwarding headers first, overwrites `X-Forwarded-For` with one address, and presents a proxy token read from a root-only mount (`caddy/idp/proxy-token`). The token is never written into a deploy-readable site file. Gate cookies are stripped from requests to the app and from the app's responses. |
| Auth-host site | A root-owned Caddy site per auth host serves only `/r/*` to `front`; everything else is `404`. Auth hosts are reserved hosts. |
| Deploy hook | Beside the app-keys step in `release_config`, a project with `identity:` ensures its realm and client **before** Caddy is written; a failed ensure fails the deploy. Membership changes are staged, applied, activated and committed only once the deploy is recorded healthy. |
| Membership | `config/identity/realms.json`, derived and rebuildable (`identity reconcile`), never backed up. |
| Secrets | Written by root into `identity.env`; the IdP returns a secret exactly once. |

### Request paths

```
Browser -> Caddy -> forward_auth -> front (gate check: 200 | 302 | 401 | 403 | 503)
                 \-> app (only after 200; gate cookies and forwarding headers removed)

Browser -> Caddy (auth host, /r/* only) -> front -> signer (token signing)
App     -> Caddy (auth host) -> front   (OIDC code exchange, refresh, userinfo)
```

### Boundaries

- **Two separate trust domains.** The dashboard gate and plugin sessions are unchanged and share nothing with identity. The identity service authenticates only the users of apps.
- **Fail closed.** The gate never answers `200` on an error. If front or its network is unavailable, gated routes answer `503`; ungated routes are unaffected.
- **Upgrades.** The identity image changes only by a boxmunge release (pinned digest, signature verified on the box). See IDENTITY.md, "Upgrades and rollback".

---

## MCP Server

boxmunge exposes a subset of its command set via the Model Context Protocol (MCP) over SSH stdio transport. AI agents connect by running `mcp-serve` via SSH and speak the MCP protocol over stdin/stdout.

- One server process per SSH connection (no shared state)
- Runs as deploy, like the restricted shell. Every tool corresponds to an allowlisted shell command
- `upgrade` takes the shell's path: `sudo -n boxmunge-upgrade auto` (or `target <version>`), so it gets
  the same signature check, venv swap, probation and rollback. It never upgrades in-process
- Destructive tools `restore` and `rollback` refuse to run unless called with `confirm: true`, and `project_delete` unless called with `yes: true`
- Structured JSON responses with success/exit_code/data/messages. `messages` holds the command's
  stdout and stderr in order, so `ERROR:` lines reach the agent
- The protocol uses private copies of the original stdin/stdout. Inside the server, fd 0 is
  `/dev/null` and fd 1 is stderr, so nothing a tool runs (docker, git, a stray prompt) can read
  from or write into the JSON-RPC stream
- No additional network ports or attack surface
- No telemetry: the server removes the OpenTelemetry tracing that the `mcp` SDK installs by
  default, so it records no spans and sends nothing anywhere
- Serves agents on MCP protocol versions 2024-11-05 through 2025-11-25 (the `mcp` 1.x clients)
  and 2026-07-28
