# boxmunge Project Conventions

This document defines the contract a project must fulfil to work with boxmunge. Every project hosted on a boxmunge server must conform to these conventions. boxmunge uses these conventions to deploy, proxy, monitor, back up, and restore projects without per-project configuration in the framework itself.

---

## Project Directory Layout

Each project lives at `/opt/boxmunge/projects/<project-name>/`. The directory structure is:

```
/opt/boxmunge/projects/<project-name>/
  manifest.yml                 # Declares what boxmunge needs to know
  compose.yml                  # Project-authored Docker Compose file
  compose.boxmunge.yml         # Auto-generated overlay (do not edit)
  project.env                  # Non-secret config (ships with a bundle; see below for git)
  secrets.env                  # CLI-managed secrets (boxmunge secrets)
  caddy.override.conf          # Optional: operator-placed Caddy config override
  boxmunge-scripts/
    smoke.sh                   # Health check (strongly recommended; 755)
  backups/                     # Managed by boxmunge
  data/                        # Persistent volumes (managed by project)
  repo/                        # Git clone (source: git projects only)
  .releases/                   # Managed by boxmunge: previous/ (rollback target),
                               # staged/ (the staged release), live.json, install.json
```

### What a bundle may contain

A bundle carries the project's code and configuration: `manifest.yml`, `compose.yml`, `project.env`,
`boxmunge-scripts/`, build contexts, and anything else the project needs.

Each bundle deploy makes the project's code exactly the bundle: a file or directory the previous
release had but the new bundle does not is removed (it stays in the previous-release copy that
`rollback` restores). So anything the project needs on the server, including `project.env`, must
ship in every bundle. Server-owned entries (below), data directories (any directory a release has
bind-mounted read-write, see below), and `-staging` copies of data directories are never
touched by a deploy (`unstage` removes the copies of directories production no longer mounts).

Some entries belong to the server, and a bundle that carries any of them is refused before anything
on the server changes (`ERROR:` naming each entry, exit 1):

| Entry | Why the server owns it |
|---|---|
| `secrets.env` | Secrets are managed on the server with `secrets set` |
| `security/` | CVE suppressions and their audit history, managed with `security suppress` / `unsuppress` |
| `data/` | The project's live data |
| `backups/` | Encrypted snapshots |
| `caddy.override.conf` | Used verbatim as the project's Caddy config, so only an operator places it, on the server |
| `repo/` | The clone of a git-sourced project |
| `.releases/`, `compose.boxmunge.yml`, `compose.boxmunge-staging.yml`, `compose.staging-base.yml` | Written by boxmunge itself (the last two only by a 0.10.1 stage) |
| any top-level `<name>-staging` (`foo-staging/`, `app.db-staging`) | Reserved for staging's copies of the project's entries: staging's copy of `./foo` is `foo-staging`. Rename it |

The archive itself must hold exactly one top-level directory (the project), and only regular files,
directories and links. A link must resolve inside the project directory: a bundle with an absolute
link, a link that climbs out of the project (also through a chain of other links), a link with `..`
anywhere but at the start of its target (`sub/../x`), or a device, FIFO or sparse-file entry
(`boxmunge bundle` writes none of these) is refused with an `ERROR:` naming the entry. Links are installed as links and are never followed.

A bundle may expand to at most 4 GiB (a hard link counts as the file it links to), hold at most
100,000 entries, have no entry path of more than 64 components (top directory and name included), carry no single file over 2 GiB, hold nothing beneath
a link, and carry no extended (PAX or long-name) header over 1 MiB (128 MiB of them in all). These
are checked as the archive is read, before anything is extracted. A bundle over a limit is
refused with an `ERROR:` that names the limit. Leave build output, dependencies and data out of it with
`.boxmungeignore`.

An empty `data/`, `backups/` or `security/` directory (or one holding only empty `.gitkeep` / `.keep`
files) carries nothing; it is ignored with a `NOTE`.

**Bind-mounted directories.** A project directory that `compose.yml` bind-mounts **read-write** is a
data directory: `./uploads:/srv/uploads`, a long-syntax `type: bind` mount without
`read_only: true`, or an absolute source inside the project directory. A deploy never removes a data
directory or copies it into the previous release, and a bundle that ships content for one is
refused, because boxmunge cannot tell seed data from code that was mounted without `:ro`. Ship at
most an empty placeholder for it. A directory bind-mounted **read-only** (`:ro`, or
`read_only: true`) is code or config: it ships in the bundle and is updated on every deploy like any
other file. If boxmunge cannot read the live `compose.yml` well enough to tell which directories
hold data, the deploy is refused before anything changes.

A top-level `pre_deploy` program or first script argument (for example `python3 manage.py
migrate`), or a Python module command (`python3 -m app.migrate`), makes the project top level
hook code. Keep read-write bind sources under `./data/`; other top-level entries must be
read-only. Alternatively, put the hook and its code in a dedicated subdirectory. Explicit hook
code under `data/` is still refused read-write. Host commands run with `PYTHONSAFEPATH=1` and
`PYTHONDONTWRITEBYTECODE=1`: install Python hook packages and dependencies into the interpreter's
environment instead of relying on the script directory being added to its import path.

Once a directory has been a data directory it stays one, even after a later release drops the
mount (the same holds for a bind-mounted file): boxmunge records it in
`.releases/data-dirs.json`, and no deploy, stage or rollback removes, overwrites or copies it. A
deploy whose release no longer mounts it prints a `WARNING` naming it and logs one. A bundle that
ships content under that name is refused while the server's copy holds data. Deleting retired data
is a deliberate step: when no release in use or kept for rollback needs it, an operator removes it
on the server (`rm -rf /opt/boxmunge/projects/<project>/uploads`), and the next deploy forgets it.
An empty data directory nothing mounts is forgotten too. If `data-dirs.json` is unreadable or has an
unknown `version`, deploys are refused until it is restored.

A project deployed before boxmunge kept this record starts it on its next deploy, stage, promote or
rollback, also from the compose files of the releases kept in `.releases/` (a mount the live release
already dropped may survive only there). A directory the live release only reads (mounted read-only,
nothing shipped for it but an empty placeholder) stays data. One the live `compose.yml` mounts
read-only and the new bundle ships content for becomes code, but its old contents may be an older
release's data, so the deploy first moves them to `.releases/retained/<dir>-<UTC time>/`, prints a
`WARNING` with the path and logs it; delete that copy with `rm -rf` once nothing needs it. Deploys
never touch `.releases/retained/`. If a deploy is refused because a kept release once mounted a
directory read-write that is code now, write `data-dirs.json` yourself listing only the directories
that really hold data (`{"version": 1, "data_dirs": ["uploads"]}`, or an empty list) and deploy again.

**Turning a read-write directory into code takes two releases.** The running release's containers
keep running through a deploy's image build and its `pre_deploy` hook, until `compose up` replaces
them. So a deploy, promote or rollback is refused, before it installs or checks out anything and
naming the container, while a running container of the project holds a read-write mount over
something the host runs or reads in that window: the `pre_deploy` script and what it names, a
compose, include or env file, a bind source, secrets or configs file inside that mount, a build
context or Dockerfile, and, when `pre_deploy` is set, the release's code (a git project's tracked
files). First deploy a release that no longer mounts the directory read-write, then the one that
ships code there. Or stop the named container (`docker stop <container>`), then run the same
command again (the message names it: `prod-deploy <project> --ref <ref>`, `promote <project>` or
`rollback <project>`); boxmunge never stops it for you. The check runs again just before the
hook: a container that started again meanwhile refuses the install there, and the next run installs
the release's files again rather than running what is on disk (a bundle deploy then needs its
bundle uploaded again; after its hook already ran, the install can no longer be abandoned: upload
it again, deploy another release, or roll back).

For a git project two releases are not enough on their own: a checkout replaces tracked files only,
and keeps untracked and ignored files (a `repo/lib/json.py` left where `python3 repo/lib/migrate.py`
would import it). So when the incoming release sets `pre_deploy`, a deploy, promote or rollback is
also refused, before the checkout and again before the hook, while the hook's named `repo/` code
paths or their ancestors hold untracked or ignored files, regardless of which release mounted
them. An ancestor at the checkout root means the whole checkout is checked. A top-level hook
also includes `repo/`; keep caches, environments, generated files and data outside that checkout.
The check also covers directories the replaced release mounted read-write and the incoming one
does not. Without a hook the host runs nothing from `repo/`. The message names the files;
boxmunge never deletes them. These directories may hold data. Review the named files, then move
them out of `repo/` (data belongs under `data/`), or delete them by name. As the deploy user
(git refuses, as root, a repository another user owns), `git -C <project>/repo clean -ndx --
':(literal)<dir>'` lists untracked and ignored files. When `<dir>` is `.`, this lists the whole
checkout, including writable data directories and `.env`; the message gives only the listing
command. Then run the deploy, promote or rollback command again.

---

## Manifest Format

`manifest.yml` is the project's declaration to boxmunge. All fields shown below are supported; comments indicate which are required and what values are valid.

```yaml
# Optional. The manifest schema, an unquoted integer; absent means 1.
# `security:` needs 2 or later and `writable:` needs 3.
schema_version: 3

# REQUIRED. Unique identifier for this project (ULID).
# Generated automatically by `boxmunge bundle` if missing.
id: 01JQXYZ1234567890ABCDEFGHJ

# REQUIRED. Must match the project's directory name exactly.
project: myapp

# REQUIRED. How this project is sourced. Valid values: bundle, git.
source: bundle

# Git repo URL. Required if source: git. Ignored for source: bundle.
repo: https://github.com/example/myapp.git

# Branch, tag, or full 40-character commit SHA to deploy. Only relevant for
# source: git. An abbreviated SHA, or a name that is both a branch and a tag,
# is refused.
ref: main

# REQUIRED. One or more hostnames this project serves.
# boxmunge generates Caddy config for each host.
hosts:
  - myapp.example.com
  - www.myapp.example.com

# Optional. Required when any entry in `hosts` is a wildcard (e.g. *.example.com).
# Wildcards are rejected by default because, on a single Caddy instance,
# one project's wildcard can capture traffic intended for adjacent projects.
# boxmunge runs single-tenant and treats this as the operator's call — but
# you must opt in explicitly so it never happens by accident.
#
# allow_wildcard_hosts: true
# hosts:
#   - "*.example.com"

# OPTIONAL. Hosts (each also in `hosts`) behind a CDN that proxies them, so
# their public DNS points at the CDN, not at this box. The DNS preflight on
# promote, prod-deploy and stage then skips only the match against this box's
# addresses for them, and says so. See OPERATIONS.md, "The DNS preflight".
#
# proxied_hosts:
#   - www.example.com

# REQUIRED. One or more services. Each key is the Docker Compose service name.
services:
  frontend:
    # REQUIRED unless internal: true. The container port Caddy proxies to.
    port: 3000

    # REQUIRED unless internal: true. At least one route required. A service
    # with routes is proxied by Caddy and joins the proxy network.
    # Routes are dicts with a `path` key. `/` catches every request no other
    # route matches. Any other path is an exact match unless it ends in `*`:
    # `/api/*` routes everything under /api/, while `/api/` routes only the
    # literal path /api/.
    routes:
      - path: /

    # If true, the service may omit port and routes (a database, cache or
    # worker declared for its read-only root and writable: paths). Defaults
    # to false.
    internal: false

    # Optional. Smoke test script (exec'd inside this container).
    # localhost:PORT works naturally. The script must be in boxmunge-scripts/.
    smoke: boxmunge-scripts/smoke.sh

    # Optional. Resource limits for this service.
    limits:
      memory: 512m
      cpus: "1.0"

  backend:
    port: 8000
    routes:
      - path: /api/*
      - path: /admin/*
    internal: false
    limits:
      memory: 1g
      cpus: "2.0"

  worker:
    # Not proxied: no port or routes.
    internal: true
    limits:
      memory: 256m

# Backup configuration.
backup:
  # A free-form label (rule 9): only `none` changes behaviour, by turning
  # backups off. Any other value, such as postgres or db-dump, names the
  # backup and requires the commands below.
  type: postgres

  # REQUIRED unless the manifest has exactly one service: the compose
  # service the dump and restore commands run in.
  service: db

  # REQUIRED if type != none. Command run inside the container via `sh -c`.
  # These execute as arbitrary shell inside the target container (not on the host).
  # The manifest author controls what runs here — treat these like Dockerfile RUN commands.
  # A restore must replace the data and fail rather than half-apply: --clean
  # --if-exists puts DROP statements in the dump (a plain dump leaves the
  # current rows in place), and ON_ERROR_STOP + --single-transaction make psql
  # exit non-zero and roll back on any failed statement (psql otherwise exits
  # 0). mysqldump already includes DROP TABLE and the mysql client stops at the
  # first error, so `mysqldump -u app db` / `mysql -u app db` need no flags.
  dump_command: "pg_dump --clean --if-exists -U $POSTGRES_USER $POSTGRES_DB"

  # REQUIRED if type != none. Command run inside the container via `sh -c`,
  # once the service is healthy (if it has a healthcheck) and listens on a port
  # (if it exposes one). A database may first have to set itself up on empty data.
  restore_command: "psql -v ON_ERROR_STOP=1 --single-transaction -U $POSTGRES_USER $POSTGRES_DB"

  # Number of nightly backups to keep (whole number, at least 1). Defaults to 7.
  # Checked by validate and deploy as well as when a backup runs. Every other snapshot kind
  # (pre-deploy, pre-update, manual, pre-restore, pre-migrate) has its own
  # fixed count (see OPERATIONS.md, "Snapshot kinds and retention").
  retention: 7

# Deploy behaviour.
deploy:
  # Command run on the host, in the project directory, before containers are
  # restarted; a non-zero exit stops the deploy. It is split into words but run
  # without a shell: `&&`, pipes, redirects and `$VAR` are passed to the program
  # as plain arguments, so put more than one step in a script (mode 0755).
  # It runs as deploy, with the deploy shell's environment and no stdin, also
  # when an operator deploys with sudo.
  # Builds (npm ci, asset compilation) belong in the image's Dockerfile.
  pre_deploy: "boxmunge-scripts/pre-deploy.sh"

  # If true (the default), prod-deploy takes a pre-deploy snapshot with the
  # outgoing release's backup config; nothing is taken when backup.type is
  # none. `prod-deploy --no-snapshot` skips it for one deploy.
  snapshot_before_deploy: true

# Optional. The daily container-update moves this project's `image:` services
# to the digest their tag names once it has waited out security.cooldown_hours
# (OPERATIONS.md, "Container updates and the cooldown"), pulling it by digest
# and recreating (taking a pre-update snapshot first when a backup is
# configured). `enabled: false` opts the project out. `strategy` overrides
# boxmunge.yml's container_updates.strategy (default leave_broken);
# rollback_to_previous puts back the digest approved before when an updated
# container does not come up healthy. A strategy other than those two is
# refused (and `container_updates` must be a mapping).
#
# container_updates:
#   enabled: true
#   strategy: rollback_to_previous

# Optional. Copy production's data into staging's own copies at `stage`
# (true, or {sources: {<staged store>: <production store or null>}}). The copy
# stops production while it runs; see OPERATIONS.md.
#
# staging:
#   copy_data: true
```

The project-level `security:` block (hardening, `posture`, `published_ports`, ...) is described
below.

---

## Manifest Validation Rules

boxmunge validates `manifest.yml` on every deploy and rejects invalid manifests with a clear error. The rules are:

`manifest.yml` is read up to 1 MiB and a larger file is refused; a bundle's manifest is capped lower, at 256 KiB.

1. **`schema_version`**, when present, must be an unquoted integer from 1 to the newest version this boxmunge supports (currently 5). Version 4 is skipped for projects (use 5). `identity:` and a route `gate:` need 5; nothing else does. Absent means 1. An older schema is migrated to the current one when boxmunge reads the manifest; an upgrade also rewrites a bundle project's file, but never a git project's, which you update in the repository.
2. **`id` is required** (a ULID). Generated automatically by `boxmunge bundle` if missing from the source manifest. boxmunge does not check its format, but a deploy is refused when the id differs from the one the project first deployed with, or when another project already uses it.
3. **`project` is required** and must exactly match the project's directory name. A mismatch is an error. Project names are lowercase letters, digits, and hyphens (1-63 characters, starting with a letter or digit). Names ending in `-staging` are reserved, because boxmunge runs a project's staging copy as `<project>-staging`; `caddy` and `system` are reserved for the platform's own Compose stacks. A project under one of those names cannot be managed; fleet commands report it and carry on. New projects also cannot use `boxmunge` or names beginning `boxmunge-`. An existing registration in that namespace keeps working, including deploy, stage, backup and restore, except for the exact collisions described below. Such a registration can only come from the deploy shell, which can edit `projects.txt` or place `projects/<name>/manifest.yml` before the registry exists; the API, MCP and plugins cannot create one. Readiness and health recommend a planned move to an ordinary name without requiring one. Readiness blocks an upgrade if the project name equals an actual platform Compose project (including `boxmunge-gate`), or if a routed production or staging alias exactly equals an actual platform container name (for example, project `boxmunge` with service `gate` produces `boxmunge-gate`). The message names the project, service and conflicting name and gives steps to rename the service. Deploy and stage enforce the same exact checks, and plugin installation refuses a name that would collide with an existing production or staged alias. Mere use of the namespace does not block. A project sharing a platform Compose project must move its data to a different project name before deploying; do not use Compose down or project-delete on the shared name, because either could remove platform containers.
   A project-name move is a data migration, never an automatic rename. Retain a verified backup and the old signed snapshots, register an ordinary name, update the source manifest's `project` field and assign a new project ULID (remove `id` before bundling). Deploy it on a temporary non-conflicting hostname. Move the application's data using its backup/restore procedure. Signed snapshots stay bound to the old project name; changing their filename does not make them snapshots of the new project. Verify routes and a new backup/restore, then plan the hostname cutover before retiring the old project; use the inspected-container procedure above if it shares a platform Compose project. For an exact alias collision, renaming the offending service in both source `manifest.yml` and `compose.yml`, preserving its persistent volume declarations and updating references, is usually enough; stage and verify it before promoting.

4. **`source` is required** and must be `bundle` or `git`.
5. **`repo` is required if `source: git`**. The `ref` field defaults to `main` if omitted.
6. **`hosts` is required** and must contain at least one hostname. Wildcard hosts (e.g. `*.example.com`) are rejected unless the manifest top level sets `allow_wildcard_hosts: true` — see SECURITY.md for the trade-off. **`proxied_hosts`**, when set, must be a list of hostnames each also in `hosts`.
7. **Each service must have `port`** and **at least one entry in `routes`**, unless it sets `internal: true` (a service Caddy does not route to, declared to give it a read-only root filesystem and `writable:` paths) or is an entry holding only its `security` block (it only says who a compose-only service runs as; see "Who a service runs as"); either may omit both. `internal` must be `true` or `false`, and `internal: true` together with `routes` is refused: internal means Caddy does not route to the service, so remove one of the two. Routes must be dicts with a `path` key. Both values are written into the Caddy config, so they are checked strictly: `port` is an unquoted integer from 1 to 65535, and `path` starts with `/` and contains only letters, digits, `.`, `_`, `~`, `-`, and `/`, with an optional trailing `*` (`/`, `/api/*`, `/static*`). Spaces, braces, quotes, and wildcards in the middle of a path are rejected. `/` is the catch-all; every other path matches exactly unless it ends in `*`, so a path ending in `/` without `*` (such as `/api/`) draws a warning: it would not route `/api/health`.
8. **`limits`** fields are optional per service, and a service without `limits` draws a warning. They are copied into the overlay's `deploy.resources.limits` unchecked, so Compose reports a bad value: `limits.memory` takes Docker memory format (e.g., `256m`, `1g`), `limits.cpus` a numeric string (e.g., `"0.5"`, `"2.0"`).
9. **`backup.type` is a free-form label** (such as `db-dump` or `postgres`): only `none` changes behaviour, and it must be a non-empty string (quote `"none"`; an unquoted `no` or `off` is a YAML boolean). **`backup.retention`**, when set, must be a whole number of at least 1. **If `backup.type` is not `none`**, both `dump_command` and `restore_command` are mandatory, and `backup.service` is too unless the manifest has exactly one service. A backup you cannot restore is not a backup. The checks in rules 7 and 9, and on `container_updates.strategy`, refuse at deploy, stage, promote and validate; on upgrade, container restart and rollback they only warn, so a project that is already running is never stopped by them.
10. **Per-service `smoke` is strongly recommended.** Each service can declare a `smoke: boxmunge-scripts/smoke.sh` field. The script is exec'd inside the running container, so `localhost:PORT` naturally works. boxmunge warns if no services have a smoke test.
11. **`deploy` must be a mapping, and `deploy.pre_deploy`, when set, a string** that splits into words the way a shell would (balanced quotes). It runs without a shell, so `&&`, pipes and redirects belong in a script that `pre_deploy` names.
12. **`staging`**, when set, must be a mapping. `staging.copy_data` is `true`/`false` or `{sources: {...}}` mapping each staged store (a compose volume key, a `writable.persistent` name, or `./path`) to a production store or `null`. Other keys under `staging` draw a warning.
13. **`identity:`** and a route-level **`gate:`**, when present, need `schema_version: 5`, and are checked as described in "`identity:` (optional)" below. At schema 5 an unknown top-level key is refused, naming the key (below 5 it is a warning). A plugin manifest may contain neither.

---

## `security:` (optional)

Per-project / per-service container hardening. Absence of the block applies
the `default` profile silently — most projects need nothing here.

### Project-level fields

| Field | Type | Default | Notes |
|---|---|---|---|
| `profile` | string | `default` | One of `default`, `off`. (`strict`, `paranoid` reserved.) |
| `reason` | string | — | **Required when `profile: off`.** Non-empty. Reproduced in deploy warnings. |
| `no_new_privileges` | bool | `true` | Set `false` to disable. |
| `init` | bool | `true` | Set `false` to disable Tini. |
| `pids_limit` | int | `512` | Set `0` to disable. |
| `cap_drop` | list[str] | dangerous-cap list | If specified, REPLACES the default list. Canonical names only, as for `cap_add`. |
| `published_ports` | list | — | Project level only. Opt-in host-published ports, each `{service, port, reason}` plus optional `host_port`, `protocol`, `host_ip` (default `127.0.0.1`). See SECURITY.md, "Published ports". |
| `cap_add` | list[str] | `[]` | Capabilities to keep; subtracted from `cap_drop`. Canonical names only (`NET_RAW`). The denylist in SECURITY.md (`SYS_ADMIN`, `SYS_MODULE`, `ALL`, ...) is rejected. |
| `posture` | string | `balanced` | Project level only. What the project accepts CVE downtime for: `relaxed` (only a CVE on CISA's or the EU's KEV list with no fix), `balanced` (only a CVE on CISA's or the EU's KEV list), `strict` (also a fix for a network-reachable Medium-or-worse flaw the distro confirms that is not deployed within 7 days), `paranoid` (also any listing, VulnCheck's included, and anything ≥ Medium any source reports until it is fixed). Everything else is alerted. See CVE_POLICY.md. |
| `dangerously_disable_quarantine` | bool | `false` | Project level only. See CVE_POLICY.md. |
| `autofix` | bool | `true` | Project level only. Whether the box patches fixable OS-package CVEs in the project's images itself: a known-exploited one at once, others that meet the posture's gate (`balanced`'s under `relaxed`) in the nightly run. `false` opts the project out; the scans then alert and quarantine as they would without autofix. A patched project runs images that differ from its release until the fix is in the repo: `status` shows it as `patched`. See CVE_POLICY.md, "Autofix". |
| `cooldown_hours` | int | host's (24) | Project level only. Hours a new registry digest waits after this box first sees it before the nightly container-update applies it, 0 to 72. It may only lengthen the host's: a value below the `boxmunge.yml` one is refused at deploy, so shortening or turning off the cooldown (`0`) is the operator's, on the host. See OPERATIONS.md, "Container updates and the cooldown". |
| `update_stance` | string | `auto` | Project level only. `auto` or `manual`, exactly. `manual` holds every registry service and base: a new digest that cleared the cooldown waits as pending for `boxmunge supply-chain approve`. See OPERATIONS.md, "The update stance: auto or manual". |
| `runtimes` | list[str] | inferred | Project level only. The language runtimes the project uses, for the CVE relevance gate; non-empty when set. See CVE_POLICY.md. |
| `user` | string | — | Per service only, or project-wide as a default. Who the service runs as: `root`, `image` (the image's own user), or a quoted `"<uid>:<gid>"` (each 1..65535). `root` and `image` **require `reason`**. See "Who a service runs as". |

### Per-service `security:`

Same fields as above, except the project-level-only ones (a service block that sets one is refused). Inherits project-level values for any field omitted. A service-level `profile` overrides the project-level `profile`.

### Examples

Most common — keep default, tweak one thing:

```yaml
security:
  cap_add: [NET_RAW]
```

Per-service override:

```yaml
services:
  worker:
    internal: true
    security:
      pids_limit: 2048
```

Last-resort opt-out (REQUIRES `reason`):

```yaml
services:
  honeypot:
    internal: true
    security:
      profile: "off"            # quoted: YAML reads a bare off as false
      reason: "intentional honeypot, see issue #42"
```

### Who a service runs as

Deploy, stage and promote build the release's images, pull the missing ones, and decide each
service's user from them; restarts, upgrades and container-update reuse that decision until the
next deploy (`boxmunge security <project>` shows it). In order:

1. compose.yml `user:` wins (the overlay adds nothing). Setting it and `security.user` for the
   same service is refused (keep one), and so is a signed id such as `+1000`;
2. else `security.user` (the service's own block, else the project's);
3. else the image's own non-root `USER`;
4. else, under `profile: off`, the image's own user, whatever it is;
5. else, for a `build:` service, **10001:10001** (its tmpfs mounts are given to that uid);
6. else the deploy is **refused**, printing the manifest.yml lines to add.

A registry image whose `USER` is empty or root (postgres, mysql, mariadb, redis, nginx, node,
python, caddy all are) needs a declaration. For a service only compose.yml defines, add an entry
that holds nothing but its `security` block (`user`, and `reason` when it is root or image), with no
`port`, `routes` or `internal: true`: it declares who the service runs as and changes nothing else
(no read-only root filesystem, env files or proxy network). A `security` block needs
`schema_version: 2` or later.

| Image family | Add under `services.<svc>` |
|---|---|
| postgres | `security: {user: image, reason: "postgres entrypoint drops to postgres"}` |
| mysql, mariadb | `security: {user: image, reason: "entrypoint initialises as root, drops to mysql"}` |
| redis | `security: {user: "999:1000"}` for `redis:*-alpine`, `"999:999"` for the Debian tags |
| nginx | `security: {user: image, reason: "master runs as root, workers as nginx"}` |
| node (official) | `security: {user: "1000:1000"}` |
| python (run directly) | a small Dockerfile with `USER`, or `security: {user: image, reason: "..."}` |
| caddy (as a project) | `security: {user: image, reason: "binds and writes /data as root"}` |

The table is guidance only; boxmunge never uses it to decide. `boxmunge doctor` lists every
deployed service whose next deploy will be refused this way. Further refusals, each saying what
to change: a numeric non-root service whose image owns a volume's mount path as another uid (fix
it in the Dockerfile: `RUN chown <uid>:<gid> <path>`; a path the image lacks is given to the user
once); a service whose user changes while it keeps data the old user owns (run
`boxmunge data chown <project> <service> <uid>:<gid>` first: it takes the project's backup
snapshot while the service still runs (offline, from its data at rest, when it is stopped), and
refuses if that fails, then stops the service, gives its read-write binds and volumes, and
staging's copies of them, to that user, and leaves it stopped for the deploy; a rollback of that
deploy restores the data from before the change, not its ownership); a release that
would replace a non-empty anonymous volume with an empty named one (`data adopt` first, see
OPERATIONS.md). Data in an anonymous volume warns at every deploy until it is adopted, and is refused on a
box whose Docker daemon remaps user namespaces. A user change is checked even with no earlier
user to compare: a numeric user over existing data another user owns is refused the same way. A
`build:` service that fails smoke on the 10001 default gets a hint: it may need a passwd entry
(add `USER` to the Dockerfile) or a `security.user`. container-update does not recreate a
service that runs as its image's user when a new image changes that `USER`; it alerts, and the
next deploy decides.

---

## `identity:` (optional)

Sign-in for the people who use the project's apps. Opt-in, schema 5. The full guide is IDENTITY.md; this section is the manifest contract.

```yaml
schema_version: 5
identity:
  auth_host: auth.example.com     # REQUIRED. Where people sign in. Fixed once the realm exists.
  realm: shop                     # Optional. Default: the project name. Name an existing realm to join it.
  brand: {...}                    # Optional. The realm's look; every member project must agree.
  roles: [member, admin]          # Role definitions. Declaring one assigns it to nobody.
  oidc:                           # Optional. Register this project's app as an OIDC client.
    service: web                  # The service that receives the OIDC_* variables.
    callback_paths: [/auth/callback]
    post_logout_paths: [/]
services:
  web:
    routes:
      - path: /
      - path: /admin*
        gate: {roles: [admin]}    # `gate: true` lets any realm member in
```

- **`auth_host`** is a valid hostname, not a wildcard, not any project's host and not a reserved host. Deploy runs the DNS preflight on it. It cannot be changed after first provisioning.
- **`realm`** matches `[a-z0-9][a-z0-9-]{0,62}` with no `--` and no trailing `-`; `platform`, `boxmunge`, `admin` and `system` are reserved. Projects that name the same realm, with the same `auth_host`, share users and sessions (IDENTITY.md, "Single sign-on across your apps"). To join an existing realm the name must be written explicitly.
- **`gate`** on a route is `true` or `{roles: [...]}`; each role must be in the project's `roles`. Route paths under `/__boxmunge/` are reserved. The gate applies to production and staging.
- **`oidc`** paths are matched byte for byte against the project's own hosts and their `staging.` forms.
- A project with `identity:` and a `caddy.staging.override.conf` is refused, and a project with a gated route and a `caddy.override.conf` is refused, because an override replaces the generated site and the gate would not apply.
- Removing `identity:` and deploying makes the project leave its realm. The last member project cannot leave that way (`identity retire`, IDENTITY.md).

### Environment delivered for `identity:`

When `oidc` is declared, boxmunge writes `projects/<project>/identity.env` (staging: `identity-staging.env`) with `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` and `OIDC_APP_ORIGIN`, and the generated overlay injects it into the `oidc.service` container only. Production never receives the staging file and staging never receives the production file. Do not name it in `compose.yml` or `env_file`, do not edit it and do not bundle it: it is written by root, replaced on rotation, and left out of backups, restores, stashes and staging data copies on purpose.

A gated route needs nothing in the app. The gate passes no identity headers and strips its own cookies before the request reaches the service.

---

## Compose File Conventions

`compose.yml` is written and maintained by the project. It must:

- Define all services listed in the manifest.
- Use `restart: unless-stopped` on all long-running services.
- **Not** include boxmunge networking (`boxmunge-proxy`). boxmunge injects that via the generated overlay.
- **Not** publish ports (`ports:`). Caddy is the only ingress; declare an unavoidable host port under the manifest's `security.published_ports` instead.
- **Not** set `container_name`. Compose names each container `<project>-<service>-<n>`; services reach each other by service name. A routed service also sits on the shared `boxmunge-proxy` network, where other projects' routed services (and the project's own staging copy) may share a service name. The project's own networks answer a bare name first, but any name they do not carry (a sibling that is not running, during a deploy or a crash, or one the project lacks) also resolves to another project's service of that name, so from a routed service reach siblings by the network-qualified name `<service>.<project>_default` (TRUST_MODEL.md, "What We Don't Isolate").
- **Not** give a routed service a name equal to another routed service's alias (`<project>-<service>`): names on the shared proxy network must be unique to one project, so deploy refuses it.
- **Not** set `ipam`, `driver_opts` (but `com.docker.network.driver.mtu`) or fixed addresses (`ipv4_address`, ...) on networks, nor `hostname` on a routed service, nor a `logging` driver other than `json-file`, `local` or `none` (rotation at most `max-size: 50m`, `max-file: 10`).
- Keep bind mounts, `secrets`/`configs` files, and build contexts inside the project directory, and declare only the project's own networks and volumes (aliases on those are fine). The full list is in SECURITY.md, "What `compose.yml` may not do".
- Mount the project directory, and anything boxmunge reads from it (`compose.yml`, `manifest.yml`, `.env`, `.releases/`, ...), read-only only; give the container a data subdirectory such as `./data` to write. Do not nest one bind mount inside another read-write one.
- **Not** set a top-level `name:`. boxmunge runs every compose command with `-p <project>` (`-p <project>-staging` for staging), and rejects a `name:` line so a compose file can never address another project's containers or volumes.

boxmunge generates `compose.boxmunge.yml` alongside `compose.yml`. **Do not edit this file** -- it is regenerated on every deploy.

### What the Generated Overlay Contains

`compose.boxmunge.yml` adds:

- **Proxy network** -- the `boxmunge-proxy` external network to every service with `routes`, with project-scoped network aliases (e.g., `myapp-frontend`, `myapp-backend`)
- **Environment files** -- `env_file` entries, for each service the manifest declares, for the host's `secrets.env`, `project.env` and the project's `secrets.env` (each that exists, in that order, so a later file wins). Services only `compose.yml` defines get none
- **Resource limits** -- `deploy.resources.limits` for services declaring `limits` in the manifest, enforcing memory and CPU constraints
- **Container hardening** -- under the `default` security profile (the silent floor): `security_opt: ["no-new-privileges:true"]`, `init: true`, `pids_limit: 512`, a curated `cap_drop` list, and (v0.8) `read_only: true` and `tmpfs: ['/tmp']`. Services the manifest does not list (databases, caches, sidecars) get the same flags, resolved against the project-level `security:` block, **except** `read_only` and the `/tmp` tmpfs. Every deploy, stage, and validate warns about each undeclared service; a future release will make read-only the default for them too. To give one a read-only root filesystem now, declare it under `services:` with `internal: true` (no `port` or `routes` needed) and a `writable:` block, as shown in SECURITY.md ("Services that are not in the manifest").

- **Run user** -- `user:` from the decision in "Who a service runs as" (10001:10001 for a `build:` service whose image sets no non-root `USER`, a numeric `security.user` or `security.user: root` (emitted as `0:0`), or a `data chown`).
- **Smoke scripts** -- a read-only bind of `boxmunge-scripts/` at `/boxmunge-scripts` for each service that declares `smoke`
- **Writable paths** -- the tmpfs mounts and named volumes of each service's `writable:` block
- **Image names** -- an `image:` boxmunge chooses for every `build:` service, so staging builds never replace production's
- **Approved digests** -- `image: <repository>@<digest>` for each registry service whose digest the box approved (its supply-chain ledger, `state/supply-chain/ledger/<project>.json`), and for each `build:` service a `build.additional_contexts` entry per approved `FROM` base (`docker-image://<repository>@<digest>`), so a build runs on that base even with `--pull` and after its tag moves. A release switch renders the digests and bases it resolved for its release, and the switch records them as approved (OPERATIONS.md, "What a deploy records: the approved digests"). A service or base not yet identified runs its tag; an image autofix pinned runs over its service's digest; a ledger that cannot be read fails the render. Every production start other than a release switch (a deploy, promote or rollback, or the resumption of an interrupted install) first checks that it still runs each approved service at its approved digest: a restart, resume (also when it recreates stale containers), recover, restore, upgrade, container update, and a backup dump's one-off container of a stopped service. One that would run the tag or another image instead is refused, naming the redeploy command, so two projects on one tag each keep their own digest
- **Published ports** -- the `ports:` of `security.published_ports`, in production only

A service without `routes` stays off the proxy network.

### v0.8 read-only rootfs default

The default profile applies `read_only: true` and `tmpfs: ['/tmp']` to every service declared in the manifest (services only in `compose.yml` do not get them yet; see the overlay section above). Pre-v0.8 the CVE policy penalised missing `read_only` without enforcing it; v0.8 closed that asymmetry.

If a service legitimately needs writable rootfs, declare `read_only: false` in the project's `compose.yml` for that service. Doing so:

- Tells the overlay to omit its own `read_only` (your literal value wins via Compose merge — no merge conflict)
- Incurs a +1 CVE hardening penalty (see CVE_POLICY.md)
- **(v0.9)** Emits a `[WARNING]` on every deploy naming the service — no more silent override

---

### v0.9 writable: abstraction (schema v3)

Services that need writable paths beyond `/tmp` declare them in the manifest under `services.<name>.writable`. The technical translation into compose tmpfs/volumes happens inside boxmunge — operators describe *what their app needs to write to*, not *how docker should mount it*.

Every service is in exactly one of three states:

| State | Manifest shape | Behaviour |
|---|---|---|
| **default** | no `writable:` block | Read-only rootfs + tmpfs:/tmp baseline only. Compose-side `tmpfs:` or named-volumes for this service → deploy error. |
| **manifest-managed** | `writable.ephemeral` and/or `writable.persistent` | boxmunge emits the compose tmpfs/volumes. Compose-side `tmpfs:` or named-volumes for this service → deploy error. |
| **externally-managed** | `writable.external: true` | boxmunge emits **no** tmpfs (not even /tmp) and **no** volumes. Compose-side declarations accepted. `[INFO]` warning every deploy. Mutually exclusive with `ephemeral`/`persistent`. |

`read_only: true` still applies in all three states. To opt out of read-only rootfs entirely, set `read_only: false` in compose.yml (orthogonal to `writable:`, separate penalty).

#### Schema

```yaml
schema_version: 3
services:
  web:
    writable:
      ephemeral:                  # tmpfs paths, wiped on restart
        - /var/cache/nginx
        - /var/run
        # /tmp is implicit (already in the baseline)
      persistent:                 # named docker volumes (survive restart)
        - name: dbdata            # ^[a-z0-9][a-z0-9-]{0,30}$, unique within service
          mount: /app/data        # absolute path, no trailing slash
```

For services with delegated writability:

```yaml
services:
  legacy:
    writable:
      external: true              # boxmunge stays out of tmpfs/volumes for this service
```

#### Validation rules

- All paths must be absolute and canonical (no `.` or `..` segments, repeated `/`, or trailing slash: write `/app/data`, not `/app/./data/`), max 256 chars, with no `:`, `,` or control characters (Compose would read `:` and `,` as mount options). The error names the canonical spelling to use.
- `ephemeral` entries: list of strings, no duplicates within the list.
- `persistent` entries: `{name, mount}` mappings. **Names must be unique project-wide** (across all services), not just within one service — the overlay declares each volume as `<project>_<name>`, so two services declaring the same `name` would alias to the same physical volume. Docker Compose then prefixes the compose project name, so the Docker volume on the host is `<project>_<project>_<name>` (staging's is `<project>-staging_<project>_<name>`). Mounts unique within the service.
- A path cannot appear in both `ephemeral` and `persistent` for the same service.
- A `persistent` mount cannot be nested under any `ephemeral` path (tmpfs would shadow the volume at runtime).
- Reserved roots (`/`, `/etc`, `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/boot`, `/proc`, `/sys`, `/dev`) cannot be used as persistent mounts.
- `/tmp`, `/var/run`, `/run` declared as `persistent` → error ("did you mean ephemeral?").
- `external: true` is mutually exclusive with `ephemeral` and `persistent`.
- `external: false` is rejected — omit the field instead.

#### Worked examples

A simple static-asset service with no writability:

```yaml
services:
  web:
    port: 80
    routes: [{path: /}]
    # No writable: block — read-only rootfs + /tmp tmpfs baseline.
```

An nginx frontend needing cache + pid file:

```yaml
services:
  frontend:
    port: 80
    routes: [{path: /}]
    writable:
      ephemeral:
        - /var/cache/nginx
        - /var/run
```

A database service with persistent storage:

```yaml
services:
  web:
    port: 8000
    routes: [{path: /}]
    writable:
      persistent:
        - name: dbdata
          mount: /app/data
```

A legacy service the operator wants to keep managing in compose.yml directly:

```yaml
services:
  legacy:
    port: 9000
    routes: [{path: /legacy}]
    writable:
      external: true
```

#### Diagnostics

When a container hits a "Read-only file system" error after deploy, boxmunge surfaces a hint pointing the operator at the relevant `writable:` block:

- **Deploy-time**: 8s post-`compose up` scan of each service's container logs. Matches surface as a `[HINT]` block in deploy output, with the offending path extracted.
- **Smoke-failure path**: when a smoke test fails, the failure message is enriched with the same hint if recent logs contain a read-only-fs error.
- **`boxmunge logs <project>`**: non-follow mode appends a one-block writable-hint postscript when the captured log buffer contains read-only-fs errors.

For externally-managed services, hints point at compose.yml instead of the manifest.

---

## boxmunge-scripts/ Contract

The `boxmunge-scripts/` directory is the project's side of the integration. boxmunge calls these scripts at defined lifecycle points. Ship them as `0755`.

| Script | When called | Required? |
|---|---|---|
| `smoke.sh` | After every deploy, and periodically by the health monitor | Strongly recommended |
| a `deploy.pre_deploy` script | On the host, before a deploy restarts containers | Optional |

`smoke.sh` is run with `sh`, so its mode does not matter there; a script `pre_deploy` names is
executed directly and must be executable.

A bundle ships `boxmunge-scripts/` at its top level. A git project commits it at the top of its
repository: every checkout of a commit that has one (deploy, promote, rollback, abandon, and the
staged release) refreshes the project directory's `boxmunge-scripts/` to exactly the commit's
contents, so nothing has to be placed on the server by hand. A commit with no `boxmunge-scripts/`
leaves the existing one as it is (the checkout says so), so scripts placed by hand before 0.12 keep
working, also for a rollback to an older commit. The scripts must be regular files and directories:
a symbolic link anywhere in the committed `boxmunge-scripts/` is refused, because it would not
resolve in the container. Of a git project's repository only `compose.yml`, `manifest.yml` and
`boxmunge-scripts/` are used from the project directory, so a relative `pre_deploy` names a script
under `boxmunge-scripts/`.

A deploy, stage or promote whose manifest names a smoke script, or a relative `pre_deploy`, that the
release does not have is refused before anything starts, naming the missing file (`validate`
reports the same). A start of a release that is already installed is not refused for it.

Backups run the manifest's `backup.dump_command` and `restore_command` inside `backup.service`; no
script is needed for them.

---

## Smoke Test Contract

Smoke tests are **per-service**. Each service that declares a `smoke` field in the manifest gets its script exec'd inside the running container via `docker exec`. This means:

- **`localhost:PORT` works naturally** — the script runs in the same network namespace as the service.
- **The script must only use tools available inside the container.** boxmunge does not install anything. If your smoke script uses `curl`, your Dockerfile must install `curl`. If the container is Python-based, use Python's `urllib` instead. Alpine images have `wget`. Plan accordingly.
- Scripts live in `boxmunge-scripts/` on the host and are bind-mounted into the container at `/boxmunge-scripts/`; boxmunge runs `/boxmunge-scripts/<file name of smoke>`.
- Every running container of every service that declares `smoke` (each replica) is tested, and the most severe result is the project's. A warning does not skip the containers after it; a critical result ends the check.
- A script that runs longer than 60 seconds counts as a warning, and boxmunge kills it, and every process it started, inside the container. The warning says so if it could not confirm that. In a container that runs without an init process (`init: false` in its compose file), nothing collects the killed processes: they no longer run, but their entries stay until the container restarts and count toward its pids limit, and the warning says that too.
- Scripts are invoked via `sh` with the **service name as `$1`** (e.g., `web`, `api`). This lets a shared smoke script branch on which service it is testing.
- Use `#!/bin/sh` shebangs (not `#!/bin/bash`) unless you know bash is in the container.
- The periodic health check (`check-all`, every 5 minutes) alone runs the script with `BOXMUNGE_CHECK=periodic` in its environment. Every other smoke run gates an operation (deploy, recover, a quarantine lift, resume, userns bring-up), so a check that should only ever alert, and never hold one up, runs only when that is set, and exits `1`, never `2`.

### Exit Codes

| Exit code | Meaning | boxmunge action |
|---|---|---|
| `0` | Healthy. Also clears any prior failure state. | None; deployment proceeds or monitor resets. |
| `1` (or any non-zero code but `2`) | Warning or degraded. `126` and `127` are reported as the script's own status (below). | Alert after configurable threshold of consecutive failures (`health.alert_threshold`, default 3). |
| `2` | Critical. | Alert immediately; stop all project containers; enter `critical_stopped` state. |

### Stderr Protocol

boxmunge reads one message from stderr and uses it in alerts and logs:

- **One non-blank line** on stderr: used verbatim as the message.
- **Multiple non-blank lines** on stderr: collapsed to `"Manual failure analysis required (smoke script produced multiple lines)"`.
- **No output** on stderr: a generic message is used (`"Smoke check failed (no detail provided)"`).

A smoke that could not run at all (the container is gone or not running, the script is missing
from the container or not readable by its user, or `docker exec` cannot start it) is reported as a
warning, "smoke could not run (infrastructure, not app)", never as critical. boxmunge tells this by
whether the script was started: the command it runs in the container prints a marker on stdout
once the script is there to run, just before handing over to it. Neither the exit status nor the
wording on stderr decides it: `docker exec` exits `1` for a container that is gone or stopped and
`126` or `127` when it cannot start the command, and all of these are "could not run"; a script
that was started and exits `2` is critical whatever it prints. A script that itself exits `126` or
`127` (a shell's statuses for a command that cannot be run or is not found, for instance when the
script's last command is missing from the image) is a warning that names that status as the
script's own.

### When the smoke test runs after a start

A start (`prod-deploy`, `promote`, `rollback`, `stage`, `resume`, `recover`, a quarantine lift,
userns bring-up) returns as soon as Docker has started the containers, so boxmunge waits for the
app before it judges the smoke test:

1. A container that declares a `healthcheck` in `compose.yml` is waited for until it is healthy,
   for about 90 seconds at most. A container without one is not waited for, and a one-shot service
   that ran to completion (exited 0, restart policy `no` or `on-failure`) counts as ready. The
   output says `Waiting for web to start...` and then `Ready after 12 s` only when it had to wait.
2. The smoke test then runs. If it fails and some service has no healthcheck, boxmunge runs it
   again every 3 seconds for about 60 seconds after the wait ended (the last attempt may finish
   one smoke run, up to 60 seconds, after that), and reports the failure once, if it is still
   failing then. If every service has a healthcheck and all are healthy,
   the first result is final.
3. A container that has exited for good (restart policy `no`) or reports unhealthy ends the
   waiting and the retrying at once. The smoke test then runs once and its result decides: a
   project whose healthcheck is never satisfied but whose smoke test passes still deploys, with a
   warning that names the service. A failure names it too.
   A container that Docker is bringing back (restarting, or exited with a restart policy that
   starts it again) counts as still starting, because many apps exit a few times while their
   database comes up. A service seen restarting for 30 seconds is reported as "keeps restarting",
   as above; the 30 seconds begin again once it has run without restarting for 10 seconds.
4. A smoke test that could not be run at all (see below) is not retried, unless a service is
   restarting or starting, since the script cannot start in a container that is between restarts.
   A restarting service allows the retries even when every service has a healthcheck.

A smoke script may therefore run many times during one deploy, so it must be safe to repeat: it
sends no mail and leaves no data behind.

Declare a `healthcheck` with `start_period` and `start_interval`, so that a fast start is noticed
within seconds (`templates/project/compose.yml.template` has an example). The periodic check,
`check` and the MCP check never wait: each runs the smoke test once.

In `prod-deploy` and `promote`, any failing smoke test fails the command (the new release
stays running), except on a project's first deploy, where it is downgraded to a warning (secrets
may not be in place yet). `stage` only warns.

For exit code `1`, boxmunge performs **message-aware deduplication**: if the same message repeats across consecutive checks, only the first occurrence triggers an alert (until the message changes or the check recovers).

For exit code `2` (critical), boxmunge stops all project containers and marks the project `critical_stopped`. The project stays down until `recover <project>` (the same build) or a deploy.

### Example Smoke Scripts

**Python container** (no curl needed):

```sh
#!/bin/sh
python3 -c "
import urllib.request, sys
try:
    r = urllib.request.urlopen('http://localhost:8080/healthz', timeout=5)
    sys.exit(0 if r.status == 200 else 1)
except Exception as e:
    print(f'Health check failed: {e}', file=sys.stderr)
    sys.exit(1)
"
```

**Alpine-based container** (wget available):

```sh
#!/bin/sh
wget -qO/dev/null --timeout=5 http://localhost:3000/healthz 2>/dev/null
```

**Container with curl installed**:

```sh
#!/bin/sh
curl -sf --max-time 5 http://localhost:8000/healthz > /dev/null
```

---

## Environment File Conventions

boxmunge uses two environment files per project (a third, `identity.env`, only for a project with `identity.oidc`), both injected via the generated compose overlay into the containers of every service the manifest declares (with the host-level `secrets.env` set by `secrets set --host`, which reaches every project):

### secrets.env (CLI-managed)

Runtime secrets managed exclusively via `secrets`:

```
secrets set myapp DATABASE_URL=postgres://user:pass@db:5432/myapp
secrets set myapp SECRET_KEY=supersecretvalue
```

Do not edit `secrets.env` manually. The CLI handles file creation, permissions, and format. Secrets set via the CLI are available to containers on the next deploy, byte for byte as set: `$`, `#`, quotes and spaces are not interpreted (a value ending in an odd run of backslashes cannot be stored that way and is refused).

### identity.env (boxmunge-managed, only with `identity.oidc`)

`OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` and `OIDC_APP_ORIGIN` (scheme plus primary host; the `staging.` host in the staging file) for the service named in `identity.oidc.service`. Written and rotated by boxmunge; see "`identity:` (optional)". Staging has its own `identity-staging.env` with its own client.

### project.env (ships with bundle)

Non-secret configuration that ships as part of the project bundle:

```
ALLOWED_HOSTS=myapp.example.com
LOG_LEVEL=info
NODE_ENV=production
```

`project.env` is part of the project source and is replaced on each bundle deploy. It should not contain credentials.

A git project has no bundle to carry it, and boxmunge does not copy a `project.env.example` from the
repository (`add-git-project` notes one it finds). Configuration that belongs with the code goes in
`compose.yml` (`environment:`), committed with it. Values this box sets for the project are set from
the deploy shell with `secrets set <project> KEY=value`: `secrets.env` reaches every service the
manifest declares exactly as `project.env` does, and wins over it. A `project.env` a **supervisor**
places in a git project's directory is read too. For a project registered with `--manifest`
(OPERATIONS.md, "A manifest in a subdirectory"), a `project.env` committed beside its manifest is
not read either: registration notes it.

The manifest has no key that names other env files: an `env_files:` list (in manifests written
before 0.12) is ignored, and `validate` warns about it.

### `${VAR}` in compose.yml

Compose fills `${VAR}` in `compose.yml` only from the project's `.env` file. boxmunge runs Compose with a fixed environment (`PATH` and `LANG` only), so shell variables such as `${HOME}` or `${USER}`, and anything set in the deploy session, are unset and resolve to an empty string (or the `${VAR:-default}`). This gives the same result for a deploy and for a root timer. Put any value the compose file needs in `.env`.

---

## CVE Suppressions Convention

If the project has any operator-reviewed CVE suppressions, they live in:

```
<project>/security/suppressions.yml
```

The file is server-side state, next to its history file
(`suppressions.history.yml`). Every suppression carries its `cve`,
`until`, `reason`, `reviewed_by`, and `added` fields. Schema and field
requirements are defined in CVE_POLICY.md (`agent-help cve`). A bundle
that carries a `security/` directory is refused, so a redeploy can never
replace the server's suppressions or erase their history.

**Do not edit `suppressions.yml` manually.** It is managed exclusively
by:

```
boxmunge security suppress <CVE> --project <name> --until <DATE> --reason <text>
boxmunge security unsuppress <CVE> --project <name>
```

The CLI handles file creation, schema validation, atomic writes, and
emits the corresponding `cve-suppress` audit log entry. Hand-edits
bypass the audit trail and risk breaking the schema.

---

## Caddy Override

`caddy.override.conf` is an escape hatch for projects with routing requirements that boxmunge's generated Caddy config cannot express. If this file is present, boxmunge uses it **verbatim** in place of the generated Caddy configuration for the project's hosts.

Because it is raw proxy configuration, it is operator-only: an operator places it in `/opt/boxmunge/projects/<project>/` on the server. A bundle that carries `caddy.override.conf` is refused, and deploys and rollbacks never remove or replace it.

It must be a regular file of at most 1 MB, or a link to one that stays inside the project (a git project may keep it in `repo/` and link it, as boxmunge links `compose.yml`). A link out of the project, a FIFO, or a larger file is refused, naming the file, until it is replaced or removed: the project directory is writable by the deploy user, and root reads the file under `sudo`. An upgrade leaves a project whose override it refuses on its current site config and containers, and goes on with the rest. Nothing but its placement keeps it operator-only, and it is a free Caddy block: it can `reverse_proxy` any service alias on the shared proxy network, other projects' included. Review an override as you would any change to the box's proxy.

Use this only when necessary. Projects using `caddy.override.conf`:

- Take full responsibility for correct TLS, routing, and upstream configuration.
- Will not benefit from future improvements to boxmunge's Caddy generation.
- Must ensure their override remains valid Caddyfile syntax -- boxmunge will refuse to reload Caddy with an invalid config, put back the site config Caddy last accepted, and fail the operation.

Staging never uses `caddy.override.conf`: the generated staging site has none of its access rules.
`stage` therefore refuses a project that has one unless staging is protected (`STAGING_AUTH_USER`
and `STAGING_AUTH_PASS`, or an operator-written `caddy.staging.override.conf`, used verbatim for
`staging.<host>` and read under the same rules), or `--public-staging` is given
(OPERATIONS.md, "Staging a Project"). A bundle that carries `caddy.staging.override.conf` is refused
like `caddy.override.conf`.

When in doubt, request a manifest feature rather than reaching for the override.
