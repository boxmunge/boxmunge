# Developing boxmunge

A map of the codebase for contributors: what lives where, how a command flows, how to test it, and
how a release reaches a server. Read [CONTRIBUTING.md](../CONTRIBUTING.md) first for the principles
every change is held to.

## Two packages, one repository

| Package | Directory | Distributed as | Runs on |
|---|---|---|---|
| `boxmunge-server` | `src/boxmunge/` | Signed GitHub releases, installed and upgraded by `scripts/boxmunge-upgrade` | The VPS |
| `boxmunge` (client) | `cli/` | PyPI | A developer's machine |

The client bundles a project, uploads it, and drives the server over SSH. It never touches the
server's filesystem directly. The two version independently: server releases are tagged `v*`, client
releases `cli-v*`. Compatibility is negotiated by `handshake` (server version, minimum client
version, manifest schema version).

## Repository layout

```text
src/boxmunge/            server package
  cli.py                 command registry (COMMANDS) and dispatch
  shell.py               restricted deploy shell (ALLOWED_COMMANDS)
  commands/              one module per command: cmd_<name>(args) plus run_<name>(...)
  cve/                   CVE scanning, the trust-ladder policy engine, KEV feed, quarantine
  health_checks/         checks used by health and check-all
  tui/                   the `console` terminal UI
  api/                   the action registry and boxmunge-apid, the plugin API daemon (dev mode
                         only so far; see docs/PLUGIN_API.md)
  mcp_server.py          MCP tool registry (_TOOL_DEFS); mcp_tools.py holds the handlers
  paths.py               every on-box path, derived from one root (BoxPaths)
  manifest.py            manifest loading and validation; migration.py upgrades old schemas
  manifest_future.py     keys only projects may carry (refused in plugin manifests), and the top-level keys this one reads
  compose.py             generates the compose overlay (networking, env, limits)
  security_overlay.py    per-service container hardening
  compose_validate.py    rejects unsafe user compose files, checked on the resolved model from
                         compose_resolve.py; rules in compose_service_rules.py,
                         compose_mounts.py, compose_isolation.py; capability denylist in
                         capabilities.py; names on the shared proxy network (the merged
                         model, and across projects) in proxy_names.py; network addressing
                         in compose_addressing.py. Every service name passed to `docker
                         compose` (exec, run, up, pull, build, logs) follows `--`; image
                         references are validated to start with a letter or digit
  caddy.py               generates per-project Caddy site config
  backup.py              age encryption, run inside the system container
  snapshot_publish.py    a snapshot is signed (signer_client) before it gets its name; it is
                         published with its sidecar `<snapshot>.sig`, or not at all
  snapshot_trust.py      the one gate before a snapshot is decrypted: its signature,
                         project, name, size and sha256 (restore, test-restore, rollback)
  fileutil.py            atomic writes and the advisory locks every mutation uses
cli/src/boxmunge_cli/    client package
bootstrap/init-host.sh   one-time host provisioning (users, sshd, UFW, Docker, Caddy)
install.sh               lays down /opt/boxmunge from a release bundle; on every install and
                         upgrade it also makes and checks the host defences: swap.sh,
                         fail2ban.sh (sshd jail on the journal), crowdsec-acquis.sh (Caddy
                         and sshd-session reach their scenarios), crowdsec-bouncer.sh
                         (bouncer registered and pulling) and crowdsec-firewall.sh (bans
                         dropped on the input and forward hooks by boxmunge's nftables tables)
scripts/boxmunge-upgrade the root upgrade shim: download, verify signature, swap venvs, probation
system/                  the boxmunge-system container (age, rclone)
systemd/                 timers: backup, backup-sync, health, kev-watch (every 30 min), maintenance (scan then container-update), auto-update, log-retention (daily), self-test and rehearsal (weekly, on different days); boxmunge-autofix.service (no timer: the scans start it)
canary/                  the project self-test deploys to prove the pipeline works
docs/on-server/          operator and agent docs, shipped to the box and served by agent-help
services/version-check/  the public update-discovery service (itself deployed as a boxmunge project)
upgrade-notes/           what each release asks of projects and boxes (see "Upgrade notes")
tests/                   server tests; tests/integration/ uses real Docker; tests/vm/ boots a VM
```

The plugin manifest schema (CURRENT_PLUGIN_SCHEMA_VERSION, now 4) must not reach 5 without revisiting the 0.14 identity schema (project `identity:` and route `gate:` will require schema_version 5).

## How a command works

Every server command is a module in `src/boxmunge/commands/`. The usual shape is:

- `cmd_<name>(args: list[str]) -> None` parses arguments, calls the inner function, and exits with
  its return code.
- `run_<name>(project, paths, ...) -> int` does the work and returns `0` on success, `1` on
  failure, or `2` for a usage error or critical, unrecoverable state.

`cli.py` maps command names to `cmd_*` handlers. The deploy user reaches them through `shell.py`,
which only runs names in `ALLOWED_COMMANDS` and starts each as a `boxmunge-server` subprocess.
The MCP server exposes a subset as tools.

**This is changing.** A single action registry with typed results and capability tiers
(`src/boxmunge/api/`) is meant to become the one definition the CLI, shell, MCP, and plugins derive
from. Today only `boxmunge-apid` serves it, in dev mode against a fixture box; the CLI, shell and
MCP still keep their own tables, so adding a command means touching several places, listed below.

### Adding a command today

1. Create `src/boxmunge/commands/<name>_cmd.py` with `cmd_<name>` and `run_<name>`. Parse
   arguments in `cmd_<name>` with `boxmunge.commands.argv.parse_args`, which rejects any flag or
   positional the command does not declare (exit 2). Never ignore an argument, and never accept
   `--dry-run` unless the command implements it. `cli.main` handles `-h`/`--help` for you.
2. Register it in `COMMANDS` in `src/boxmunge/cli.py`.
3. Decide whether the deploy user may run it. Either add it to `ALLOWED_COMMANDS` in
   `src/boxmunge/shell.py`, or add it to `INTENTIONALLY_RESTRICTED` in `tests/test_shell.py` with
   a comment saying why. A test fails until you choose. A command in `ALLOWED_COMMANDS` also needs
   its form in `src/boxmunge/access/command_scope.py`, and its flags in
   `src/boxmunge/access/presets.py` if a project's key may run it. A form no preset lists is the
   owner's.
4. If agents should call it over MCP, add a tool to `src/boxmunge/mcp_tool_defs.py`, a handler in
   `src/boxmunge/mcp_tools.py`, and the shell form it stands for in
   `src/boxmunge/access/tool_scope.py`.
5. Add it to `HELP_TEXT` in `src/boxmunge/commands/help.py` (in the operator section if the
   deploy shell does not allow it), give it a usage entry in `USAGE` in
   `src/boxmunge/commands/usage.py` (what `help <command>` prints), and document it in
   `docs/on-server/OPERATIONS.md`. Tests fail until every registered command has a usage entry
   and a line in `help`.
6. If it only reads state, give it `--json`.
7. Validate every project name with `boxmunge.paths.validate_project_name` before use. Pass `paths=paths` when addressing an existing project, so registered historical names in the `boxmunge-` namespace remain usable; omit it for a new name. Storage-only code uses `validate_storage_project_name` and never creates a registration.
   `BoxPaths` also validates names when it builds a project path, so an invalid name raises rather
   than resolving outside the project.

### Rules that matter on a shared box

- **Lock before you mutate.** Per-project changes take the project lock (`fileutil`), Caddy reloads
  take the Caddy lock, registry changes take the registry lock. The health check runs every five
  minutes as root, and the nightly maintenance run (CVE scan, then container update) and the
  KEV watch also run as root, so unlocked writers race with them.
- **Write state atomically** with `fileutil.atomic_write_text` or `state.write_state`.
- **Mind file ownership.** Some code runs as root (timers, the upgrade shim) and some as `deploy`.
  A file root creates under a deploy-owned directory can become unreadable to `deploy` or to the
  system container, which runs as the deploy user's uid:gid (the owner of `projects/`). Give files
  that age or rclone touch to that user with `backup.chown_for_system_container`.
- **age and rclone run in a container, with no host fallback.** Get a handle with
  `system_container.connect(paths)` and pass every path through `tools.path()`. Paths must be
  under a mount of `boxmunge-system` (`projects/`, the backup key, `config/rclone/`), not `/tmp`;
  anything else raises before the tool runs.
- **A snapshot's bytes come only from `snapshot_trust.open_verified`.** It opens the snapshot
  once (no link followed), checks its `.sig` sidecar against the trusted keys and the file's
  size, and yields that descriptor; `backup.decrypted_snapshot` takes only that. age reads it
  through `hashed_pipe`, which hashes every byte it passes on, and the plaintext is used only
  when what age was fed is the signed sha256 and size (`Verified.check_fed`): a write to the
  file after the check, even mid-stream, is refused. rollback runs `snapshot_trust.preview_whole`
  (the same checks, the contents hashed too) under the lock before it installs anything
  (`rollback.checked_target`). A new consumer of a snapshot
  (restore-like or not) goes through it, with no flag of its own: overrides are one run's
  `--allow-unsigned` and `--trust-key` (`TrustOptions`), never stored, and an API parameter for
  them carries `x-tier: govern`.

- **Clean text that is not boxmunge's own** with `safe_text` before it is shown. Output of a
  container, hook or script, a TLS client's server name, a remote answer and a file the deploy user
  can write can hold escape sequences, bidirectional characters or forged lines. `safe_text.line`
  (one bounded line) and `safe_text.clean` (multi-line, bounded) go on the untrusted part of a
  message; `safe_text.tui` also escapes Textual markup for a console widget. The log writer, the
  push sender and the MCP result already clean everything they carry. Never quote a remote
  answer's content in an error: name the field and the expected form.
  `safe_text.without_credentials` strips a URL's user name and password before it is logged.

## Where state lives on a server

| Path | Owner | Contents |
|---|---|---|
| `/opt/boxmunge/config/` | root:deploy | `boxmunge.yml`, backup key, host secrets, suppressions, and `backup-signing.pub` (root:deploy 0640): the backup signing key's public record (its key, retired keys and the random box ID; `backup_signing_key`) |
| `/opt/boxmunge/config/signing/` | root:root 0700 | `backup-signing.key` (root 0600), the box's Ed25519 backup signing key in OpenSSH form. Never mounted into a container, never readable by deploy; read only by the root signer (`backup_sign_entry`, through `bin/boxmunge-backup-sign`) through descriptors |
| `/opt/boxmunge/projects/<p>/` | deploy | manifest, compose files, generated overlay, secrets, backups (each snapshot with its signature, `<snapshot>.sig`, deploy 0600, written by the caller of the root signer: `snapshot_publish`), data |
| `/opt/boxmunge/inbox/` | deploy | uploaded bundles waiting for `stage` or `prod-deploy` |
| `/opt/boxmunge/state/` | deploy | registry, locks, health, deploy, staging, scan, KEV, container-update, platform-update and OS-update state, the certificate watch (`cert-watch.json`) and the box's `certs retry` cooldown (`certs-retry.json`), and the unconfigured-alerts log throttle |
| `/opt/boxmunge/state/supply-chain/` | deploy | `ledger/<target>.json` (each project's, and `caddy`'s, approved and seen image digests), `decisions/<p>.json` and `decisions/.host.json` (pins, trusted publishers, one-shot cooldown skips and drift acceptances), `inflight/<target>.json` (a container update in progress: the approvals it replaced, so the next run undoes one that was interrupted), `locks/` (their writers' locks) and `notices/<p>.json` (project trusts and untrusts not yet told in the nightly push; kept after `project-delete`) |
| `/opt/boxmunge/upgrade-state/` | root:deploy | active venv slot, probation, blocklist |
| `/opt/boxmunge/upgrade-root/` | root:root 0700 | root's alone: the upgrade and Docker patch locks and records, `regen-pending.json` and `adopt-pending.json` (the snapshots of projects that were busy, out of the apply's time, or whose signing failed, when the upgrade that introduced signing adopted the box's snapshots: `backup_adopt`; root's `check-all` retries each, and the signer refuses one whose opened descriptor's inode, size or ctime differs from the record or moves while it is hashed) |
| `/opt/boxmunge/logs/boxmunge.log` | deploy, group-writable | structured JSON-lines operational log, written by root and deploy |
| `/opt/boxmunge/logs/audit.jsonl` | deploy, 0640, append-only (+a) | the action audit log, one JSON object per line. Root seals it at install (`_audit-seal`; a log already sealed is left alone) and rotates it monthly by copying it to `audit.jsonl.<YYYY-MM-DD>` (root:deploy 0440 from 0.12, 12 kept, each append-only); a new log is created and sealed with `logs/` briefly closed (`api/audit_seal.logs_closed`: root's, 0700, its owner and mode recorded in root's `upgrade-root/audit-logs-closed`, which `_audit-seal`, rotation and root's `health` use to give it back after a killed run; seals and rotations hold root's `upgrade-root/audit.lock`, and the record is acted on only under it). Root never clears the attribute of a log another user may hold open, since the attribute governs opening, not descriptors already open. On a host that cannot set the attribute, root's `upgrade-root/audit-append-unsupported` says why, and `upgrade-root/audit-rotating` marks a rotation in progress |
| `/opt/boxmunge/caddy/` | root:deploy | Caddyfile, generated `sites/*.conf`, `compose.yml` (Caddy's tag) and generated `compose.override.yml` (its approved digest, root:deploy 0640: `supply_chain.caddy_digest`) |

`src/boxmunge/paths.py` is the source of truth for every path.

## Staging protection and holds

`staging_access.staging_access` decides, before `stage` changes anything, how staging is protected
(basic auth from `STAGING_AUTH_*`, an operator's `caddy.staging.override.conf` read through
`caddy.read_override`, or `--public-staging`) and `stage_cmd` passes the result to `bring_up_staging`
and `_announce`. A quarantine landing (`cve.quarantine._complete_action`), a `pause` and the scan
(`commands/security_staging.judge_staging`) take a running staging copy down through
`unstage_cmd.take_down_with_project`, which holds the project lock's caller to the same rules as
`unstage`. The userns bring-up stops what a held project has running on the daemon now answering
(`userns/bringup._keep_down`). `cdn_trust` writes boxmunge.yml's `cdn` block into the Caddyfile's
global options and CrowdSec's allowlist (`_caddy-trust-apply`); `health_checks/cdn_trust` reports
it. `crowdsec_policy` writes boxmunge.yml's `crowdsec.allowlist` as a CrowdSec parser whitelist and
applies the generic 401/403 tuning (a boxmunge-owned `http-generic-bf.yaml` replacing the hub symlink,
plus a marked block in `profiles.yaml`) via `_crowdsec-apply`, which install and upgrade also run;
`unban <ip>` removes one address's CrowdSec decisions.

## HTTP reads under a deadline

Root fetches over HTTP from timers, often holding upgrade.lock, and a socket timeout bounds each
read only. `http_read.read_within` caps a body's size and time; `http_read.Deadline` bounds a
whole exchange (connect, status line, headers, redirects, body): requests go through
`deadline.opener()` and `deadline.open()` / `deadline.read()`, and when the time is up a watchdog
shuts down every connection the opener made, raising `ReadDeadline` (a `TimeoutError`). Release
discovery uses it for the version-check answer and for every page of GitHub's release list.

## Compose container membership

Images may carry Compose's project, service and version build labels. Other
`com.docker.compose.*` labels are reserved for container creation. Image inspection
at deploy, start and supply-chain pull refuses those labels; remove them in the
Dockerfile or select another image, then rebuild and redeploy. Container membership
also requires Compose's one-off, config-hash, container-number and absolute
project working-directory labels (one-offs have no container-number), in addition
to project and service. Container metadata reads check available images and
refuse an image carrying container creation labels, even when the container has
the full creation metadata. A confirmed missing image leaves the container's
mounts, user and start state readable so starts can recreate it. Image inventory
still requires the image to be restored or the container recreated.

Running inventory reads all creation labels from one `docker ps` per tick,
shared across projects. Fleet image inventory uses three calls. Mount, user and
start-state listings add one batched image inspect. Empty listings need no
inspect. Autofix probes and version
checks use a unique explicit container name, clear all membership labels, and
force-remove the container in `finally`, including on timeout and interruption.
Each output stream is limited to 64 KiB and the run to 60 seconds.

## Reader and lock inventory

The `deploy` user can put anything at a name under `state/`, `projects/<p>/`, `inbox/` or
`upgrade-state/`: a symlink to a file elsewhere, a link to nothing, a FIFO, a huge file. Root reads
those names from timers (health, scan, auto-update), so every such read goes through
`fs_nofollow`, and every lock file keeps one identity for as long as anything might hold it.

The optional security log view (`api/security_views.py:log_page`) uses
`open_regular_nofollow`, pins the audit inode, caps each line at 256 KiB and each
scan near 512 KiB, and checks cursor device/inode/offset before seeking. Its
symlink/FIFO/rotation and paging checks live in `tests/api/test_security_views.py`.

### Readers

`read_text_nofollow_or_none`, `read_text_nofollow` and `read_bytes_nofollow` open without following
a link, never wait on a FIFO, and refuse a file past their cap. `deploy` can also swap a link in for
a *directory* on the way (`state/health`, `projects/<p>`), so every by-path helper reaches the
file's directory through `fs_walk.open_dir_path`. It walks from `/` one component at a time, each
opened `O_NOFOLLOW`, and follows a link only where it sits in a directory that only root (or the
caller's own user) can change; it then walks the link's *target* the same way (an absolute target
from `/`, a relative one from the link's directory), so every component of the target is held to
the same rule. To root, a link anywhere under a `deploy`-writable directory is refused, whether it
is on the path or on a trusted link's target. A target with `..` is refused, as is a chain of more
than 40 links, and a link named `state` or `projects` directly in the box root at all
(`fs_walk.NO_LINK_NAMES`, judged by `fs_walk.linked_tree_names`, the one check the walk and the
readiness rule share; the walk recognises `fs_walk.BOX_ROOT` by device and inode, so a link above
it, `/opt` say, cannot hide one. The upgrade shim opens `state` no-follow, so Python agrees; bind-mount
instead, and the `box.linked_tree` readiness rule blocks an upgrade of a box with such a link).
Every directory descriptor root acts beneath comes from that walk (`open_dir_path`,
`parent_and_name`, `open_dir_beneath`, or `descend` below a descriptor already held); none is
opened by path. An operation with several steps (copy then chown, check then clear) keeps one
descriptor for all of them. Directories root makes for deploy (`open_dir_path(create=True)`,
`mkdir_p_deploy`) are published by rename: made under a private name, checked to be root's own
and empty through a descriptor, given to deploy, then renamed into place without replacing anything
(`fs_walk.rename_noreplace`: `renameat2(RENAME_NOREPLACE)` on Linux). An honest concurrent maker
of the same name wins, and the loser opens the winner; nothing swapped in is ever handed over.
Staging's placeholders use the same publish step (`fs_walk.open_or_make_beneath`, which follows
no link at all).
The same holds for root's writes and removals: `fileutil.atomic_write_bytes` (and
`atomic_write_text`, `state.write_state`), `fs_nofollow.mkdir_p_deploy` and
`fs_nofollow.unlink_nofollow` act relative to that directory's descriptor, never by path.
Removing, renaming and syncing do too: `fs_tree` (`rmtree_nofollow`, `remove_nofollow`,
`rmdir_nofollow`, `rename_nofollow`, `clear_dir_nofollow`) and the `fileutil` helpers built on it
(`durable_rename`, `durable_link`, `durable_unlink`, `durable_rename_dir`, `discard_dir`,
`sync_tree`, `fsync_dir`). `fs_tree`'s remover is boxmunge's own, on every Python: each directory
is opened `O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK` beneath its parent's descriptor and checked by
`fstat`, entries are `unlinkat`ed, and the depth is bounded (`MAX_DEPTH`). `fs_nofollow.chmod_nofollow`
changes only a directory or a regular file with no other hard link, checked and changed through one
`O_PATH` descriptor on Linux (root refuses elsewhere); `chown_tree_deploy` reaches its top through
the walk and re-owns no link and no file with another link. Making names does too:
`fs_tree.mkdir_nofollow`, `link_nofollow`, `symlink_nofollow`, `copytree_nofollow` (every entry
made `O_EXCL|O_NOFOLLOW` beneath a descriptor), and `mkstemp_beneath`, `rename_nofollow` in place
of `shutil.move` (which falls back to a copy that follows a link at the destination when the move
crosses filesystems; a rename across them fails instead). A library that only takes a path writes
into root-private scratch, never into a directory `deploy` can write: a bundle is extracted into
`tempfile.mkdtemp(dir=bundle.BUNDLE_SCRATCH)` (`/var/tmp`: disk-backed, where `/tmp` may be a small
tmpfs; the 0700 directory mkdtemp makes in that sticky directory is root's alone; a missing
`/var/tmp` is refused, naming the fix) and installed from there with `copytree_nofollow`. Scratch
that root writes and then hands to another tool (the isolation check's compose files) is
root-private the same way. Inputs are read the same way: an archive (a bundle, a stash's live
files) is opened once with `open_regular_nofollow` and its stream handed to `gzip`/`tarfile`
(`GzipFile(fileobj=)`, `addfile` from the held descriptor, bounded by `READ_LIMIT_BYTES`), never
by giving the library a path.
`tests/test_root_removal_inventory.py` scans `src/` (the `fs_*` helpers included) for four kinds
of by-path call: removals and renames (`Path.unlink`, `os.rename`, `shutil.rmtree` and the like;
a call counts as beneath a descriptor only with `dir_fd`, or both `src_dir_fd` and `dst_dir_fd`
where it takes two paths); every way to make or write a name (copy, move, link, symlink, mkdir,
`write_text`/`write_bytes`, an `open` with a write mode or write flags, `tempfile` given `dir=`,
chmod/chown/utime/truncate, mkfifo/mknod, a tar or zip extract); directory anchors (`os.open`
with `O_DIRECTORY` or `O_PATH` and no `dir_fd`); and archive inputs (`gzip.open`,
`tarfile.open`, `zipfile.ZipFile` and the like given a path, and `tar.add`), plus a coarse fifth:
any argv list starting with `rm`, `mv`, `cp`, `ln`, `chmod`, `chown`, `install`, `mkdir` or
`tar`. The rules (`tests/root_inventory_rules.py`) see through aliases (`from os import unlink as
rm`, `import os as o`, a module-level `rm = os.unlink`, `getattr(os, "unlink")(...)`), count a descriptor keyword set to `None` as by path, and count
`os.open` flags not spelt out as `os.O_*` constants. Each has an
allowlist that names the call sites (`module:function`), their count and why each is safe; a new
one fails until it is converted or justified there. Only "nothing at the name" reads as
no record: use `read_text_nofollow_or_none` for that, never `Path.exists()`, which follows a link.
Most JSON state is read through `state.read_state`, which wraps the helper; its callers aren't
listed.

`app_keys_fs.KeyFiles.clear_runtime` lists the already-pinned socket directory by fd,
stats entries with `follow_symlinks=False`, and unlinks only non-directories with `dir_fd`.
It never recurses or reads an entry's contents; link targets and subdirectories stay intact.
Only ensure's repair and UID-change operations call it, after re-owning the directory;
the completed operation records removed names. `test_app_keys_ensure.py` exercises these
boundaries, and `test_root_removal_inventory.py` records this descriptor-only removal site.

Everything in the first table is deploy-writable. The cap is `fs_nofollow.READ_LIMIT_BYTES`
(64 MiB) unless a row says otherwise.

| Module | Functions | Reads | Under |
|---|---|---|---|
| `userns/orphans.py` | `_checked_archive` | retained orphan volume archives, opened no-follow as regular single-link files and checked for owner, mode and recorded size before tar verification | root-only `upgrade-root/userns-orphans/` |
| `readiness.py` | `_userns` | the public `userns-migrating` marker (opened no-follow as a regular file, at most 256 bytes), and the migration journal only when the caller can read the private `upgrade-root/`, through `load_journal`'s owner and mode checks | `state/` marker; root-only `upgrade-root/` |
| `base_pulls.py` | `_needed` | the release, staging, autofix, supply-chain, plugin and platform records and compose files (`_SOURCES`), searched for the digest of a pulled base before it is removed as unused; one that cannot be read stops the cleanup | `state/`, `projects/`, `config/`, `caddy/`, `upgrade-root/` |
| `state.py` | `read_state` | any JSON state record its callers name (deploy, health, paused and more) | `state/` |
| `project_registry.py` | `_read_text` | `projects.txt`, the registry. Cap: 1 MiB (`REGISTRY_LIMIT_BYTES`) | `state/` |
| `blocked_update.py` | `read_blocked_state` | `platform-updates.json` | `state/` |
| `os_update_alert.py` | `read_os_update_state` | `os-updates.json` | `state/` |
| `manual_update.py` | `read_manual` | `platform-manual-update.json` | `state/` |
| `release_track.py` | `read_track` | `platform-update-track.json` | `state/` |
| `discovery_freshness.py` | `_read` | `update-discovery.json` | `state/` |
| `prerelease_notice.py` | `_alerted` | `prerelease-alert.json` | `state/` |
| `notify.py` | `_unconfigured_logged_recently` | `alerts-unconfigured.json` | `state/` |
| `alert_channels/status.py` | `_load` | `alert-channels/<name>.json` (root's) and `<name>.deploy.json`, each alert channel's last attempt | `state/` |
| `project_alerts.py` | `_already_alerted` | a project's alert throttle | `state/` |
| `start_alerts.py` | `alerted_recently`, `record`, `forget` | `start-refused/<p>.json` | `state/` |
| `container_update_dir.py` | `read_record` | `container-updates/<target>.json` (`read_target_state`), beneath a descriptor of the directory | `state/` |
| `health_checks/container_updates.py` | `check_container_updates` | the same, for the health check, beneath the same descriptor | `state/` |
| `root_record.py` | `read_json` | root's JSON records, refused unless root's directory: `upgrade-root/docker-patch.json` (the Docker patch runs: `docker_patch_record`) `upgrade-root/regen-pending.json` (the projects an upgrade could not regenerate: `regen_pending`) and `upgrade-root/adopt-pending.json` (the snapshots an upgrade could not adopt yet, retried by root's `check-all`: `backup_adopt`); `upgrade-root/old-build-cache.json` holds when the one-time build cache clean-up began and whether it is done (`old_build_cache`); `upgrade-root/plugin-swap.json` and `upgrade-root/plugin-prune.json` hold the root plugin swap and its repeatable image cleanup; `upgrade-root/plugin-ready.json` holds a prepared image waiting for the upgrade lock; `upgrade-root/plugin-images.json` records built image IDs and exact content tags, and `upgrade-root/plugin-removed-<plugin>.json` permits removal to finish after ownership retirement; `upgrade-root/aide-rebaseline.json` records what the one-off AIDE database rebuild did (`aide_rebaseline`, started by install.sh; the AIDE health row warns only when it failed; a refusal keeps the row OK with the count and examples in its detail, and AIDE's daily report stays the signal); `upgrade-root/worker-heal.json` counts root's failed restarts of the dashboard worker (`worker_heal`, three tries per release, run by root's `check-all`); `upgrade-root/app-admin-heal.json`, `upgrade-root/gate-socket-heal.json`, `upgrade-root/gate-heal.json` and `upgrade-root/caddy-ingress-heal.json` count the same for the app admin unit, the gate API socket, the gate's own unit and Caddy's ingress networks (`app_admin_heal`, `gate_socket_heal`, `gate_heal`, `caddy_ingress_heal`, on `heal_tries`; the first two share `unit_heal`); `upgrade-root/identity-signin.json` keeps, per outage, the looks in a row, when the last one was counted, when it began, when its alert was delivered and, once it ended, when (`identity.signin_record`, counted by `identity.signin_alert`, run by root's `check-all`; not scoped to a release, a damaged file is an error that names `sudo rm`); `state/plugin-runtime-bases.json` (root-owned, read with `root_health.read_trusted`) names the base each source plugin image's last Dockerfile stage runs on, so only that base gates an install and build-only bases alert (`plugin_runtime_base`) | `upgrade-root/` |
| `root_health_scrub.py` | `_read` | `config/secrets.env`, `config/rclone/rclone.conf` and `boxmunge.yml` (root's tick, for the values it scrubs from its record; a link, FIFO or parse error raises ScrubSourceError naming only the file, error type and line, so no record is written). Tested in test_root_health_scrub.py |
| `recovery/private.py` | `_read` | the env files and Compose secrets of the services a rehearsal starts, for the values it removes from what the copy prints; a link or FIFO ends the rehearsal, by name, and a missing file has no values | `projects/<p>/`, `config/secrets.env` |
| `root_health.py` | `read_trusted` | `state/root-health.json` (deploy's `health` and `doctor`; 256 KiB cap) and `state/firewall-drops.json` (root's tick and the API worker's shield, through `firewall_drops/record.py`'s `load`; 1 MiB cap, refused when dated in the future), and `state/firewall-detail.json` and `state/scheduled-jobs.json` (root's tick and the API worker's shield and `schedule.get`, through `root_records.py`'s `load`; 256 KiB cap, refused when dated in the future): single-link regular file only, trusted only when owned by root and not group- or other-writable. Tested in test_root_health.py, test_firewall_drops.py, test_firewall_detail.py and test_scheduled_jobs.py |
| `host_metrics/usage_store.py` | `read` | `state/usage-history.json`, the API worker's per-project CPU and traffic history (the worker's own load, and `usage.get` in any other process; 16 MiB cap): single-link regular file only, trusted only when owned by root or the reader and not group- or other-writable. A refusal is an error to readers; only the recording worker moves the file aside, with `fs_tree.rename_nofollow`. Tested in test_usage_history.py | `state/` |
| `host_patching.py` | `reboot_time` | `/etc/apt/apt.conf.d/20auto-upgrades`, the OS reboot time a patch window must not hold | `/etc/` |
| `host_patching_carry.py` | `carry_over_no_auto_updates` | `boxmunge.yml`, before the upgrade writes the held `host_patching` block of a box without automatic updates | `config/` |
| `cve/breaker.py` | `read_held`, `alert_pending` | `cve-breaker.json` | `state/` |
| `cve/kev.py` | `load_kev` | `kev/catalog.json` | `state/` |
| `cve/exploited.py` | `_read_cache` | `kev/enisa.json`, `kev/vulncheck.json` | `state/` |
| `cve/kev_enisa.py` | `_cached` | `kev/enisa.json`, for its validators and entries before they are renewed | `state/` |
| `cve/kev_watch_state.py` | `read_watch` | `kev/watch.json`, the KEV watch's last-seen set | `state/` |
| `cve/suppression_record.py` | `read_record` | `cve/suppression-notices.json`, the suppression expiry warnings sent and host expiries pending | `state/` |
| `cve/kev_withdrawals.py` | `_entries` | `kev/withdrawn.json` | `state/` |
| `cve/kev_source_history.py` | `_entries` | `kev/sources.json` | `state/` |
| `cve/kev_corrections.py` | `_sources` | `kev/refresh.json`, why a list was last not refreshed | `state/` |
| `cve/fix_grace.py` | `load` | `cve/fix_grace/<p>.json`, strict's fix deadlines (`FixGrace.load`) | `state/` |
| `image_pins.py` | `read_pins` | `image_pins/<p>.json`, the images autofix pinned a project's services to | `state/` |
| `cve/autofix_record.py` | `_read_doc` | `autofix/<p>.json` (the patches autofix applied: `read_records`), `autofix/<p>.active` (the marker of a patch in progress: `read_autofixing`) `autofix/queue/<p>.json` (an urgent patch waiting for the autofix unit: `read_queue_entry`) `autofix/<p>.journal` (what a killed autofix run must undo: `read_journal`) and `autofix/<p>.failed` (the last failed patch of each trigger: `read_failed`) | `state/` |
| `supply_chain/ledger.py` | `read_ledger` | `supply-chain/ledger/<target>.json`, a project's (or `caddy`'s) approved and seen digests | `state/` |
| `supply_chain/decisions.py` | `read_decisions` | `supply-chain/decisions/<p>.json` and `.host.json`, the operator's pins, trusted publishers and one-shot decisions | `state/` |
| `supply_chain/trust_notices.py` | `_read` | `supply-chain/notices/<p>.json`, the project trust and untrust events the nightly push has not yet told | `state/` |
| `supply_chain/inflight.py` | `read_inflight` | `supply-chain/inflight/<target>.json`, the previous approvals of a container update in progress (left by one that was interrupted) | `state/` |
| `cve/quarantine.py` | `read_quarantine_state` | `deploy/<p>.quarantined.json` | `state/` |
| `cve/scan_state.py` | `scan_problem` | `scans/<p>.json` | `state/` |
| `cve/scan_state.py` | `never_scanned` | `scans/<p>.json` | `state/` |
| `cve/scan_cache.py` | `get` | `scans/cache/<image ID>.json`, the deploy guard's Trivy results by image | `state/` |
| `bind_sources.py` | `_load_record` | a project's bind-source record | `state/` |
| `run_as.py` | `read_users` | a project's users record | `state/` |
| `user_drift.py` | `held_back` | a project's user-drift record | `state/` |
| `cve/suppressions.py` | `load_suppressions`, `_load_history` | `security/suppressions.yml` and its history | `projects/<p>/` (the host's list is in `config/`) |
| `release.py` | `_read_meta` | `.releases/live.json`, `previous.json` | `projects/<p>/` |
| `overlay_stamp.py` | `read_stamp` | `compose.boxmunge.yml`'s first line, the overlay rules' generation and the release that wrote it (`health`'s `overlay-regen`, `regen_pending`). Cap: 1 MiB | `projects/<p>/` |
| `image_pins.py` | `_overlay_images` | `compose.boxmunge.yml`, the images a start's pins must run (`pinned_image_problem`) | `projects/<p>/` |
| `supply_chain/plugin_release.py` | `_compose_image` | a plugin project's `compose.yml`, the image it pins, compared with root's `plugins.yml` before the nightly reconciles the plugin's ledger (the digest always comes from `plugins.yml`) | `projects/<p>/` |
| `release_keep.py` | `_reads_as` | `.releases/previous.json`, compared before it is rewritten | `projects/<p>/` |
| `release_txn.py` | `load_txn`, `_sha` | `.releases/install.json` | `projects/<p>/` |
| `staged_release.py` | `load_slot` | the staging slot's `meta.json` | `projects/<p>/` |
| `staged_release.py` | `load_slot_digests` | the staging slot's `image-digests.json`, the digests staging ran, which promote runs and approves | `projects/<p>/` |
| `data_dirs.py` | `_load_record` | `.releases/data-dirs.json` | `projects/<p>/` |
| `compose_up_steps.py` | `restore_build_names` | the generated compose overlay | `projects/<p>/` |
| `overlay_users.py` | `_overlay_users` | the generated compose overlay | `projects/<p>/` |
| `upgrade_state.py` | `_read_json` | `probation.json`, `blocklist.json` | `upgrade-state/` |
| `upgrade_state.py` | `_read_record` | `blocklist-record.json`, root's record of each version an upgrade blocklisted | `upgrade-root/` |
| `userns/soak_ledger.py` | `read_private` | root's owner-only 0600 userns records: `userns-soak.json`, check-all's soak health ledger, read by the automatic commit | `upgrade-root/` |
| `blocklisted_update.py` | `blocklisted_warning` | `blocklisted-update.json`, what auto-update last skipped for the blocklist | `state/` |
| `blocklisted_update.py` | `_last_alert` | `blocklisted-alert.json`, when that was last alerted | `upgrade-root/` |
| `health_checks/upgrade_slot.py` | `check_upgrade_slot` | `active-slot` | `upgrade-state/` |
| `log_bounds/files.py` | `read_config` | the configuration files `retention-apply` manages (journald's drop-in, CrowdSec's `config.yaml` and `.local`, `auditd.conf`; root's, read the same way all the same) | `/etc/` |
| `crowdsec_online_run.py` | `capi_deferred` | `online_api_credentials.yaml`, compared with crowdsec.sh's placeholder (root's, not deploy-writable; read the same way all the same). Cap: 4 KiB | `/etc/crowdsec/` |
| `self_test_schedule.py` | `_shutdown_due` | `scheduled`, systemd's record of a scheduled shutdown (root's, not deploy-writable; read the same way all the same) | `/run/systemd/shutdown/` |
| `self_test_stop.py` | `stopped_for_upgrade` | `upgrade-root/self-test-stopped`, the start of the weekly self-test the shim last stopped (root's run and tick) | root-only `upgrade-root/` |
| `health_checks/platform_files.py` | `_sudoers` | `boxmunge-deploy`, deploy's sudo rule, checked for its `Defaults` line (root's, not deploy-writable; read the same way all the same) | `/etc/sudoers.d/` |
| `health_checks/backup_signing.py` | `_sudo_entry` | `boxmunge-deploy`, deploy's sudo rule, checked for its backup signer entry (read the same way as `platform_files._sudoers`) | `/etc/sudoers.d/` |
| `project_yaml.py` | `read_project_bytes` | a project's YAML file (`manifest.yml`, `compose.yml` and the files it includes; the staging base and a release tree's): see below. Cap: 1 MiB | `projects/<p>/` |
| `health_checks/projects.py` | `_drifted` | `<p>.conf`, compared with the generated site (capped at the size of a site file) | `caddy/sites/` |
| `commands/diff_cmd.py` | `run_diff` | `<p>.conf` and `compose.boxmunge.yml`, compared (the site cap; 1 MiB) | `caddy/sites/`, `projects/<p>/` |
| `commands/caddy_status.py` | `_sites` | each `<p>.conf`'s first line (the site cap) | `caddy/sites/` |
| `settings_files.py` | `stat_and_text` | `rclone.conf` and `boxmunge.yml`, before `backup-remote set` or the setup helper rewrites them (root's, not deploy-writable; read the same way all the same) | `config/`, `config/rclone/` |
| `settings_files.py` | `version` | `boxmunge.yml` and `rclone.conf`, hashed for the version a settings approval binds (root's, not deploy-writable; read the same way all the same) | `config/`, `config/rclone/` |
| `api/settings_view.py` | `_section` | `rclone.conf`'s section for the remote, returned masked by `settings.get` (root's apid worker; read the same way all the same) | `config/rclone/` |
| `commands/backup_remote_show.py` | `_backend` | `rclone.conf`'s section for the remote, shown masked (root:deploy 0640; unreadable as deploy is shown, not fatal) | `config/rclone/` |
| `tui/project_detail.py` | `_caddy_text` | `<p>.conf`, shown (the site cap) | `caddy/sites/` |
| `compose_up_steps.py` | `sweep_live_scripts` | the generated compose overlay, searched for one string (1 MiB) | `projects/<p>/` |
| `secrets.py` | `_parse` | a project's `secrets.env`. Cap: 1 MiB | `projects/<p>/` |
| `api/jobs.py` | `_read` | a job's record and events; the record under the job's lock, for `JobStore` (the `jobs.*` actions, and root's `jobs-runner` health check, which reads every record in `queue/`) and for `api/job_writer.py` before a claim, finish or recovery (a record mid-move, one file under both names, is read with its two links) | `state/jobs/`, `state/jobs/queue/` |
| `api/job_retention.py` | `_finished_at` | a finished job's record: its id and `finished_at` | `state/jobs/` |
| `api/plans.py` | `file_hash` | release/lifecycle/slot, manifest/Compose and supply-chain inputs for admission state tokens | `projects/`, `state/` |
| `api/admission.py` | `read`, `reuse_or_write` | immutable admission evidence and identical orphan re-sync before job publication | `state/jobs/<id>.admission.json` |
| `ui_config.py` | `read` | root-owned passkey relying-party hostname | `config/ui.json` |
| `ui_claim.py` | `_published_bytes` | root's published copy of the dashboard claim window for deploy's health, refused unless root's and not group or world writable (the authoritative record is read through `api/root_state.py`) | `config/ui-claim.json` |
| `commands/app_keys_ensure.py` | `ensure` | bounded registered-project input; links, FIFO, oversize and missing registry refused before key access | `state/projects.txt` |
| `app_keys_fs.py` | `open_file` | regular single-link files beneath pinned no-follow app-key directories; tested in test_app_keys_ensure.py | `config/app-keys/`, `state/app-public-keys/` |
| `app_keys.py` | `_read` | root-owned app verification metadata with owner, mode and size checks | `state/app-public-keys/PROJECT/*.json` |
| `plugin_spool_retention.py` | `trim` | Root-owned regular result and progress files, bounded to 16 KiB and read without following links; keep at most 50 per plugin and 512 total result, progress and index entries. Tested in test_plugin_redeploy_fixes2.py | `spool/plugin-requests/results/` |
| `plugin_spool.py` | `claims`, `interrupted`, `last_result`, `progress`, `_cancel`, `result` | Descriptor-relative, single-link regular files only; 4 KiB requests and progress, 16 KiB results. Interrupted claims supply reporting labels only. Root owns the 0755 spool parent; processing and rejected entries are 0700; queue/staging are root:deploy 1730, results root:deploy 0750 and files 0640. Status uses a bounded per-plugin index; startup expires old records; each drain claims at most 64 entries and logs one malformed-name count; malformed directories are renamed into rejected/. Tested in test_plugin_redeploy.py | `spool/plugin-requests/` |
| `plugin_source.py` | `_manifest`, `build_source`, `_build_image`, `walk` | Root-held manifest (64 KiB), rate stamp and image ID (128 bytes); deploy's source copied through descriptors, with no links, at most 512 MiB and 20,000 entries. Tested in test_plugin_source.py | `upgrade-root/`, private deploy staging |
| `plugin_artifact.py` | `_load_runtime_image` | Root-held OCI manifest/config (4 MiB each); remove image-declared volumes before pinning the source image | private image export |
| `api/plugin_wall.py` | `read` | Root-owned 0600 status screen switch; no-follow reads, tested by READERS in test_root_state_reads.py | `config/ui-state/walls-support/<plugin>.json` |
| `plugin_ownership.py` | `record` | Root-owned plugin project identity; tested in test_plugin_ownership.py |
| `plugin_host.py` | `_read_caddy` | preserve Caddy settings while changing private plugin network attachments | `caddy/compose.yml` |
| `health_checks/ui_sites.py` | `drift` | the Caddyfile, for the UI sites' import line (root's, not deploy-writable; read the same way all the same) | `caddy/` |
| `ui_sites.py` | `_read` | the UI's Caddy site file, put back if Caddy rejects the new one (root's, not deploy-writable; read the same way all the same) | `caddy/ui-sites/` |
| `ui_sites.py` | `_read_with_stat` | a UI site file an earlier build left with the project sites, its content and owner, to put back if Caddy rejects the move (a link or FIFO is refused) | `caddy/sites/` |
| `ui_sites.py` | `_ensure_import` | the Caddyfile, for its UI sites' import line (root's, not deploy-writable) | `caddy/` |
| `api/plugin_grants.py` | `_read` | root-owned plugin grants, projects and revision | `config/plugins.yml` |
| `access/store.py` | `_read` | the access file and its tombstones: one regular file, root's, not writable by group or others, bounded, opened beneath a checked directory | `config/access.yml`, `/var/lib/boxmunge/access/access-tombstones.jsonl` |
| `access/migration.py` | `_earlier`, `_file_v1` | the older grant files, copied as a record; the last access file, for keys reinstated on it and to say when it held more (root's, not deploy-writable) | `config/plugin-access.yml`, `config/plugin-root-flags.yml`, `config/access.yml`, `/var/lib/boxmunge/access/downgraded.yml` |
| `access/downgrade.py` | `_put_aside` | the access file, copied as a record before an older release takes over (root's, not deploy-writable) | `config/access.yml` |
| `access/version1.py` | `read_keys` | the owner's keys, for the migration; a link, FIFO or oversize file is refused | deploy's `~/.ssh/authorized_keys` |
| `access/keys_file.py` | `_held`, `_is_right` | the rendered SSH keys, for health; a link or a line render cannot have written is a warning. Before a write, whether the file is right already (root's, not deploy-writable) | `/etc/boxmunge/ssh/deploy.keys`, `project.keys` in the release's slot |
| `access/keys_install.py` | `_require_no_other_source` | whether another file sshd reads for deploy holds keys, before sshd stops reading it; a link is refused | the files `AuthorizedKeysFile` names |
| `access/session.py` | `_session_key` | the key sshd says opened the session: one regular file of the caller's, 16 KiB at most, exactly one public key | the file `SSH_USER_AUTH` names |
| `access/repair.py` | `_audited` | the revocations the audit log records, to mark them in what a repair shows; an unreadable log is said, not fatal | `logs/audit.jsonl` |
| `plugin_access_notices.py` | `recorded_notices` | what the 0.13.1 grant migration left to do; root's, bounded | `state/plugin-access-migrated` |
| `plugin_policy.py` | `_read_document` | bounded root-owned 0644 policy, and the older release's grant files for the migration, checked through no-follow descriptors | `config/plugin-policy.yml`, `config/plugin-access.yml`, `config/plugin-root-flags.yml` |
| `plugin_consent_snapshot.py` | `_read` | bounded regular-file descriptors beneath checked no-follow directories; snapshot reads also require root ownership and mode 0644 | active deploy records, active release manifests, `config/plugin-consent/<project>.json` |
| `api/app_worker.py` | `_active_plugin_uids` | checked registration and remap descriptors for the capacity UID cache; unchanged versions are not parsed again | `config/plugins.yml`, `config/boxmunge.yml` |
| `api/appearance.py` | `theme_ids` | bundled, immutable theme id source, bounded and no-follow | `theme_tokens.json` |
| `api/root_state.py` | `directory`, `read`, `version` | private state location and checked file descriptors; root owner and mode required | `config/ui-state/*` |
| `traffic_shield/passkey_failures.py` | `_advance` | failed passkey sign-ins counted from one no-follow audit descriptor, tailed by inode and offset; 256 KiB lines, 32 MiB a pass | `logs/audit.jsonl` |
| `api/security_views.py` | `log_page` | permission-gated bounded pages from one no-follow audit descriptor; tests refuse symlinks/FIFOs and changed cursors | `logs/audit.jsonl` |
| `api/ui_keys.py` | `key_bytes` | root-owned admission public/private key and session proof secret, with owner/mode checks | `config/ui-*` |
| `api/job_events.py` | `_last_seq` | a job's events, so a reopened log numbers on from its last line | `state/jobs/` |
| `commands/logs.py` | `_show_boxmunge_logs` | `boxmunge.log` and its archives | `logs/` |
| `commands/quarantine_gate.py` | `lift_after_deploy` | `<p>.conf`, the site a lift republishes (capped at the size of a site file) | `caddy/sites/` |
| `identity/gate_probe.py` | `last_result` | the gate probe's record, refused when malformed (256 KiB; root's, not deploy-writable; read the same way all the same) | `config/` |
| `identity/gate_probe.py` | `running_image` | the approved Caddy digest from the Caddy compose override (root's, not deploy-writable; read the same way all the same) | `caddy/` |
| `supply_chain/caddy_revert.py` | `read_history` | the digests Caddy ran before each switch, for `supply-chain caddy-revert`, refused when malformed (64 KiB; root's, not deploy-writable; read the same way all the same) | `config/` |
| `identity/gate_probe_sandbox.py` | `_cdn_lines` | the Caddyfile's trusted-CDN lines, copied into the throwaway probe only (root's, not deploy-writable; read the same way all the same) | `caddy/` |
| `identity/env_files.py` | `read` | a project's `identity.env` or `identity-staging.env`, read by root's identity helper to decide whether to mint again (4 KiB; a link, FIFO or malformed file is refused and the file minted and written again) | `projects/<p>/` |
| `identity/membership.py` | `_image_sha256` | a release's brand images, hashed at deploy (64 KiB each; an empty one refused) | `projects/<p>/`, the staged slot |
| `identity/release_source.py` | `read_image` | a release's brand images, read by root's identity helper for `asset.put` (64 KiB each; an empty one refused) | `projects/<p>/`, the staged slot |
| `identity/maintenance.py` | `left_stopped` | root's record that a restore or image switch left the identity service stopped on purpose, so root's heal and a boot don't start it (64 KiB; a link, a file not root's or writable by group or others, and an unreadable or malformed file refused, never read as absent) | `identity/left-stopped.json` |
| `identity/auth_host_list.py` | `read`, `write` | every identity realm's auth host, derived from root's `realms.json` and written root:deploy 0640 under the realms-file lock so deploy can reserve them (1 MiB; a link, unreadable or malformed file refused, never read as "nothing reserved") | `config/identity-auth-hosts.json` |

Of the action-API modules, `api/jobs.py` (its reads of `state/jobs/`, `api/job_writer.py`'s included), `api/job_retention.py` and `api/job_events.py` have rows above. Two need
none: `api/actions/logs.py` reads nothing itself (the operational log goes through
`commands/log_cmd.parse_log_file` below, the manifest through `load_manifest`), and
`api/dev/fixture_host.py` (3 reads) serves canned answers from `dev/` of a fixture box, which `apid`
dev mode accepts only with the fixture marker, never a real box, and which no deploy user writes.

`lock_holder.py` (2 reads) takes `/proc/locks` and `/proc/<pid>/cmdline`, kernel files no deploy user
writes, to name the process holding a project lock (`fileutil.project_lock_wait`).

`theme_package.py` (1 raw read) loads the shipped `theme_spdx.json`; `theme_values.py`
(2 raw reads) loads the shipped `theme_tokens.json` and `theme_limits.json`. All three are
beside the modules in the installed package, which deploy cannot write.
`theme_package.snapshot` also reads the deploy-writable input package (`theme.json`, optional
`theme.css`, fonts, licences and textures). It reaches the parent with `fs_walk.open_dir_path`,
opens the package and child directories with `O_DIRECTORY | O_NOFOLLOW`, and reads files
relative to those held descriptors with `O_NOFOLLOW | O_NONBLOCK`. Each file must be regular;
per-file, package-size and entry-count limits bound the snapshot, and descriptor stats before
and after reading refuse a file that changes. These reads already refuse links and FIFOs
(`tests/test_theme_package.py`), so they need no raw-read allowance.

A project's YAML files go through `project_yaml.load_project_yaml` (`read_project_bytes` for the
bytes), as the `caddy.read_override` rules: a git project's `manifest.yml` and `compose.yml` are
links into `repo/`, so a link is followed when it resolves inside the project and no component of the
resolved path is swapped before the open. A release tree's files, never links, are read with no link
allowed. The parse is from a stream, so an error carries the parser's problem and line number and
never a line of the file (`yaml.safe_load` of a string quotes one, which would print a root-only
file's content for a link to it). Root's `docker compose config` follows the same links on its own;
that is for 0.12.

These open a no-follow, non-blocking descriptor themselves (`open_regular_nofollow` or
`open_resolved_nofollow`, read-only) and read from it, so each sets its own bound:

| Module | Functions |
|---|---|
| `backup.py` | `publish_new` |
| `backup_sign_entry.py` | `_open_plain` (the encrypted temp the signer hashes, and a published snapshot an upgrade adopts, beneath the descriptor of `projects/<p>/backups/` reached without following a link; regular, one link, the platform owner's, within `backup_signing.max_size`) |
| `snapshot_trust.py` | `_resolve` (a snapshot named in `projects/<p>/backups/`, beneath that directory's descriptor reached without following a link; hashed in full through the held descriptor, which age then reads), `_read_sidecar` (its `.sig` beside it, the same way; read to `backup_signing.MAX_SIDECAR` + 1 bytes, refused past 4 KiB) |
| `backup_signing_key.py` | `load_private_key`, `_new_key` (the signing key, beneath the checked descriptor of root's 0700 `config/signing/`; 4 KiB), `read_record` (`config/backup-signing.pub`, refused unless root's and not group- or other-writable; 64 KiB) |
| `holds/offsite_mirror.py` | `read_mirror` (`config/offsite-holds.json`, root's mirror of the offsite holds that deploy's off-site expiry reads: refused unless `config/` and the file are root's and not group- or other-writable, the file regular with one link; 64 KiB; any refusal stops all off-site deletion) |
| `bind_sources.py` | `_hash_file`, `_open_in_project` |
| `caddy.py` | `read_override` |
| `build_local_images.py` | `export` | Docker export in a new private temporary directory; no-follow regular input, required members never extracted by name. |
| `compose_images.py` | `read_dockerfile` |
| `fileutil.py` | `durable_rename`, `_sync_entry` |
| `log_rotation.py` | `first_entry_day`, `_move_aside` |
| `log_bounds/files.py` | `read_head`, `hold`, `match_owner_mode` |
| `log_bounds/docker_json.py` | `_open` (a container's json-file log segment, `<DockerRootDir>/containers/<id>/<id>-json.log*`, beneath that directory's descriptor reached without following a link; regular, one link, root's; read line by line up to its size when opened, each line at most 1 MiB, a `.gz` segment to 2 GiB decompressed; `retention-apply`. The scrub reopens it read-write in `log_bounds/scrub.py`, the same way) |
| `bundle.py` | `_open_archive` |
| `stash.py` | `_open_archive`, `_add` |
| `commands/log_cmd.py` | `parse_log_file` |
| `commands/stage_cmd.py` | `_sha256` |
| `release_pin.py` | `private_copy` (an inbox bundle, hashed as it is copied into a private directory), `tree_fingerprint` (every file of the staged or previous release, hashed in chunks) |
| `commands/upgrade_offline.py` | `_read` |
| `commands/userns_cmd.py` | `_held_on` |
| `health_checks/userns.py` | `_alert_state` |
| `retention/head.py` | `first_live_line` (a log segment's head: docker's `<id>-json.log*` under the data root, `logs/boxmunge.log*`; opened no-follow, only the first live line read, up to 1 MiB, after walking past a blanked prefix of up to 64 MiB; the retention command) |
| `api/audit_seal.py` | `open_log` (`logs/audit.jsonl` and its archives `audit.jsonl.<YYYY-MM-DD>`, for their attribute: seal, rotation and the `audit-log` health check), `read_unsupported` (`upgrade-root/audit-append-unsupported`, root-only, refused unless root's; 4 KiB), `reopen_logs` (`upgrade-root/audit-logs-closed`, the owner and mode of `logs/` recorded while root has it closed; root-only, refused unless root's; 4 KiB) |

An uploaded bundle in `inbox/` is the other deploy-written input. `bundle.inspect_bundle` is its
one bounded reader, shared by reception and extraction (the limits are at the top of `bundle.py`).

A git project's files at a commit are read from git's objects, not the work tree, through
`git_target`: `require_target_files` (every component of the target's path a directory, the
manifest and `compose.yml` regular files, refused naming the component, the commit and the ref) and
`show_target_blob`/`manifest_at` (the same checks, then the blob: refused when git lists it past
1 MiB, and the read itself stopped at 1 MiB, `git_slot._git_bytes`). These are not file reads by
root: git runs as `deploy` (`git_slot._git`). The target is `git_manifest` in the project's deploy
record (absent for `manifest.yml`); `recorded_target` validates it on every read and raises
`StateError` for a bad value, never falling back to the default. Code that reads or protects the
checkout takes the target from its caller, never a default: `commit_scripts.install_commit_scripts`
copies `repo/<dir>/boxmunge-scripts` reached one component at a time without following a link
(`fs_walk.descend`), and `compose_own_files.target_entries` puts the target's manifest,
`compose.yml` and `boxmunge-scripts/` among the entries no container may mount read-write.

For a nested target, a staged git release's `manifest.yml` and `compose.yml` are relative links to
the target's files in the slot's clone (`repo/deploy/uat/compose.yml`), made from the recorded
target by `git_slot.materialise`, not copied from production. For the default target the slot takes
production's entries as it always has. `release._staged_compose` reads the file a slot's
`repo/compose.yml` or `repo/<dir>/compose.yml` link names in the clone, without following a link
at any component. `git_layout` checks a nested target's links against the recorded target exactly; the
default target keeps the "any link into `repo/`" test (`links_into_repo`, which the stash also
uses). Check and the upgrade report use `layout_problem`, doctor uses `unlinked_projects`, and the
upgrade's alert uses `alert_unlinked`; all three take their advice from the same check
(`relink_advice` for a wrong link, `checkout_advice` for a nested target's file gone from the
checkout), each with the exact commands.

`add-git-project --manifest` parses the path with `parse_manifest_path` before the clone, then
reads the manifest from the cloned commit (`manifest_as_written_at`), never the work tree. It
records the target with `record_target` only once the project directory and its links exist (a
deploy record with no project directory reads as an unfinished removal), and before the nested
compose check, which reads the recorded target; anything that stops it before then (a refusal, an
error, an interrupt) removes what the run made. `git_target.links_to_target` judges a link by its
exact text (`repo/<dir>/<name>` or that path absolute), never normalised or followed: `intake.target_links_problem` (every release tree a git
deploy, stage or start validates) accepts a nested target's `manifest.yml`/`compose.yml` only as
links to the recorded target's files, and `git_layout` uses the same test for a nested target.
`release._staged_compose` reads a slot's `compose.yml` link only when its text is exactly the
recorded target's `link_text("compose.yml")`, as `git_slot` writes it.

**Adding a reader.** Use a helper, add a row to `READERS` in `tests/test_root_state_reads.py` (its
link, FIFO and dangling-link tests then run on your reader), and add a row above.
`tests/test_root_reader_inventory.py` fails until all three are done. It also counts the reads
that go around the helpers (`open()`, `Path.read_text()` and the like) per module, so a new one
fails until you either use a helper or record the new count. That count is a baseline taken at
0.11.9, not a review of each existing read.

### Lock files

`flock` locks an inode, not a name. If a lock file is unlinked while a process holds it or is about
to take it, the next process creates a new file under the same name and both hold "the" lock. So a
lock file is never removed while anything can still take it, not even when the thing it guards is
removed: `project-delete` and `project-forget` leave the project's lock files behind, and a project
added again under the same name reuses them.

There are two kinds, and every new lock is one of them:

- **Shared** (root and `deploy` both take it): `lock_file.LockFile`, or `fileutil.exclusive_lock`
  and `shared_lock` around it. The directory is reached by `fs_walk.open_dir_path`, so a link
  `deploy` swapped in for any directory on the way is refused, not followed; the file is opened
  beneath it without following a link (mode 0660, group `deploy`). After every `flock` the name
  must still be the file locked: if `deploy` replaced or removed it between the open and the lock,
  the file is opened and locked again, up to `SWAP_RETRIES` times, then the take fails loudly
  (`LockSwappedError`). `deploy` can still remove a shared lock while it is held; it takes part in
  these locks anyway, so they serialise honest writers and aren't a defence against `deploy`.
- **Root-only** (only root ever takes it): in `upgrade-root/`, which is root's alone (0700, in
  root's `/opt/boxmunge`), so nobody else can remove or replace it. Open it with
  `lock_file.open_root_lock`, which refuses an `upgrade-root/` that is a link or that any other
  user can reach, naming the fix.

| Lock file | Taken with | Guards | Lifetime |
|---|---|---|---|
| `upgrade-root/plugin-runner.lock` | `plugin_runner_lock.runner_lock`, root-only 0600, reentrant within one call context | acquired before upgrade, plugins and project locks for removal (120-second bound); runner releases between requests and during reconciliation backoffs | kept for good |
| `upgrade-root/plugin-images.lock` | `lock_file.root_lock`, root-only 0600 | serialize root image ledger updates | kept for good |
| `state/<project>.lock` | `fileutil.project_lock` (doesn't wait: `LockError`) | every command that changes the project | kept for good, after `project-delete` and `project-forget` too |
| `state/secrets-locks/<project>.lock` | `SecretsFile.locked` | writes of the project's secrets file | kept for good, as above |
| `state/secrets-locks/.host.lock` | `SecretsFile.locked` | writes of the host secrets file | kept for good |
| `state/.registry.lock` | `fileutil.registry_lock` | read, change and save of `projects.txt`; the final plugin ownership check, short filesystem publication and name registration share this lock (host setup stays outside); changes of `state/rehearsal-schedule.json` (`recovery.switch`), as registering or removing a name drops its entry | kept for good |
| `state/.cve-fleet.lock` | `cve.fleet_lock.fleet_lock`: the KEV watch doesn't wait (skips its tick); the fleet `security scan` blocks until it is free; the watch service's 1h `TimeoutStartSec` bounds that | one fleet-wide CVE run at a time; the urgent autofix queue runs outside it, in `boxmunge-autofix.service` (`commands/autofix_urgent.py` takes each project's lock in turn and leaves a busy one for the next run) | kept for good |
| `state/.kev-lists.lock` | `cve.kev_lock.lists_lock` (waits at most 30 s: `KevLockError`); innermost, under the fleet lock or a project lock | reading, judging and replacing a known-exploited list with its withdrawals and `kev/refresh.json`, and accepting a withdrawal, and re-reading the lists before a quarantine is lifted (`commands/kev_withdrawal.py`); never held across a download. `kev/vulncheck.json` is written outside it: one atomic replacement of the whole list, judged against no cached copy and with no withdrawals, so two refreshes at once leave one complete list or the other | kept for good |
| `config/ui-state/passkeys.lock` | `api/passkeys.py`, exclusive (blocks) | credential reads/writes and durable signature-counter advancement | kept for good |
| `config/ui-state/plugin-access.lock` | `access/store.py`, exclusive (blocks; at most 10 s in a rollback); root-owned 0600 in root's 0700 directory | every change to `config/access.yml` and its tombstones: grants, flags, owner keys, enrolment, the migration, the downgrade and the repair | kept for good |
| `config/ui-state/ui-ceremonies.lock` | `api/ceremonies.py`, exclusive (blocks); before session/passkey locks when both are needed; project resolution releases its project lock before taking this lock | issue/redeem/approve purpose-bound ceremonies; approval input and capacity checks precede consuming its session proof under this lock; counter persistence finishes before approval | kept for good |
| `state/jobs/<id>.lock` | `api/job_writer.py`, exclusive (blocks; each step is a few small writes), and `JobStore` reads, shared (blocks) | publish, claim, finish and the finishing move of one job's record, and every read of that record | kept with the job's record |
| `state/.caddy.lock` | `docker.caddy_config_lock`, and `bootstrap/caddy-issuer.sh` and `bootstrap/caddy-acme-contact.sh` (the same python3 wrapper: no-follow, non-blocking open, a regular file only) for their edit, validate and reload or restart, each docker call capped at 60 s | writing Caddy site config and reloading | kept for good |
| `state/.rehearsal.lock` | `recovery.evidence.run_lock` (doesn't wait: `AlreadyRunning`; the health tick skips), outermost: a rehearsal then takes `state/jobs/gate.lock` shared for its whole run, letting go within seconds of an upgrade waiting for it (`recovery.budget.limits`), and the project lock (waits up to 60 s) only while it copies settings | one rehearsal at a time; writes of `state/recovery/` and the clearing of `state/rehearsal/` | kept for good |
| `state/.self-test.lock` | `self_test_record.run_lock` (waits only as long as its caller says), outside the canary's project lock | one self-test run at a time, root's or deploy's | kept for good |
| `state/.self-test-record.lock` | `self_test_record`, exclusive (blocks; one small write), innermost | writes of `state/self-test.json` | kept for good |
| `state/.certs-retry.lock` | `certs_retry._cooldown_lock` (blocks; a small file's read and write), inside the project lock, never across the reload | read, check and write of the box's `certs retry` cooldown, `state/certs-retry.json` | kept for good |
| `state/.legacy-stages.lock` | nothing since 0.11.7: `legacy-stage` took it, up to 0.11.6 | (the legacy-stage records) | left on a box where an older release made it |
| `upgrade-root/container-update.lock` | `commands/container_update_cmd.py`, through `lock_file.open_root_lock` (doesn't wait). Root-only | one container-update run at a time | kept for good |
| `state/container-updates/.lock` | nothing since 0.12: container-update took it up to 0.11.11 | (container-update runs) | left on a box where an older release made it; inert |
| `state/supply-chain/locks/<project>.lock` | `supply_chain.decisions.update_decisions` (and its wrappers `add_decision`, `remove_decision`) through `supply_chain.locks.write_lock`, exclusive (blocks; one small file's update; taking it again in the same thread raises), inside the project lock and outside any ledger lock | read, change and save of `decisions/<project>.json`, and of `notices/<project>.json` (a trust or untrust appends its event in the same transaction; the nightly run removes the events it told) | kept for good, after `project-delete` and `project-forget` too |
| `state/supply-chain/locks/.host.lock` | the same, for the host's decisions: `supply_chain.trust.trust_host` and `untrust_host` (supervisor-only, inline as root) hold it for the decision only, never with a project or ledger lock held inside it; they then update each project's ledger under its project lock, and Caddy's under its ledger lock alone (not container-update's lock: a nightly Caddy plan that overlaps fails loudly, "changed while container-update planned caddy; run it again") | read, change and save of `decisions/.host.json` | kept for good |
| `state/supply-chain/locks/<target>.ledger.lock` | `supply_chain.ledger.update_ledger` through `supply_chain.locks.write_lock`, exclusive (blocks; re-entry raises), innermost: nothing else is taken while it is held | read, change and save of `ledger/<target>.json` (a project, or `caddy`) | kept for good, as for the project lock |
| `logs/.<log name>.lock` | `log_rotation` (doesn't wait) | rotating that log | kept for good |
| `upgrade-root/upgrade.lock` | the upgrade shim, `upgrade_state.upgrade_lock` (doesn't wait: `UpgradeInProgress`) | one platform upgrade at a time; the weekly self-test holds it too, and an upgrade or rollback the owner starts stops that run, and kills it after 90 seconds (`stop_self_test_for_upgrade` in `scripts/boxmunge-upgrade.d/selftest.sh`, which leaves the run's id in `upgrade-root/self-test-stopped` for `self_test_stop`) | kept for good |
| `state/jobs/gate.lock` | shared by every running job, from before its claim to after its finish (`api/job_gate.job_gate`, through `lock_file.LockFile`); exclusively by the upgrade shim, after `upgrade-root/upgrade.lock`, for an upgrade's whole run (`acquire_lock` and `take_jobs_gate` in `scripts/boxmunge-upgrade.d/locks.sh`: it waits up to 60 minutes for running jobs; `check-probation` takes it, `take_jobs_gate skip`, only right before a step that changes a slot or the units, never across its health run; the readiness check doesn't take it). The shim opens it read-only for the `flock` alone and never reads it: `state/` and `jobs/` without following a link, the gate no-follow and non-blocking, a regular file only. A missing `jobs/` (deploy:deploy 0750) or gate (deploy:deploy 0660) is made as install makes them. `check-probation` skips while jobs run, or while an upgrade waits for them, without feeding the `lock-skips` count behind the held-lock alert | running jobs against a platform upgrade: no job runs while an upgrade does, and an upgrade waits for running jobs | kept for good |
| `upgrade-state/upgrade.lock` | nothing since 0.12: shims up to 0.11.11 took it with the one above | (upgrades started by a shim from 0.10.1 or earlier) | left on a box where an older shim made it |
| `state/.cve-grace.lock` | nothing: retired | (the v0.6 grace window) | deleted by the CVE scan where an old release left it |

`upgrade-root/` is root-only, so `deploy` can't replace the upgrade lock or the container-update
lock. The others are shared, in directories `deploy` can write (see above).

## Testing

Four tiers, fastest first.

| Tier | Command | Needs | Covers |
|---|---|---|---|
| Unit | `make test` | Python | Logic, validation, policy, generated config; also the pinning, file-length, and sign-off lints |
| Client | `make test-cli` | Python | The PyPI client (CI also runs `services/version-check/`'s own tests) |
| Integration | `make test-integration` | Docker, `age` | Real compose deploys, Caddy, backup and restore round-trips, MCP |
| Full system | `make test-vm` | QEMU, `mkisofs`, the client | Boots Debian 13, runs `server-setup`, deploys, backs up, restores (see `tests/vm/README.md`) |

Tests that need Docker carry the `integration` marker, wherever they live; `make test` deselects
them and `make test-integration` selects them. Integration tests skip when Docker or `age` is missing. CI sets `BOXMUNGE_REQUIRE_INTEGRATION=1`,
which turns a missing prerequisite into a failure, so a green CI run means they actually ran.

CI splits the integration tests and the remapped-daemon (`userns-dind`) tests into parallel shards
of whole test files (`--shard K/N`, `tests/shard.py`), balanced by the seconds per file in
`tests/shard_weights.json`. A module marked `shard_by_test` is split test by test instead, for
tests long enough to dominate a shard (the userns migration crash sweeps); its tests must not
depend on each other. A new file runs in some shard from its first commit, weighed as the average;
stale weights only unbalance the shards. Each sharded CI job prints its seconds per unit last; to
refresh the weights, merge those, or run a tier with `--store-shard-weights
tests/shard_weights.json`.

CI's Docker Hub image mirror uses shared Actions caches, keyed by the image list,
mirror scripts and ISO week (`ci-images-<hash>-<week>`). `ci-image-cache.yml` populates
and saves them on pushes to `main`, `feat/**` and `release/**`, weekly on Monday
(on the default branch), or with `workflow_dispatch`. Feature and release pushes
run only this cache workflow; they do not repeat the full test suite. Docker Hub
credentials are used only on push and schedule events.

`ci.yml` runs on `pull_request` and main pushes. Its `images` job restores the exact
key, then the same hash from an earlier week, then any `ci-images-` entry visible
from the PR's base or default branch. It never saves an Actions cache. On a miss,
it checks restored images and referrers offline, fetches only what is missing,
and verifies the completed mirror and recorded digests again without Docker Hub.
A one-day artifact carries that completed registry storage to the Docker jobs;
exact hits use the shared cache directly. The cache workflow refreshes floating
tags and referrers for each new weekly key. Roughly 1.6 GB is stored per active
branch/list/week, rather than per PR; old weeks and superseded lists remain until
GitHub evicts them. The arm64 job still pulls its own base image.

Every integration test that backs up, restores or syncs runs through a real `boxmunge-system`
container, built from `system/Dockerfile` and started from `system/compose.yml` on the test root
(the `real_system_container` fixture; it uses a unique container name). There is no host fallback.
`tests/integration/test_system_container_tier.py` adds a tripwire that fails if age or rclone is
handed a path outside `/projects` or `/config`, or runs on the host. Docker Desktop on macOS hides
uid and ownership bugs, so the Linux CI run is authoritative for that tier.

Prefer tests that exercise real behaviour. A test that mocks `subprocess.run` for the very code
under test passes whether the code works or not. When you need Docker or git behaviour, use the
integration tier.

Lint with `make lint` (ruff, configured in `ruff.toml`).

### The pre-push check: `make check`

Run `make check` before every push (about 90 seconds on a laptop). It runs ruff, then every
repo-wide guard test, then the unit tests of the modules you changed against `origin/main`
(`BASE=<ref> make check` to compare with another ref).

- Guard tests scan the tree (image declarations, inventories and censuses, file length, upgrade
  notes, help text, release and pinning lints, the MCP surface) instead of testing one module, so
  any change can break one, and they used to fail only after CI's full run. They carry the pytest
  marker `guard`: `pytest -m guard`. `tests/guards.py` applies it by file name (`GUARD_PATTERNS`),
  so a new `*inventory*`, `*census*`, `*_static`, `test_mcp_*` or `test_root_*` file is a guard
  with no further step. Name a new guard otherwise, or add it to the list, or set
  `pytestmark = pytest.mark.guard` in it. `tests/test_guards.py` fails if a pattern goes stale.
- The changed-module tests come from `scripts/changed-tests.py`, a best-effort match of changed
  `src/boxmunge/` modules to the test files that import them by name. Indirect users are not
  found, so name the tests you know are affected yourself; CI's full run is the authority.
- CI's unit job runs the same guard set as its first test step, so a guard failure shows early.

Agent briefs: tell the agent to run `make check` before pushing, not a list of test names.

**Identity service rehearsals.** A rehearsal VM that runs a locally built identity service image
(an uncommitted `src/boxmunge/identity/image_pin.json` with `"local_build": true`, from
`scripts/build-idp-image.sh` or a `docker build` of niobiumm on the VM) must be provisioned with
the rehearsal marker: `install -m 0644 -o root -g root /dev/null /etc/boxmunge-rehearsal-vm`. Every
other box refuses a `local_build` pin (`boxmunge.identity.image_check`). The pin's digest is the
image's ID on the VM. `tests/integration/test_identity_token_access.py` (root and Docker) runs at the
VM gate; set `BOXMUNGE_TEST_USERNS_OFFSET` on a remapped daemon.

## Dependencies are hash-pinned

Every install in CI uses `pip install --require-hashes` against checked-in requirements files, and
so do on-box installs: `install.sh` and the upgrade shim install from the `requirements-build.txt`
(the setuptools build backend), `requirements-tui.txt` and `requirements-mcp.txt` shipped in the
signed bundle. MCP is always installed, not opt-in: the shim builds each venv slot from scratch, so
anything else would be lost on the next upgrade. Likewise,
every GitHub Action is pinned to a commit SHA. `tests/test_release_pinning.py` fails the build if
either rule is broken. To change a dependency, edit the matching `.in` file or `pyproject.toml`, run
`make lock`, and commit the regenerated `.txt` files. Dependabot proposes routine bumps: each
week, one pull request per ecosystem (pip, Actions, Docker) for minor and patch updates, and one per
major, for releases at least 7 days old (a pip major waits 30). See `.github/dependabot.yml`.

Dependabot does not regenerate the runtime locks built from `pyproject.toml` (`requirements.txt`,
`requirements-tui.txt`, `requirements-mcp.txt`, `cli/requirements.txt`), so they are re-locked by
hand: `make relock` (with the pip and pip-tools from `requirements-dev.txt`) upgrades them, taking
no release younger than the same 7-day cooldown. It holds back the majors listed in
`relock-holds.txt`: taking one is a decision of its own, made with whatever code change it needs.
Re-lock before each release, respecting the cooldown (release step 1 below). CI fails a release
pull request (a `release/*` branch) while a runtime pin is behind a same-major release (for a
calendar-versioned package such as certifi, any newer release) that has been out for more than 14
days (`scripts/lock-freshness.py`). `requirements-dev.txt` may pin another version of a package a
runtime lock also pins (click, idna, pygments): nothing installs them in one pip run.

## How a release reaches a server

1. A maintainer re-locks the runtime dependencies (`make relock`; see "Dependencies are
   hash-pinned" above): re-lock before each release, respecting the cooldown. Check the advisories
   fixed by the pins that moved (`pip-audit --require-hashes --disable-pip -r FILE` on the old and
   new locks): they belong in the release notes, and may make it a `security` release.
2. A maintainer bumps `version` in `pyproject.toml`, records the release, its class and whether it
   is breaking in `services/version-check/releases.json` (`"class": "breakfix"` or `"security"`;
   `"breaking": true` or `false`; see "Release classes" below), and tags `vX.Y.Z`. A unit test fails if the
   `pyproject.toml` version is not listed. The version-check service refuses to start if any entry
   lacks either field, and the release workflow refuses a breaking release whose version is not
   `X.Y.0`, or one without upgrade notes (see "Upgrade notes" below). To smoke a
   release on a test box first, tag a release candidate (see "Release candidates" below).
3. `.github/workflows/release.yml` checks the tag with `scripts/release-lint.py` (listed in
   `releases.json` with a valid class, matching `pyproject.toml`), then, in a read-only job, runs
   the tests, builds the installer and bundle, and generates an SBOM (`scripts/generate-sbom.sh`:
   the package and every hash-pinned dependency a box installs, plus age, rclone and the images
   boxes pull, validated as CycloneDX). A separate job holding the write and signing tokens
   signs `SHA256SUMS` with cosign (keyless, tied to this workflow and tag), creates a draft
   release whose title and notes carry the class marker (and `[breaking]` for a breaking
   release) generated from `releases.json`, verifies the draft carries exactly those markers,
   builds and pushes `ghcr.io/boxmunge/dashboard-starter:<version>` from the tagged tree,
   signs its digest, verifies the exact release identity, and checks with no credentials
   that the image pulls and verifies anonymously, as a box does, before publishing the
   release. Any failure, including signing, leaves the release a draft.

   Re-running a failed release run resumes it. Runs for one tag never overlap (a
   re-run waits for the one before it). The publish job first refuses a release that is
   already published, or has more than one draft: a published release is never re-run,
   and an error listing releases stops the job too. After drafting, it checks exactly one
   release carries the tag. The starter tag is resolved to its digest first. A digest this
   release already signed at the same commit is reused as it is, not rebuilt or re-signed;
   one signed for the tag at another commit (the tag was moved) is refused; a missing tag,
   or a digest cosign reports as having no (matching) signature, is built, pushed and
   signed. Any other registry or cosign error stops the job without building or replacing
   anything. Never publish a draft by hand while
   a run for its tag is in progress or may be re-run. The notes
   are that generated preamble followed by GitHub's generated changelog, the pull requests since
   the previous release. The changelog quotes PR titles, so the workflow turns any marker in it
   into plain text (`[held]` becomes `(held)`) first: a PR title cannot reclassify a release or
   stop it being published. Edit the published notes by hand if you want more than the changelog,
   and keep markers out of what you add (`audit` below checks).
4. Once the release is published, the maintainer redeploys the version-check service so it serves
   the new `releases.json`. Do not redeploy it before then: it would offer a release boxes cannot
   download yet. Servers discover new releases through that service, with the GitHub releases
   list (and its `[security]` / `[breakfix]` / `[breaking]` markers) as the fallback only when
   the service cannot be reached at all; an error answer from it is not a reason to fall back
   (see "Holding a broken release" below for the `[held]` marker). If you
   change an existing entry in `releases.json`, edit that release's title on GitHub to match, and
   confirm with `python scripts/release-lint.py audit --github-releases FILE`, where FILE is the
   output of `gh api --paginate --slurp 'repos/boxmunge/boxmunge/releases?per_page=100'`.
5. `scripts/boxmunge-upgrade` downloads the release, verifies the cosign signature against this
   repository's release workflow identity, checks the checksums, installs into the standby venv,
   swaps, and watches a probation window. A release that fails probation is rolled back and
   blocklisted.

### Release classes

Owners see one question answered: will this release mess up my sites unless I step in? So a
release is one of three kinds:

| Owners see | Installs | Wire (`releases.json`, GitHub markers) |
|---|---|---|
| non-breaking | automatically, unless the box sets `auto_update.breakfix: false` | `"class": "breakfix", "breaking": false`; `[breakfix]` |
| breaking | never automatically; the owner runs `upgrade` | `"breaking": true` on a `breakfix` (or `security`) release; `[breaking]` |
| security | promptly (unless it is also breaking) | `"class": "security"`; `[security]` |

A non-breaking release may add features or fix things: what matters is that it needs nothing
from the owner. A fix for a vulnerability is always `security`. The wire values never change:
the upgrade shims of older boxes refuse a class name they do not know. `"class": "feature"` is
historical (releases up to 0.13.4, never applied automatically) and still parses, but
`release-lint.py` refuses it for a new release, and for any `releases.json` entry after 0.13.4.

Set `"breaking": true` on any release that changes an operator workflow, or could make an existing
project, manifest, compose file, command line or upload method fail. A breaking release bumps the
minor version (`X.Y.0`). Automatic security and non-breaking updates cross minor lines, but never a
breaking release and never a major version: a box behind a breaking release is told, quietly, that
the newer track needs a manual upgrade, and daily at priority 1 while a security release is on
it. So mark honestly. A breaking release marked `false` would be installed on boxes
unattended, and a fix marked `breaking` stops reaching older lines automatically.
The full trust chain is in `docs/on-server/TRUST_MODEL.md`.

One-time package setup: create `ghcr.io/boxmunge/dashboard-starter` before the first
release that publishes it. The release job never creates it and never treats a refused
registry answer as "no image yet": on a package that doesn't exist, its token request or
tag lookup fails the job with an `::error::` pointing here. To create it, push any small
placeholder image to that name once with your own token, then in the package settings
link it to the `boxmunge/boxmunge` repository, give that repository's Actions write
access, and make the package public. The package must be public so boxes can
pull it anonymously. If the run stops at the anonymous pull check, make the package public
and re-run. The re-run reuses the image this run already signed. A release that has been
published is never re-run.

The client is published to PyPI by `.github/workflows/publish-cli.yml` on a `cli-v*` tag, using
PyPI Trusted Publishing, so no API token exists anywhere.

### Release candidates

A release candidate `vX.Y.Z-rc.N` is built, tested, signed and published exactly as a release,
but as a GitHub pre-release that no box is ever offered, so a release can be smoked on a test box
without spending its version number. Candidates need the shim from a release that includes this
support: shims of 0.11.x and earlier pin the signing identity to `vX.Y.Z` tags and refuse a
candidate's signature, so a candidate can only be tested on a box already upgraded to such a
release.

1. Prepare as for the release (step 1 above, and `upgrade-notes/X.Y.Z/`), but do not list
   `X.Y.Z` in `releases.json`: that is what boxes are offered, and `X.Y.Z` enters it only with
   the release itself. Name it instead in `pending-release.json` at the repository root,
   `{"version": "X.Y.Z", "class": "breakfix|security", "breaking": true|false}`. The
   version-check image never ships that file (it is outside the service's build context), so no
   redeploy can offer a release that only has candidates. Set `pyproject.toml`'s `version` to
   the PEP 440 form of the candidate, `X.Y.ZrcN` (`0.12.0rc1` for `v0.12.0-rc.1`):
   `release-lint.py check` refuses any other spelling and names the right one.
2. Tag `vX.Y.Z-rc.N` (`N` from 1; a tag is never reused, so a second candidate is `rc.N+1`).
   `release-lint.py check` requires `pending-release.json` to name `X.Y.Z`, and `X.Y.Z` not to be
   in `releases.json` (so a candidate of a release that has shipped is refused). `release.yml`
   titles it `vX.Y.Z-rc.N` with the class markers from the pending entry, opens the notes with a
   candidate preamble instead of the class one, creates it as a GitHub pre-release, and verifies
   the pre-release flag (and the markers) on the draft and again once published.
3. On the test box (deploy shell): `upgrade-howto --version X.Y.Z-rc.N`,
   `upgrade-check --version X.Y.Z-rc.N`, then `upgrade --target X.Y.Z-rc.N`. A candidate of a
   breaking release is gated exactly as the release is (its signed notes name the candidate in
   the release's place), and `config/version` records `X.Y.Z-rc.N`.
4. Ship the release: move the entry from `pending-release.json` into `releases.json` (with its
   `url`) and delete `pending-release.json`, set `pyproject.toml` to `X.Y.Z`, and tag `vX.Y.Z`
   (`check` refuses a release still named as pending). Its changelog runs from the previous
   release, not from its candidates. Then redeploy the version-check service as for any
   release.

Nothing discovers a candidate. The service serves `releases.json`, which holds `X.Y.Z` versions
only, and discovery refuses any offer that is not exactly `X.Y.Z`; the GitHub fallback drops
pre-releases and every tag but `vX.Y.Z`; the shim refuses a pre-release in auto-update's `run`
mode. A box running a candidate does not discover either: `upgrade`, `upgrade-howto` without
`--version` and the auto-update timer say it runs a pre-release and how to leave it, so it takes
no automatic update, security fixes included, until it moves on. The `platform-updates` health
check (and so `status`) warns while `config/version` holds a pre-release, and auto-update alerts
once per pre-release installed. Semver precedence puts `X.Y.Z-rc.N` before `X.Y.Z`, so
`upgrade --target X.Y.Z` (or a later candidate) is an upgrade, and moving a box on `X.Y.Z` to one
of its candidates is a downgrade the shim refuses. To go back, probation rolls a failing
candidate back by itself; otherwise the operator runs
`sudo /opt/boxmunge/bin/boxmunge-upgrade force-target <previous release>`. A failed candidate
blocklists only itself, never `X.Y.Z`, and is never reported to the fleet service (which takes
releases only; a box on a candidate reports its source as `unknown`). The upgrade floor
compares by semver precedence, so a candidate of the floor release is below the floor (it may
predate what the release itself changed); such a box installs that release by name first.
`UPGRADE_FLOOR` and `BRIDGE_RELEASE` are always releases, never candidates (`release-lint.py`
refuses anything but `X.Y.Z`).

The shim verifies a signature against the exact identity of the tag of the version asked for,
`.../release.yml@refs/tags/vX.Y.Z[-rc.N]`, and refuses any other version name before it
downloads anything. A signature from another release (another release's `SHA256SUMS`, and so
its `upgrade-notes.json`, served under this release's name) does not verify. A bundle or
`SHA256SUMS` that cannot be downloaded, for example a 404 for a release not published yet, is
never blocklisted or reported, so it installs once it is published (nor is an
`upgrade-notes.json` download that fails with anything but a 404): it is counted and logged,
alerted on the first failure and then at most once a day (saying how long it has failed), and
forgotten after 30 days without a failure. A release whose bundle downloads but whose signature
or certificate does not is defective, and is treated as a refused signature (the second time in
a row blocklists and reports it).

pyproject.toml and package metadata say `0.12.0rc1`; tags, bundles, `config/version`, the shim
and upgrade notes say `0.12.0-rc.1`. `src/boxmunge/release_version.py` is the only mapping
between the two: `get_build_version`, `release-lint.py`, the Makefile, `build-installer.sh` and
`install.sh` all go through it (the last three run it as a script; `install.sh` stops if it
cannot map the version).

### The upgrade floor

A release installs only over 0.13.2 or later: `UPGRADE_FLOOR` in `src/boxmunge/upgrade_floor.py`,
and the same value in `bootstrap/upgrade-floor.sh` for an `install.sh` run by hand (a test keeps
the two equal). A box on 0.13.2 or later has already migrated Docker user namespaces and run the
0.13 slot switch, so this release carries no code for older sources. Below the floor the release
refuses in the old shim's pre-flight (`upgrade --dry-run`), before that shim changes anything, and
names the bridge release (`BRIDGE_RELEASE`, 0.13.2), the one release to install first. A 0.12.x box
therefore goes through 0.13.x first, and the bridge has a floor of its own that points older boxes
at the release before it. `tests/integration/test_shim_hop.py` runs released shims against the
tree. Below the floor it proves the refusal leaves the box on its release and still able to install
the bridge release; at the floor, that the hop completes, and that a hop rolled back after the
swap puts the previous release's units back.

The rollback-safety floor (`ROLLBACK_SAFETY_FLOOR`, 0.13.4) is a different line: the oldest release
that fails closed over a manifest it doesn't understand (`identity:` or a route `gate:`).
`identity/downgrade.py` refuses a platform rollback below it when a project uses identity; the
owner's override is `force-target <version> --accept-ungated-identity-routes`.

The running shim is the previous release's, so whatever an upgrade must do differently lives in
the bundle: `install.sh` and the new release's `upgrade --apply`. One such rule: under the shim
(`FROM_UPGRADE_SHIM=1`), `bootstrap/systemd-units.sh` installs and enables the timers and the
job runner's path unit but starts none of them, since that runs before the swap and a new
`Persistent=` timer with no last-run record fires at once, on the old code. `upgrade --apply`
restarts the enabled ones as its last step (`SystemdTimers.restart_enabled`), after every
project restart; a failure there fails the apply.

Code that exists only for a source below the floor is deleted. Code kept for a source above it
says, where it lives, which floor retires it. Today there is none.

To raise the floor, announce it in the release notes of the release that becomes the bridge,
then in the next release change the constants in both files, move the hop test's shims across,
and delete what the new floor retires.

### Application identity (what a maintainer must keep true)

User docs are `docs/on-server/IDENTITY.md`; this is what the code and tests hold in place.

- **Contract.** The wire contract with the identity service is vendored in `src/boxmunge/identity/contract_v2/` (`CONTRACT.md`, `schemas/`, `vectors/`), byte-identical to a tagged niobiumm release. `PROVENANCE.md` records the tag, commit and `CONTRACT.md` sha256, and `tests/identity/test_contract_vendored.py` pins every file's sha256. Never edit these files: a contract change is a new tag, vendored the same way (the image label `niobiumm.contract` and `health.contract` move with it). The fake service in tests is validated against the vendored schemas in both directions.
- **Image.** `identity/image_source.json` (committed) names the niobiumm tag and commit a release builds. For tags v0.14.0 and later the release workflow builds that commit, pushes it by digest, signs the index digest keyless as the release workflow's identity, and writes `identity/image_pin.json` into the release bundle before `SHA256SUMS` is signed (`scripts/idp-release.py`). The pin is never committed. The box checks the pinned digest, the `niobiumm.contract` label and the signature (`image_check.py`, `image_pin.verify_signature`). A `local_build: true` pin (`scripts/build-idp-image.sh`) is for rehearsal VMs only: the box skips the signature check only when `/etc/boxmunge-rehearsal-vm` exists and refuses the pin otherwise, and release lint fails if `local_build` appears in a tagged tree.
- **Reproducible image.** The release fetches niobiumm anonymously over HTTPS (`scripts/fetch-idp-source.sh`; the repository is public, so no key or secret is involved) and refuses a missing tag or a tag that no longer names the pinned commit. `scripts/build-idp-image.sh` builds with `SOURCE_DATE_EPOCH` set to the pinned commit's committer time, exports with `rewrite-timestamp=true` and `oci-mediatypes=true`, and keeps provenance and SBOM attestations out of the index (`--provenance=false --sbom=false`), on the BuildKit pinned by digest in `buildkit-release/Dockerfile` (moby/buildkit v0.35.1 today). Build provenance is a separate cosign attestation (`cosign attest --type slsaprovenance1`, made by the publish job and signed as the release). The SBOMs are signed release assets listed in `SHA256SUMS`. See "Reproducing the identity service image" below.
- **Runtime.** Compose project `boxmunge-idp`, three containers from one digest. Start order signer, admin, front; stop order front, admin, signer. Host paths come only from `identity/host_paths.py`, mapped uids only from the remap helper (never hard-coded), and the proxy token is minted under a root-owned `caddy/idp/` that is never deploy-writable.
- **Root boundary.** Only the root helper reaches the admin socket, and it reads the deployed release's manifest, never deploy-supplied arguments. State root reads is in the reader inventory below (`identity/` rows).
- **Plugin manifests** refuse `identity` and `gate`, and the plugin manifest schema (`CURRENT_PLUGIN_SCHEMA_VERSION`) must not reach 5 without revisiting the identity schema, since project schema 5 is what makes older servers refuse `identity:`.
- **Docs and help.** Every `identity` command is in `help` and in IDENTITY.md "Commands"; the topic is `agent-help identity`. `tests/test_agent_docs_budget.py` keeps the orientation short.

#### Reproducing the identity service image

Anyone can rebuild a release's identity service image and get the digest the release signed. You need Docker with buildx, Python 3.11+ and git; nothing is private.

1. Check out boxmunge at the release tag: `git clone --branch vX.Y.Z https://github.com/boxmunge/boxmunge && cd boxmunge`. `src/boxmunge/identity/image_source.json` names the niobiumm tag and commit; `buildkit-release/Dockerfile` names the BuildKit image.
2. Create a builder on exactly that BuildKit: `docker buildx create --name idp-repro --driver docker-container --driver-opt image=<the FROM reference in buildkit-release/Dockerfile> --use`.
3. Fetch the pinned source: `bash scripts/fetch-idp-source.sh /tmp/niobiumm`. It stops if the tag is missing or names another commit.
4. Build it as the release does, to a local OCI archive: `bash scripts/build-idp-image.sh /tmp/niobiumm oci /tmp/idp.tar /tmp/idp.json`.
5. Compare `containerimage.digest` in `/tmp/idp.json` with the digest the release pinned (`identity/image_pin.json` in the release bundle, which `SHA256SUMS` covers). They are the same index digest. The publish step's provenance attestation (`cosign verify-attestation --type slsaprovenance1 ghcr.io/boxmunge/niobiumm@<digest>` with the release's certificate identity) records the same source, BuildKit and build settings.

### Upgrade notes

Every release from 0.11.8 has upgrade notes: what it asks of projects and boxes, as data. From
0.12.2 a release's notes are a directory, `upgrade-notes/X.Y.Z/`, with one file per note,
`X.Y.Z-<slug>.json` (named after its `id`), and `release.json`,
`{"version": "X.Y.Z", "no_project_action": false}`. Pull requests that each add a note never
touch the same file, so they do not conflict. Releases up to 0.12.1 keep the single file they
shipped with, `upgrade-notes/X.Y.Z.json` (`{"version", "no_project_action", "entries": [...]}`).
The release workflow's publish job compiles every release's notes up to the tag into
`upgrade-notes.json` (`scripts/release-lint.py upgrade-notes`, stdlib only) and lists it in the
signed `SHA256SUMS`. On a box, `upgrade-howto` verifies it as an upgrade verifies a bundle, then
shows the entries introduced after the box's release, up to the target, minus superseded ones.
A box below the upgrade floor is shown none: it is told to reach the bridge release by hand first.

To add a note to the release in progress (the newest directory whose release is not in
`releases.json` yet; `--version X.Y.Z` names it, and creates its directory if needed):

```sh
scripts/new-upgrade-note.py python-floor --scope box --when before --kind required \
    --title "..." --change "..." --verify "..." --ref '#231'
```

It writes `upgrade-notes/0.12.2/0.12.2-python-floor.json`, validated, which you can also write
by hand:

```json
{"id": "0.12.2-python-floor", "scope": "box", "when": "before", "kind": "required",
 "title": "...", "change": "...", "verify": "...",
 "files": [], "superseded_by": null, "refs": ["#231"]}
```

- `scope` is `box` or `project`; `when` is `before` or `after` the box upgrade; `kind` is
  `required`, `recommended` or `fact`.
- `files` names what a project entry asks an agent to check: one or more of `manifest.yml`,
  `compose.yml` and `Dockerfile`. A box entry has `[]`.
- `id` is `<version>-<slug>`, the slug in lowercase letters, digits and hyphens.
- `title` (one line, at most 100 characters), `change` (1000) and `verify` (500) hold printable
  characters, plus newlines outside the title. Agents act on this text: write it as instructions
  to one, and say how to check the change was made.
- `superseded_by`: when a later release replaces an entry's advice, the PR that does so sets the
  old entry's `superseded_by` to the new release, and the guide shows only the new entry.
- `refs`: the PRs or issues behind the entry, like `#231`.
- A release that asks nothing says so in its `release.json`: `"no_project_action": true`, and
  no note files.
- A note file whose name is not its `id`, a release with both `X.Y.Z.json` and `X.Y.Z/`, a
  symbolic link, a dot file other than `.gitkeep`, and anything else in `upgrade-notes/` are
  refused.

`release-lint.py check` refuses a tag whose notes are missing or invalid, or that has neither a
note nor `"no_project_action": true` (a release still in progress may have neither yet), and a
unit test loads every release's notes on every pull request. The rule from 0.12 on: a PR with
project or box impact adds its note to the next release's directory in the same PR. When a
release is prepared, its `release.json` is settled (`no_project_action` becomes `true` only if it
has no notes; a PR that adds a note meanwhile turns main red until one of the two is
reconciled). A shipped release's directory is frozen: a test in CI's integration job fails
for a note file its tag lacks, such as one from a PR branched before the release that merged
after it, which no box would ever be shown. The first note for the release after it creates
that release's directory (`--version`): the script writes the same `release.json` bytes every
time, so two PRs that both create it merge cleanly. Releases before 0.11.8 have no notes: `upgrade-howto` first ships in
0.11.8, and a box is only shown entries newer than its own release, so no box could ever be
shown them.

The compiled `upgrade-notes.json` is the same whichever layout a release's notes use, so the
upgrade shims already on boxes read it as before. Boxes on older releases read the compiled
file, so `src/boxmunge/upgrade_notes.py` ignores keys it does not know. Adding a key is fine; a
new `scope`, `when`, `kind` or class value, or a key whose meaning changes, needs `FORMAT` 2,
and boxes on earlier releases then cannot compose a guide from that release's notes.

## The version-check admin pages

`services/version-check` serves two maintainer-only views of update checks and failure reports,
each with its own credential, never interchangeable:

- `/v1/admin/stats` (HTML, for a browser) shows daily checks per version, each network prefix
  (IPv4 /24, IPv6 /48) that checked in the last 90 days with its latest version and first and
  last day seen, and recent failure reports with their prefix. It needs a passkey sign-in. Signing in sets an 8-hour
  session cookie (`Path=/v1/admin`, HttpOnly, Secure, SameSite=Strict). Its signing key needs both
  `STATS_SECRET` and a random key created in the service's database on first start, so the
  Bearer secret alone cannot forge a session. Without a session, the page redirects to
  `/v1/admin/login`.
- `/v1/admin/version-checks` (JSON, for scripts) needs `Authorization: Bearer <STATS_SECRET>`.
  The session cookie does not open it, and the HTML page ignores the Bearer header.

Without `STATS_SECRET`, or with one shorter than 32 characters, every admin route answers 503 and
names the setting. Wrong secrets, whether sent as a Bearer header or as the registration code,
count against one limit per client (10 per 15 minutes) in each worker: gunicorn runs two, and
each counts on its own, so a client can make up to 20 wrong guesses per window. Past it, that
client is refused even with the right secret until the window ends. Each worker tracks at
most 10,000 guessing clients per window; one IPv6 /48 holds enough /64s to fill that, so once
it is full a new client is counted by its network (IPv4 /24 or IPv6 /48, 20 wrong guesses per
window) instead, and a flood locks out only its own network. Only when 10,000 networks are
tracked too is every new client refused the same way (fail closed). Each client (IPv4 address or IPv6 /64) may start
5 sign-in or registration ceremonies per 5 minutes in each worker, and each network (IPv4 /24 or
IPv6 /48) 20, both counted in memory: one client cannot block another's sign-in, the many /64s
of one /48 cannot fill the database's global backstop of 10,000 pending challenges, and no
address is stored. The relying
party is `ADMIN_RP_ID` (default `boxmunge.dev`) with origin `https://<ADMIN_RP_ID>`, so the passkey
works on the production host only, not on `staging.<host>`. One passkey can be registered. It must
use ES256 or EdDSA, and the authenticator must verify the user.

### First-time setup

The commands below use the existing registered project `boxmunge-web`. Its historical
name is grandfathered: secrets, stage/promote, backup and restore keep working on 0.13.
New registrations cannot use `boxmunge` or the `boxmunge-` prefix. For a new installation,
choose an ordinary name such as `version-check`, change the source manifest's `project`
field to match before building its bundle, and use that name in every command below. An existing installation does
not need renaming. Health and readiness recommend planning a move; readiness only blocks
when a routed production or staging alias exactly equals a platform container's real name.
See PROJECT_CONVENTIONS.md, "Manifest Validation Rules", for safe migration steps; old
signed snapshots remain bound to the old project name.

1. Set the registration code (it is `STATS_SECRET`, at least 32 characters), from the deploy
   shell: `secrets set boxmunge-web STATS_SECRET=<value>`, generating the value with
   `openssl rand -hex 32`.
2. Redeploy the service (`stage boxmunge-web`, then `promote boxmunge-web`) so it reads the secret.
3. Open `https://boxmunge.dev/v1/admin/register`, paste the code into the form, and create the
   passkey when the browser asks. Registration then closes.
4. Sign in at `https://boxmunge.dev/v1/admin/login`.

The code goes only in the form, never in a URL.

### Recovery

If the passkey is lost, or you suspect `STATS_SECRET` has leaked, set a new `STATS_SECRET` and
redeploy (`openssl rand -hex 32` again). The stored passkey was registered under the old code, so it is ignored and registration
reopens. Every existing session ends too, because the session key changes. Then repeat steps 3
and 4. Nothing on the web resets the passkey.

## Holding a broken release

The version-check circuit breaker withholds a broken release from every box that can reach
the service: a security or non-breaking release is withdrawn from automatic updates, and any
release, a breaking release included, is refused by a manual `upgrade` (which installs the
newest unheld release instead, or names `upgrade --target X.Y.Z` to install the held one
deliberately). Trip it, then mark the hold on GitHub, so that boxes which
cannot reach the service (and fall back to the GitHub releases list) hold it too:

```bash
curl --fail-with-body -X POST -H "Authorization: Bearer $CB_SECRET" \
  'https://boxmunge.dev/v1/circuit-breaker/trip?version=X.Y.Z' &&
t=$(gh release view vX.Y.Z --json name -q .name) &&
case "$t" in *"[held]"*) ;; *) gh release edit vX.Y.Z --title "$t [held]" ;; esac
```

`--fail-with-body` matters: without it curl exits 0 on a refused trip (401, 429, 503), and
GitHub would say held while the service still offers the release. The title keeps its class
and breaking markers, and a title already marked `[held]` is left alone.

`CB_SECRET` (set through the deploy shell, like `STATS_SECRET`) must be at least 32
characters (`openssl rand -hex 32`): a shorter one stops the service from starting, naming
it, and with none set the trip and reset endpoints refuse with 503. Wrong guesses of it share
`STATS_SECRET`'s limit (10 per client per gunicorn worker in 15 minutes); past it, even the
right secret is refused with 429 until the window passes, so trip from a client that has not
been guessing.

Boxes read `[held]` from the release title only, never from the notes (auto-generated notes
quote contributors' PR titles), so only someone with write access to the repository can set
it. The release workflow neutralises `[held]` in the changelog it generates and refuses to
publish a draft still carrying it anywhere: a release is published unheld and held afterwards. To release the hold, reset the breaker
(`/v1/circuit-breaker/reset?version=X.Y.Z`) and take `[held]` out of the title again. Check
that GitHub matches the service with
`python scripts/release-lint.py audit --github-releases FILE --held X.Y.Z` (one `--held`
per held version, none when nothing is held); it fails on a hold missing on either side and
on a `[held]` left in release notes, where it does nothing.

Failure reports never hold a release: they are unauthenticated, so anyone with addresses in
a few networks (IPv4 /24s, or IPv6 /48s, which are cheap) could send them, and only the
maintainer trips the breaker. They alert instead. When reports for a release come from two or
more distinct networks in six hours (`ALERT_NETWORKS` in `failure_alert.py`), and the release
is not held, the service's smoke script fails as a warning with one line naming the release
and the commands above for it. It does so only on boxmunge's periodic health check
(`BOXMUNGE_CHECK=periodic`, which `check-all` alone sets): every other smoke run gates an
operation (deploy, recover, a quarantine lift, resume, userns bring-up), and reports anyone
can send must never hold one up. boxmunge's health check on the box that
runs the service turns that into a Pushover alert after `health.alert_threshold` checks in a
row, once per distinct message: the line carries no counts, so further reports do not alert
again. The warning clears, with a recovery alert, at the first check after the release is held, or
once its reports are older than six hours; a later crossing alerts again.
Only the network a report comes from counts; nothing in a report's body, a box ID least of
all, may ever count, because the sender writes it. Before holding, read the reports: the
stats page lists them, every distinct failure a network reports is kept, and
`/v1/failures?version=X.Y.Z` counts the reports (by stage) and the networks that sent them.
The `CIRCUIT_BREAKER_AUTO_THRESHOLD` setting that used to let reports trip the breaker was
removed in 0.11.6; a service started with it still set prints a warning saying so at every
start, and it should be taken out of the service's environment.

For sizing the `check-data` volume: a network stores at most 10 rows (about 200 bytes each)
per listed version per six-hour window, so at most 40 a day per network and version, kept
90 days.

The service's limits are per gunicorn worker. Beyond the per-client request limit, a flood
of distinct clients that fills a worker's table (100,000) no longer locks out every box that
has not checked yet: a new client is then limited by its network (600 requests a minute per
IPv4 /24 or IPv6 /48), so the flood exhausts only its own networks.

The service's backup (`backup boxmunge-web`) runs `backup_db.py`, which copies the database
through SQLite's backup API, never the file itself, while the service runs. Its restore checks
a snapshot before writing it, and needs the service stopped: any connection inside a
transaction holds a lock it waits for, then it gives up. Restore with `restore boxmunge-web`,
which stops the project, runs the restore in the backup service alone and recreates the
service on the restored data; never run `backup_db.py restore` against the service while it
serves.

The app transport uses `app_socket.connect` to open a socket with Linux `O_PATH | O_NOFOLLOW`. It checks the inode, link count, owner and mode, then connects through its pinned `/proc/self/fd` path and checks the kernel peer UID/GID. This is a socket connection, not a regular-file reader. The isolated Docker test in `test_admin_socket_transport.py` checks remapping, ownership, recreation and planted links.

## Git-source v2 primitives (not activated for projects)

`git_mirror.py` provides bare-mirror creation/fetch, unambiguous full-SHA resolution and independent
per-release trees. It reuses `git_slot`'s as-deploy runner, ref validation, filter refusal and detached
clone path; mirror releases disable object hardlinks and retain no alternates. Callers hold the
project/source lock and choose managed paths. `PreparedRelease.sha` is the immutable ref a future
install transaction must record. Existing checkout-based project registration, deployment and host
hooks remain unchanged. Per-project source keys, optional signed-tag policy, explicit remote-hook
acceptance and journaled migration/rollback are not wired; do not treat the primitives as a complete
or enabled Git-source v2 deployment path.

Status screen sessions use the separate `config/ui-state/ui-walls.json` and
`ui-walls.lock`, through `api/root_state.py`; READERS in
`tests/test_root_state_reads.py` exercises both this store and the root-owned
`config/ui-state/walls-support/<plugin>.json` switch. Support is absent, `on` or
`denied`; only root's `plugin wall <plugin> on` clears a denial. Root support switches and plugin removal take `config/plugins.lock`
before the session store lock, and support is written
before a binding. Removal uses `unlink_nofollow`; no process spawn or Docker
environment inventory entry is added. Existing root reader, removal and
Docker environment inventory tests cover these helpers. Pairing links contain
60 random bits. Cookie derivation uses the existing private UI proof key with
a distinct HMAC domain; only cookie and code hashes are persisted, and an
exchanged or expired code is refused before derivation.

Apid status screen operations take only `ui-walls.lock`, then re-read the
active plugin grant and compare its host with the approved plan before writing.
`api.plugin_wall.enable_for_create` is the only apid support writer: callers hold
the walls lock, and it changes only absent support to `on`. Root's support
command alone writes `denied` or replaces it with `on`. The writer inventory
in `tests/api/test_walls_amendment.py` guards that boundary. `ui teardown`
deletes the support files too, including root denials.
Approval checks refuse a busy screen lock immediately before spending approval.
Create checks the 16-screen cap before issuing approval and again at execution,
so filling the final slot during the passkey ceremony cannot exceed the cap.
After consumption, inline execution waits up to two seconds for the screen lock.
A timeout changes no screen state and explains that retry needs a fresh approval
because the previous one was consumed.
All their writes stay in state, logs or config/ui-state, matching the
apid-worker sandbox.

Each screen records its plugin name. Exchange and every screen check re-read
that plugin through `PluginGrants` under the walls lock and require an active
UI registration on the recorded host, with support still `on`. Lifecycle
cleanup publishes the changed grant first, then holds the walls lock while
ending both owner sessions and screens.

The browser cookie lasts 400 days. The gate signs its expiry and bearer
together, bound to the host, and renews it on valid screen responses with
less than 30 days remaining. Bare cookies are invalid. Cookies whose signatures
no longer match show a pairing-again page with the owner's next action, including
after proof-key rotation. Apid receives only the bearer and governs record validity.
Caddy copies the gate's renewal into a stripped internal request header and
adds it to the browser response; that renewal header and all cookies are removed
before proxying to the plugin. Ended screens clear the cookie instead.

The starter hand-off for status screens is the gate's two request headers:
`X-Boxmunge-Wall: <layout>[@<project>]` and
`X-Boxmunge-Wall-Expires: <ISO-8601 UTC date-time>`. Apid `wall.check` returns
exactly `{layout, project, plugin, expires}`; `expires` formats the record's
server expiry as `YYYY-MM-DDTHH:MM:SSZ` (optional fractional seconds), independent
of the browser cookie's lifetime. The gate refuses missing or extra fields and
malformed expiry values, then forwards the expiry unchanged. Caddy strips
client-sent copies of both headers before forward-auth and copies only the gate's
values through to the plugin. Owner responses supply neither status screen header.
The starter uses these trusted headers for its binding and expiry notice; it must
not infer expiry from cookie age. From seven days before expiry the starter will
render “This status screen stops on <date>. Extend it from the dashboard.”
Rendering that footer belongs to the starter serving step.

Reopening a used or stale pairing link checks any existing screen cookie against
apid. A valid screen returns the same same-origin navigation page as the initial
exchange, without setting or clearing its cookie. Without a valid screen, the
page asks the owner for a new pairing link and leaves cookies untouched.
Root's screen commands preserve validation and refusal messages through the
operator API; `ui walls list` checks the UI setup predicate before contacting it.
Owner session checks and screen checks have separate four-slot semaphores;
ceremonies retain eight slots, keeping the total within apid's sixteen connections.

`gate/wall_paths.py` is the shared status screen path-to-file table. The gate
and its tests import it; the starter serving step must import `WALL_ALIASES`
from the same module and copy the module into its image. `@` entries are
explicit generated handlers, including selected theme assets and the bound
layout/panel APIs. `wall.html`, `wall.js` and `wall.css` are the serving step's
page assets; the remaining aliases name existing shipped files. Do not serve
a directory or add independent permissive path patterns. The gate image and
source transfer include the module and the same-origin pairing script.
Screen pages, including the gate's ended and pair-again pages, have nothing to
click: a wall display has no one to click it. They say "Ask the owner to create
a new status screen from the dashboard." There is no route that leaves screen
mode; a GET must not clear the screen cookie. After an ended response, stop
polling so the screen does not keep requesting sign-in.

Screen and owner identities coexist in one browser. For `/__boxmunge/wall*`
(pairing) and every `/wall/` and `/api/wall/` route, the gate decides from the
screen cookie alone: it never reads or changes the owner session there, and an
owner session without a screen cookie gets a 403 on those routes. Every other
route uses the owner session exactly as before, so a screen cookie never
authorizes a dashboard route while the owner is signed in, and owner sign-in no
longer clears the screen cookie. A paired page cannot send owner requests from
the same browser: the starter serves screen responses with
`connect-src <origin>/api/wall/`, so the browser refuses its fetches to any
other route, and with `Cross-Origin-Opener-Policy: same-origin`, so a screen
page keeps no opener relation with an owner window. Caddy strips all cookies
before the plugin.

The starter separates screen reads from the owner's read backlog: `Budget` has
an independent two-request `wall` lane with four running/waiting requests. Its
per-server caches coalesce successful wall-safe projections for ten seconds,
keyed by layout/project/panel and layout revision; source validation and local
layout loading happen before cache lookup. Neither raw reads nor errors enter
the cache. Custom-theme compilation is shared for sixty seconds by theme and
upstream ETags; active appearance uses the ten-second projected cache. Both
starter images ship `wall_cache.py`. `/api/wall/layout` omits panel `source`;
rendering uses the projected result shape rather than project/app names.
