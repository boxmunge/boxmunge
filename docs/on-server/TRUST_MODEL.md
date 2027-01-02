# boxmunge Trust Model

How boxmunge handles security boundaries, isolation, and access control.

---

## Threat Model

boxmunge's defences are calibrated against a specific set of attackers. Future evolutions may extend this scope; today, severity assessments assume the model below.

### In scope

- **Network-level third-party attackers** — scanning, brute-force SSH, DDoS, malicious traffic targeting the public surface. Mitigations: UFW, CrowdSec, fail2ban, kernel hardening, key-only SSH on a non-default port.
- **Supply-chain compromise of platform releases** — a tampered boxmunge release reaching the box. Mitigations: every release's `SHA256SUMS` is keyless-signed by the GitHub Actions release workflow (Sigstore Fulcio + Rekor), and the upgrade shim verifies the signature against a pinned workflow identity and OIDC issuer before installing. cosign is hard-required — an unsigned release is refused, not silently installed. This closes the prior circularity (where SHA256SUMS and the bundle came from the same release URL and could be replaced in lockstep).
- **Supply-chain compromise of runtime images** — a publisher's account or build is hijacked, or a tag is moved to a malicious or broken image, and the box would otherwise pick it up unattended. Mitigations: every registry image runs by a digest the box approved, unattended changes wait out a first-seen cooldown unless a trusted publisher's signature verifies, and an image the box did not approve is caught as digest drift (see "Runtime Supply Chain").
- **Container-escape blast radius** — a compromised user container should not trivially own the host. Mitigations: per-service capability drops, `no-new-privileges`, `pids_limit`, Tini, a non-root user by default, user-namespace remapping (container root is an unprivileged host uid), the host-level platform-container hardening, and re-checking a project's files and mounts before every start (see "Container Escape and Root Restarts").

### Out of scope (current product)

- **Malicious operators** — whoever holds the `supervisor` key is root by design and fully trusted. An owner key for `deploy` is trusted with every project on the box (single owner), not with the host: it reaches only the restricted shell, whose allowlist is all it can run (see "SSH access" below), and the code a project ships: a bundle's `deploy.pre_deploy` hook runs on the host as deploy, which the docker group makes root-equivalent. Any other way for an owner key to run something is a security bug. A project key is trusted with the projects it was given, and never runs that hook.
- **Malicious agents / MCP tools** — a key is the credential, and the server cannot tell who holds it. Give an agent a project key and each of its requests is checked against that key's projects and preset (see "What a project key's scope covers"). An agent that uses an owner key in the deploy shell has the owner's authority. Over MCP with an owner key, the action API refuses govern actions and flags (see PLUGIN_API and AGENT_RULES), among them the supply-chain decisions that set the cooldown or the drift check aside (see "Runtime Supply Chain"). That stops an agent from taking those steps through its own tools; neither rule limits code that runs as the deploy account. MCP and the shell do take the same privileged paths: MCP `upgrade` uses the shell's sudo route to the upgrade shim, and MCP `restore`/`rollback` require an explicit `confirm: true`.

### Single human operator

The same person holds keys to `deploy` and `supervisor`. They can delegate single projects with project keys, and the action audit log records which key made each call through the action API. A box still has one owner: project keys are for people and agents that the owner chooses to work with, not for hosting tenants who must be kept apart from each other.

---

## Single-Owner Model

boxmunge assumes all projects on a box belong to one person or entity, the owner. An owner key for the `deploy` user can operate on any project, by design. A project key can operate only on the projects the owner gave it. The `supervisor` user has full shell access with sudo.

### What a project key's scope covers

A project key is scoped for every request the key makes: the restricted shell, MCP and the action API each check its project on the server. It cannot run a host hook, change the project's governed policy, or act on another project, even if it names one. [Delegating a project](OPERATIONS.md#delegating-a-project) says how to give one and what its presets allow.

The scope is a rule about requests. These are outside it:

- **Code running as the deploy account.** Every key signs in to that one account. It is in the `docker` group, which is root-equivalent, and it can read every project's files and `backup.key`. The restricted shell gives no key a way to run code there; a release's host hook would be one, so a project key's release with a hook is refused.
- **Code in the project's containers.** A key with `maintain` deploys its own code, which runs with whatever the project's containers can reach. That includes the project's secrets, its volumes and the shared `boxmunge-proxy` network. This is why `maintain` also covers `secrets get`: the key could read them through a release anyway.
- **A connection that is already open.** A key is revoked at the next request. The connection stays, and a command or job that is running finishes. After a forced downgrade (`force-target`) to a release before 0.14.1, such a connection gets the ordinary deploy shell, for every project, until you close it: [Upgrading the Platform](OPERATIONS.md#upgrading-the-platform) gives the command.
- **How much of the box it uses.** The box has limits of its own, such as the size of one bundle and how many jobs run at once, but none is counted per key. A key with `maintain` can use up disk space or keep the job queue busy, and every project on the box shares both.

**The record of secret reads.** When a project key reads or lists secrets (`secrets get`, `secrets list`), the action audit log keeps who asked, with which key, for which project and secret name, and how it ended. A refused `secrets` command is recorded too, and so is one with a revoked or expired key. The record holds names only, never a value. A successful `secrets set` or `unset` is not part of it. A read is recorded before it runs, and does not run when it cannot be recorded.

## What We Isolate

**Platform tooling** runs inside containers for blast-radius containment:

- **Caddy** (reverse proxy) — containerised, read-only filesystem, all capabilities dropped except NET_BIND_SERVICE
- **boxmunge-system** (age, rclone) — containerised, in the host user namespace (`userns_mode: host`) as the deploy uid, read-only, no capabilities, with `projects/` mounted read-write
- **The data helper** — the system image run as container root with only CHOWN, DAC_OVERRIDE, FOWNER and FSETID, no network, a read-only root; it does every container-side data operation (see "User namespaces")

**Secrets** are file-permission isolated — each project's `secrets.env` is mode 600, owned by the deploy user. The deploy user can read any project's secrets (single-owner assumption).

**SSH access** is key-only for every account. boxmunge's sshd settings are in `/etc/ssh/sshd_config.d/00-boxmunge.conf`. That file sorts before every other drop-in, and sshd keeps the first value it reads, so a cloud image's `50-cloud-init.conf` saying `PasswordAuthentication yes` has no effect.
- Password, keyboard-interactive and root logins are off for everyone.
- X11, TCP and stream-local forwarding, agent forwarding and tunnels are off for everyone. A `Match User deploy` block keeps them off for deploy even if you open forwarding for supervisor in a Match block of your own.
- deploy accepts no client environment beyond `LANG`, `LC_*`, `COLORTERM` and `NO_COLOR`, and `~/.ssh/environment` and `~/.ssh/rc` are ignored. A variable such as `BASH_ENV` could otherwise run code before the shell does.
- Every deploy session runs the restricted shell (`ForceCommand /opt/boxmunge/bin/boxmunge-shell`), a subsystem request included. sshd uses the first `Subsystem sftp` it reads, so a drop-in such as a hardened image's `Subsystem sftp internal-sftp` would otherwise serve deploy SFTP inside sshd, where the shell never runs.

Every install, and every upgrade whose installer changed, rewrites the file. It then checks with `sshd -t` and `sshd -T` that sshd gives deploy and supervisor these settings. If sshd does not, the install puts the previous file back, leaves the running sshd alone and fails, naming what to change. An upgrade then stops before switching releases and blocklists that version: fix the setting, then run `upgrade --clear-blocklist <version>` from the deploy shell (on a box still on a release before 0.13.6: `sudo /opt/boxmunge/bin/boxmunge-upgrade clear-blocklist <version>`). `health` reports the file as missing (`sshd-hardening`, an error). A file that differs from the release's copy is judged by what sshd enforces: an error naming any setting not in force, a warning when all are (expected after a rollback from a later release). Run as root, it also asks sshd (`sshd -T`) for the settings deploy actually gets and reports a later setting that widens what deploy accepts, or a missing forced command (`sshd-deploy-env`); `doctor` checks the forced command the same way.

A second factor through keyboard-interactive (`AuthenticationMethods publickey,keyboard-interactive`, a TOTP PAM module for example) cannot be kept. With keyboard-interactive off, `sshd -t` refuses that configuration, so the install fails as above without locking anyone out. To keep two factors, use a FIDO2 security key (`ssh-keygen -t ed25519-sk`), which sshd treats as a public key. Then remove the `AuthenticationMethods` line and re-run the installer.

**Uploads** reach the box only through the restricted shell's `scp -t` path, which
files them into the inbox. SFTP is disabled for deploy: OpenSSH's sftp-server cannot
be confined to the inbox without chrooting every deploy session, and unconfined it
would give deploy read and write access to every file deploy can reach (secrets,
`backup.key`, `authorized_keys`, upgrade state) outside the shell's allowlist. sshd
forces every deploy session through the shell, which refuses it, whatever subsystem
sshd is configured with; the `boxmunge-sftp` subsystem wrapper refuses it too. Clients upload with
`scp -O`, the legacy protocol.

**Compose files** are confined to their own project. A project's `compose.yml` cannot set the compose project name, join or declare another project's networks (or `boxmunge-proxy`, so it cannot claim an alias there: the model it runs merged with the overlay is checked at every start, and no routed service may hold another's alias, its service name, container names and any hostname counted), use another project's named volumes, bind-mount or read files outside its own directory (refused under every profile, and again at every start), or join another container's namespaces. `include:` is limited to plain paths and path lists of files inside the project, at most two levels deep, with no `project_directory` or `env_file` on an entry: Compose's path resolution outside that subset is irregular enough that a reference which looks inside the project can read another project's files. See SECURITY.md, "What `compose.yml` may not do". A platform upgrade validates every project's compose file again with the new release's rules. The upgrade does not rebuild or restart a project whose file is now refused. The project keeps the overlay it had, the upgrade leaves its containers as they were, and the operator is alerted (OPERATIONS.md, "Upgrading the Platform"). That guarantee covers the upgrade alone, not other root-run operations such as container-update.

**Compose interpolation** sees only the project. Compose fills `${VAR}` from the project's own `.env` and from the environment of the process that runs it. boxmunge runs every docker command that touches project compose files (validation, `config`, `up`, `pull`, `build`, `down`, `exec`, `run`, backup and restore, staging copies), and its other docker calls too (the system container, health and doctor probes), with one fixed environment: `PATH` and `LANG=C.UTF-8`, nothing else, whoever started the command. Two docker-adjacent commands do not use it. One is install.sh, which runs `docker compose` for the platform's own Caddy and system stacks, files that ship with the release, as the admin running the installer. The other is `trivy`, which scans images from the daemon, never reads a compose file, and needs `HOME` for its cache. A deploy over SSH, a root systemd timer, `sudo` and MCP therefore resolve a compose file to exactly the model that was validated: a file cannot test for a variable such as systemd's `INVOCATION_ID`, or `COMPOSE_PROFILES`, to behave differently once a timer runs it. `${HOME}`, `${USER}` and every other caller variable are unset. Put project values in the project's `.env`.

**Logs and state** are not isolated between projects. `boxmunge log` lists the last 50 entries across every project; `--project <name>` narrows it to one, which keeps an agent's context to its project, and `--all` lifts the 50-entry limit.

## What We Don't Isolate

- **Network** — every routed service (and Caddy) shares the `boxmunge-proxy` Docker network, so a routed container can open connections to another project's routed services on their ports. Services that are not routed (`internal: true`, or not in the manifest) sit only on their project's own networks. There is no network policy between routed services. Compose also registers each routed service's own name (`web`, `api`) on `boxmunge-proxy`, and that name is shared by every project that routes a service of the same name, the project's own staging copy included. boxmunge gives `boxmunge-proxy` the lowest `gw_priority` of a routed service's networks (Docker Engine 28 and newer honour it), so a bare-name lookup is answered by the project's own networks first, and the container's outbound traffic leaves through them too; but any name the routed service's own networks do not carry (a sibling that is not running, during a deploy or a crash, or one the project lacks) also resolves to another project's service: it is answered on `boxmunge-proxy`, by every other project's service of that name. Address siblings from a routed service by their network-qualified name (`api.<project>_default`, or the staging project's `<project>-staging_default`). Aliases are not shared: each `<project>-<service>` names one service only. Acceptable for single-owner.
- **Docker daemon, kernel, and host resources** — all projects run on one Docker daemon and one kernel; container hardening limits, but does not remove, what a compromised container can do to its neighbours (CPU, memory, and disk are shared unless `limits` are set).
- **Docker group** — the deploy user is in the `docker` group, which is effectively equivalent to root on the host (a user can mount the host filesystem via `docker run -v /:/host`). This is an intentional trade-off: the deploy user needs to run `docker compose` for deployments, and Docker's permission model requires group membership. Because of that, the restricted shell and the code projects ship are the boundary for the deploy key: deploy's login shell is the restricted shell, sshd opens no channel that bypasses it, and the shell runs only its allowlist, in an environment it cleans first; a project's `pre_deploy` hook runs as deploy by design. Code that runs as the deploy user any other way, through a bug in an allowlisted command for example, is root.
- **Backup encryption key** — the deploy user can read the age identity key at `/opt/boxmunge/config/backup.key` (mode 640, group deploy). This is required for backup and restore operations to work without sudo. An authenticated deploy user can decrypt any backup snapshot. The backup *signing* key is the exception: it is root's alone, and deploy can only ask root's signer for a signature (see "The backup signer").
- **Backups** — the deploy user can trigger backup/restore for any project.

## Container Escape and Root Restarts

On a remapped box (installed from this release on, or migrated with
`userns-migrate`) container uid N is host uid S+N, so container root is an
unprivileged host user (see "User namespaces" below). A box installed
earlier runs without remapping until it migrates, and there uid 0 in a
container is root for every host file the container can reach through a
bind mount. Either way, from each project's next deploy, services run as
a non-root user unless compose.yml's `user:`, `security.user` or
`profile: off` says otherwise (PROJECT_CONVENTIONS.md, "Who a service
runs as"). A compromised container is contained by what it can mount and by
what root later does with the files it can write.

Root does a lot with a project's files after deploy: upgrades restart every
project, container updates and `security resume` recreate them, and
`recover`, `resume`, `restore` and `stage` start them. Each of those runs
`docker compose up` (or `start`) on the files in the project directory, and
Docker resolves every bind source again, following symlinks, each time it
starts a container. Two escalations followed:

- **A container rewrites the files root starts it from.** A project could
  bind-mount its own directory read-write (`.:/app`), or compose.yml, the
  manifest, `.env`, the overlay or the kept releases. The container could
  then rewrite compose.yml to `privileged: true` with `/:/host`, and the
  next root restart ran it unvalidated.
- **A container redirects a bind mount.** A container that can write the
  directory holding another bind source can replace that source with a
  symlink to `/`; the next start mounts the host root.

What closes them:

- Compose validation refuses a read-write bind mount of the project
  directory or of anything boxmunge reads from it, and any bind source
  inside a read-write one (SECURITY.md, "Project isolation"). These are
  not relaxed by `profile: "off"`.
- Every start goes through one check (`boxmunge.compose_guard`), enforced
  by a test that no other code calls `compose up`/`start`. It re-runs
  deploy's own validation on the files on disk, then walks every bind
  source of the model it is about to run from the project directory
  without following symlinks: no path component may be a symlink, the
  source must exist inside the project, and it must still be the kind
  (directory or file) recorded when the project was deployed. Deploy and
  stage write that record (`state/deploy/<project>.binds.json`, outside
  the project) and create missing sources as plain directories, rather
  than leaving Docker to create them as root through whatever a symlink
  points at. An upgrade (and the user-namespace switch) renews each
  project's record from the configs it regenerates. Before it regenerates
  anything (Caddy site, overlay, maintenance page), it checks that every
  file it did not write itself still matches the record; a project that
  fails keeps the generated files it had. It blesses only its own overlay,
  and a manifest it migrated from the recorded one.
  The check also confirms every file boxmunge reads (the
  compose files, the manifest, `.env`, the generated overlay, whatever
  `compose.yml` includes, extends or names in `env_file`/`label_file`,
  and every env file of the resolved model)
  still hashes to what deploy recorded, so a container that rewrote a
  control file boxmunge's validator would still accept — a manifest set to
  `security.profile: off`, say — is refused until a redeploy re-blesses it.
  A project deployed before these rules, whose running container already
  mounts the project directory read-write, is caught by inspecting the
  live containers' own mounts and refused with "redeploy required". The
  validator also refuses a `provider:` service (Compose runs its type on
  the host) and validates every profile, not just the active ones. A
  staged release lives in its own tree (`.releases/staged/`), so the
  project directory stays production's; a staging start is checked against
  that tree and must mount nothing of production's. A project staged by
  boxmunge 0.10.1 or earlier, which put the staged release's files in the
  project directory, never reaches a start: the upgrade to this release
  refuses until the release the box runs has resolved it. While an install
  is open (`.releases/install.json`), only
  the install itself starts production. A start that fails the check
  does not happen: it is logged, alerted at high priority, and the
  running containers are left as they are.
- A deploy, promote or rollback installs the release's files, builds its
  images and runs its `pre_deploy` hook while the release it replaces
  keeps running; `compose up` replaces those containers last. Validation
  judges the incoming release's mounts, so before it installs or checks
  out anything boxmunge also lists the read-write bind mounts the
  project's running containers (production's and staging's) hold. One
  over a file the host runs or reads in that window (the hook's script, a
  compose or env file, a bind source or secrets file inside the mount, a
  build input, a control entry, and, when a hook is set, the release's
  code) refuses the release, naming the container and the command. A
  mount the incoming release keeps read-write at the same path is left to
  validation. The refusal stops nothing: release in two steps (first stop
  mounting the path read-write), or stop the named container, then run
  the same command again. The check runs again before a resumed install's
  build and just before the hook; a refusal there sends the open install
  back to install its files again (after a hook already ran too, which
  then also keeps it from being abandoned), so files a container was
  found able to change are not run before they are installed again. A
  git checkout keeps untracked and ignored files: when the incoming
  release has a `pre_deploy` hook, any left in a repo/ directory the
  replaced release mounted read-write, and the incoming one does not,
  refuse the install, named, until the operator has reviewed and moved
  or removed them; boxmunge never deletes them. Resuming at the switch
  (hook run, containers perhaps started) with such a writer is refused
  too, and only another release or a rollback goes on from there.

What remains:

- A container that could write a path and was stopped before boxmunge
  looked leaves no trace for these checks beyond the leftovers of a git
  checkout above; a bundle's code is always installed again, but a file
  it changed in a data directory the hook reads stays.
- Docker itself restarts containers (restart policies, a daemon restart,
  a reboot) without any boxmunge check. With no bind source inside a
  read-write one, a container cannot redirect its own mounts, but the
  check cannot cover those starts.
- The check and Docker's mount are separate steps, so there is a short
  window between them.
- Anything a container can do as root inside its own read-write mounts
  stays possible, and so does a kernel or runtime escape.

### User namespaces

On a remapped box the Docker daemon runs every project container in one
user namespace (`userns-remap: boxmunge-remap:boxmunge-remap`): container uid N is host
uid S+N, where S is the start of `boxmunge-remap`'s 65536 ids in
`/etc/subuid`. Root in a project container has no capabilities on the
host, so a container that escapes its mounts or its runtime lands as an
unprivileged host uid. It still owns whatever any remapped container wrote
as that uid: other projects' data, and Caddy's volumes (Caddy runs
remapped as container root, so they hold its TLS keys as host S+0).

- One mapping serves every project: container uid 0 of one project is the
  same host uid as container uid 0 of another. Acceptable for the
  single-owner model; per-project mappings would need per-container user
  namespaces, which Docker Engine does not offer.
- `boxmunge-system` alone runs in the host user namespace
  (`userns_mode: host`), as the deploy uid with no capabilities and a
  read-only root, because it must read the root:deploy backup key. A
  project's compose file may not set `userns_mode` at all, and on a
  remapped box `privileged` and host `pid`, `network_mode` and `ipc` are
  refused even under `profile: "off"`.
- The data helper (the system image, run remapped as container root with
  only the capabilities a copy or chown needs, no network, a read-only
  root) does every container-side data operation: staging copies, `data
  adopt`, `data chown`, removing a deleted project's data.
- deploy remains root-equivalent through the docker group (`docker run
  --userns=host --privileged -v /:/host` still works for it); only rootless
  Docker would close that, and the restricted shell stays deploy's
  boundary.
- New services run as a non-root user unless compose.yml's `user:`,
  `security.user` (a reason is needed for `root` and `image`) or
  `profile: off` says otherwise; `build:` services whose image sets no
  non-root `USER` run as 10001:10001, and a registry image that would run
  as root is refused until declared.

## The Upgrade Shim and the Root Boundary

The upgrade shim (`/opt/boxmunge/bin/boxmunge-upgrade`) runs as root: from the
health and auto-update timers, and from the deploy shell through a scoped sudo
rule. It is one of two places where deploy-reachable input crosses into root
(the other is the backup signer, below), so it treats that input as untrusted
even though the docker-group concession above means deploy is not a hard
boundary today.

`/opt/boxmunge/upgrade-state/` is `root:deploy 0770`, because the deploy shell
ends upgrade probation early by removing `probation.json`. Every value the shim
reads from that directory is checked before use:

- The active slot must be exactly `a` or `b`, and must agree with the root-owned
  `env-active` symlink. A disagreement stops the shim rather than letting a
  forged `active-slot` turn the live venv into the "standby" that the next
  upgrade deletes. The one exception is an upgrade or rollback killed
  mid-swap, proven by a root-owned `upgrade-inflight` or `rollback-inflight`
  marker in a venv slot: the shim then follows `env-active` and rewrites
  `active-slot`.
- `probation.json` must be a JSON object with a semver `version`, an
  ISO-8601 `expires_at` with a timezone, and a `previous_slot` of `a` or `b`
  that is the current standby slot. One naming the live slot is stale and is
  removed. Promotion deletes the standby whatever it holds; a rollback swaps
  to it only if it is a working venv, and otherwise refuses (with one error
  and one alert per probation). The upgrade that starts a probation records
  it root-only first (the live slot, the release and an expiry 6 hours on),
  and the probation ends at the earlier of that and `expires_at`: deploy can
  end a probation early but neither start one nor lengthen one. A
  `probation.json` the record does not cover is removed, with an error in the
  operational log and an alert, so a planted one cannot hold off upgrades.
  A recorded expiry more than 6 hours ahead means the
  clock went back (an NTP step, a VM restore); it is moved to 6 hours from
  then, rather than promoting the release at once.
- `blocklist.json` must be a JSON object keyed by semver versions. Each
  version the shim blocklists is also recorded in root-only
  `upgrade-root/blocklist-record.json`. A release auto-update skips because
  the blocklist lists it is logged, alerted (at most once a day per version)
  and shown by the `platform-updates` health check, each saying whether that
  record covers it, so an entry deploy wrote cannot hold off an update
  unnoticed.
- install.sh opens these files up to deploy (mode 0660) only when they
  already have group deploy, and makes a first install's `active-slot` and
  `blocklist.json` by rename, never through whatever is at the name. A stash
  `stash restore` is given must still be mode 0600, as `stash create` made it.
- None of these files may be a
  symlink, a FIFO or anything but a plain file. Root opens them without
  following a link or blocking (bash never opens a lock by name: Python opens
  it and hands the shim the descriptor), and writes them by rename from a temp
  file it wrote through its own descriptor, so a planted link is replaced, not
  followed.
- The shim runs from `/` with `PYTHONSAFEPATH=1`, so a module planted in the
  caller's working directory is never imported as root.

Any violation stops the shim with a non-zero exit and an error naming the
file, before the value reaches a path, a URL, or an `rm -rf`. Repair or remove
the file as `supervisor` and re-run.

The shim deletes a venv slot only while the live one runs, and never the live
one. State deploy must not influence is root-only: the crash-safety markers
inside the venv slots, and in `/opt/boxmunge/upgrade-root/` (root, 0700) the
interruption counts, `upgrade.lock`, the installer fingerprint (which decides
whether an upgrade re-runs `install.sh`), the record of the probation and
failure counts (keyed by the live slot, not by the version in `probation.json`),
the health report from just before the upgrade (`health-baseline`: a health
error already there then does not roll the release back) and the name of the
stash the upgrade made (`upgrade-stash`). One upgrade runs at a time because
the shim, `auto-update` and `check-probation` all hold that
lock, which deploy cannot replace. Should something hold it anyway, an hour
of `check-probation` runs that cannot take the lock is an error in the
operational log, repeated every hour it lasts. `upgrade-state/upgrade.lock`,
the lock of shims up to 0.10.1, is no lock any more: an upgrade starts from
0.11.12 or later, and the shim never opens that name.

### Files root writes in deploy-writable directories

`logs/`, `state/`, `stashes/`, `inbox/` and project trees are writable by deploy, and root
writes there too (timers, upgrades). Root opens those files without following a final-component
symlink and refuses anything but a plain file with one link (the operational log, lock files,
the container-update lock, stash archives, decrypted restore snapshots, the signature files of
snapshots adopted at an upgrade). It sets owner and mode
on the open descriptor, never by name after the fact (atomic state writes, backup dumps and
temps). Root reads the `state/` records (deploy, pause, quarantine, health, scan, breaker,
KEV, alert and update records) the same way: without following a link, refusing a FIFO or
other non-regular file without blocking on it, and refusing a file over 64 MiB. A planted
link makes the operation fail with an error naming the path, instead of redirecting root to
another file. Remove the link and re-run.

With `logging.max_age` set, root also writes into dockerd's json-file logs
(`retention-apply`): it overwrites lines past the limit with spaces of the same length and removes
rotated segments wholly past it. These files are dockerd's (root's, under the data root), not
deploy's, and no container can reach them; their content is what containers printed, escaped by
dockerd into one JSON object per line, so a container cannot forge a line or a time. The run
finds each log through `docker inspect` and refuses a `LogPath` that is not exactly
`<DockerRootDir>/containers/<id>/<id>-json.log`; it reaches the directory without following a
link and opens each segment the same way, refusing a link, a second hard link or a file not
root's. It never truncates, renames or replaces a segment dockerd may write: each write is in
place, of bytes it has just read back and compared with the plan, so it can only blank the
expired lines it planned (OPERATIONS.md, "Caddy's and the containers' logs").

A platform rollback restores exactly the stash its upgrade made, never whichever is newest in
`stashes/`: the shim records the stash's name, size and sha256 root-only (the size and sha256
`stash create` prints for the bytes it wrote; an upgrade stops before changing
anything if it prints none or the file at the name does not match them), copies that archive
into `upgrade-root/rollback-stash/` (opened without following a link, and only if it is a plain
file root owns, which deploy cannot write, with the recorded size and sha256, so no other stash
renamed onto the name passes), and has the previous release restore the copy. A missing
record, or a missing or replaced stash, stops the rollback as "ROLLBACK PARTIAL", naming the
file.

This protects the last path component only. Deploy can still swap an intermediate directory it
owns (`projects/<p>/backups`, a `state/` subdirectory, `inbox/.tmp`) for a symlink, so a root
write below it can land elsewhere. Deploy is root-equivalent through the docker group anyway;
these checks are defence in depth, not a boundary.

Only the deploy uid can write `projects/`, `projects/<p>/` and `<p>/.releases/` (all
deploy:deploy 0755). That includes project code that runs on the host as deploy (the
`pre_deploy` hook and what it launches) and the boxmunge-system container (deploy uid). No
service, staging or build container can, and no smoke script can; nor can the data helper on a
remapped box (on an unremapped one it is real root, running only boxmunge's own scripts). Read-write binds
may not be the project directory, a control entry or `.releases`, and remapped container uids
are "other" on those 0755 directories. So root operations that walk these paths by name
(`install_release` when root runs it, slot teardown, stash
restore, project-delete under sudo) are protected against a planted final component, but not
against a parent swapped by deploy. That is acceptable because deploy is root-equivalent. It
becomes a boundary if deploy ever loses docker access, or if agent trust is split from operator
trust. Those operations then need dir-fd traversal.

Project code never runs on the host as root (it runs as deploy, root-equivalent through the docker group). An operator who runs `prod-deploy`, `rollback` or
`promote` with sudo makes boxmunge root. The release code root installs, and the copy it keeps
as the previous release, are handed to deploy (re-owned through directory descriptors, never
following a link), as if deploy had installed them. The `pre_deploy` hook still runs as deploy: root
switches to deploy's uid, gid and groups for it, with the deploy shell's environment, no stdin,
its own session (no terminal of root's to push input into) and no other inherited descriptor.
A deploy interrupted while its hook runs (Ctrl-C, an error) kills the hook's whole process group,
so nothing the hook started outlives the deploy.
On a host with no deploy user the hook is not run and the deploy fails, saying so.

### What deploy may ask root to do

`/etc/sudoers.d/boxmunge-deploy` grants deploy exactly six shim invocations, the
backup signer's two (see "The backup signer" below), and fixed entries for root's
narrow helpers, each a wrapper that accepts only its own words and checks them
before root's command checks them again: the consent snapshot (`publish` or
`remove` and one project), app keys (`ensure` and one project), `boxmunge-ui`
(`enable` and one auth host, `theme install` and one absolute package path,
which root reads only as files the caller owns, or `theme remove` and one theme
id), `boxmunge-docker-patch` (exactly `now`), `boxmunge-identity` and
`boxmunge-access` (`request`, `issue` or `revoke`, the calling key's id and one
JSON object):

```text
Cmnd_Alias BOXMUNGE_DEPLOY_CMDS = /opt/boxmunge/bin/boxmunge-upgrade auto, /opt/boxmunge/bin/boxmunge-upgrade target *, /opt/boxmunge/bin/boxmunge-upgrade repair-deps, /opt/boxmunge/bin/boxmunge-upgrade check *, /opt/boxmunge/bin/boxmunge-upgrade guide *, /opt/boxmunge/bin/boxmunge-upgrade clear-blocklist *, /opt/boxmunge/bin/boxmunge-backup-sign check, /opt/boxmunge/bin/boxmunge-backup-sign sign *, /opt/boxmunge/bin/boxmunge-consent-snapshot publish *, /opt/boxmunge/bin/boxmunge-consent-snapshot remove *, /opt/boxmunge/bin/boxmunge-app-keys ensure *, /opt/boxmunge/bin/boxmunge-identity *, /opt/boxmunge/bin/boxmunge-ui enable *, /opt/boxmunge/bin/boxmunge-ui theme install *, /opt/boxmunge/bin/boxmunge-ui theme remove *, /opt/boxmunge/bin/boxmunge-docker-patch now, /opt/boxmunge/bin/boxmunge-access request *, /opt/boxmunge/bin/boxmunge-access issue *, /opt/boxmunge/bin/boxmunge-access revoke *
Defaults!BOXMUNGE_DEPLOY_CMDS env_reset, !setenv, secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
deploy ALL=(root) NOPASSWD: BOXMUNGE_DEPLOY_CMDS
```

The `Defaults` line gives exactly these commands their own environment handling, so the rule does
not depend on the host's sudoers defaults: `env_reset` and `secure_path` (Debian's own) give a
reset environment and a fixed `PATH`, and `!setenv` refuses caller-set variables
(`sudo VAR=value`) and `sudo -E` even where a `Defaults setenv` allows them for other commands.
Variables a sudoers file names in `env_keep` still pass, as they would under Debian's defaults.
The shim and `install.sh` set `umask 022`, so the venv slots and `bin/` they write are root's and
not group- or other-writable; `health` (`platform-files`) warns if that, or this rule, drifts.

Through the consent snapshot helper, deploy can enrol a project that is in the
box's registry, and can end the access of one the registry no longer names,
with every grant on it. Deploy maintains that registry, so in effect it can end
the access of any project. It cannot give any access: a grant comes only from
the owner, through `sudo boxmunge-server plugin access`.

**Root takes the shell's word for which key is calling.** deploy's shell learns the key from sshd, and hands its id to root's `boxmunge-access` helper. Root looks the key up again on every call, and what the call may do follows from its holder. But root cannot check that the id is the key that really signed in. That matters only for code that already runs as the deploy account, which is root-equivalent through the docker group; no command of the restricted shell lets a caller choose the id. Approving a request does not rest on it: that takes the supervisor account, or a passkey that the supervisor account chose.

The process that serves dashboard sign-in and approvals (`boxmunge-apid --gate`, root) may write `state/`, `logs/`, `/var/lib/boxmunge/access` and, in `config/`, the access file and `ui-state/`; its unit makes the other files there read-only for it, and hides the backup key, the backup signing key, the rclone config, host secrets and app keys. This is a second barrier, for the files as they were when the process started: one that root replaces while it runs is covered again when it next starts, and it ends after five idle minutes. It does not write the key files that sshd reads. A separate one-shot unit of root's, `boxmunge-access-render.service`, writes those from the access file.

- `auto` discovers the latest release and upgrades to it.
- `target <version>` takes exactly one strict-semver argument. It refuses a
  version that is blocklisted on this box and any version below the installed
  one (`config/version`, which deploy cannot write). Reinstalling the installed
  version is allowed.
- An upgrade that crosses a breaking release, by `auto`, `target` or the
  auto-update timer's `run`, must first pass the target's own readiness check.
  - **Which upgrades are gated:** whether an upgrade crosses a breaking release
    is read only from the target's `upgrade-notes.json`, never from the
    unsigned discovery answer. That file must have its own line in the
    release's cosign-signed `SHA256SUMS`. A release whose signed notes are
    missing (a 404), mismatched, over 1 MiB or unreadable fails its pre-flight
    and is blocklisted, like a bad bundle; a download of them that fails
    otherwise (a network error, another HTTP error) is retried, never
    blocklisted.
  - **Class does not matter, only crossing:** an upgrade that crosses no
    breaking release installs ungated, as every security and non-breaking update
    within a minor line does. One that crosses a breaking release is gated
    whatever its class.
  - **What the gate runs:**
    1. The target's prerequisite scripts, as root and confined like `check`'s,
       before its venv is built.
    2. Its `upgrade-readiness --json`, as deploy and confined like `check`'s,
       against the standby it has built. This runs before the release's own
       `upgrade --dry-run`.
  - **A box that is not ready** is refused before anything changes: the
    standby is removed, and nothing is blocklisted or reported. A dry run that
    refuses after the readiness check has passed is still a pre-flight failure.
  - **After any upgrade,** the new release's readiness check lists each
    project's to-dos in one low-priority alert.
  - **Override:** the operator's root-only `force-target` skips the gate.
  - **Not a security boundary:** the gate stops a careless agent, not a hostile
    deploy user. The readiness check runs as deploy, so deploy can tamper with
    that process and make it answer pass. deploy can already reach the Docker
    socket, so this gives it nothing it lacked.
- `repair-deps` takes no argument. It installs the hash-pinned dependencies of
  the installed release (`config/version` again) into the live venv, from that
  release's bundle, verified like an upgrade's; it refuses if the live venv
  runs another version. It builds, swaps and removes no venv, so it is allowed
  during probation.
- `check <version>` runs a newer release's own readiness check against the box
  and prints one JSON answer. It changes no upgrade state: the blocklist, the
  slots, the interruption, pip and cosign counts, probation and the stash stay
  byte-identical whatever happens. The one exception is what every taker of
  the upgrade lock does: it may create the lock file. It first
  refuses a version that is not newer than the installed one, predates the
  check (0.11.8), or is blocklisted, and any check while an upgrade or rollback
  is unfinished, during a probation (`probation.json` is only read, never acted
  on), during a stopped userns migration, or within ten minutes of the start or
  the end of the last check. As root it then downloads the release and
  verifies it like an upgrade, without the lock and without touching the
  cosign count, into `/opt/boxmunge/upgrade-check/`, which is root's (0755; the
  bundle and results inside are 0700) and removed when the check ends. The
  bundle's listed prerequisite scripts (`bootstrap/prerequisites`) run as
  root, and a scratch venv is built from its hash-pinned requirements (outside
  the A/B slots). Each runs inside `systemd-run` with `ProtectSystem=strict`,
  no capabilities, devices or namespaces, the `@system-service` system calls
  and a time limit. Last, holding the upgrade lock, the release's
  `upgrade-readiness --json` and `upgrade --dry-run` run **as deploy**,
  confined the same way with nothing writable. deploy starts the check and
  reads its findings, so running them as root would let a link deploy plants
  in a project make root read a file into a finding. They can do only what
  deploy can do:
  - reach the network, abstract Unix sockets and deploy's own processes;
  - use the Docker socket, which the readiness rules use to inspect;
  - write their private `/tmp` and `/dev/shm`, but nothing of root's and no
    upgrade state.

  Every run's output goes to files that systemd opens, so nothing a run does
  can keep the shim waiting. A run is stopped at its limit and killed 5 s
  later. So the lock is held for at most 610 s: 300 s for each run, plus 5 s
  each. Auto-update waits up to 15 minutes for the lock rather than skipping,
  and a check stamps the ten-minute limit again as it ends, so checks cannot
  hold off an update. The stamp (`upgrade-root/check-last`) and the
  one-at-a-time lock (`upgrade-root/check.lock`) are root-only, so deploy
  cannot reset either.
- `guide <version>` prints a newer release's `upgrade-notes.json` exactly as
  published, and only once its own line in the release's cosign-signed
  `SHA256SUMS` verifies it (at most 1 MiB). It runs no release code, takes no
  lock and changes nothing.

- `clear-blocklist <version>` forgets that an upgrade to `version` failed, so a
  retry is allowed (`upgrade --clear-blocklist <version>` in the deploy shell).
  It takes exactly one version, which must be `X.Y.Z` (the verb refuses extra
  words, which sudo's `*` would pass). It adds no trust: deploy can already
  write `upgrade-state/blocklist.json`, and the retry that follows is verified,
  probed and rolled back like any other upgrade; only root's own record of the
  failure (`upgrade-root/blocklist-record.json`) goes with the entry. The
  `force-target` override stays root-only. Auto-update needs none of this when
  a newer release is published: it takes the newest release as its candidate, so
  the blocklisted one is superseded.

Everything else is root-only: `run` (the auto-update timer), `check-probation`
(the health timer), `install-sudoers`, `install-docs`, the
`userns-*` commands, `_check-run` (the part of `check` that holds the upgrade
lock), and `force-target <version>`, the operator override that skips the
blocklist and the downgrade floor. sudo matches the whole argument string, so
`target *`, `check *` and `guide *` cannot reach `force-target` or
`_check-run`, each of them takes exactly one version, and `auto` and
`repair-deps` take no further words. The auto-update timer's `run` applies the
same downgrade floor and skips blocklisted versions.

`auto`, `target` and `repair-deps` run with stdin `/dev/null`, in a session
of their own that ignores a hang-up, and their output going to a root-only
file, which a relay copies to the caller: a caller that stops reading stalls
only the relay, never the upgrade holding the lock. The
shim runs in the C locale whatever the caller's, so its version checks match
ASCII digits only; the deploy shell and MCP refuse a target that is not a
release name before sudo.

The rule text lives in the shim (`boxmunge-upgrade install-sudoers`). install.sh
calls it, and so does every upgrade, twice: the running shim before it installs
anything, and the new shim once the upgrade has installed it, each checking the
new file with `visudo -c`. A box carrying an older or wider rule is tightened
on its next upgrade, and a hand-edited rule is put back.

### The backup signer

Snapshots are encrypted with age. That keeps them confidential, but it does not show where they
came from: anyone with the public age recipient can make a file the box would decrypt. Each box
therefore has its own Ed25519 signing key. The key is used only by root, through
`/opt/boxmunge/bin/boxmunge-backup-sign`. That wrapper is root's (0755) and is written by
install.sh. Signing and checking signatures use OpenSSH's `ssh-keygen -Y sign` and
`ssh-keygen -Y verify`. ssh-keygen is on every box with sshd, so signing adds no library.

**The key.** It is kept at `config/signing/backup-signing.key`: root 0600, in a root:root 0700
directory. It is never mounted into a container and never readable by deploy, `manage@` or any
project user. Root reads it only through descriptors: the directory is opened without following
a link and must be root's, mode 0700; the key is opened beneath it without following a link and
must be a plain root-owned file with one link and no group or other bits. Root checks it is an
unencrypted OpenSSH Ed25519 key that names the key in `config/backup-signing.pub` (root:deploy
0640). That public record also holds the box ID: 128 random bits, with no time in it. Nothing
else identifies the box: no
hostname, no label. The installer makes the key on a box without one, and
`backup-key rotate` (root) replaces it. Nothing makes a key from input or falls back to another
key.

**The wrapper** works like `bin/boxmunge-shell`. It runs root's `env-active` link directly and
never reads the deploy-writable `upgrade-state/active-slot`. It starts from `/` with stdin
closed. Through `/usr/bin/env -i` it passes on nothing of its caller's environment except `SUDO_UID`,
and it runs Python isolated (`python -I -m boxmunge.backup_sign_entry`), so no `PYTHON*`
variable and no working directory reaches the import path. deploy reaches it with
`sudo -n ... check` or `sudo -n ... sign <project> <temp> <final>`, under the same `Defaults`
line as the shim's verbs. Root callers (a pre-deploy snapshot under `sudo boxmunge prod-deploy`,
container-update) run it directly and drop every `SUDO_*` variable first.
Without that, the supervisor's `SUDO_UID` would be logged as the caller.

**What it checks.** The signer runs only as root. It takes a caller with no `SUDO_UID` for
root, and refuses a `SUDO_UID` that is not all digits. It accepts any all-digit `SUDO_UID`:
deploy reaches the signer only through its exact sudoers entries, and any other account that can
run it through sudo (the supervisor) can be root anyway. The log line names the `SUDO_UID`. Its
arguments must be plain ASCII names: one that starts with `-`, or with `.` (other than the
temporary file's own form), is refused before anything else is looked at. It trusts nothing from
the caller but three names, and checks each:
- the project name must be valid;
- the temporary file's name must be `.encrypt-<12 hex>.tmp`, the form backup's encryption makes;
- the final name must parse as a snapshot of that project and must not exist yet.

It reaches `projects/<p>/backups/` without following a link at any level. The scope it signs
(`project:<p>`) comes from that walk, never from an argument. It opens the file beneath that
directory without following a link and without blocking. The file must be a regular file with
one link, owned by the platform owner, and no larger than `backup_signing.max_size` (100 GiB by
default). It hashes the file from that descriptor within a time limit (60 s plus 30 s per GiB).
It signs a statement of:
- the file's sha256 and size and its name;
- the scope;
- the box ID;
- the time, from root's clock;
- the format version.

It checks its own signature against the public record before it prints anything. It prints the
signature file (at most 4 KiB) and writes nothing except its log line. The caller writes the
signature file. The signer never reads stdin and takes no lock. Each refusal is exactly one line
on stderr naming the reason (a success writes nothing there), and the exit code says which kind
of refusal it was.

**Adoption at the upgrade.** Snapshots taken before signing have no signature file. So that
they keep restoring, `upgrade --apply` signs them once, as root, at the upgrade from a release
that predates signing (and at a re-upgrade after a rollback to one), never at any other time.
It calls the signer's checks in process (`backup_sign_entry.adopt`): adoption has no argument
form, so the wrapper and deploy's sudo rule reach nothing new. Each file gets the same checks as
`sign` gives a temp: a link, another hard link, a file not the platform owner's, one over the
size cap, a name that is not that project's snapshot, or one dated after the upgrade (it
would be restore's default pick until then) is refused. The statement says
`adopted`, and its time is the one in the file's name. Root writes the signature file beneath
the descriptor of `backups/` it walked to, as a new name (it replaces nothing), the platform
owner's, 0600. A signature made this way endorses the bytes in `backups/` at the upgrade,
whoever put them there: a file planted before the upgrade is adopted like one the box made.
The signer compares the descriptor it hashes with the inode, size and ctime listed for the
file, and checks the size and ctime again after hashing, so a file swapped in or rewritten
between listing and signing is refused. ctime is not a perfect witness: Linux keeps it to the
kernel's tick (a few milliseconds), so a write in the same tick goes unseen, and a store
through a shared memory map to an already dirty page moves it only at writeback (tens of
seconds). Such a write either tears the hash, which then fails at restore, or gets signed
bytes deploy wrote just after the listing, which it could as well have put there before the
upgrade. The apply spends at most two minutes on adoption.
Snapshots of a project it did not reach, or that was busy, are recorded by inode, size and
ctime in root's `upgrade-root/adopt-pending.json` (bounded), and root's `check-all` signs only
those, under the same checks.

**Health.** `health` (`backup-signing`, root only; skipped in the deploy shell) warns when the
signer cannot sign, deploy's sudo rule lacks its entry, adopted snapshots still wait, or a
project's newest snapshot has no signature file. It never reports an error, so it cannot roll
back an upgrade on probation. The operator's side of all this, with every refusal and its fix,
is "Signed backups" in `OPERATIONS.md`.

**What a compromised deploy can and cannot do.** A signature means "this box made or accepted
this backup". It does not mean "nobody tampered with the content before it was signed".
deploy writes the backups, so a compromised deploy can:
- get signatures on content of its choosing, within the checks above;
- copy one project's ciphertext into another project's `backups/` and get it signed for that
  project, since deploy owns every project;
- delete snapshots and their signature files;
- plant a signed backup that stays valid after the compromise ends, until
  `backup-key rotate --distrust-old`;
- make the signer hash large files over and over, within the size cap and the time limit;
- put a file in a project's `backups/` before the upgrade that introduces signing, and have it
  adopted with the rest.

It cannot:
- read the private key;
- get a signature for a scope other than the one the file's location implies;
- choose the signed time;
- make the signer open anything outside a project's `backups/`, follow a link, block on a FIFO,
  or read a file deploy does not own;
- make root write anywhere.

deploy is root-equivalent through the docker group anyway (above). The signer protects
restores against the off-site store, and later against per-project users: it is not a
boundary against deploy.

## Explicitly Out of Scope

- Multi-tenant isolation
- Per-project credentials / RBAC
- Network policies between projects
- Per-user audit trails (there's one "who")

## Host Hardening

boxmunge hardens the VPS as part of installation:

- **UFW firewall** — deny all inbound except SSH, HTTP, HTTPS and HTTP/3 (443/udp).
  - **Docker bypasses it.** UFW does not govern the ports Docker publishes: Docker forwards Caddy's
    80, 443 and 443/udp (DNAT) before UFW's input rules apply. This is true on IPv4, and, since
    0.13.6, on IPv6 when Caddy's `boxmunge-edge` network is dual-stack. A UFW rule restricting
    IPv6 web access stops applying then.
  - **Where UFW decides.** UFW decides those ports only for IPv6 on a box whose edge network is
    IPv4 only, where docker-proxy on the host relays them.
  - **What protects those ports.** CrowdSec's bans, on the forward hook, and Caddy itself.
    (OPERATIONS.md, "IPv6 and HTTP/3")
- **CrowdSec** — community threat intelligence IPS. It reads Caddy's access log from the
  container's stdout through the Docker API, never from a file: a file would sit in a
  directory Caddy (remapped, so it owns that directory) controls, and root CrowdSec would
  open whatever Caddy put there (a FIFO, `/dev/zero`, a link to a root-only file). Caddy
  logs no request or response headers or TLS details and cuts every client-set field to a fixed length, so no
  request makes a line long enough to stop CrowdSec's tail. Its
  unit runs with `MemoryMax` at 15% of the host's memory (256 MiB to 1 GiB), no swap allowance
  (`MemorySwapMax=0`), `TasksMax=256` and
  `Restart=on-failure` (`crowdsec.service.d/boxmunge-limits.conf`), so a flood can neither
  exhaust the host's memory nor switch detection off for good; `health` (`crowdsec`) warns when
  systemd has had to restart it. Automatic restarts wait longer each time, from 10 seconds up to one hour,
  and never stop (each start of a registered CrowdSec calls CrowdSec's central API, which
  rate-limits a client that calls too often); `health` (`crowdsec-online`) warns while it waits. The installer
  calls CrowdSec's servers (hub, central API registration) at most once per run and backs off
  after a refusal (OPERATIONS.md, "CrowdSec and its servers"). Its bans reach the firewall through
  `crowdsec-firewall-bouncer`: every install and upgrade asks CrowdSec's local API whether the
  bouncer's key is accepted and registers a new one only if it is not (the old registration goes
  once the new key pulls), bounds the bouncer (`MemoryMax=128M`, `MemorySwapMax=0`,
  `Restart=always`, since it exits 0 when CrowdSec's API fails its first pull) and checks it
  pulls CrowdSec's decisions; `health` (`crowdsec-bouncer`)
  warns when it is not active or not registered. The bans are dropped on both the input hook and the forward hook (boxmunge's nftables tables
  `crowdsec` and `crowdsec6`; the bouncer only fills their sets), so they also cover the ports
  Docker publishes, Caddy's 80, 443 and 443/udp, which Docker forwards to the container rather than
  delivering to the host. Caddy's own network, `boxmunge-edge`, is dual-stack where the host has
  IPv6, so IPv6 visitors reach Caddy, and CrowdSec, with their own address rather than one shared
  internal one. Bans are per address: a client rotating addresses within its IPv6 /64 can get
  round one; `health` (`crowdsec-firewall`) warns when either hook drops nothing.
  OpenSSH 10's failed logins (logged as `sshd-session`) reach CrowdSec's SSH scenarios through
  boxmunge's parser `s01-boxmunge/sshd-session.yaml`; `health` (`crowdsec-sshd`) warns when it
  is missing
- **fail2ban** — bans addresses that repeatedly fail SSH logins. Its sshd jail reads the systemd
  journal (`jail.d/boxmunge-sshd.local`; a box without rsyslog has no `auth.log`), and every install
  and upgrade checks the jail runs (a jail the operator turned off stays off); `health`
  (`fail2ban`) warns when it does not
- **Swap** — a swap file (`/swapfile`, root-only) when the host has none, so memory pressure pages
  out instead of killing a process; `swap: {managed: false}` in `boxmunge.yml` leaves swap to the
  operator. With swap on, a project's `limits.memory` caps RAM only unless its compose.yml sets
  `memswap_limit` to match; `health` (`swap`) warns when no swap is on
- **Kernel hardening** — sysctl overrides (SYN cookies, ASLR, restricted BPF, etc.)
- **AIDE** — file integrity monitoring on the control plane
- **Auditd** — kernel audit logging for privilege escalation and sensitive file changes
- **AppArmor** — profiles for Caddy and the system container are installed but not yet applied to them (both run under Docker's default profile)
- **Unattended upgrades** — automatic OS security patches. `health` (`auto-updates`) and every
  `auto-update` run check that package lists are refreshing and updates are being installed,
  and `auto-update` alerts when they are not
- **Container runtime patching** — Docker Engine, containerd and runc (and the Docker CLI
  plugins) come from Docker's repository, outside unattended-upgrades. boxmunge patches them
  nightly in `host_patching.window`, each within its installed major version, sequencing the daemon
  restart around the projects (held projects stay down) and verifying it, rolling back a daemon
  that fails. The operator alone can hold them (`host_patching.docker: manual` with
  `accept_unpatched_docker: true`); `health` (`docker-patching`) then warns while an update is
  pending (OPERATIONS.md, "Docker patching")
- **Automatic security and non-breaking updates** — every 4 hours boxmunge checks for its own releases and applies security releases, plus non-breaking releases unless `auto_update.breakfix` is `false`

## Per-Project Container Hardening

In addition to the host-level and platform-container hardening above, boxmunge applies a per-service hardening layer to every user project, silently and by default.

### What's applied (profile: `default`)

Every service in `compose.boxmunge.yml` receives:

- `security_opt: ["no-new-privileges:true"]` — blocks setuid / file-cap escalation inside the container.
- `init: true` — Tini for signal handling and zombie reaping.
- `pids_limit: 512` — kills fork bombs and exec storms.
- `cap_drop` of dangerous capabilities not in Docker's default deny set: `NET_ADMIN, SYS_PTRACE, SYS_MODULE, SYS_RAWIO, SYS_TIME, SYS_BOOT, MAC_ADMIN, MAC_OVERRIDE, MKNOD, AUDIT_WRITE, WAKE_ALARM, BLOCK_SUSPEND, LEASE, NET_RAW`.
- for services the manifest declares, `read_only: true` and a `/tmp` tmpfs.
- the user the deploy decided (10001:10001 for a `build:` service whose image sets no non-root `USER`).

These defaults are the floor. A project whose registry images run as root needs a `security.user` declaration (or a compose `user:`, or `profile: off`) before its next deploy (`boxmunge doctor` lists them); the rest applies at the next deploy with no edits.

### How to relax a protection

Add a `security:` block to your `manifest.yml`. Project-level applies to all services; per-service overrides win.

Strongly preferred: keep `profile: default` and tweak only the field that needs relaxing.

```yaml
security:
  cap_add: [NET_RAW]      # re-add NET_RAW for ping/traceroute health checks
  pids_limit: 2048        # raise the process ceiling
```

Last-resort: turn the whole posture off for one service. Requires a non-empty `reason`. The reason is reproduced in deploy logs and `boxmunge security` output.

```yaml
services:
  web:
    security:
      profile: "off"
      reason: "deliberate honeypot service, see issue #42"
```

Quote `"off"`: PyYAML parses unquoted `off` as YAML 1.1 boolean `False`,
which the validator catches with a targeted error, but writing the quotes
in the first place avoids the round-trip.

A deploy-time `[WARNING] SECURITY OFF` message is emitted on every `stage`, `promote`, `prod-deploy`, `rollback`, `recover`, `resume`, `security resume`, and `upgrade` for any service on `profile: off`. The warning is repeated by design — the shortest path to making it go away is removing `profile: off` from the manifest.

### Profile ladder

`off` → `default` → `strict` (Tier 3) → `paranoid` (Tier 8). `strict` and `paranoid` are reserved names; manifests using them today fail validation. They will arrive in future boxmunge releases with explicit migration guidance.

### Introspection

```text
boxmunge security <project>           # human-readable
boxmunge security <project> --json    # machine-readable (used by MCP)
boxmunge check <project>              # read-only health check, single project
boxmunge check-all --read-only        # read-only health check, every project
```

Shows the effective posture per service after profile + override resolution.

`boxmunge check-all` (without `--read-only`) is **state-mutating**: it
writes per-project health JSON, may call `compose_down` on critical
failures, and emits Pushover notifications. That form is what the systemd
health timer drives. Use `--read-only` for an introspection-only run that
prints the same report with no side effects.

## Security, Non-breaking and Breaking Releases

Every release is non-breaking, breaking or security, recorded in the
version-check service's `releases.json` (on the wire a non-breaking release
is class `breakfix` with `breaking: false`, a breaking one has
`breaking: true`, and a security one is class `security`; releases up to
0.13.0 could also be class `feature`, never applied automatically). Security
releases are applied automatically within 12 hours. Non-breaking releases,
whether they add features or fix things, are applied the same way unless the
box sets `auto_update.breakfix: false` in `boxmunge.yml`. Breaking releases
are never applied automatically.
Automatic updates may move a box to a newer minor line, but only when no
release between the box's version and the candidate (the candidate
included) is breaking, and never into a new major version. A box that
cannot reach a security release for that reason alerts its operator daily and
reports a `platform-updates` health warning instead. Ordinary releases it
cannot reach bring one low-priority notice when the newer track opens and a
reminder at most every 30 days. The
version-check circuit breaker can hold a broken release fleet-wide. Only
the maintainer trips it: the failure reports boxes send are unauthenticated,
so they never hold a release, and only alert the maintainer. A box
honours a hold whenever the service answers: a held release (a breaking
release too) is never installed, automatically or by a plain `upgrade`;
only `upgrade --target` installs it, deliberately. GitHub is consulted only when the service
cannot be reached at all; an error answer from the service (a 429, a 5xx, a
malformed body) fails the check instead. On GitHub a hold is the `[held]`
marker in a release's title, which only someone with write access to the
repository can set (release notes, which quote contributors' PR titles, do
not count, and the release workflow refuses to publish a release carrying
it). The maintainer adds it when tripping the breaker, so a box that cannot
reach the service still honours the hold; until it is added, GitHub's
answer lags the service's, which is why an error answer is never a reason to
ask GitHub. A box whose `boxmunge.yml` sets `version_check.enabled: false`
asks neither, and gets no automatic updates at all.

The class and the breaking flag are decided from `releases.json` alone. The
release workflow refuses to build a tag that is not listed there with a
valid class and breaking flag, or a breaking release that is not `X.Y.0`,
writes the matching `[security]` or `[breakfix]` marker, and `[breaking]`
for a breaking release, into the GitHub release title and notes (which boxes
read when the version-check service is unreachable), and publishes only
after checking the release text carries exactly the markers `releases.json`
calls for.

The `boxmunge upgrade` flow handles stashing, migration, and validation automatically. Release `SHA256SUMS` files are keyless-signed by the GitHub Actions release workflow (Sigstore Fulcio + Rekor), and the upgrade shim hard-requires a valid signature pinned to this repo's release workflow on a `vX.Y.Z` tag — an unsigned release is refused.

## Release trust chain (end-to-end)

A boxmunge release tarball travels from `git push` to a running box through
a chain of distinct trust links. Each link is pinned independently, so a
compromise of any single one cannot silently propagate.

1. **Source tree (`git` tag → repo state).** A `vX.Y.Z` tag pushed to
   `boxmunge/boxmunge` triggers `.github/workflows/release.yml`. The
   workflow checks out the tag's exact tree. A `vX.Y.Z-rc.N` tag (a
   release candidate) goes through the same workflow and is published as
   a GitHub pre-release, which no box discovers (see link 11).

2. **CI workers (GitHub-hosted runners).** GitHub-managed compute. We
   accept the integrity of the runner pool as given — the trust-model
   note on supply-chain compromise of the platform release covers the
   downstream defence (signature verification on the box). The workflow
   runs as two jobs: a read-only `build` job (tests, installer, SBOM),
   which is where third-party packages are installed and run, and a
   `publish` job that alone holds the release-write and OIDC signing
   tokens and installs no Python packages. A dependency compromised in
   `build` therefore cannot sign or publish by itself, although it can
   still tamper with the files `build` hands to `publish`.

3. **GitHub Actions used by the workflow.** Every `uses:` in
   `release.yml` is pinned to a 40-character commit SHA, not a version
   tag, so a tag-takeover on (e.g.) `actions/checkout` cannot redirect
   to a malicious commit. Dependabot maintains these pins on a weekly
   schedule, and proposes a release only once it is 7 days old, so a
   compromised upload has time to be caught and pulled (security updates
   are not held back). A lint test (`tests/test_release_pinning.py`) refuses any
   workflow whose `uses:` references a tag.

4. **Python dependencies.** The workflow installs from hash-pinned
   `requirements.txt` files (generated by `pip-compile --generate-hashes`)
   with `pip install --require-hashes`. A package whose contents differ
   from the recorded SHA256 aborts the install. The same lint test
   refuses any release-workflow `pip install` line without
   `--require-hashes`.

5. **External binaries inside the system container.** age and rclone are
   downloaded over HTTPS in `system/Dockerfile`, then verified via
   `sha256sum -c` against a SHA256 baked into the Dockerfile for each
   supported architecture (`AGE_SHA256_AMD64`, `AGE_SHA256_ARM64`, and the
   same for rclone). Mismatched downloads abort the image build, and so does
   any other architecture. Dependabot does not track these: a version and
   its hashes are bumped by hand in one audit-visible commit, from
   upstream's signed checksums (rclone's PGP-signed `SHA256SUMS`, age's
   Sigsum proofs). The cosign that verifies releases is pinned the same way,
   per architecture, in `bootstrap/cosign.sh`.

6. **Base container images.** Every internal Dockerfile pins its base
   by digest (`FROM image:tag@sha256:<digest>`), not by tag, so a
   compromised tag pointer on Docker Hub cannot silently change what
   ships. Dependabot's docker ecosystem maintains these.

7. **SBOM generation.** `scripts/generate-sbom.sh` (called from the
   workflow) reads the installed environment and emits CycloneDX JSON.
   The SBOM enumerates exactly the versions verified in steps 4–6.

8. **Artifact signing.** The workflow calls `cosign sign-blob --yes` on
   `SHA256SUMS` (which itself covers the install script, every
   tarball, `upgrade-notes.json` and `sbom.json`) and on `boxmunge-install.sh`. Keyless signing produces a
   Fulcio certificate proving the signature was produced by this exact
   workflow on this exact tag, with the OIDC issuer being GitHub
   Actions. The signature is published as `SHA256SUMS.sig` +
   `SHA256SUMS.cert`. Signing has no fallback: if cosign cannot be
   installed or signing fails, the workflow fails and nothing is
   published. The `publish` job builds `upgrade-notes.json` itself, from
   the tag's `upgrade-notes/` files with stdlib-only code, just before
   computing `SHA256SUMS`: nothing `build` ran can shape it.

9. **Release publication.** `softprops/action-gh-release` (SHA-pinned)
   attaches the install script, the tarball(s), `SHA256SUMS`, the
   cosign signature and cert, the SBOM (attached and listed in the signed
   `SHA256SUMS`) and `upgrade-notes.json` to a
   draft GitHub release
   (every file is required). The draft's title and notes are checked
   against the release's class in `releases.json`, then it is published.

10. **Download (on the operator's box).** `scripts/boxmunge-upgrade`
    downloads the bundle, `SHA256SUMS`, `SHA256SUMS.sig`, and
    `SHA256SUMS.cert` from the release URL.

11. **Signature verification.** Before running `sha256sum -c`, the
    upgrade shim verifies the cosign signature on `SHA256SUMS` against
    the exact identity of the requested release's tag,
    `https://github.com/boxmunge/boxmunge/.github/workflows/release.yml@refs/tags/v<version>`,
    which must also match the pinned cert identity regex
    `^https://github\.com/boxmunge/boxmunge/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[1-9][0-9]*)?$`,
    and the pinned OIDC issuer `https://token.actions.githubusercontent.com`:
    this repository's release workflow, run on the tag of that very release
    (or release candidate), never on a branch, a pull request, a fork or
    another release's tag. So another release's signed `SHA256SUMS` (and the
    `upgrade-notes.json` it lists) cannot pass for this one. Any version that
    is not `X.Y.Z` or `X.Y.Z-rc.N` is refused before a download. Shims from
    before release candidates pin `vX.Y.Z` alone, by regex, and refuse a
    candidate's signature. A candidate is installed only by name (`upgrade --target
    X.Y.Z-rc.N`): `releases.json` never lists one, the GitHub fallback drops
    pre-releases and every tag but `vX.Y.Z`, and the shim refuses any
    pre-release in auto-update's `run` mode.
    cosign is hard-required; an unsigned release is refused.

12. **Checksum verification.** The shim then runs `sha256sum -c` against
    the signed `SHA256SUMS` to confirm the tarball's contents.
    `upgrade-howto` verifies `upgrade-notes.json` the same way, through
    the shim, before composing a guide from it: the file must have its
    own line in the signed `SHA256SUMS`. Agents with deploy rights act
    on that text, so it reaches a box only on the signed path, never
    from the version-check service.

13. **Installation.** Only after both signature and checksum verify does
    the shim extract the bundle and install it into the standby venv.
    Dependencies come only from the hash-pinned `requirements-build.txt`,
    `requirements-tui.txt` and `requirements-mcp.txt` inside the bundle
    (so covered by the signed `SHA256SUMS`), installed with
    `pip install --require-hashes`;
    the package itself is installed with `--no-deps --no-build-isolation`,
    so pip resolves and downloads nothing else. The venv's pip is not
    self-upgraded. `install.sh` installs the same way. A bundle without
    the pinned requirements files is refused.

A compromise of any single step is contained: a malicious Action
release does not pass step 3 (SHA pin); a poisoned PyPI mirror does not
pass step 4 (hash pin); a tampered upstream age binary does not pass
step 5 (SHA256 ARG); a hijacked Docker Hub tag does not pass step 6
(digest pin); a forged release does not pass step 11 (Fulcio identity
pin); a tampered bundle does not pass step 12 (signed checksum);
a poisoned PyPI package does not pass step 13 on the box either (hash pin).

## Runtime Supply Chain

The release trust chain above covers boxmunge itself. This section covers the images projects run (and Caddy): what the box trusts about them, and who may change that.

**The threat.** A registry tag is a name the publisher can point anywhere. A hijacked publisher account, a poisoned build pipeline or a broken release moves the tag, and a box that follows tags runs whatever the tag names next. The defences, in SECURITY.md ("Cooldown", "Protection tiers", "Verified", "Digest drift"):

- **Digest identity.** Every registry service runs `<repository>@<approved digest>` through the generated overlay, every pull is by digest, and every start other than a release switch checks it still runs the approved digest. A moved tag changes nothing until something approves its new digest.
- **The cooldown.** An unattended change (the nightly container-update, the nightly base rebuild, autofix's upstream catch-up) takes only a digest this box first saw at least `cooldown_hours` ago, so a compromised image has time to be found and pulled before it lands.
- **Verification.** A digest that carries a keyless signature from a publisher the box trusts for that image skips the cooldown. Only a signature counts: provenance attestations, a publisher's timestamps and the tag itself do not.
- **Digest drift.** A container on an image the box did not approve is reported, blocks unattended changes to its target, and shows `untrusted` until it is redeployed or accepted.

Out of scope: what a Dockerfile installs at build time (`RUN pip install ...`, the distro packages autofix upgrades), the contents of an image the box approved, and a publisher whose trusted signing identity itself is compromised.

**The ledger is the box's record of approval.** `state/supply-chain/ledger/<target>.json` holds, per registry service and per tracked `FROM` base, the approved digest, how it was approved (`deploy`, `promote`, `compose`, `cooldown`, `verified`, `approve`, `skip_cooldown`, `accept_drift`, `grandfather`, `floor`) and when, and the digests the box has seen with their first-seen times. The overlay is rendered from it, the drift check compares against it, and the tiers are derived from it. The decisions (`state/supply-chain/decisions/<project>.json`, and `.host.json` for host trust) record each pin, trust, skip and accepted drift with its reason and actor, and the action audit log (`logs/audit.jsonl`) records every call. Both directories are deploy-owned, because the decisions run in the deploy-user job worker. Code running as deploy can therefore rewrite them, like anything else deploy owns ("Docker group", under What We Don't Isolate): the ledger guards the box against moved tags and against mistakes, not against a compromised deploy account. Root takes from them only what it must: Caddy's override is written by root and accepts only a `docker.io/library/caddy` digest from Caddy's ledger.

**An explicit deploy is an approval, by design.** `prod-deploy`, `stage` and `promote` (and `rollback`) run the digests their release names at once and record them as approved; the cooldown never holds them. Whoever can deploy can already run any image they like by writing it into a release, so holding the deploy back would protect nothing and would hold a first deploy for a day. The cooldown is a guard on what changes while nobody is looking, not on what someone chose to ship.

**What a principal may decide.**

| Decision | Who may make it | Why |
|---|---|---|
| `pin`, `unpin`, `approve`, project `untrust` | an agent (MCP), the deploy shell, the supervisor | A pin only holds a service. `approve` applies only a digest that has already waited out the cooldown (or verified), so it cannot skip it. An untrust only narrows what skips the cooldown. |
| project `trust` | an agent or the deploy shell, with conditions (below) | It widens what reaches one project unattended. |
| host `trust`, host `untrust` | the supervisor account only | It reaches every project and Caddy. |
| `skip-cooldown`, `accept-drift` | the supervisor account only | They set a supply-chain control aside. |

The operator-only decisions are govern actions that are not open to agents and are marked supervisor-only. Not open to agents: they are never MCP tools, and an agent principal is refused. Supervisor-only: the action API refuses them to an operator coming through the deploy shell, the deploy shell refuses their forms (`--host`, `skip-cooldown`, `accept-drift`) wherever the options sit, the job worker refuses one that was queued, and the supervisor account runs them inline as root from `sudo boxmunge-server`, never queued. A decision an agent may not make is reported to the operator, never worked around.

**The agent trust path is bounded.** A project trust lets one publisher's signed digests skip the cooldown for one project. An agent may make it only with all of: a written attestation (40 to 2000 characters, with at least one `https://` URL) of the reputation checks it made and where it found the identity; one exact signing identity (a literal issuer URL, and a subject that is the literal identity or a release workflow with any one tag, never a pattern that would match other signers at the issuer); and a passing cosign verification of every image of the project the identity covers. The trust reaches only that project's images under its `match_prefix`. Every project trust and untrust is reported to the operator in a nightly push ("Publisher trust changed"): a trust with the actor, the identity, the start of the attestation and the command that undoes it; an untrust with who took which trust back. The audit log keeps the full call. AGENT_RULES.md, "Trusting a publisher", is the duty of care that goes with it.

## Application Identity

Application identity (`agent-help identity`) is opt-in. A box where no manifest has `identity:` runs no identity service and none of this applies. It is a **separate trust domain**: it signs in the users of your apps, never operators, plugins, the dashboard or status screens, which keep their own gates. Plugin manifests that declare `identity` or `gate` are refused.

**How it is isolated.**
- One pinned image runs as three containers (signer, admin, front), each read-only with no capabilities, as its own mapped uid (64100 to 64103 inside the user-namespace remap). They start signer, admin, front and stop front, admin, signer. Only front has a network (`boxmunge-idp-ingress`, shared with Caddy only), and Caddy sends it a proxy token (`/opt/boxmunge/caddy/idp/proxy-token`) that the deploy user can't read. Project containers can't reach front.
- Signing keys exist only in signer. The admin socket is the only way to manage the service and only root reaches it. The deploy user never talks to it: a root helper does, for each argument rechecked against the **deployed** release.
- The image is named by digest in the signed release (built, signed and pinned there for v0.14.0 and later tags). The box checks the digest, the `niobiumm.contract=2` label and the release signature before it runs, and refuses with the fix named. A development pin (`local_build`) runs only on a box carrying `/etc/boxmunge-rehearsal-vm`; a release never carries one.
- The wire contract between boxmunge and the service is vendored (contract v2.1) with a per-file hash manifest; the fake service used in tests is validated against the same schemas.

**What the root helper trusts.** It reads the project's manifest from the deploy-writable project directory, the same trust as app keys. That is bounded: every identity field is validated, `auth_host` can't be changed once provisioned, a project can't move realms, and nothing is removed by omission. One trade-off is named: a project's deploy key can ask to **join** an existing realm by declaring its name and auth host. A joined project gets its own client and can gate routes on the realm's members and roles, so its app can sign in the realm's users and sees the same `sub` for the same person. This is a deliberate single-owner trade-off. A join is made visible: boxmunge prints a notice at the deploy, writes an audit line, and sends a Pushover notice if Pushover is configured. A project leaves a realm explicitly (see "Leaving a realm" in IDENTITY.md).

**What each party can do.**
- *A project's code* can't reach the service or the token, and sees no identity header (the gate is access control only; client-sent `X-Boxmunge-*` is stripped on gated hosts). It holds only its own client secret.
- *Apps sharing a realm* get the same `sub` for a person, so two of them can tell they have the same user. That is inherent to single sign-on. Realms on one auth host share a browser origin; the service's own pages render no user-supplied markup.
- *A realm admin* manages that realm's users and roles from the sign-in site, nothing else. Passkeys are bound to the exact `auth_host`.
- *The owner (root)* can read the keys and stores and is not defended against.
- *A compromised front* can mint tokens while it is live and can plant member data (passkeys, role grants) that outlasts the fix until a restore from a snapshot. Moving those writes behind admin would close this at a cost the design doesn't take on.

**Derived state.** `config/identity/realms.json` is derived and never restored from a backup; `identity reconcile <realm>` rebuilds it. Only `identity retire <realm>` (the owner types the realm name) ends a realm. A rollback never changes realm membership. Rolling the platform back below 0.13.4 on a box using identity is refused, since the older code would serve gated routes without their gate; the owner can override with `force-target ... --accept-ungated-identity-routes` and accepts that.

**Whole-VPS rollback is a residual risk.** If the hosting provider restores the whole disk to an earlier snapshot, the realm's journal and witness go back with it, and the service can't tell, so revoked access can return. Revocations since that snapshot are in the off-box journal copy; boxmunge doesn't yet compare against it. Disable or reinvite the affected users after such a rollback.

**Off-box tamper resistance comes from the remote credential.** Identity snapshots and the journal are age-encrypted and shipped to `backup_remote`, and the off-box records are signed with the box's backup signing key. A box that is rebuilt or rolled back adopts them only when the owner types the realm name (`identity offbox-adopt <realm>`). But the rclone credential on the box can delete what it can reach, and an attacker with root on the box has it. To make off-box copies hard to alter or delete, give the box an append-only or object-lock credential: a versioned bucket with object lock and a retention period (for example 30 days), and a key that may create objects and versions but not delete versions or change the lock. Some remotes call this write-once or append-only. With such a credential, boxmunge's pruning of old off-box copies is refused: the delete is kept in a queue and shown as a health warning that names `backup_remote`, nothing fails, and the remote's own lifecycle rule expires old copies instead. Treat that warning as expected.

## CVE Policy as a Defensive Layer

boxmunge's CVE policy provides a defensive layer beyond container hardening. The policy treats every CVE on CISA's Known Exploited Vulnerabilities (KEV) catalog, fixed or not, as actionable, and under `strict` and `paranoid` also CVEs above the posture's severity threshold that have no fix upstream (`balanced`, the default, alerts on those instead; `relaxed` and `dangerously_disable_quarantine` alert on every scan instead of quarantining in some of the KEV cases; see CVE_POLICY.md): it quarantines projects automatically and surfaces operator-suppressible findings via the audit trail.

The trust-model assumptions for this layer are explicit:

- **Trivy's vulnerability database is correct.** False negatives in the DB pass through silently; false positives produce noise but never an unsafe outcome.
- **Suppressions are honest operator decisions.** A suppression is a signed-off declaration that a CVE has been reviewed and judged not exploitable in the deployed config. boxmunge does not second-guess it, with one exception: a suppression never applies to a CVE CISA or the EU lists as exploited, nor, under `paranoid`, to one VulnCheck lists (`suppress` refuses one, and an older suppression stops applying on the first scan after the CVE is listed). Otherwise the audit trail, the `until` date (at most 90 days ahead), the advance warning and the expiry alert are the controls.
- **The CISA KEV catalog is current.** It is refreshed before every scan, from CISA's feed or, if that fails, CISA's GitHub mirror (an ordered list of trusted sources, `kev.sources` in `boxmunge.yml`). It is stale when no catalog has been accepted for 8 days, or when its own release date is over 21 days old (a lagging mirror). A stale or rejected catalog is alerted at priority 1 with each source's error, and while it is stale the KEV gate is off (fail toward uptime, never toward quarantine).
- **The operator is responsible for revisiting suppressions before they expire.** boxmunge warns 24 to 52 hours ahead, naming what the expiry will do to each project, then enforces expiry mechanically (the finding becomes active again on the next scan after `until`) and alerts with what that scan did (high priority when a project is quarantined, held or at risk); what it cannot do is decide whether the CVE has actually been mitigated upstream or in the deployed code.

**Autofix trusts the image's own package manager and distro mirrors.** A patch upgrades only the named OS packages, from the repositories the image itself is configured with, in a build that copies nothing in and refuses a base image that declares `ONBUILD` triggers; the probe and the version check run in the image as root with no network, no capabilities and no entrypoint, and only the build itself reaches the mirrors. The installed and fixed versions come from the image's own `dpkg` or `apk`, so a hostile image can lie about them: that leaves only its own site unpatched, which its owner could do anyway. The patched image is named under the project's own prefix (SECURITY.md, "Built image names"), so a patch cannot reach another project. It replaces vulnerable code only: it does not clean persistent data or prove nothing was planted before it ran.

**The deploy guard protects against mistakes, not against code running as deploy.** Stage, prod-deploy, promote and rollback refuse a release whose images carry a known-exploited CVE, and `--allow-security-regression --reason` is the logged and alerted way past that. The guard runs as the deploy user, though, and keeps the Trivy results it reuses (by image ID, Trivy version and DB version) in `state/scans/cache/`, which deploy can write. Code running as deploy is root-equivalent ("Docker group", under What We Don't Isolate), so it can plant a clean result there or skip the guard altogether. The guard therefore stops an agent or operator from shipping a known-exploited image by accident; it is not a control against a compromised deploy account. Each reused result is printed in the deploy's output and written to the operational log, so one nobody expected shows up.

Like the rest of the trust model, this layer assumes a single trusted operator. There is no per-project review delegation and no multi-party approval for suppressions; the audit log is the only record of who signed off on what. See `agent-help cve` for the policy reference and `agent-help cve-incident` for the response playbook.
