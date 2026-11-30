# boxmunge Container Security Model

Per-project container hardening — what protects you by default, how to relax it
when you must, and what's coming in future tiers.

## TL;DR for agents

- **Most defaults are silent.** Every service deployed via boxmunge runs with
  `no-new-privileges`, Tini init, a 512-process ceiling, and a list of
  dangerous Linux capabilities dropped. That includes services that appear
  only in `compose.yml` (databases, caches, sidecars). Services declared in
  the manifest also get a read-only root filesystem; undeclared ones do not
  yet, and every deploy, stage, and validate warns about each of them. You do
  nothing to get this.
- **Services run as a non-root user.** A `build:` service whose image sets
  no non-root `USER` runs as 10001:10001; a registry image that would run
  as root needs `security.user` in the manifest (`image` or `root` with a
  reason, or `"<uid>:<gid>"`), or a compose `user:`, or `profile: off`;
  otherwise the deploy is refused with the lines to add (PROJECT_CONVENTIONS.md, "Who a service runs as").
- **Don't disable hardening to "ship faster".** If a specific protection
  is in your way, relax that one field. Setting `profile: off` requires
  a reason and triggers a repeated deploy-time warning on every operation.
- **Use `boxmunge security <project>` to verify the effective posture.**
  Run with `--json` for a machine-readable view.

## Profiles

| Profile | Behaviour |
|---|---|
| `default` | Everything in "What `default` applies" below. The floor. |
| `off` | No hardening overlay, and the image's own user. Requires `reason`. Triggers deploy warnings. Project isolation, the bind-source rules, the remapped-box refusals and the start checks still apply. |
| `strict` (reserved) | Tier 3 — adds `cap_drop: ALL`. Requires project changes. |
| `paranoid` (reserved) | Tier 8 — adds auto-generated seccomp. |

The profile ladder is `off → default → strict → paranoid`. Only `default` and `off` exist today. The reserved names will be honoured in future tiers; manifests using them today fail validation rather than silently doing nothing.

## What `default` applies

Per service, in the generated `compose.boxmunge.yml`:

```yaml
security_opt: ["no-new-privileges:true"]
init: true
pids_limit: 512
cap_drop:
  - NET_ADMIN
  - SYS_PTRACE
  - SYS_MODULE
  - SYS_RAWIO
  - SYS_TIME
  - SYS_BOOT
  - MAC_ADMIN
  - MAC_OVERRIDE
  - MKNOD
  - AUDIT_WRITE
  - WAKE_ALARM
  - BLOCK_SUSPEND
  - LEASE
  - NET_RAW
cap_add: []
read_only: true             # v0.8
tmpfs: ["/tmp"]              # v0.8
user: "10001:10001"          # a build: service whose image sets no non-root USER
```

The `user:` line is the deploy's decision for that service (PROJECT_CONVENTIONS.md, "Who a service
runs as"): the recorded `security.user`, a `data chown`, or the 10001:10001 default; nothing for a
service that runs as its image's user.

These caps are NOT in Docker's default deny list, but are dangerous and rarely needed by application code. `NET_RAW` is the only borderline drop — it powers `ping`, `traceroute`, and a few health-check scripts. If your app actually needs it, opt back in via `cap_add`.

### v0.8 read-only rootfs default

`read_only: true` and `tmpfs: ['/tmp']` were added to the default profile in v0.8. The CVE policy already treated missing `read_only` as a +1 hardening penalty; v0.8 closes the asymmetry by actually enforcing read-only rootfs at runtime so the platform delivers what it penalises operators for omitting.

**User-wins on explicit declarations.** If your `compose.yml` declares `read_only` (true or false) on a service, the overlay omits its own `read_only` entry for that service. Compose merge then leaves your literal value alone — there's no merge conflict and no redundancy-rejection rule. The same rule applies to `tmpfs: ['/tmp']`: if you declare a `tmpfs` or `volumes` entry that targets `/tmp`, the overlay omits its `tmpfs` entry for that service.

**Services that are not in the manifest.** A service that exists only in
`compose.yml` (typically a database or cache) gets `no-new-privileges`, init,
the process limit, and the capability drops, resolved against the
project-level `security:` block (a project-level `profile: "off"` covers it
too). It does **not** get `read_only: true` or the `/tmp` tmpfs yet: a platform
upgrade regenerates every overlay, so turning read-only on for these services
would break existing databases across the fleet at the next upgrade. Every
`prod-deploy`, `stage`, and `validate` prints a `[WARNING]` naming each undeclared
service. A future release will make a read-only root filesystem the default for
undeclared services too, so opt in now.

**It also costs CVE severity.** The CVE policy counts a compose-only service
without `read_only: true` in `compose.yml` as writable: it adds +1 to the CVE
severity of every finding in the **whole project**, not only that service's
image (a manifest `cap_add` or `no_new_privileges: false` adds +1 the same
way). A medium finding in the web image then judges as high. Under
`security.posture: strict` or `paranoid`, in 0.11 this **only warns**: a
finding that only this penalty lifts over the posture's quarantine threshold
is not quarantined and does not refuse a deploy; it is flagged `WARN` in
`boxmunge security <project>`, in `boxmunge health` (`cve-hardening`) and in
one alert per finding. **From 0.12 it quarantines.** Under `balanced` (the
default) and `relaxed` the penalty never takes a site down: they quarantine
only on actively exploited (CISA KEV) CVEs.
To clear the warning, add `read_only: true` to the service in `compose.yml`
(with a `tmpfs:` for what it writes), declare the service in the manifest as
below, or drop the manifest relaxation. To accept the risk instead, suppress
the CVE after review or choose `security.posture: balanced` (CVE_POLICY.md).

To opt in, declare the service in the manifest. A service with `internal: true`
needs no `port` or `routes`; give it a `writable:` block. Use `ephemeral:` for
the paths it writes if it keeps no data in `compose.yml` volumes. For a
database whose data already lives in a `compose.yml` volume, use
`external: true` and list the paths it writes as `tmpfs:` in `compose.yml`
(this keeps the existing volume and its data):

```yaml
# manifest.yml
services:
  db:
    internal: true
    writable:
      external: true
```

```yaml
# compose.yml
services:
  db:
    image: postgres:16-alpine
    tmpfs: [/tmp, /var/run/postgresql]
    volumes: [pgdata:/var/lib/postgresql/data]
```

A declared service is treated like any manifest service: it also receives the
project's `project.env` and `secrets.env`.

**Opting out.** Apps that legitimately need writable rootfs declare `read_only: false` in `compose.yml` and accept the +1 CVE hardening penalty consciously. Most apps just need `tmpfs:['/tmp']` (the v0.8 default) and possibly extra tmpfs entries for cache/log paths under read-only rootfs.

## Relaxing a single protection (preferred)

Add to manifest:

```yaml
security:
  cap_add: [NET_RAW]      # re-add NET_RAW project-wide
  pids_limit: 2048        # raise the process ceiling
```

Per-service:

```yaml
services:
  worker:
    security:
      cap_add: [NET_RAW]
      pids_limit: 4096
```

## Turning the whole posture off (last resort)

```yaml
services:
  honeypot:
    security:
      profile: "off"
      reason: "intentional honeypot service, see issue #42"
```

Note the quotes around `"off"`. PyYAML parses unquoted `off`, `on`, `yes`, `no`
as YAML 1.1 booleans, and `profile: off` would silently become
`profile: False`. The validator catches that and tells you to quote it, but
get into the habit of writing it correctly the first time.

Requirements:

- `reason` must be a non-empty string. Schema validation rejects missing or blank reasons.
- Every `stage`, `promote`, `prod-deploy`, `rollback`, `recover`, `resume`, `security resume`, and `upgrade` will print a multi-line `[WARNING] SECURITY OFF` message including the reason. This is by design and not silenceable except by removing `profile: off`.
- `boxmunge health` raises a warning for any project with services on `profile: off`.

## Inheritance and resolution

For each (project, service):

1. Start from the project's `security.profile` (or `default` if no block).
2. Apply project-level field overrides on top.
3. If the service has a `security:` block:
   a. Its `profile` (if set) replaces the project profile, and the project-level field overrides, for this service only.
   b. Its individual fields apply on top.
4. `cap_add` is subtracted from `cap_drop` at the end.

Two invariants:

- **Absence inherits.** Omitting a field never disables a protection.
- **Disabling is explicit.** Set `no_new_privileges: false`, `pids_limit: 0`, etc.

## What `compose.yml` may not do

Your `compose.yml` is merged with the generated overlay, and Compose lets some
user keys win over it. So every deploy and stage, and every later start of
the containers (upgrade restarts, container updates, `recover`, `resume`,
`security resume`, `restore`), checks `compose.yml` first and refuses to
proceed (exit code 3 for deploy, stage and resume) when it finds a key that
would undo the hardening. Values are normalised before they are compared:
letter case, surrounding spaces, a `CAP_` prefix, and `=` versus `:` in
`security_opt` make no difference.

The checks run on the configuration Compose will actually start: the output of
`docker compose -p <project> config`, with `${VAR}` interpolated from the
project's `.env` and the environment, and `extends:` and `include:` files
merged in. A value hidden behind a variable or in an included file is checked
like any other. Services in every Compose profile are checked and hardened,
active or not: a profiled service still starts when something names it
(`restore` starts the manifest's backup service that way).

| Rejected | Why |
|---|---|
| `privileged: true` | Full host access. |
| `privileged`, `read_only`, or `init` given as anything but an unquoted `true`/`false` | A quoted `"true"` is not checked as a boolean. Write the bare value. For `read_only` this includes `${VAR}`: the opt-out is read from `compose.yml` as written, so write `read_only: false` on the service itself (not inherited through `extends:` or `include:`). |
| `pid`, `ipc`, `network_mode`, `uts`, `cgroup` set to `host` | Shares a host namespace. |
| `use_api_socket: true` | Hands the container the Docker daemon's API, which can start privileged containers with any host path mounted. Remove it. |
| `privileged` on a `post_start` or `pre_stop` hook, or on a `develop.watch` `exec` hook | The hook regains every capability the hardening drops. Remove `privileged:`; hooks run with the service's own privileges. |
| `cap_add` of a denied capability | See the denylist below. |
| Any `security_opt` but `no-new-privileges` (on), `seccomp=runtime/default` (or `builtin`) and `apparmor=docker-default`: so `unconfined`, any `label` option (`label:disable`, `label=type:spc_t`, `user`, `role`, `level`), `no-new-privileges:false`, a custom `seccomp` profile file, any other AppArmor profile, `writable-cgroups=true`, and any option boxmunge does not know | Disables or weakens a kernel confinement layer. Another AppArmor profile may be an application's `flags=(unconfined)` one, so only Docker's own is allowed. The options first refused in 0.12 (another AppArmor profile, `writable-cgroups`, an unknown option) do not stop a release deployed before it: its starts log an ERROR and alert once, and its next deploy is refused. |
| `devices`, `device_cgroup_rules`, `gpus`, `deploy.resources.reservations.devices` | Exposes host devices. |
| `cgroup_parent` that is absolute or contains `..` | Escapes the container cgroup. |
| A bind mount of a protected host path, anything inside one, or any parent of one (refused under every profile) | Protected: the Docker and containerd sockets and state, `/proc`, `/sys`, `/dev`, `/etc`, `/boot`, `/root`, `/home`, `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, and the boxmunge root outside `projects/`. Paths are compared after `~` expansion, joining relative paths to the project directory, collapsing `..` and `//`, and resolving symlinks, so `/run` (the parent of `/run/docker.sock`), `/tmp/../etc`, and `../../config` are all refused. |
| A bind-mount source that still holds a `$` once Compose has interpolated it (a `$$` escape, or a variable Compose left unresolved) | The path cannot be verified. Write it literally. A `${VAR}` that `.env` sets is interpolated first and the resulting path is checked like any other source, at deploy and at every start (`.env` is part of the recorded release). |
| A bind mount outside the project directory (refused under every profile) | One project must not read or write another's files. Use paths such as `./data`; an absolute path is fine if it is inside `/opt/boxmunge/projects/<project>/`. Symlinks are resolved before the check. |
| `build.network: host`, `build.privileged`, `build.entitlements` | Build steps run in a container too; keep them off the host network and unprivileged. |
| `pull_policy` other than `missing`, `if_not_present` or `never` (`always`, `daily`, `every_<interval>`, `build`) | Every start would pull or build an image no deploy scanned or decided users for. Remove it: a deploy builds and pulls what the release needs, and container-update takes new registry images. A project already deployed with one gets a warning at its starts, the upgrade and a rollback instead, and its starts do not apply it: every start runs local images only (`--pull never --no-build`). |
| A long-syntax mount of `type: npipe` or `type: cluster` | Its source cannot be checked. Use `bind` (inside the project), `volume`, `tmpfs` or `image`. |

### Capability denylist

These capabilities let a container reach the host, so neither `compose.yml`
`cap_add` nor the manifest's `security.cap_add` may grant them under the
default profile: `ALL`, `SYS_ADMIN`, `DAC_READ_SEARCH`, `BPF`, `PERFMON`,
`SYS_RESOURCE`, `SYS_MODULE`, `SYS_RAWIO`, `SYS_BOOT`, `MAC_ADMIN`,
`MAC_OVERRIDE`. A service that truly needs one must use `profile: "off"` with a
reason. Capabilities that are dropped by default but have real uses
(`NET_RAW`, `NET_ADMIN`, `SYS_PTRACE`, and the rest of the default `cap_drop`
list) can be added back. In the manifest, write capability names in canonical
form: upper case, no `CAP_` prefix (`NET_RAW`, not `cap_net_raw`).

Services on `profile: "off"` get a logged warning for each of these instead
of a rejection, except bind sources outside the project or on a protected host path: every start of
the containers refuses those, so validation does too, under every profile. On a box whose Docker daemon remaps user namespaces
(OPERATIONS.md, "User-namespace remapping"), `privileged: true` and `pid`,
`network_mode` or `ipc` set to `host` are refused even under `profile: "off"`:
the remapped daemon cannot start them, so a service that needs them cannot run
on a remapped box.
A compose `user:` id above 65535 is refused there as well (a remapped daemon
maps only container ids 0 to 65535); before the migration it is a warning.

### Project isolation

These rules keep one project's `compose.yml` from reaching another project,
or the files boxmunge itself reads from the project directory. They apply to every service and are **not** relaxed by `profile: "off"`.

| Rejected | What to do instead |
|---|---|
| A top-level `name:` | Remove it. boxmunge runs every compose command as `-p <project>` (`-p <project>-staging` for staging). |
| An `external: true` network, including `boxmunge-proxy` | Remove it. boxmunge attaches routed services to `boxmunge-proxy` itself; declare only the project's own networks. |
| A top-level network or volume with a `name:` other than Compose's default (`<project>_<key>`) | Remove the `name:` line. |
| A network with a `driver` other than `bridge` (`macvlan`, `ipvlan`, ...) | Remove the `driver:` line. |
| A service joining a network the file does not declare | Declare it, or use `default`. Any alias is fine on the project's own networks; they cannot collide with another project's. |
| An `external: true` volume, or a volume with `driver_opts` or a `driver` other than `local` | Use a plain named volume (`data: {}`) or a bind mount inside the project. |
| `container_name`, with any value | Remove it. Compose names every container `<project>-<service>-<n>` itself, inside the project; a fixed name could be another project's while that one is absent, or boxmunge's own (`boxmunge-caddy`, which the host's CrowdSec follows by name). Reach a service by its service name. |
| `external_links`, or `volumes_from: [container:<name>]` | Reach services in the same file by service name; name a service in `volumes_from`. |
| A `secrets`/`configs` `file:` outside the project directory, or a `secrets`/`configs` entry sourced from `environment:` | Keep the file inside the project; an `environment:` entry would read the platform's own process environment. Secret values belong in `secrets set`. |
| A build input outside the project: the `build` context, any `build.additional_contexts` path, or the `build.dockerfile` (resolved against the context, symlinks followed) | Keep every build input inside the project. `https://` (or `git://`) git contexts, and `docker-image://<image>` or `service:<name>` additional contexts, are fine. |
| Any other build context form (`oci-layout://`, `file://`, ...), an SSH git context (`git@...`, `ssh://...`), `build.ssh`, a `build.cache_from`/`cache_to` entry that is not a registry or inline cache with only that backend's options (entries are parsed as buildx does: CSV, keys in any case), a `build.network` naming a Docker network, or a build key boxmunge does not know | These read host files or credentials (an SSH context or `build.ssh` hands the build the deploying user's SSH agent), or reach another project's network. Use an `https://` git URL or vendor private dependencies into the project, use `type=registry` or `type=inline` caches, and leave `build.network` unset or `none`. |
| A namespace join outside the file: `network_mode` other than `none`, `host` (a hardening rule above) or `service:<name>`; `pid` other than `host` or `service:<name>`; `ipc` other than `none`, `private`, `shareable`, `host` or `service:<name>`; `uts` other than `host`; `cgroup` other than `private` or `host` | `container:<name>`, or a network named directly (`bridge` included), joins a namespace or network that may be another project's. Use the project's own networks, or `service:<name>` for a service in the same file. |
| `user:` with a signed id (`+70000`, `-1`) | Docker reads a signed id as a number. Write the id without a sign. |
| `userns_mode`, with any value | Remove it. Every project runs in the daemon's user namespace; `host` would make the service's root real host root on a remapped box. |
| `build.tags` | boxmunge names every built image itself (below). Remove it. |
| A reference to another project's built image (`boxmunge.invalid/<other>/...`) or an image by ID (`sha256:...`, or a bare hex string, which Docker resolves as an ID prefix) in an `image:`, a `type: image` mount, a `docker-image://` additional context, `build.dockerfile_inline`, `build.args`, or the Dockerfile | Compose runs a local image without pulling, so this would run or build from another project's image, with its code. Use a published image from a registry, or this project's own `boxmunge.invalid/<project>/<service>`. |
| `provider:` on a service, `models:` on a service, or a top-level `models:` in `compose.yml` | These hand the service to something outside its containers; a provider is an executable run on the host as whoever deploys. Run the service from an image. |
| `ports:` on any service | Remove it: routed traffic reaches the service through Caddy. A port that must be published goes in the manifest, below. |
| A read-write bind mount of the project directory, or of anything boxmunge reads, runs or writes in it: `compose.yml`, `manifest.yml`, `.env`, `project.env`, `secrets.env`, the generated `compose.boxmunge*.yml` and `compose.staging-base.yml`, `caddy.override.conf`, `security/`, `.releases/`, `backups/`, `boxmunge-scripts/`, `repo/.git`, `repo/boxmunge-scripts/`, the script `deploy.pre_deploy` runs (its program when that is a relative path, and each argument naming a project file, such as `tools/migrate.py` in `python3 tools/migrate.py`), and any file `compose.yml` includes, extends or names in `env_file` or `label_file` (or a directory holding one of them, or a path inside one) | Mount it read-only (`.:/app:ro`) and mount a data subdirectory such as `./data` read-write. boxmunge re-runs `docker compose up` on these files as root (upgrades, container updates, `recover`), so a container able to rewrite them could run any compose file it liked. Snapshots and their temporary files are written and read in `backups/` as `deploy` or root, so a container able to write it could redirect them into another project. A release deployed before 0.12 with a read-write mount of `backups/`, `repo/boxmunge-scripts/` or the pre_deploy script keeps starting (an ERROR is logged at each start and one alert is sent); its next deploy is refused. |
| A bind source, `secrets`/`configs` file or local build input (context, Dockerfile, additional context) inside any service's read-write bind source, such as `./data` read-write and `./data/uploads` or `build: ./data/ctx`, checked over production's mounts and the `-staging` copies `stage` makes of them. The rule is judged on the declared paths, so it holds while a bundle is validated before its `./data` exists | Mount sibling directories (`./data`, `./uploads`) and keep build inputs outside them (`build: ./web`). A container that can write `./data` could replace `./data/uploads` or `./data/ctx` with a symlink, and Docker follows it the next time the container starts or the image is built, which would copy another project's files into an image. |
| An `include:` entry outside the allowed form. boxmunge allows only a path or a list of paths (`- parts/db.yml`, or `- path: [a.yml, b.yml]`) naming files that exist inside the project, nested at most two levels (`compose.yml` → included file → included file). `project_directory` and `env_file` on an include entry, deeper nesting, and a missing include target are refused | Rewrite the include as a plain path or path list. Inside an included file, relative paths resolve, as Docker Compose resolves them, from the directory of its entry's first path, not the file's own directory: with `path: [a/x.yml, b/y.yml]`, `env_file: y.env` in `b/y.yml` means `a/y.env`. Put shared files where that rule finds them. |
| An `include:`, `extends: file:`, `env_file:`, or `label_file:` path outside the project directory (followed through includes and extends), remote (a URL, `oci://`, `user@host:repo`, `github.com/...`; Compose would fetch it), or written with `${VAR}`; an `extends: file:` that is not a file in the project; and any `env_file` the resolved model reads from outside the project | Keep every compose, extends, include, env and label file inside the project, and write the path literally. A project already deployed with a refused include or path is refused at its next start, with its containers left running: fix `compose.yml`, then `boxmunge prod-deploy <project>`. |

### Built image names

Image names are shared by every project on the server and by the platform's
own containers, so boxmunge names every image it builds:
`boxmunge.invalid/<project>/<service>` (staging:
`boxmunge.invalid/<project>-staging/<service>`). The `.invalid` domain can
never be a registry or a Docker Hub name, and project names cannot contain
`/`, so no build can replace another project's image, a public image, or the
platform's. The `.invalid` in the name is deliberate, not a misconfiguration:
it is the reserved domain that never resolves, so the image can never be
pulled by mistake. Alerts and command output describe such an image as
`<project>'s <service> image, built on this box` and give the raw reference
on its own line; the operational log keeps the reference. An `image:` you set on a service that also has `build:` is
ignored, with a warning naming the image boxmunge uses instead. A service
without `build:` may run this project's own built image by that name, for
example a worker sharing the web service's image; `container-update` and
`resume` never try to pull such a service, since no registry serves it.

Autofix's patched images live under the same prefix, tagged
`boxmunge.invalid/<project>/<service>:autofix-<first 12 hex of the image ID>`, so they
inherit the same guarantees: no other project can name one, nothing pulls one, and a
project's start refuses a pinned tag that no longer names the image autofix built
(see CVE_POLICY.md, "Patched images").

What is guaranteed: no build is tagged with any other name, and no
`image:`, `type: image` mount or `docker-image://` additional context can
name another project's built image or any image by ID. What is best effort:
the Dockerfile (file or `dockerfile_inline`) and `build.args` are scanned as
text. Every line may mention the platform host only as this project's own
full `boxmunge.invalid/<project>/` prefix: another project's name, the bare
host (`FROM ${X:-boxmunge.invalid}/...`), or a fragment meant to be joined
(`boxmunge.`, `boxmunge.inval`, a free-standing `.invalid`) is refused, and
so is an image ID in `FROM` or `--from=`. Not caught: a name assembled from
pieces that split inside a word (`boxmun` + `ge.invalid`, `boxmunge.i` +
`nvalid`), or one computed while the build runs (a `RUN` step that writes
it, a value from outside the file). The guarantees above do not depend on
this scan.

On the first deploy, upgrade or resume after this rename, the overlay
regenerates and the old names of this project's builds are untagged: the
Compose default `<project>-<service>` and any name an `image:` gave them,
including those of services since removed. An image counts as this
project's build only when its `com.docker.compose.project` label says so,
or when a container of one of the project's current build services runs it
(Compose 2.38 builds images without that label). Such an unlabelled image
loses only the names this project gave it (`<project>-<service>` and that
service's own `image:`): a Dockerfile that is just `FROM busybox:1.36`
builds busybox's very image, and `busybox:1.36` stays. Another project's
image is never touched, even one whose name looks the same (`foo`'s service
`bar-web` and `foo-bar`'s service `web` both defaulted to `foo-bar-web`).
An image that any container of another project or of no project, or of one
of this project's image-only services, uses (running or stopped, by ID or by
name) is left alone as well, whatever its labels say. An
unlabelled build of a service that has since been removed cannot be proven
this project's, so its old name stays. A running container keeps its image; the next start
rebuilds under the new name. The untagged layers stay on disk until removed, as every rebuild's old
layers do: boxmunge does not prune images. `project-delete` removes the
project's built images.

Containers are still named by Compose, `<project>-<service>-1`, so `foo`'s
service `bar-web` and `foo-bar`'s service `web` would share a container name.
`project-add` therefore refuses a name that is a registered project's name
plus `-<something>`, or of which a registered name is such an extension.
Pairs registered before that rule keep working; `doctor` warns about them.

### Published ports (opt-in)

All ingress is meant to go through Caddy. Docker publishes `ports:` with its own
firewall rules, so a published port bypasses UFW and the CrowdSec bouncer. That
is why `compose.yml` may not contain `ports:`. When a port really must be
reachable from the host (an admin tool reached over an SSH tunnel, say),
declare it at the manifest's top level, with a reason:

```yaml
security:
  published_ports:
    - service: db              # any service in compose.yml
      port: 5432               # container port
      reason: "pgAdmin over an SSH tunnel"
      # host_port: 15432       # defaults to port
      # protocol: udp          # defaults to tcp
      # host_ip: 0.0.0.0       # explicit widening; defaults to 127.0.0.1
```

boxmunge publishes the port in the generated overlay, bound to `127.0.0.1`
unless `host_ip` says otherwise, and prints a `[WARNING]` naming the port and
the reason on every deploy. A `host_ip` other than loopback makes the port
reachable from the network with no UFW or CrowdSec protection, and the warning
says so. Staging never publishes ports, so it cannot collide with production.

## Wildcard hosts and routing isolation

boxmunge rejects wildcard host entries (e.g. `*.example.com`) by default. On a single Caddy instance shared between projects, a wildcard on one project can capture traffic intended for adjacent projects whose plain hostnames happen to fall under that wildcard. boxmunge runs single-tenant — every project on a host is owned by the same operator — so this is a footgun, not a multi-tenant breach. We still gate it behind an explicit opt-in:

```yaml
allow_wildcard_hosts: true
hosts:
  - "*.example.com"
```

Without `allow_wildcard_hosts: true`, manifest validation refuses to deploy. With it set, you accept that any plain `foo.example.com` belonging to another project on the same host is at risk of being shadowed by the wildcard's routes. Don't enable it on a host where you intend to operate adjacent projects under the same parent domain.

## What is NOT applied by default (and why)

| Not applied | Reason | When |
|---|---|---|
| `cap_drop: ALL` | We drop only the dangerous subset. Full drop breaks several apps. | Tier 3 (`strict`). |
| Default memory/CPU caps | Existing `limits` field is the user's tool. | Never imposed by default. |
| Egress allowlist | Default-deny outbound needs network design. | Tier 4. |
| Custom seccomp profile | Docker's default seccomp already applies. | Tier 8 (`paranoid`). |
| Digest pinning | Not applied; images are scanned, and quarantined on a CVE, instead (see "CVE policy"). | — |

(`read_only: true` rootfs was on this list through v0.7; v0.8 promoted it to a default-profile baseline. A non-root user is decided at every deploy (TL;DR above), and user-namespace remapping is the platform's, not a profile's (TRUST_MODEL.md, "User namespaces").)

See `agent-help architecture` and the on-server `TRUST_MODEL.md` for adjacent context (host hardening, restricted shell, platform container hardening).

## CVE policy

Container hardening is one half of the protection model — the other is responding when a CVE is published against an image you're running. boxmunge v0.6.0+ scans deployed images daily via Trivy and automatically quarantines a project for what its posture accepts downtime for: under the default `balanced`, only a CVE on CISA's Known Exploited Vulnerabilities catalog; under `strict` and `paranoid`, also an unfixed CVE over the posture's severity threshold. Everything else is alerted, and a `balanced` quarantine with nothing exploited left is lifted by the next scan. Autofix (on by default, `security.autofix: false` to opt out) patches a fixable OS-package CVE on the box, from the image's own distro repositories, so the fix runs before the image is rebuilt; a patched project runs images that differ from its release until the fix is in the repo.

See [CVE_POLICY.md](CVE_POLICY.md) for posture tiers, the suppression workflow, and the recovery flow after a quarantine.

## The audit log is append-only

The action audit log (`/opt/boxmunge/logs/audit.jsonl`) carries the filesystem's append-only attribute, which only root can set or clear. `deploy` writes it (the API daemon, the CLI and MCP all run as `deploy`), but cannot truncate, rewrite, rename or delete it. Someone who takes over `deploy` therefore cannot erase the record of what was done, and rotation runs as root. The attribute protects against erasure, not against false entries: whoever controls `deploy` can still append lines that never happened. Read the log as a complete record of what was appended, not as proof that each line is true. The monthly rotation clears the attribute for a moment while it moves the log aside, as root. On a host that cannot set the attribute (some filesystems and containers), install records this and `health` warns that `deploy` can rewrite the log there. See OPERATIONS.md, "The action audit log".

## Verified

A registry image's tier is `verified` when its approved digest carries a keyless (Sigstore) signature from a publisher the box trusts for that image. A trusted publisher's newly signed digest skips the first-seen cooldown: the nightly container-update applies it the same night (`how: verified`). Everything else waits out the cooldown.

A publisher is a signing identity: the OIDC issuer of its signing certificates (exact), the certificate subject (a regexp anchored `^...$` as a whole, RE2 syntax only), and the images it may vouch for (`match_prefix`: a repository prefix ending in `/`, or one full repository). The box trusts three sets, in this order:

- **The shipped baseline** (`publisher-baseline.yml` in the package): publishers whose identity was checked with a live `cosign verify` of their image against the identity on their own documentation. Today that is Distroless (`gcr.io/distroless/`). Docker Official Images are not in it: Docker publishes no keyless identity for them.
- **Host trust**, the operator's decision for every project and Caddy (`sudo boxmunge-server supply-chain trust --host ...`).
- **Project trust** for one project (`supply-chain trust <project> ...`). An agent may make it, with a written attestation of what it checked (AGENT_RULES.md, "Trusting a publisher"). It must name one exact signer: the literal identity, or a release workflow identity with any one tag (`...@refs/tags/[^/@]+$`); a pattern that would match other signers at the issuer is refused. The operator is told of each trust and untrust in the next nightly push, with the command that undoes it.

A trust is refused unless the images it covers verify first. `untrust` removes it and every verification that rested on it.

**How a signature is checked.** The box's pinned cosign (`/usr/local/bin/cosign`, hash-pinned by `bootstrap/cosign.sh`) runs `cosign verify` with the issuer and subject regexp against `<repository>@<digest>`, never a tag. boxmunge then reads cosign's output and checks again that every signature listed is for that repository and digest, from that issuer, with a subject the regexp matches in full. cosign runs with a fixed environment and `SIGSTORE_NO_CACHE=true`, in a fresh, empty home directory made for that one check and deleted after it. No sigstore trust state is kept on disk for anyone to rewrite: the trust anchor is the root embedded in the hash-pinned binary, and every check refreshes the trusted metadata from the sigstore TUF repository.

**Egress.** A check reaches three places, which the box's firewall or proxy must allow (the standard `HTTPS_PROXY`/`NO_PROXY` variables are passed to cosign):

| Host | Why |
|---|---|
| the image's registry (`ghcr.io`, `gcr.io`, ...) | the signature is stored beside the image |
| `rekor.sigstore.dev` | the transparency log entry of the signature |
| `tuf-repo-cdn.sigstore.dev` | the sigstore trust root and keys (TUF) |

**When a check fails, nothing is trusted.** An unsigned image, another signer, or an unreachable host (cosign fails closed; an unreachable `tuf-repo-cdn.sigstore.dev` is reported by name) means the digest is not verified: in the nightly run it waits out the cooldown like any other, with "signature check failed: <first line>" in the push and a warning in the log, and `trust` is refused with cosign's words.

## Supply-chain protection (release signing)

Every boxmunge release tarball's `SHA256SUMS` is keyless-signed by the GitHub Actions release workflow using Sigstore (Fulcio + Rekor). The upgrade shim verifies that signature against a pinned certificate identity (the release workflow of this exact repo, issued by GitHub's OIDC, on the tag of the very release being installed: `vX.Y.Z`, or `vX.Y.Z-rc.N` for a release candidate, so another release's signature never passes for it) BEFORE running `sha256sum -c`. cosign is hard-required: if it's missing, the upgrade aborts noisily rather than degrading to checksum-only. This breaks the circularity of "verify the tarball with a hash file pulled from the same release" — an attacker who replaces both files in lockstep can no longer pass verification without also forging a Fulcio certificate tying the signature to this repo's release workflow. An unsigned release (e.g. one where the cosign install step in CI failed) will be refused by the shim, not silently installed.
