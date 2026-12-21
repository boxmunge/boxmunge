# boxmunge Container Security Model

Per-project container hardening — what protects you by default, how to relax it
when you must, and what's coming in future tiers — and the runtime supply chain:
which image digest each service runs, and when that digest may change.

## The axes

Everything a project can set about its security, in one place. Each row is a
separate axis: changing one never changes another. Fields under `security:` sit
in the project's `manifest.yml`. A field marked "project" is refused in a
service block.

| Axis | Field | Values | Default | What it decides |
|---|---|---|---|---|
| Hardening profile | `security.profile` (project or service) | `default`, `off` (needs `reason`); `strict` and `paranoid` are reserved and refused today | `default` | The runtime protections of "What `default` applies" below |
| CVE posture | `security.posture` (project) | `relaxed`, `balanced`, `strict`, `paranoid` | `balanced` | What a CVE may take the site down for (CVE_POLICY.md) |
| Autofix | `security.autofix` (project) | `true`, `false` | `true` | Whether a fixable OS-package CVE is patched on the box (CVE_POLICY.md, "Autofix") |
| Quarantine opt-out | `security.dangerously_disable_quarantine` (project) | `true`, `false` | `false` | Alert instead of quarantine; needs `read_only: true` written in compose.yml on every service not on `profile: off` (CVE_POLICY.md) |
| Runtimes | `security.runtimes` (project) | a non-empty list of ecosystems (`python`, `node`, ...) | inferred from the images | Which language runtimes the CVE relevance gate counts as used (CVE_POLICY.md) |
| Writable paths | `services.<svc>.writable` (manifest service block, schema_version 3) | `ephemeral`, `persistent`, `external` | none: the root filesystem is read-only | What a service may write (PROJECT_CONVENTIONS.md) |
| Cooldown | `security.cooldown_hours` (host, in `boxmunge.yml`; a project may only lengthen it) | whole hours, `0` to `72`; `0` (host only) turns it off | `24` | How long a new image digest waits before an unattended change applies it ("Cooldown" below) |
| Update stance | `security.update_stance` (project) | `auto`, `manual` | `auto` | Whether unattended changes apply digests at all, or every new digest waits for `supply-chain approve` ("Cooldown" below) |

The **protection tier** of each service (`verified`, `pinned`, `cooldown`, `built`,
`untrusted`) is not an axis: nobody sets it. It is derived from the axes above,
the supply-chain ledger and the decisions ("Protection tiers" below). Publisher
trust is a decision, not a field ("Verified" below).

To pick values for a new project, start from the closest recipe in
PROJECT_ARCHETYPES.md (`agent-help supply-chain` points there too).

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
- **Images run by approved digest.** A new digest of a registry image waits
  out the cooldown (24 hours by default) before the nightly applies it; your
  own deploys are never held. Do not raise `cooldown_hours` to be safer: about
  a day is the sweet spot, and a longer wait is not safer ("Cooldown"). `skip-cooldown` and
  `accept-drift` are the operator's, never yours.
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

These caps are NOT in Docker's default deny list, but are dangerous and rarely needed by application code. Routed services and sidecars sharing their network namespace always drop `NET_RAW`, even on `profile: "off"`. Unprivileged ICMP ping works without it; use an HTTP health check if needed. Explicit `NET_RAW`, `NET_ADMIN` or `ALL` additions and privileged mode are refused on those services.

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
  pids_limit: 2048        # raise the process ceiling
```

Per-service:

```yaml
services:
  worker:
    security:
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
| A bind-mount source that still holds a `$` once Compose has interpolated it (a `$$` escape, or a variable Compose left unresolved) | The path cannot be verified. Use a path without `$`. A `${VAR}` that `.env` sets is interpolated first and the resulting path is checked like any other source, at deploy and at every start (`.env` is part of the recorded release). |
| A bind mount outside the project directory (refused under every profile) | One project must not read or write another's files. Use paths such as `./data`; an absolute path is fine if it is inside `/opt/boxmunge/projects/<project>/`. Symlinks are resolved before the check. |
| `build.network: host`, `build.privileged`, `build.entitlements` | Build steps run in a container too; keep them off the host network and unprivileged. |
| `pull_policy` other than `missing`, `if_not_present` or `never` (`always`, `daily`, `every_<interval>`, `build`) | Every start would pull or build an image no deploy scanned or decided users for. Remove it: a deploy builds and pulls what the release needs, and container-update takes new registry images. A project already deployed with one gets a warning at its starts, the upgrade and a rollback instead, and its starts do not apply it: every start runs local images only (`--pull never --no-build`). |
| A long-syntax mount of `type: npipe` or `type: cluster` | Its source cannot be checked. Use `bind` (inside the project), `volume`, `tmpfs` or `image`. |
| `logging` with a driver other than `json-file`, `local` or `none`; an option other than `max-size` (at most `50m`), `max-file` (at most 10), `compress`, `tag`, `labels`, `labels-regex`, `env`, `env-regex`, `mode` and `max-buffer-size` (refused under every profile) | Other drivers run in the Docker daemon, on the host, and send the container's output to whatever address their options name; the daemon accepts any rotation size. Remove it, or ship logs from a service of the project. A release deployed before 0.12 with one keeps starting (an ERROR at each start, one alert); its next deploy is refused. |

### Capability denylist

These capabilities let a container reach the host, so neither `compose.yml`
`cap_add` nor the manifest's `security.cap_add` may grant them under the
default profile: `ALL`, `SYS_ADMIN`, `DAC_READ_SEARCH`, `BPF`, `PERFMON`,
`SYS_RESOURCE`, `SYS_MODULE`, `SYS_RAWIO`, `SYS_BOOT`, `SYS_TIME`, `MAC_ADMIN`,
`MAC_OVERRIDE`. A service that truly needs one must use `profile: "off"` with a
reason and declare the grant in `compose.yml`. Installed releases with
`SYS_TIME` in Compose or manifest grants keep starting and upgrade
regeneration continues; starts log an ERROR and send one alert per episode
until the grant is removed before the next deploy.
Capabilities that are dropped by default but have real uses
(`NET_ADMIN`, `SYS_PTRACE`, and the rest of the default `cap_drop`
list) can be added back on internal services. Routed services and any service
sharing their network namespace cannot add `NET_RAW`, `NET_ADMIN` or `ALL`,
or use privileged mode, under any profile. The overlay drops `NET_RAW` on
each of them and prints one line per service, including under `profile: "off"`.
An already installed release with an explicit forbidden capability or privileged
mode keeps starting: each start logs an ERROR and one alert names the service
and the fix. Its next deploy is refused until fixed. In the manifest, write
capability names in canonical form: upper case, no `CAP_` prefix (`NET_RAW`, not `cap_net_raw`).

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
| An `external: true` network, including `boxmunge-proxy`, or a top-level network keyed `boxmunge-proxy` at all | Remove it. boxmunge attaches routed services to `boxmunge-proxy` itself; declare only the project's own networks. The deployed project merges a local `boxmunge-proxy` key into the shared network, so it is refused too, at every start as well (since 0.12). |
| A network's `ipam` (subnet, gateway, `ip_range`, `aux_addresses`, an IPAM driver or options), `driver_opts` other than `com.docker.network.driver.mtu`, or a service's `ipv4_address`, `ipv6_address` or `link_local_ips` on a network | Remove them; Docker allocates every network's addresses from its own pools. A declared subnet takes the host's own route to that range: an `ipam` address outside the private ranges (10/8, 172.16/12, 192.168/16, fc00::/7) is refused at every start too. A release deployed before 0.12 with any of the others keeps starting, alerted; its next deploy is refused. |
| On the shared `boxmunge-proxy` network, in the model the project runs (`compose.yml` merged with the overlay, checked at every start): any service but the routed ones, any alias but the one boxmunge gives each, a `hostname` on a routed service other than its own service name, or another external network; a routed service's own network with a `gw_priority` that is not a whole number above `boxmunge-proxy`'s (-1, which keeps the project's own networks first for its name lookups) | Remove them from `compose.yml`. An overlay written before 0.12 lacks that priority: redeploy. Names on the shared proxy network must be unique to one project, so these are refused at every start, whenever the release was deployed. |
| A routed service whose name or container names (`<project>-<service>-<n>`) on `boxmunge-proxy` equal another routed service's alias (`<project>-<service>`, staging `<project>-staging-<service>`), in any project or in the project's own staging or production, or whose name or production alias begins `<project>-staging-` (reserved to staging copies), or whose alias another project already has (checked at deploy, stage, promote and validate; an installed release starts, alerted) | Rename the service. Compose gives a routed service its own name and its containers' names on `boxmunge-proxy`, and names on the shared proxy network must be unique to one project, so these are refused. The project whose alias it is gets a warning. Routed services sharing a plain name (`web`) with another project's are warned about too. |
| A top-level network or volume with a `name:` other than Compose's default (`<project>_<key>`) | Remove the `name:` line. |
| A network with a `driver` other than `bridge` (`macvlan`, `ipvlan`, ...) | Remove the `driver:` line. |
| A service joining a network the file does not declare | Declare it, or use `default`. Any alias is fine on the project's own networks; they cannot collide with another project's. |
| A service name, or an `image:` reference, starting with anything but a letter or digit | Rename it. A release deployed before 0.12 with such a service name keeps starting, alerted (boxmunge passes names to `docker compose` after `--`); an image reference cannot be one Docker runs. |
| An `external: true` volume, or a volume with `driver_opts` or a `driver` other than `local` | Use a plain named volume (`data: {}`) or a bind mount inside the project. |
| `container_name`, with any value | Remove it. Compose names every container `<project>-<service>-<n>` itself, inside the project; a fixed name could be another project's while that one is absent, or boxmunge's own (`boxmunge-caddy`, which the host's CrowdSec follows by name). Reach a service by its service name. |
| `external_links`, or `volumes_from: [container:<name>]` | Reach services in the same file by service name; name a service in `volumes_from`. |
| A `secrets`/`configs` `file:` outside the project directory, or a `secrets`/`configs` entry sourced from `environment:` | Keep the file inside the project; an `environment:` entry would read the platform's own process environment. Secret values belong in `secrets set`. |
| A build input outside the project: the `build` context, any `build.additional_contexts` path, or the `build.dockerfile` (resolved against the context, symlinks followed) | Keep every build input inside the project. `https://` (or `git://`) git contexts must use public, qualified hosts. `docker-image://<image>` and `service:<name>` additional contexts are allowed. |
| Any other build context form (`oci-layout://`, `file://`, ...), an SSH git context (`git@...`, `ssh://...`), `build.ssh`, a `build.cache_from`/`cache_to` entry that is not a registry or inline cache with only that backend's options (entries are parsed as buildx does: CSV, keys in any case), a `build.network` naming a Docker network, or a build key boxmunge does not know | These read host files or credentials (an SSH context or `build.ssh` hands the build the deploying user's SSH agent), or reach another project's network. Use an `https://` git URL or vendor private dependencies into the project, use `type=registry` or `type=inline` caches, and leave `build.network` unset or `none`. |
| A remote context, additional context or literal Dockerfile `ADD` URL using a short hostname, localhost, or a non-public IP address | Put the source inside the project or use a public host. |
| A namespace join outside the file: `network_mode` other than `none`, `host` (a hardening rule above) or `service:<name>`; `pid` other than `host` or `service:<name>`; `ipc` other than `none`, `private`, `shareable`, `host` or `service:<name>`; `uts` other than `host`; `cgroup` other than `private` or `host` | `container:<name>`, or a network named directly (`bridge` included), joins a namespace or network that may be another project's. Use the project's own networks, or `service:<name>` for a service in the same file. |
| `user:` with a signed id (`+70000`, `-1`) | Docker reads a signed id as a number. Write the id without a sign. |
| `userns_mode`, with any value | Remove it. Every project runs in the daemon's user namespace; `host` would make the service's root real host root on a remapped box. |
| `build.tags` | boxmunge names every built image itself (below). Remove it. |
| A reference to another project's built image (`boxmunge.invalid/<other>/...`) or an image by ID (`sha256:...`, or a bare hex string, which Docker resolves as an ID prefix) in an `image:`, a `type: image` mount, a `docker-image://` additional context, `build.dockerfile_inline`, `build.args`, or the Dockerfile | Compose runs a local image without pulling, so this would run or build from another project's image, with its code. Use a published image from a registry, or this project's own `boxmunge.invalid/<project>/<service>`. |
| `provider:` on a service, `models:` on a service, or a top-level `models:` in `compose.yml` | These hand the service to something outside its containers; a provider is an executable run on the host as whoever deploys. Run the service from an image. |
| `ports:` on any service | Remove it: routed traffic reaches the service through Caddy. A port that must be published goes in the manifest, below. |
| A read-write bind mount of the project directory, or of anything boxmunge reads, runs or writes in it: `compose.yml`, `manifest.yml`, `.env`, `project.env`, `secrets.env`, the generated `compose.boxmunge*.yml` and `compose.staging-base.yml`, `caddy.override.conf`, `security/`, `.releases/`, `backups/`, `boxmunge-scripts/`, `repo/.git`, `repo/boxmunge-scripts/` (for a git project whose manifest is in a subdirectory of its repository: that directory's `manifest.yml`, `compose.yml` and `boxmunge-scripts/` instead), what `deploy.pre_deploy` runs (its program when that is a path, relative or absolute into the project, and the directory it lies in; and each word naming a project path, a file, a directory or one not there yet, such as `tools/migrate.py` in `python3 tools/migrate.py`, `ops` in `make -C ops`, the value of `--script=ops/x.sh` or `VAR=ops/x.sh`, and the paths in a `sh -c '...'` argument, whether it is in the release or already on the server; the directory of the first argument naming a file (`tools/` there) and the package of `python3 -m pkg.mod`; a directory argument under `./data`, such as `./seed.sh data`, is input), and any file `compose.yml` includes, extends or names in `env_file` or `label_file` (or a directory holding one of them, or a path inside one) | Mount it read-only (`.:/app:ro`) and mount a data subdirectory such as `./data` read-write. boxmunge re-runs `docker compose up` on these files as root (upgrades, container updates, `recover`), so a container able to rewrite them could run any compose file it liked. Snapshots and their temporary files are written and read in `backups/` as `deploy` or root, so a container able to write it could redirect them into another project. A release deployed before 0.12 with a read-write mount of `backups/`, `repo/boxmunge-scripts/` or the pre_deploy script keeps starting (an ERROR is logged at each start and one alert is sent); its next deploy is refused. |
| A bind source, `secrets`/`configs` file or local build input (context, Dockerfile, additional context) inside any service's read-write bind source, such as `./data` read-write and `./data/uploads` or `build: ./data/ctx`, checked over production's mounts and the `-staging` copies `stage` makes of them. The rule is judged on the declared paths, so it holds while a bundle is validated before its `./data` exists | Mount sibling directories (`./data`, `./uploads`) and keep build inputs outside them (`build: ./web`). A container that can write `./data` could replace `./data/uploads` or `./data/ctx` with a symlink, and Docker follows it the next time the container starts or the image is built, which would copy another project's files into an image. |
| An `include:` entry outside the allowed form. boxmunge allows only a path or a list of paths (`- parts/db.yml`, or `- path: [a.yml, b.yml]`) naming files that exist inside the project, nested at most two levels (`compose.yml` → included file → included file). `project_directory` and `env_file` on an include entry, deeper nesting, and a missing include target are refused | Rewrite the include as a plain path or path list. Inside an included file, relative paths resolve, as Docker Compose resolves them, from the directory of its entry's first path, not the file's own directory: with `path: [a/x.yml, b/y.yml]`, `env_file: y.env` in `b/y.yml` means `a/y.env`. Put shared files where that rule finds them. |
| An `include:`, `extends: file:`, `env_file:`, or `label_file:` path outside the project directory (followed through includes and extends), remote (a URL, `oci://`, `user@host:repo`, `github.com/...`; Compose would fetch it), or holding a `$` (`${VAR}`, `$VAR`, or `$$`, which Compose turns into `$`, so it would read another file); an `extends: file:` that is not a file in the project; and any `env_file` the resolved model reads from outside the project | Keep every compose, extends, include, env and label file inside the project, under a path without `$`. Every service the resolved model has must be declared in a file boxmunge read. A project already deployed with a refused include or path is refused at its next start, with its containers left running: fix `compose.yml`, then `boxmunge prod-deploy <project>`. |

These rules judge the release being installed. Its predecessor's containers keep running until its
`compose up`, after its image build and `pre_deploy` hook, so a deploy, promote or rollback is also
refused, before it installs anything, while a running container of the project (or of its staging)
holds a read-write mount over anything above that the host runs or reads in that window: the
`pre_deploy` script and what it names, a compose or env file, a control entry, a bind source or
secrets/configs file inside the mount, the root of a build input, and, when `pre_deploy` is set,
the release's code. The message names the container and the command. Release in two steps (first
stop mounting that path read-write, then ship the code there), or stop the named container, then
run the same command again (PROJECT_CONVENTIONS.md, "Bind-mounted directories").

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

Each project uses its own BuildKit worker and cache: a container named
`boxmunge-build-<project>` with the cache volume `boxmunge-build-<project>.cache`,
which buildx reaches as the builder `boxmunge-<project>`. It is created on the
first build and removed, cache included, by `project-delete`. Staging and
autofix use the same project's worker. A missing or failed worker, or one made
from another BuildKit image or configuration (after an upgrade), is recreated
with a message; its cache is kept, unless it was made for other ids (below),
when it is dropped and the next build starts cold. Releases before 0.12.8 kept
the cache in a volume named like the worker; a new worker removes it.

The worker runs BuildKit rootless. It is an ordinary container, not privileged,
in the daemon's user namespace (on a remapped box, the project containers'
range), as the uid and gid of the system account `boxmunge-build`: no login, no
home, in no other group, made by the install and every upgrade (`health` warns,
as `build-account`, when it is missing or unusable, and builds fail naming the
fix). A build step's root is that uid, and its other ids are subordinate ids:
on a remapped box, every container id but 0 and the account's, all inside the
box's remapped range, where the account only supplies the numbers; otherwise
the account's own block of 65536 subordinate ids, reserved for it in
`/etc/subuid` and `/etc/subgid` above 1,000,000, clear of every other account's
range and id (builds refuse, and `health` warns, if another account's range or
id comes to overlap it). On a box that does not remap, the worker runs as that
account on the host, which nobody logs in as. Before 0.12.8 it was uid 1000,
often the first login account, and steps used 100000-165535, which cloud
images usually give that same account as its subordinate range. Its uid is a
system one, so a project service may run as the same number (images often use
999): a number, not an account, which gives neither access to the other's files
outside Docker. All projects' workers share the account.
Rootless BuildKit gives each build step a user namespace of its own, which
Docker's default seccomp profile, AppArmor profile and masked `/proc` paths
forbid, so the worker runs without those three: build steps reach a wider
kernel interface than project containers do, as an unprivileged user. They
cannot do what needs real root: create device nodes (`mknod`), mount most
filesystems or change kernel settings. File capabilities set with `setcap`
were kept in the built image on Docker 29 without remapping; that a remapped
box keeps them too is still to be confirmed. `build.network: host` and `RUN --network=host`
reach the worker's own network namespace, not the box's. The worker needs the
kernel to allow unprivileged user namespaces, as Debian 13 does by default; a
worker that cannot start says so with its own output.

A worker runs only while it builds. When the build finishes its cache is pruned
to at most 5 GB, and the worker is stopped, so idle projects hold no memory for
it. The cache volume is kept, and the next build starts the worker again within
a few seconds. A failed prune or stop is logged as a warning and does not fail
the build. A stopped worker shows `Exited (1)` in `docker ps -a`: the rootless
daemon exits 1 on a normal stop, so that is expected. Local base images are handed to the worker through private,
temporary OCI image files in a unique 0700 directory under the building account's
`~/.cache/boxmunge-build` (root's for autofix, deploy's for deploys; on disk, never
`/tmp`), removed when the build ends, including on failure; no registry is opened for this transfer. Only the bases
of the services being built are handed over, once per distinct image: digest-pinned
bases (pulled by digest first if the box lacks them, which moves no existing local
tag), this project's own platform images, and, for a build that does not pull, the
bases the box has. Every registry fetch for a base so goes through the Docker
daemon and its registry settings; only a tag that a pulling build names is
resolved by the worker itself.
This needs disk space for the exported images and their saved archives.
`BUILDX_BUILDER` is reserved: a Compose file whose model changes when it is set
is refused. Compose's bake keeps refusing local paths outside the project's
working directory; each build grants it read access to that build's own export
directory alone, through a build context named `boxmunge-exports` that the
build never reads: a compose file may not name a context so, and a Dockerfile
that mentions the name at all (a stage, `FROM` or `COPY --from=` it) is
refused.

Remote host checks cover the URL as declared. The platform does not control DNS
answers or redirects, and cannot scan a remote Dockerfile or instructions in a
base image. Literal `ADD` URL checks are part of the local text scan. Build
steps are not network-restricted. URLs expanded from ARG or ENV, and URLs
in `build.args`, are not checked.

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
firewall rules, so a published port bypasses UFW, and CrowdSec sees none of its
traffic: only bans CrowdSec made from other traffic (Caddy's log, SSH) apply to
it. That is why `compose.yml` may not contain `ports:`. When a port really must be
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
reachable from the network with no UFW rule and no CrowdSec detection, and the warning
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

The action audit log (`/opt/boxmunge/logs/audit.jsonl`) carries the filesystem's append-only attribute, which only root can set or clear. `deploy` writes it (the API daemon, the CLI and MCP all run as `deploy`), but through ordinary file operations it cannot truncate, rewrite, rename or delete it, and rotation runs as root. That stops casual or accidental tampering by code running as `deploy`, and makes tampering by code without root show: `health` reports an error when the log is missing, replaced or has lost the attribute, and only root can clear it. It does not stop a deliberate takeover of `deploy`. `deploy` is in the `docker` group, which is root-equivalent (TRUST_MODEL.md, "What We Don't Isolate"), so whoever controls it can reach root through Docker (a privileged container, say), clear the attribute and rewrite or erase the log, and the health check with it. Nor does the attribute stop false entries: whoever controls `deploy` can append lines that never happened. Read the log as the record of what was appended, trustworthy as long as nothing reached root, not as proof that each line is true. Root never clears the attribute of a log that may be held open: the monthly rotation copies the sealed log to an archive root owns and seals, and creates and seals each new log while `logs/` is closed to other users, so no descriptor opened by another user predates the attribute. On a host that cannot set the attribute (some filesystems and containers), install records this and `health` warns that `deploy` can rewrite the log there. See OPERATIONS.md, "The action audit log".

## The dashboard's Caddy sites are root's

The Caddy sites of the dashboard's sign-in host and of each plugin's dashboard host live in `/opt/boxmunge/caddy/ui-sites/`: a directory owned by root, mode 0755, holding one root-owned file, `boxmunge-ui.conf`. Caddy reads it through a read-only bind mount, and the Caddyfile imports it before the project sites. Project site files, which `deploy` writes, cannot change or remove these sites. A pre-release 0.13 build wrote the file to `caddy/sites/` with the project sites; heal moves it. Writing the file checks the directory's owner and mode, that `caddy/sites/` is sticky and that Caddy mounts the directory, and a file Caddy rejects is put back as Caddy last accepted it.

`caddy/sites/` itself stays `deploy`'s to write, for project sites, with the sticky bit: `deploy` replaces or removes only the site files it owns, which are all of them (boxmunge writes project site files as `deploy` even when it runs as root). No project site may answer for a host the dashboard reserves (the sign-in host, and each plugin's UI host whatever its state): Caddy sorts a site with a path, such as `auth.example.com/*`, ahead of the dashboard's bare `auth.example.com` site, wherever each is. Caddy itself reads the project site files for this check (`caddy adapt`, in the running Caddy container, or in a throwaway one of its image when it is stopped), and every host matcher in what it produces is compared with the reserved hosts, lowercase and without a trailing dot, whatever its path; a host matcher that is not ASCII (write an international name in its `xn--` form) or holds a placeholder is refused too, as is a check that fails or cannot run. Where it runs: every Caddy reload is refused while a file serves a reserved host (or while `ui.json` or `plugins.yml` cannot be read). Once Caddy has reloaded, the files are checked again; a file written in between is renamed out of the import (`<name>.refused-<id>`, kept for inspection) and Caddy reloads without it, which is logged and alerted. install's Caddy recreate and its issuer and email steps are refused the same way; the nightly Caddy container update sets such a file aside before it recreates Caddy, and is refused when the check cannot run; after the user-namespace migration starts Caddy, the files are checked by that Caddy and set aside before its first reload (the check runs after the start because, before it, no Caddy runs on the remapped daemon to read them). Each file set aside is named in one report, logged and alerted, as is one that could not be set aside. Caddy starts that boxmunge does not make, such as its restart policy at boot or a host reboot, or a manual `docker restart` or `docker compose up`, load the site files without this check; health's `reserved-hosts` row is what detects a file found then. `health` names such a file (`reserved-hosts`), and a deploy naming a reserved host is refused before it writes anything. A project wildcard site cannot answer for a reserved host either: each keeps an exact site, which Caddy answers ahead of any wildcard. `health`'s `ui-sites` row warns when any of this drifts.

Where this sits in the trust model:

- The root-only directory and the reserved-host checks keep the sign-in and plugin sites from being changed through project site files.
- Approvals cover agents and plugins acting through the action API.
- The `deploy` account is the box owner's, and is root-equivalent: a project's `pre_deploy` hook runs as `deploy`, which can use Docker (TRUST_MODEL.md, "What We Don't Isolate"). So giving an agent or a CI key deploy rights gives it the box; choose what you delegate accordingly.

## Private plugins: source ownership and project exposure

Source plugin code comes from the deploy user: private Git is fetched with that
account's credentials, or a bundle is unpacked as that account. Root makes a
bounded, no-follow copy and builds only that tree in the rootless worker.
The selected subtree must be self-contained; its compose files and app admin
contract cannot replace the platform template. Image USER and VOLUME settings
cannot change the generated runtime identity or mounts. Registry plugins retain
signature/publisher verification; private source plugins use the recorded commit
or bundle SHA256 and local image ID. Both use the same isolated runtime and gate.

Access comes from the **exposing project**, through its deployed consent, and
from root's box-side entries, capped by root's policy. Source changes by the
deploy user cannot expand access. Ordinary project `observe` exposes app data,
`operate` includes reads and app actions, and `manage` also permits project
platform actions. A manifest wildcard can only expose observe. Consent is read
from root-held deployed-release snapshots, never the editable live manifest.
A deploy user who controls a project's release can change what that project
exposes on deployment; the plugin cannot expose other projects for itself.

Logs and per-project security results require separate root per-plugin/project
flags; box-wide security views and ending other sessions require the separate
per-plugin security flag. Every sensitive read/security use requires a passkey.
Consent at any level cannot grant those flags or box-wide actions. Approvals
bind the registered plugin, action, project and parameters and retain their own
ceremony. Self sign-out is session-owned and independent of plugin access.

Missing/unreadable box consent or malformed policy denies plugin access and
appears in health. Missing project snapshots contribute no manifest consent;
default platform reads remain available. See [the access contract](../PLUGIN_API.md#project-consent-and-box-policy-in-0131)
and [operator controls](OPERATIONS.md#plugin-access-in-0131).

Source plugin images, existing containers and recorded pinned build bases are
scanned under the balanced policy. Install, redeploy, rollback and heal of a new
image scan before start and refuse quarantine-level CVEs or incomplete scans.
Heal of an already-admitted image scans and alerts while keeping it running;
older images without admission records are treated as admitted-unknown and
alert. Fleet scans alert and keep plugins running. Automatic plugin quarantine,
its held 503 and automatic lift are unavailable in 0.13.1; consent is retained.
Interrupted swap recovery can restore the previously running image after an
incomplete scan with an alert; a quarantine-level CVE still prevents recovery.
See [runner recovery](OPERATIONS.md#source-plugin-redeploy-runner).

## Cooldown

Every registry image a project runs is identified by a digest the box approved,
recorded in the project's supply-chain ledger (`state/supply-chain/ledger/<project>.json`;
Caddy's is `caddy.json`). The generated overlay runs each service as
`<repository>@<approved digest>`, and every pull is by digest, so a tag that moves
upstream changes nothing on the box by itself. The cooldown decides when an
**unattended** change may move a service to a newer digest: the publisher's new
image has to have been around for `security.cooldown_hours` first.

**Why there is a wait at all.** A hijacked publisher account, a poisoned build or a
broken release is usually noticed and pulled by the wider community within hours.
A box that applies every new digest the moment it appears is first in line for
whatever that turns out to be. Waiting a day lets someone else find out.

**Why longer is not safer.** The exposure is U-shaped, not a line that falls as the
wait grows. Too short, and you are at the front of the queue for a compromised
image. Too long, and you keep running a known-vulnerable image while its
maintainers are pushing the fix: once the community's attention window has passed,
the CVE exposure grows faster than the supply-chain exposure shrinks. Around 24
hours sits at the bottom of the curve. Past about three days, waiting costs more
than it protects, so a value above 72 is refused:

```
security.cooldown_hours above 72 is refused: past about three days, waiting costs more than it protects (see SECURITY.md#cooldown)
```

Do not raise the cooldown to make a project "more secure". To review every change
by hand instead, use `security.update_stance: manual` (below); to keep one image
exactly where it is, pin it.

**The clock is this box's first sight.** The nightly container-update asks the
registry which digest each tag names now (`docker buildx imagetools inspect`,
nothing pulled) and records the time this box first saw each new digest. That time
is the cooldown's clock: no publisher timestamp is trusted, because the publisher
is the party the cooldown guards against. A digest has soaked once
`first seen + cooldown_hours - 1 hour` has passed; the hour of slack lets the next
nightly run take it rather than the one after. With the nightly timer and the
default of 24, a new digest lands 24 to 48 hours after its publisher pushed it.

**Which digest moves.** Only digests first seen after the one the service runs are
candidates, and none first seen at or before a digest whose apply failed. The
newest candidate that has soaked is applied while the tag still names it, even
when a newer one is still soaking. Once the tag has moved to another digest the
soaked one is not applied (a hold or block that lifts later does not revive it):
the step warns that the tag no longer names it, and the digest the tag names now
waits out its own cooldown.
A rollback is the one way back to an older digest: after an operator rolls back to
an older digest A, the digests first seen after A are candidates again, and the
nightly moves the service forward once they have soaked. That is intended. To hold
a version, pin it (`supply-chain pin`).

**Only unattended changes wait.** The cooldown holds:

- the nightly container-update of every registry service (Caddy's too);
- the nightly rebuild of a build service's installed release when an approved
  `FROM` base moves upstream (OPERATIONS.md, "When a base image moves");
- autofix's upstream catch-up, which follows only an approved digest.

It never holds an explicit `prod-deploy`, `stage`, `promote` or `rollback`, a first
deploy of a new project included. Those run the images their release names at once
and record the digests as approved (`how: deploy` or `promote`): someone chose to
run that release. A redeploy still pulls only missing images (`--policy missing`),
so it never fetches a tag that moved; that stays the nightly's job, under the
cooldown.

**Turning it off or down.** This is the operator's: set
`security: {cooldown_hours: <hours>}` in `boxmunge.yml` for the host (Caddy uses this
one). A project's manifest may set `security.cooldown_hours` only to lengthen it: the
longer of the two applies. A deploy refuses a manifest value below the host's, naming
both, and one installed before 0.12 is ignored, with a WARNING in `status` and
`supply-chain`. `0` turns the cooldown off: the nightly applies the newest digest it
sees the same night, and every service that would have shown `cooldown` shows
`untrusted` instead. A `verified` or `pinned` service keeps its tier.

**Holding instead of waiting.** A pin (`supply-chain pin <project> <service> --reason ...`)
holds one registry service at its approved digest. `security.update_stance: manual`
holds every registry service of the project and every build service's bases. A held
service's new digest still soaks (shown as soaking), then shows as pending. For a
registry service, `supply-chain approve <project> [<service>]` applies it; approve
takes registry services only, so a pending base under `manual` is taken by a
redeploy (`prod-deploy <project> --redeploy`), which resolves each base afresh. A
digest still in its cooldown is not pending, so pin-then-approve is no way round
the cooldown, under either stance. Caddy is not a project and has no stance: it keeps updating after
the cooldown.

**A verified publisher skips it.** A new digest whose signature verifies against a
publisher the box trusts for that image is applied the same night (`how: verified`;
"Verified" below). A held service's verified digest is pending, like any other.

**No automatic bypass for a CVE fix.** A quarantined project's fix is not rushed past
the cooldown. An urgent fix is the update everyone is told to take at once, which
makes it the moment an attacker most wants a malicious image taken without a
second look. A quarantined project is already stopped, so waiting costs uptime,
not exposure, and the operator, not an automatic rule, decides whether to take that
publisher's image early. container-update leaves a quarantined project alone, so
even a fix that has soaked waits for that decision. The quarantine alert lists each
newer image the cooldown holds, with when its cooldown clears (or cleared), and the
one command to take them (CVE_POLICY.md, "The cooldown and a CVE fix"). Deploying a
fixed release is never held.

**skip-cooldown.** The operator's way past the cooldown, run as the supervisor account:

```
sudo boxmunge-server supply-chain skip-cooldown myapp --reason "the fix for CVE-..."
sudo boxmunge-server supply-chain skip-cooldown myapp db --reason "..." --digest sha256:<64 hex>
```

It applies now the digest the cooldown holds (every soaking service that is not
pinned, or the one named), with no new probe: what the view and the alert showed.
`--digest` makes it apply only that digest. It works under the `manual` stance too:
it is itself an explicit approval. A pinned service is refused (unpin it, or approve
it once soaked). On a quarantined project it also takes a digest that has already
soaked (nothing else would apply it), records the approval and pulls the image,
starting nothing; `security resume` then rescans and lifts the quarantine
only if the new image clears it. The service then shows `untrusted` ("the
operator skipped the cooldown") until a later approval replaces this one, except
for a digest whose publisher signature verified (approved `how: verified`, tier
`verified`) and, on a quarantined project, a digest that had already soaked
(approved `how: cooldown`, tier `cooldown`). It is govern and
operator-only: the deploy shell refuses it, it is not an MCP tool, and an agent is
refused.

## Protection tiers

Each service has one tier, derived from the ledger, the decisions and the axes.
Nobody sets it. `security <project>`, `supply-chain [<project>]` and the
`SUPPLY CHAIN` column of `status` show it, with the reason. The rules are tried in
this order, and the first that applies wins:

1. **`built`**: the box builds the image (a `build:` service), or autofix patched
   it. Not a problem in itself. Each registry base it is built from (a build
   service's `FROM` bases, or the patched service's registry image) gets its own
   tier by the rules below, shown beside it.
2. **`untrusted`**, digest drift: a container of the service, running or stopped,
   is on another image than the approved digest ("Digest drift" below).
3. **`untrusted`**, not yet identified: the ledger has no entry for the service, or
   no approved digest (an image with no registry digest for its repository). The
   next deploy or container-update records it.
4. **`untrusted`**, set aside by the operator: the approved digest came from
   `skip-cooldown` or `accept-drift`.
5. **`pinned`**: the compose file names the digest (`image: x@sha256:...`, or
   `FROM x@sha256:...` for a base). Only a deploy moves it.
6. **`pinned`**: the service is held, by a pin or by `update_stance: manual` (the
   reason says which; a pin wins). A newer digest shows as soaking, then as
   pending once it has soaked.
7. **`pinned`**: container updates are off for it (`container_updates.enabled:
   false` in `boxmunge.yml` or the manifest).
8. **`verified`**: the approved digest passed the signature check of a publisher
   the box trusts for it, named in the reason (the shipped baseline, or the trust's
   decision id).
9. **`untrusted`**: the cooldown is off (`cooldown_hours: 0`).
10. **`cooldown`**: everything else. A new digest waits out the cooldown, then the
    nightly applies it.

Pinned services ignore `cooldown_hours: 0`: nothing moves them unattended anyway.
Verified comes before the cooldown-off rule because a verified digest skips the
cooldown either way.

Beside the tier, each service shows where its next change stands: `soaking` (a
newer digest is waiting, with when it clears), `soaked` (the next container-update
applies it), `pending` (a held service has a newer digest that would otherwise
apply) or nothing. A floating tag (`:latest`, `:edge`, no tag) is flagged, not
given a tier of its own: the digest identity and the cooldown protect it like any
other tag.

## Verified

A registry image's tier is `verified` when its approved digest carries a keyless (Sigstore) signature from a publisher the box trusts for that image. A trusted publisher's newly signed digest skips the first-seen cooldown: the nightly container-update applies it the same night (`how: verified`). Everything else waits out the cooldown.

A publisher is a signing identity: the OIDC issuer of its signing certificates (exact), the certificate subject (a regexp anchored `^...$` as a whole, RE2 syntax only), and the images it may vouch for (`match_prefix`: a repository prefix ending in `/`, or one full repository). The box trusts three sets, in this order:

- **The shipped baseline** (`publisher-baseline.yml` in the package): publishers whose identity was checked with a live `cosign verify` of their image against the identity on their own documentation. Today that is Distroless (`gcr.io/distroless/`) alone. Docker Official Images are not in it (see "What is verified today" below).
- **Host trust**, the operator's decision for every project and Caddy (`sudo boxmunge-server supply-chain trust --host ...`).
- **Project trust** for one project (`supply-chain trust <project> ...`). An agent may make it, with a written attestation of what it checked (AGENT_RULES.md, "Trusting a publisher"). It must name one exact signer: the literal identity, or a release workflow identity with any one tag (`...@refs/tags/[^/@]+$`); a pattern that would match other signers at the issuer is refused. At the GitHub Actions issuer it also names the repository whose workflow signs (`--source-repository owner/name`, checked against the certificate), since a reusable workflow's subject is the same for every repository that calls it. The operator is told of each trust and untrust in the next nightly push, with the command that undoes it.

A trust is refused unless the images it covers verify first. `untrust` removes it and every verification that rested on it.

Signatures are checked on the way past the cooldown, not on a deploy. A digest a deploy approved shows `cooldown` even when its publisher signs it, until a trust that covers it verifies it (a trust verifies the approved digests it covers at once) or the nightly applies a newer digest whose signature verifies. So a Distroless image or base shows `cooldown` after its deploy and `verified` from its first signed update on.

**What is verified today.** Only images a trusted publisher signs with a keyless identity: out of the box, Distroless. Docker Official Images (`caddy`, `postgres`, `python`, `alpine`, `nginx` and the rest, Caddy's own image included) show `cooldown`, and that is the honest tier for them. Docker retired Docker Content Trust for the Official Images from 8 August 2025 (announced on Docker's blog on 29 July 2025), so `docker trust inspect` no longer works for them, and the full shutdown of Docker's Notary service is reported for 8 December 2026. Docker says a new signing scheme for the Official Images will come, but no keyless identity or key for them is published. Their BuildKit SBOM and provenance attestations record how an image was built; they are not a signature that says who published it, so the box does not treat them as one. When Docker publishes an identity, it can be added to the baseline (after a live `cosign verify`) or trusted by the operator.

**How a signature is checked.** The box's pinned cosign (`/usr/local/bin/cosign`, hash-pinned by `bootstrap/cosign.sh`) runs `cosign verify` with the issuer and subject regexp against `<repository>@<digest>`, never a tag. boxmunge then reads cosign's output and checks again that every signature listed is for that repository and digest, from that issuer, with a subject the regexp matches in full and, when the trust names one, from its GitHub source repository. A GitLab CI identity has no such pin here: a GitLab subject names the project's pipeline config (`ci_config_ref_uri`), and an included shared config is not told apart from the project's own, so trust such an identity only when the config it names is the publisher's own. cosign runs with a fixed environment and `SIGSTORE_NO_CACHE=true`, in a fresh, empty home directory made for that one check and deleted after it. No sigstore trust state is kept on disk for anyone to rewrite: the trust anchor is the root embedded in the hash-pinned binary, and every check refreshes the trusted metadata from the sigstore TUF repository.

**Egress.** A check reaches these places, which the box's firewall or proxy must allow (the standard `HTTPS_PROXY`/`NO_PROXY` variables are passed to cosign):

| Host | Why |
|---|---|
| the image's registry (`ghcr.io`, `gcr.io`, ...) | the signature is stored beside the image |
| `pkg-containers.githubusercontent.com` | where `ghcr.io` redirects image and signature layer downloads |
| `rekor.sigstore.dev` | the transparency log entry of the signature |
| `tuf-repo-cdn.sigstore.dev` | the sigstore trust root and keys (TUF) |

**When a check fails, nothing is trusted.** An unsigned image, another signer, or an unreachable host (cosign fails closed; an unreachable `tuf-repo-cdn.sigstore.dev` is reported by name) means the digest is not verified: in the nightly run it waits out the cooldown like any other, with "signature check failed: <first line>" in the push and a warning in the log, and `trust` is refused with cosign's words.

## Digest drift

Digest drift is a container of a service running an image the box did not approve:
not the local image `<repository>@<approved digest>` names. Something ran another
image: a `docker pull` and recreate by hand, or a start that bypassed the overlay
while a tag had moved. A service running its autofix patch runs an image the box
built on purpose, so a container on the patch's image is not drift; one on neither
image is. An approved image the local image store no longer has counts as drift
too, since the box cannot show that the container runs it.

Every container of the service counts, each replica and a stopped one too: a start
that bypasses Compose (a daemon restart under `restart: always`, or `docker
start`) runs the container's own image, not the overlay's. A `docker compose run`
one-off is not the service's and is left out. A service with no approved digest is
not drift; it is "not yet identified", which is `untrusted` too.

What happens:

- The service's tier is `untrusted`, "digest drift", in every view.
- The nightly container-update applies nothing to the whole target that night, and
  sends one push per drift (not one a night) naming the service, the running image
  and the approved digest. `supply-chain approve` and `skip-cooldown` refuse a
  project with drift.
- If the change was not intended, redeploy (the push names the command): the
  service goes back to its approved digest. If it was, the operator accepts it as
  the supervisor account:

```
sudo boxmunge-server supply-chain accept-drift myapp web --reason "hotfix pushed by hand"
```

`accept-drift` approves what the drifted service runs now (`how: accept_drift`),
only when the drift is exactly what the nightly push reported. A named service is
refused while another service drifts too, and an image with no registry digest for
the service's repository (built or loaded on the box) is refused, naming the
redeploy. Like `skip-cooldown`, it is govern and operator-only, and the service
stays `untrusted` until a later approval replaces this one.

## Supply-chain protection (release signing)

Every boxmunge release tarball's `SHA256SUMS` is keyless-signed by the GitHub Actions release workflow using Sigstore (Fulcio + Rekor). The upgrade shim verifies that signature against a pinned certificate identity (the release workflow of this exact repo, issued by GitHub's OIDC, on the tag of the very release being installed: `vX.Y.Z`, or `vX.Y.Z-rc.N` for a release candidate, so another release's signature never passes for it) BEFORE running `sha256sum -c`. cosign is hard-required: if it's missing, the upgrade aborts noisily rather than degrading to checksum-only. This breaks the circularity of "verify the tarball with a hash file pulled from the same release" — an attacker who replaces both files in lockstep can no longer pass verification without also forging a Fulcio certificate tying the signature to this repo's release workflow. An unsigned release (e.g. one where the cosign install step in CI failed) will be refused by the shim, not silently installed.
