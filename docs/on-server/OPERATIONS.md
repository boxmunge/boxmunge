# boxmunge Operations Guide

Step-by-step instructions for common tasks on a boxmunge-managed server.

All operations use boxmunge commands. For detailed help on any command, run `help <command>`. It
prints that command's usage and never runs the command.

---

## Deploying a New Project (Bundle)

The standard workflow for deploying a project from a bundle.

1. Build a bundle locally (generates a ULID if `id` is missing from the manifest):

   ```
   boxmunge bundle ./myapp
   ```

2. Upload the bundle to the server:

   ```
   scp -O -P 922 myapp-<timestamp>.tar.gz deploy@<host>:
   ```

   `bundle` names the file `<project>-<timestamp>.tar.gz`; 922 is the default SSH port (use the
   one chosen at install). Bundles land in the inbox automatically.

3. Verify the bundle arrived:

   ```
   inbox
   ```

4. Stage the project (deploys to `staging.<host>` for each manifest host):

   ```
   stage myapp
   ```

5. Verify the staged deployment works, then promote to production:

   ```
   promote myapp
   ```

   Or, if staging reveals problems, abandon it:

   ```
   unstage myapp
   ```

To skip staging and deploy directly to production:

```
prod-deploy myapp
```

---

## Deploying a New Project (Git)

For projects hosted in a git repository.

1. Register the project:

   ```
   add-git-project <name> <repo-url> [--ref REF] [--manifest PATH]
   ```

   For example:

   ```
   add-git-project myapp https://github.com/example/myapp.git
   ```

   `--manifest` takes a manifest in a subdirectory of the repository (see "A manifest in a
   subdirectory" below); the default is `manifest.yml` at the top.

2. Set what the box must supply: `secrets set myapp KEY=value` for each value. A git project has
   no bundle to carry `project.env`, and boxmunge does not copy a `project.env.example` from the
   repository (PROJECT_CONVENTIONS.md, "project.env").

3. Deploy the first release straight to production:

   ```
   prod-deploy myapp
   ```

   `stage` refuses a git project that was never deployed: staging is checked against production,
   and `staging.copy_data` copies production's data. Stage and promote the releases after it:

   ```
   stage myapp
   promote myapp
   ```

The repository's `boxmunge-scripts/` (smoke checks, a `pre_deploy` script) is copied into the
project directory at every checkout of a commit that has one, so nothing is placed on the server by
hand; a commit without one leaves the existing scripts in place.

Deploy a specific git ref:

```
prod-deploy myapp --ref v1.2.3
```

`prod-deploy` and `stage` fetch `origin`, then resolve the ref (`--ref`, else the manifest's `ref`,
else `main`) once, to a full commit SHA: a branch is origin's branch as just fetched (never a stale
local one), a tag is a tag, and a commit is named by all 40 characters. An abbreviated SHA, and a
name that is both a branch and a tag of origin, are refused (give the full SHA). The deploy then
checks that commit out detached in `repo/`; there is no `git pull`. Deploy state records the full
SHA. A deploy runs in the same install transaction as a bundle deploy (see "An interrupted or failed
install"), and its pre-deploy snapshot is taken with the running release's manifest before anything
is checked out.

`stage` of a git project checks the resolved commit out in a clone of its own in the slot
(`.releases/staged/release/repo/`), beside copies of the project directory's other release files
(`.env`, `project.env`, ...) and the staged commit's own `boxmunge-scripts/`; production's `repo/` and its `HEAD` never
move. `promote` then deploys exactly that SHA, even if the branch has moved since, and `unstage`
leaves production on its own commit. A `.gitmodules` is staged with a warning: submodules are
checked out in neither production nor staging. A commit whose `.gitattributes` assigns a `filter`
(Git LFS, for example) cannot be staged, because the staged checkout runs no filter drivers and
would not have production's files; nor can one with a symbolic link that resolves outside the
staged release. Deploy such a commit with `prod-deploy`. As a bundle may not ship a top-level
`*-staging` entry, a git stage is refused while the project directory holds one that is neither
production's data nor staging's copy: rename it.

boxmunge always runs git as the deploy user, also when a command runs as root (with `sudo`),
including the clone `add-git-project` makes, so the project tree it leaves is deploy's:
`repo/` must be deploy's, origin must accept deploy's SSH key or credentials, and git reads
deploy's own config and the system's (`/etc/gitconfig`), the same in the deploy shell and under
`sudo`. An upgrade's dry run and apply warn about each git project whose `repo/` deploy does not
own (one cloned, or fetched into, as root), naming the fix: `chown -R deploy:deploy <p>/repo`.

A git project deploys the `manifest.yml` at the top of its repository unless it was registered
with another one (a `manifest.yml` in a subdirectory, such as `deploy/uat/manifest.yml`). A
non-default path shows in `status` (a "Git manifests" section, present only when a project has one, and `git_manifest` in `status
--json`) and in `project-list` (`myapp (git: deploy/uat/manifest.yml)`); a project on the default
shows nothing new. `project.get` reports `git_manifest` for every git project (`manifest.yml` for
the default, null for a bundle project). A `project.env` committed in the manifest's folder is
never read: `prod-deploy` and `stage` print a NOTE naming it, and its values belong in the
`compose.yml` `environment:` or in `secrets set`.

A git project's `manifest.yml` and `compose.yml` are symlinks into `repo/`, so every deploy
reads the repository's files. boxmunge never writes them. When an upgrade raises the manifest
schema, a git project's manifest is migrated in memory each time it is read, and the upgrade
logs a warning and sends one alert (per schema change) asking you to set `schema_version` to
the current version in the repository. Nothing breaks in the meantime. If the repository's
manifest has no `schema_version` at all, the alert asks you to add one.

Upgrades by earlier releases replaced a git project's `manifest.yml` link with a regular file, after
which deploys read that frozen copy instead of the repository. `upgrade --dry-run`, `upgrade`
(once, with an alert), `check <project>` and `doctor` report such a project with the commands
that fix it. Compare the two files first, and re-link once the repository's file is the one to
use:

```
diff /opt/boxmunge/projects/myapp/manifest.yml /opt/boxmunge/projects/myapp/repo/manifest.yml
ln -sfn repo/manifest.yml /opt/boxmunge/projects/myapp/manifest.yml
```

### A manifest in a subdirectory

A repository that keeps one deploy definition per target (`deploy/uat/`, `deploy/prod/`) registers
each target as its own project, naming the target's manifest with `--manifest`:

```
add-git-project foo-uat https://github.com/example/foo.git --ref main --manifest deploy/uat/manifest.yml
add-git-project foo-prod https://github.com/example/foo.git --ref main --manifest deploy/prod/manifest.yml
```

- The file is always named `manifest.yml`. The path is relative to the top of the repository: at
  most 8 components of ASCII letters, digits, `.`, `_` and `-`, with no empty, `.` or `..`
  component, no component starting with `-` or ending in `.`, and no `.git` or
  `boxmunge-scripts` component.
- The manifest's directory holds the project's `compose.yml` (required) and its
  `boxmunge-scripts/`. Nothing is read from the top of the repository, and there is no fallback
  to a top-level manifest.
- Each target's manifest names its own project (`project: foo-uat`) and has its own `id`. A
  manifest that names another project is refused, naming both.
- The manifest is read from the cloned commit, not the work tree, and every directory on the way
  must be a directory in the commit: a symbolic link or a submodule at any component is refused,
  naming the component and the commit. A registration refused after the clone removes the clone,
  so the corrected command can run again.
- The path is recorded at registration, in the project's deploy state (never in the repository),
  and stays fixed. `<p>/manifest.yml` and `<p>/compose.yml` link to the target's files
  (`repo/deploy/uat/...`); a deploy or stage refuses a link to any other file. A commit that lacks
  the path is refused before anything changes, naming the path and the commit.
- Relative paths in the target's `compose.yml` resolve against the project directory, where the
  checkout is `./repo`, not against the directory holding the file: write `build: ./repo` and
  `./repo/deploy/uat/conf:/etc/app:ro`, not `./conf`. Registration warns about a relative path
  that is missing in the project directory but present in the target's directory, with the path it
  most likely meant. So a compose file with relative paths cannot be shared as-is between a
  `deploy/uat/` bundle and the git target.
- A `project.env` committed in the target's directory is not read. Registration prints a note when
  there is one: put configuration that belongs with the code in `compose.yml` (`environment:`),
  and values this box sets with `secrets set <project> KEY=value`.

Git or bundle? A git project deploys and stages any ref on the box, with no bundle to build or
upload; it suits a repository the box can fetch from. A bundle suits code the box cannot fetch, a
release built elsewhere, or a deploy definition that should travel as one tested archive.

---

## First Launch on a New Hostname

Caddy gets each host's certificate from Let's Encrypt the moment the site is loaded (promote,
prod-deploy), and Let's Encrypt validates by connecting to the address the public DNS gives for
the host. So switch DNS first, wait until it resolves to this box everywhere, then promote:

1. Point the host's records at this box: every `A` at its IPv4 address and every `AAAA` at its
   IPv6 address. Remove any `AAAA` left from the old hosting: Let's Encrypt prefers IPv6, so a
   stale `AAAA` fails validation even when the `A` is right. If the domain has `CAA` records,
   one must be `0 issue "letsencrypt.org"`.
2. Wait until DNS answers with this box. `domain www.example.com` says which project serves the
   name here; the DNS preflight says whether the world agrees:

   ```
   promote myapp --dry-run          # or: prod-deploy myapp --dry-run, stage myapp --dry-run
   ```

3. Promote (or prod-deploy). Within seconds `caddy-status` shows the host `issued`.

### The DNS preflight

`promote`, `prod-deploy` (including `--redeploy`) and `stage` (for the `staging.<host>` names)
check each manifest host before anything changes, and `--dry-run` runs the same check:

- three public resolvers (Cloudflare, Google, Quad9) and every authoritative name server of the
  host's zone are asked for its `A` and `AAAA` records, following a `CNAME`. Every address any of
  them returns must be this box's; the host must resolve at all;
- the nearest `CAA` records, if any, must let `letsencrypt.org` issue;
- a server that has no record for the host while another one has (a secondary name server not
  updated yet, a resolver holding a cached NXDOMAIN) is a refusal naming it: Let's Encrypt
  validates from several places, and one of them may ask that server;
- this box's addresses are the public addresses on its network interfaces, or exactly the list
  `public_addresses` in `boxmunge.yml` when set (for a box behind NAT or on a floating IP). It
  replaces the interfaces' addresses, so list the IPv6 address too if AAAA records point at it,
  and quote each one: `public_addresses: ["203.0.113.10", "2001:db8::10"]`;
- CAA must let `letsencrypt.org` issue with `http-01` or `tls-alpn-01` (a `validationmethods`
  naming only `dns-01` refuses), and an `accounturi` on it is warned about;
- the whole check takes at most 20 seconds per host and 60 seconds per command; a resolver that
  timed out is not asked again in the same check. A check that runs out of time is refused with
  one line, `DNS check timed out after ...`, naming the servers that timed out.
  `dns: {resolvers: ["9.9.9.9", "8.8.8.8"]}` in `boxmunge.yml` replaces the three public
  resolvers, for a provider that blocks one of them. Each address counts as a view of its own,
  even two of the same operator. A loopback address is refused (it is this box's own cache, not
  the public view); a private one is accepted with a warning on every check, as the check then
  sees that resolver's view.

A host that fails is refused, naming the record, what it points at and this box's addresses. A
server that does not answer is a refusal too, saying which: the check never passes without an
answer. A wildcard host is not checked (it needs a DNS-01 challenge, which boxmunge does not
configure), nor is a name Caddy issues from its own local CA (`localhost`, `*.localhost`,
`*.local`, `*.internal`, `*.home.arpa`, an IP address), nor anything on a box installed with
`--self-signed-tls`; the output says so.

A host behind a proxying CDN (Cloudflare's orange cloud, say) resolves to the CDN, not to this
box. List it in the manifest's `proxied_hosts` (each one also in `hosts`):

```yaml
hosts: [example.com, www.example.com]
proxied_hosts: [www.example.com]
```

For those hosts the preflight skips only the match against this box's addresses, and says so on
every run (`proxied (manifest proxied_hosts): address match not checked`); it still requires
the host to resolve at every server and checks CAA. Their staging names are treated as proxied
too. The certificate watch and `caddy-status` keep watching them: the origin still needs a Let's
Encrypt certificate, which Let's Encrypt validates through the CDN over HTTP-01, so the CDN must
pass `/.well-known/acme-challenge/` through on plain HTTP (an "always use HTTPS" rule breaks it).
Never put a CDN's addresses in `public_addresses`: they change, and the setting is box-wide.

`--dns-pending` goes ahead anyway, with the problems printed as warnings. The site is then served
without a valid certificate until DNS is right. Caddy retries the certificate by itself, after
1, 2, 2, 5 and 10 minutes and then less often, so it recovers once DNS points here;
`tls-log myapp` shows each attempt and `certs retry myapp` asks at once. A site that served
HSTS from its old hosting cannot be clicked through a certificate error in a browser that
remembers it, so the gap is a hard outage for those visitors.

### IPv6 and HTTP/3

boxmunge serves dual-stack (IPv4 plus IPv6) boxes. Caddy's published ports (80/tcp,
443/tcp, and 443/udp for HTTP/3) are on its own Docker network, `boxmunge-edge`. Only Caddy
joins it, and it is Caddy's top-priority (`gw_priority`) network. Install and upgrade make it
with `bootstrap/caddy-edge.sh`.

- **IPv6 on the edge network.** When the kernel has IPv6 on and Docker's `ip6tables` is on (the
  default since Docker 27), the network is dual-stack on the fixed ULA `fd62:6d65:6467::/64`.
  Docker then forwards IPv6 visitors to Caddy with their own address, as it does IPv4 visitors.
  CrowdSec judges and bans IPv6 addresses one by one, the dashboard's sign-in limit counts each
  IPv6 /64 on its own, and apps see the visitor's address in `X-Forwarded-For`. A ban is per
  address, and one /64 holds a vast number of them, so a client that rotates addresses within
  its /64 can get round a CrowdSec ban (the sign-in limit, kept per /64, still holds).
- **IPv4 only.** If the kernel's IPv6 is off, or `daemon.json` sets `"ip6tables": false` (or
  `"iptables": false`), the network is IPv4 only. Install says so, and no daemon setting is
  changed.
- **What does not change.** The ULA is not in CrowdSec's allowlist, except the network's
  gateway (`fd62:6d65:6467::1`, which is how a loopback check on `[::1]` reaches Caddy): install
  whitelists it and the box's own public IPv6 addresses (not IPv4: behind NAT one may be shared,
  and IPv4 hairpin traffic arrives from the private gateway, which CrowdSec's defaults already
  allow), so the box cannot ban itself over IPv6. If `ip6tables` is later turned off, IPv6
  visitors all appear as that gateway and so cannot be banned apart (or at all); the `ipv6-edge`
  warning covers this. The projects' shared `boxmunge-proxy` network is
  unchanged: apps get no IPv6.

`health` (`ipv6-edge`) checks the path on a box with a public IPv6 address: that Caddy has an
IPv6 address on `boxmunge-edge`, that `ip6tables` is on, and that `[::1]:443` answers. It warns
only when a site's AAAA record points at this box. A box with no public IPv6 address shows `ok`.

**UFW no longer filters IPv6 web traffic.** Once `boxmunge-edge` has IPv6, UFW stops applying
to IPv6 visitors on 80, 443 and 443/udp, exactly as it never applied to IPv4 ones: Docker
forwards them before UFW's input rules. A UFW rule that limited IPv6 web access (allowing only
some IPv6 ranges, or denying IPv6 on 80/443) stops working at the upgrade, without a word.
Restrict web access in the site's own Caddy config or the app instead (or in Docker's
`DOCKER-USER` chain).

**Router advertisements.** Creating an IPv6 Docker network turns on IPv6 forwarding
(`net.ipv6.conf.all.forwarding = 1`), and Linux ignores router advertisements on a forwarding
host whose interface has `accept_ra = 1`. On a box that learns its IPv6 default route from them
(many SLAAC VPSes), the route would lapse when its lifetime ran out, and the box would lose
IPv6. So before making the network, install checks the interface that holds the IPv6 default
route. If the route came from router advertisements (`proto ra`) and `accept_ra` is 1, install
sets it to 2 (accept them while forwarding), now and in `/etc/sysctl.d/90-boxmunge-ipv6-ra.conf`,
and says so. A static route, or `accept_ra` 0 or 2, is left alone. On a box where systemd-networkd
(or NetworkManager) handles router advertisements, the kernel's `accept_ra` stays 0 and the
service keeps the route; there is nothing to set. `health` (`ipv6-edge`) warns when a box with a
public IPv6 address has no IPv6 default route, and names both cases.

**The upgrade to 0.13.6** makes the network and recreates Caddy once, which refuses connections
on 80 and 443 for a few seconds. No other container restarts. If Caddy does not start on the new
definition, install puts back the one it ran before (`caddy/compose.yml.previous`), and the next
upgrade tries again.

- **UDP 443 already in use.** If something else on the host listens on UDP 443 (a WireGuard
  tunnel, another QUIC server), Caddy cannot publish HTTP/3. Install says so before touching
  Caddy, leaves Caddy running as it is, and notes the upgrade incomplete. Move that service, or
  turn HTTP/3 off in `boxmunge.yml` and run install again:

  ```yaml
  http3:
    enabled: false
  ```

  Caddy's generated `caddy/compose.override.yml` then publishes only 80 and 443/tcp
  (`ports: !override [...]`). Do not edit that file by hand: every install and image approval
  rewrites it. With HTTP/3 off, Caddy stops sending `alt-svc: h3` (the managed `servers` region
  limits it to `protocols h1 h2`), so browsers do not try UDP 443 at all.
- **No free Docker subnet.** The network takes its IPv4 subnet from Docker's default address
  pools. On a box where every range is in use (many project networks), install stops with a
  message naming `default-address-pools`. Removing networks needs root (the supervisor's shell): list them with `docker network ls`, then
  remove the ones you know are unused with `docker network rm <name>` (not `docker network prune`, which also removes the networks of
  paused or stopped projects),
  or add a range to `default-address-pools` in `/etc/docker/daemon.json`. Restarting Docker
  restarts every container, so do that at a quiet time. Then run install again.

**IPv6 added after install.** A box whose network was made IPv4 only, and which has since gained
IPv6, keeps working; `health` warns if an AAAA record points here. Recreating the network stops
Caddy for a few seconds, at a quiet time, and needs root (the supervisor's shell; there is no
boxmunge command for it):

```
docker compose -f /opt/boxmunge/caddy/compose.yml -f /opt/boxmunge/caddy/compose.override.yml down
docker network rm boxmunge-edge
docker network create --ipv6 --subnet fd62:6d65:6467::/64 --label com.boxmunge.network=edge boxmunge-edge
docker compose -f /opt/boxmunge/caddy/compose.yml -f /opt/boxmunge/caddy/compose.override.yml up -d
```

**HTTP/3, UFW and Docker.** Caddy advertises HTTP/3 (`alt-svc: h3`) and serves it on 443/udp
over both families.

- **UFW rules do not govern ports Docker publishes.** Docker forwards those ports (DNAT) before
  UFW's input rules apply. This is true on IPv4 always, and on IPv6 when `boxmunge-edge` has IPv6,
  which is new in 0.13.6. So closing 80, 443 or 443/udp in UFW does not close them for those
  visitors.
- **The `443/udp` rule.** Install adds it, and `health` (`ufw`) expects it. It is what admits IPv6
  HTTP/3 on a box whose edge network is IPv4 only, where IPv6 reaches Caddy through
  docker-proxy on the host.
- **CrowdSec's bans still apply.** They are enforced on the forward hook as well as the input hook,
  so they cover every path, one address at a time.

### Hosts behind a CDN: client addresses and CrowdSec

Behind a proxying CDN the address Caddy sees on the connection is the CDN's, so CrowdSec would judge
and could ban an address every visitor of every proxied host shares. `health` (`cdn-trust`) and
`doctor` warn while a project has `proxied_hosts` and no `cdn` block. Set it in `boxmunge.yml` (off
unless set):

```yaml
cdn:
  trusted_proxies: ["198.51.100.0/24", "2001:db8::/32"]   # the CDN's published ranges
  client_ip_header: X-Client-IP                           # the header it puts the visitor in
```

Ranges shorter than /8 (IPv4) or /16 (IPv6), such as `0.0.0.0/0`, are refused. Take both from
your CDN's documentation and keep the ranges current: they are box-wide, and a
request from outside them is never believed about its header. Then run
`sudo boxmunge-server _caddy-trust-apply` (install and upgrade run it too). It writes
`servers { trusted_proxies static ...; client_ip_headers ... }` into the Caddyfile's global options
between marker comments (with `trusted_proxies_strict`, so a header carrying several addresses
cannot let a client pick its own; validated, and put back if Caddy refuses it), and a CrowdSec allowlist of
the same ranges so the CDN's addresses are never banned. CrowdSec's parser reads Caddy's
`client_ip`, which is the visitor for a request from a trusted range and the connection's address
otherwise. Remove the block and run the command again to take the CDN lines out; the timeout-only region stays. The same
managed lines carry `timeouts { read_header 10s }` on every box: Caddy closes a connection whose
client takes longer than that to send its request headers.

### CrowdSec settings: allowlist and 401/403 tuning

Addresses this box never bans by itself (your office, a monitor) are one list, followed by both
CrowdSec and fail2ban (default: none). `server-setup` offers to put the address you connect from on
it (`--trust-ip <ip>` without a terminal). On a box already running, as supervisor:

```
sudo boxmunge-server trust-ip add 203.0.113.7      # also lifts a ban already on it
sudo boxmunge-server trust-ip list
sudo boxmunge-server trust-ip remove 203.0.113.7
```

Add only an address that is yours: everyone behind it is exempt, so not a VPN, a jump host or a
cafe. A home address can change; then remove the old one and add the new. fail2ban gets the list in
`/etc/fail2ban/jail.d/zz-boxmunge-trusted.local`, for `[DEFAULT]` and each enabled jail, together
with the `ignoreip` each already had. Run `trust-ip apply` after changing an `ignoreip`, or enabling
a jail that sets its own. If fail2ban
would lose an address that way, nothing is changed and the error names the jail.

`trust-ip` keeps the list in `boxmunge.yml`, where you can also edit it by hand, for a range say. It
covers every CrowdSec scenario, SSH brute force included. For CrowdSec it is a parser whitelist: it
does not stop decisions CrowdSec pulls from its central API (community blocklist, once this box is
registered with it: see "CrowdSec and its servers") or that someone adds with `cscli decisions add`.
An edit by hand does not lift a ban already in place (`trust-ip add` does; see "Locked out"):

```yaml
crowdsec:
  allowlist: ["203.0.113.7", "2001:db8::/48"]
```

Single addresses or ranges, nothing shorter than /16 (IPv4) or /32 (IPv6). After an edit by hand,
run `sudo boxmunge-server trust-ip apply` (install and upgrade run it too). If the block has comments
inside, `trust-ip add` and `remove` leave it alone and ask you to edit it by hand. Entries with host
bits set (`203.0.113.7/16`) are refused. For CrowdSec, `apply` writes
`/etc/crowdsec/parsers/s02-enrich/boxmunge-operator-allowlist.yaml` (removed when you remove the
`crowdsec` block; an empty `allowlist: []` is refused) and, whatever the list, tunes the generic
brute-force rule for `POST` requests answered 401 or 403 from one address: the bucket holds 30
failures and drains one every 10 seconds, so a burst of more than 30 trips it (CrowdSec's default
capacity is 5), and the ban is 10 minutes instead of 4 hours. It does this with a boxmunge-owned
file in place of the hub's `http-generic-bf.yaml` symlink and a marked block at the top of
`/etc/crowdsec/profiles.yaml`. CrowdSec is reloaded (`systemctl try-reload-or-restart`, so a stopped
daemon stays stopped and reads the files when it starts) only if something changed. `profiles.yaml` is a dpkg conffile: a Debian CrowdSec
update that ships a changed one is held by unattended-upgrades at the conffile prompt. When you
resolve it by accepting the packaged version, boxmunge's block is gone: run
`sudo boxmunge-server _crowdsec-apply` again. As a result `cscli collections list` shows
`crowdsecurity/base-http-scenarios` as "tainted"; that is expected, and hub updates to those three
scenarios do not reach the box. To lift a ban see "Locked out: CrowdSec banned your address".

On a plugin's dashboard host, Caddy leaves out of its access log every request the gate's
forward-auth has let through. A signed-in owner's dashboard gets the plugin API's ordinary 4xx
answers (a missing item, a refused action), and those must never count toward a ban. Every request
the gate refuses, and every request to the auth host, is still logged and seen by CrowdSec.

### CrowdSec and its servers

CrowdSec detects and bans from this box's own logs; it does not need CrowdSec's servers to do
that. boxmunge's own calls to those servers come only from the installer's hub step (`crowdsec-acquis.sh`,
which runs `boxmunge.crowdsec_online_run` on every install and every upgrade that runs
`install.sh`), and only for what the box still needs:

- the hub index (`cscli hub update`) and the collections boxmunge relies on
  (`crowdsecurity/linux`, `crowdsecurity/sshd`, `crowdsecurity/caddy`), from CrowdSec's hub
  (`hub-cdn.crowdsec.net`, data files from `hub-data.crowdsec.net`; CrowdSec 1.4.6's `cscli` asks
  `version.crowdsec.net` which hub branch to use before each of these). A collection is missing
  when its file in `/etc/crowdsec/collections/` is; boxmunge does not ask CrowdSec what is installed;
- the registration with CrowdSec's central API (`cscli capi register`, `api.crowdsec.net`), on a
  box whose CrowdSec the installer set up. Debian's package registers during its own installation
  unless `/etc/crowdsec/online_api_credentials.yaml` already holds something, and a refusal there
  failed the whole install, so `crowdsec.sh`, before it installs the package, writes a one-line
  comment to that file when the file is missing or empty. Until the hub step registers, CrowdSec's central API is off: the
  daemon logs "Communication with CrowdSec Central API disabled from configuration file" and makes
  no call there, so the box neither receives the community blocklist nor reports what it detects.
  A file with credentials, or a comment of your own, is left alone (to opt out, see Debian's
  `/usr/share/doc/crowdsec/README.Debian`). On a fresh install the first hub step reinstalls
  `crowdsecurity/linux` and `crowdsecurity/sshd` from the hub as the installer always did, and
  until then CrowdSec runs on the items Debian's package enables from its own copy of the hub.

What a registered CrowdSec shares with the central API is described in
[What boxmunge sends home](#what-boxmunge-sends-home).

**Rate limiting.** CrowdSec's servers refuse a client that calls them too often (an HTTP 403),
for example a CrowdSec restarting in a loop or many installs behind one address, and by CrowdSec's
own guidance a client that keeps calling while refused may stay refused longer. So each run of the hub step makes one attempt,
stopping at the first step that fails. A failure (rate limited, the servers unreachable, or any
other error) is not an install failure: the run prints one notice saying what failed, what is
still to do and when boxmunge asks again, and records it in `/opt/boxmunge/upgrade-root/crowdsec-online.json`
(root's). No run calls CrowdSec's servers before the time recorded there: 90 minutes after the
first failure, 6 hours after the second, 24 hours after the third and each one after it. A record
boxmunge cannot read makes it wait 24 hours from the record's last change. A record dated in the
future (a clock that was or is wrong) is re-dated to the run that finds it, with the 24-hour wait,
so no wait is longer than that. Two installer runs at once do not both call: the second skips the
step. While a record exists, or the step did not run to the end, the installer does not record its fingerprint, so the next upgrade runs `install.sh`, and the hub step,
again; re-running the installer by hand (`sudo bash boxmunge-install.sh`) after the recorded time
retries too. A successful attempt removes the record. If the record cannot be written (a full or read-only disk, say), the next upgrade calls CrowdSec's servers again, once per run, until it can be. Retrying sooner gains nothing: the run
before the recorded time skips the step, and calling while refused may make the block last longer.
A registration still pending is dropped when `online_api_credentials.yaml` no longer holds
boxmunge's placeholder (checked again right before `cscli capi register`), so credentials or an
opt-out you write meanwhile are never overwritten.
If you know the block is over, the supervisor user may delete the record and re-run the installer.

**Degraded states.** While steps are pending, `health` warns (`crowdsec-online`) with what is
pending and when the next attempt is allowed. Without `crowdsecurity/caddy` the installer's check
that a Caddy access line reaches CrowdSec's HTTP scenarios may fail; it then prints `DEGRADED`
with `cscli explain`'s output instead of failing the install (with the collection installed, that
check failing still fails the step). The items Debian's package enables include the HTTP
scenario the check uses, so on a box set up from Debian 13's package the check passes without it.

**Restarts after a crash.** Each start of a registered CrowdSec calls its central API, so a crash
loop must not restart it every few seconds, and it must not stop restarting either (a log flood
that keeps hitting the memory bound would then switch detection off for good).
`crowdsec.service.d/boxmunge-limits.conf` sets `RestartSec=10s`, `RestartSteps=10` and
`RestartMaxDelaySec=1h`, with systemd's start limit off (`StartLimitIntervalSec=0`): the first
automatic restart comes after 10 seconds and each later one waits longer, reaching one hour after
ten restarts, so a sustained loop settles at one start an hour and never gives up. The delay
counts systemd's automatic restarts (`NRestarts`), which a start by hand resets, as do the
installer's and the log retention's restarts. `health` warns (`crowdsec`, `crowdsec-online`) while
CrowdSec waits to be restarted; `sudo journalctl -u crowdsec` says why it failed, and
`sudo systemctl restart crowdsec` starts it at once.

### When a certificate does not arrive

```
caddy-status                     # each host: issued, obtaining, missing, invalid, unreachable
tls-log myapp                    # Caddy's attempts for the project, with each error
certs retry myapp                # once DNS points here: ask Caddy again now
```

`caddy-status` shows each served host as a client sees it on `127.0.0.1:443`: `issued` (issuer and
expiry), `obtaining` (Caddy holds the host's issue lock), `missing` (no certificate yet),
`invalid` (expired, for another name, untrusted) or `unreachable` (Caddy does not answer). For a
host without a valid certificate it adds the last obtain error from the project's TLS log (24
hours) with its time. It reads the lock files' times through `docker exec`, never a certificate or
key file. `--json` gives the same data. It exits 1 when a host has no valid certificate or
something could not be read.

`prod-deploy myapp --redeploy` does not retry a certificate: the site config is unchanged, and
Caddy ignores the reload of an unchanged config, so an obtain that is waiting keeps waiting.
`certs retry myapp` is the way:

1. it probes the project's hosts; with all of them issued there is nothing to retry;
2. it runs the DNS preflight on the failing hosts (refused unless `--dns-pending`): retrying while
   DNS points elsewhere only spends Let's Encrypt's allowance;
3. it allows one retry per 15 minutes on the whole box, whichever project asks: each forced
   reload gives every name on the box without a certificate an attempt, and Let's Encrypt
   allows 5 failed validations per name per hour. A reload that fails does not count;
4. it forces a Caddy reload (`caddy reload --force`) and watches the hosts for up to 2 minutes,
   then reports each one issued (issuer, expiry) or still failing with its last error. It exits 0
   only when every host has a valid certificate.

The forced reload restarts in-flight issuance for every name on this box that has no certificate
yet, other projects' too (each gets an immediate attempt). Sites that have a certificate are
untouched: no new issuance, no restart, no dropped connections. The action API runs it as
`project.certs_retry`; MCP has the `certs` tool.

Let's Encrypt is Caddy's only certificate issuer (`cert_issuer acme` in `caddy/Caddyfile`). With
a ZeroSSL fallback, an order ZeroSSL told to wait could hold a host's issue lock for hours, past
the point where DNS was right and Let's Encrypt would have issued. Caddy's Let's Encrypt account
has no contact address: boxmunge asks for no email address, and Let's Encrypt needs none.
Boxes installed with one had it removed at upgrade, with the ACME accounts Caddy stored for it
(every one except `default`), and Caddy restarted once. If that restart failed, the upgrade
leaves `caddy/.contact-restart-pending` behind and every later install run restarts Caddy until
one succeeds; restart it yourself as supervisor (`sudo docker restart boxmunge-caddy`) and the
next run removes the file. While Caddy holds ZeroSSL certificates, or a site file still sets an
email address, the accounts are left and Caddy is not restarted; the upgrade output says which.

The health tick probes every production host the same way every 5 minutes. A host with no valid
certificate (missing, expired, for another name, or no handshake) for more than 15 minutes is
alerted once per project, priority 1, with the DNS preflight's verdict and these commands, and
reminded every 24 hours while it lasts; a host that recovers and fails again alerts afresh. When
no host answers at all, Caddy itself is down: one alert for the box instead. A valid
certificate with under 14 days left is alerted too (Caddy renews 30 days ahead, so its renewal is
failing). `health` shows all of it in the `certificates` row (a warning, never an error).
Without Pushover configured nothing is sent (the `alerts` row says so).

A host that was on a ZeroSSL certificate before Let's Encrypt became the only issuer keeps it,
but Caddy cannot renew it now: certmagic renews only from its configured issuers' storage. It
gets a Let's Encrypt certificate when Caddy next starts. The upgrade lists such hosts, and
`caddy-status` marks them; once their DNS and CAA allow Let's Encrypt, restart Caddy before the
expiry it shows (as supervisor: `sudo docker restart boxmunge-caddy`).
The smoke test cannot see this: it runs inside the project's container, without TLS.

---

## Staging a Project

Staging deploys a project alongside production at `staging.<host>` (each manifest host), allowing verification before promoting.

Stage the project:

```
stage myapp
```

`stage` refuses a `compose.yml` that pulls services in through `include:` or
`extends: file:`: it rewrites bind mounts to `-staging` copies only in
`compose.yml` itself, so those services would share production's data. Move
the services into `compose.yml` to stage them.

Staging is served at `staging.<host>` with the project's secrets, so it is protected before it
goes up, and `stage` says which way next to the URLs (`Staging is protected by ...` or `Staging is
NOT protected`). Staging never uses `caddy.override.conf`, so the access rules an override holds do
not apply to it. A project that has an override is therefore refused by `stage`, changing nothing,
unless staging is protected some other way:

- set both `STAGING_AUTH_USER` and `STAGING_AUTH_PASS` (`secrets set myapp ...`): the generated
  staging site then asks for that basic-auth login. Setting only one of them, or leaving one empty,
  refuses every `stage` of the project, with or without an override;
- or write `caddy.staging.override.conf` in the project directory: it is used verbatim as the
  staging site, read under the same rules as `caddy.override.conf` (a regular file of at most 1 MB
  inside the project, operator-placed, never shipped in a bundle), and counts as the protection.
  Name `staging.<host>` in it and proxy to the `<project>-staging-<service>` aliases;
- or pass `--public-staging` (the `public_staging` API parameter, govern tier; the MCP stage tool has none) to stage it publicly on
  purpose.

A project with no override and no staging credentials is staged as before, unprotected.

A pause or a quarantine takes the project's staging copy down too (`unstage`'s teardown,
production's data untouched): staging runs the same code with the same secrets, so it does not stay
up beside a project that is down. A stage made while the project is quarantined, to test a fix, is
scanned before it starts and is left up. The scan also looks at a running staging copy: one whose
images carry a known-exploited finding is taken down and alerted, and production is not quarantined for
it. A copy staged with `--allow-security-regression` is judged like any other: the scan still
takes it down. A copy the scan cannot judge (scanner failure, an image gone) is left up and
alerted once per cause.

After verifying the staging environment:

- **Promote** -- deploys the staged release to production (production's containers are recreated),
  then tears staging down:

  ```
  promote myapp
  ```

- **Unstage** -- tears down staging, production unchanged:

  ```
  unstage myapp
  ```

The staged release lives in its own tree, `.releases/staged/` (the slot), and staging runs from
there: `stage` never writes production's files, and production's running containers are only
stopped for a `staging.copy_data` copy, then started again. A stage that fails, first or re-stage,
is torn down completely. `promote` deploys the staged release (never a newer bundle that arrived in
the inbox meanwhile). `unstage` takes staging down and drops the slot; if it cannot remove the
staging containers it keeps the slot, records why, and prints the commands to finish by hand.

`promote` is an ordinary production deploy whose release is the staged one, in the same install
transaction as `prod-deploy`. A `promote` that fails before any production container is touched (a
failing `pre_deploy` hook) leaves the install open, as a failed `prod-deploy` does, and the stage as
it was: rerun `promote`, or deploy a fix. Once it has started the staged release's containers,
production runs that release even if a later step fails (`compose up` errors part-way, Caddy
rejects the site, smoke fails): the error says `production now runs <ref>` and what `rollback`
would do, and the displaced production release becomes the previous release, exactly as after a
failed `prod-deploy`. `rollback` returns to it with the data snapshot taken (with production's own
manifest) before the promotion. The stage is then marked retired, so it is never promoted twice;
staging is left up and `unstage` removes it. If staging cannot be torn down after a successful
promotion, `promote` exits 1 and asks you to run `unstage`. A promote that is killed is finished by
running `promote` again, which resumes the install from where it stopped (after the switch it
does not run the `pre_deploy` hook again or take a new snapshot). If the switch had already ended,
the rerun only tears staging down, and still exits 1 with the rollback options if the switch failed.
The `Promoted` log line and `promote` webhook go out once per promotion, however often it is rerun.
A killed `unstage` is likewise finished by running it again.

`prod-deploy` and `rollback` work while a release is staged; staging is left as it is, and the
next `promote` keeps whatever production then runs as its previous release. Before anything
changes, each proves production's next release shares nothing with staging (as `stage` does,
below) and refuses with "Nothing was changed" if it would. Such a release whose `compose.yml` uses
`include:` or `extends: file:` cannot be checked this way and is refused: unstage first, or move
those services into `compose.yml`. A git project's `prod-deploy` and `rollback` check the commit
from a scratch clone of it, so they are refused for a commit `stage` would refuse (a filter
attribute, a link out of the tree).

Staging and production share no Docker resource. Before installing anything, `stage` resolves
staging from the staged release, and production both as it runs and as it would run once the
release is promoted, with `docker compose config` (`-p myapp` and `-p myapp-staging`). It refuses
if staging would share a volume, network, network alias or bind-mount source with
either, or build an image tag production runs, and if a service needs an `env_file` that does not
exist (staging could not start: create the file, for `secrets.env` with `secrets set`, or mark it
`required: false`). It checks again before starting anything. The staging copy of
`compose.yml` drops explicit volume and network `name:` lines (validation only allows the project's
own name, which Compose would choose anyway) and `ports:`. Bind mounts of release
code and configuration (`./appconfig:/etc/app:ro`, config and secret `file:` entries) work in both
environments without copying any data: production mounts its project directory's, staging the
staged release's own in `.releases/staged/release/`.

The staged release lives in `.releases/staged/`, so the project directory stays production's and
production starts as usual during a stage (upgrade restarts, container updates, `recover`,
`resume`, `security resume`, `restore`).

A bind mount, config or secret file in a data directory (any directory a release has mounted
read-write) or another server-owned entry (`data/`, `secrets.env`) points staging at the entry's
`-staging` copy in the project dir: `./uploads/img` becomes `<project>/uploads-staging/img`,
an absolute path. Staging never reads
production's copy, so a config or secret `file:` in a data directory (`./data/key.pem`) must exist
in staging's copy (`./data-staging/key.pem`): `stage` copies it with `copy_data`, and without
`copy_data` refuses, naming the file to put there. Such a file may not sit in a directory a service
of the release mounts read-write: a container could replace it with a symlink to any host file,
which Docker would mount on the container's next start, so validation refuses it (SECURITY.md,
"Project isolation").

Staging builds from the staged release. A `build` context, `dockerfile` or additional context
that names release code by absolute path in the project dir (`<project>/src`) is staging's
staged copy of it; one in a data directory or another server-owned entry, or one in `.releases/`
or `repo/`, is refused. So is an absolute `dockerfile` in the project when the context is not:
use paths relative to the release. `stage` also checks what each build input resolves to (with
`${VAR}` filled in) and refuses one in the project dir outside the staged release.

Two behaviour changes in 0.11.0:

- staging's copy of a nested data mount moved: `./data/db` used to become `./data/db-staging`
  (inside production's `data/`), and now becomes `./data-staging/db`. The old copies are not used
  any more. Nor are the old `-staging` copies of release code (`appconfig-staging`): staging now
  mounts the staged release itself. `unstage` lists any of either it finds, with the command to
  delete them, but does not delete them itself: inside production's data directory boxmunge
  cannot tell them from the app's own files, and a code copy may hold what an operator put there;
- `stage` refuses a service that mounts the whole project directory (`.:/app`), which staging and
  production cannot each have a copy of. Mount the subdirectories the service needs instead.

After `prod-deploy`, `promote`, `rollback`, `stage`, `resume` and `recover`, boxmunge waits for the app
before it judges the smoke test: about 90 s at most for containers that declare a `healthcheck`, then, while the
smoke test fails and some service has none, retries for about 60 s. A container that has exited for good or
reports unhealthy ends the wait at once, and one that keeps restarting for 30 s does too; the smoke test then runs once, and a passing
result still passes, with a warning that names the service (PROJECT_CONVENTIONS.md, "When the smoke test
runs after a start").

Each environment mounts its own release's `boxmunge-scripts/`: production's smoke checks run the
project directory's, staging's the staged release's, so a smoke check that only the staged release
passes does not fail production. Production switches to the new scripts when `promote` installs
them. The `.releases/live-scripts/` copy boxmunge 0.10.1 mounted for production is removed after
production's next full start once no container mounts it.

Staging keeps its own data between stages. To start it from a copy of production's, set
`staging: {copy_data: true}` in the manifest. `stage` then:

1. stops the previous staging (re-stage) and creates the new one without starting it;
2. pairs every data store the staged release mounts with production's store of the same name:
   named volumes (including `writable.persistent` ones), bind-mounted data paths and config or
   secret files in data directories, taken from the release production actually runs, not the
   staged one;
3. checks every production source exists (a missing volume is never created empty) and refuses if
   any staging container is running;
4. stops production's running containers, empties each staging destination completely (hidden
   files included; a staging copy of the wrong type, such as a directory where production has a
   file, is removed with a `NOTE`), copies production's data in, and starts production again whatever happened,
   even if it was interrupted. If production cannot be started again, `stage` fails with
   `PRODUCTION IS DOWN` and the `docker start` command to run. If `stage` itself was killed during
   the copy, the slot's `production_stopped` marker names the containers it stopped: the next health
   check (or `stage`, `unstage` or `recover`) starts them again and alerts, and the health check
   never applies its critical stop while the marker stands. After such a start the health check runs
   smoke on its next run; while an install is open it reports the
   install instead and starts nothing. A start that keeps failing is reported on every run and
   alerted once per error. If the slot's `meta.json` cannot be
   read, the health check cannot tell, so it reports the project `CRITICAL`, alerts once and leaves
   production alone: run `recover <project>` (it starts production with its compose files), then
   `unstage <project>`. `unstage` and a new `stage` replace such a slot, and with it any marker;
   each logs a warning and sends a priority-1 alert naming `recover <project>`. `pause` takes the
   stop over (`resume` starts production);
5. starts staging only after every copy succeeded.

The copies run in the data helper, a short-lived container from the box's own `boxmunge-system`
image (`boxmunge.invalid/system/system`, never pulled) running as root with no network, a read-only
root filesystem and only the capabilities a copy needs, so owners and 0600 files carry over;
production's stores are mounted read-only. A symlink on the way to a store or a copy (for
example `data-staging/a` pointing elsewhere) makes `stage` refuse the copy before anything is
written; remove the link and stage again. If that image is missing, `stage` says to build it with
`docker compose -f /opt/boxmunge/system/compose.yml build`. On a box with user-namespace remapping, a
single-file store directly in the project directory (`./app.db`) is refused before anything stops:
mount a directory holding the file instead (`./db/app.db`).

If the staged release renames a store (production uses `pgdata`, the staged release `newdata`),
`stage` refuses until the manifest says where the data comes from:

```yaml
staging:
  copy_data:
    sources:
      newdata: pgdata   # staged store: production store
      cache: null       # not copied: staging keeps its own
```

Name a volume as `compose.yml` names it, a `writable.persistent` entry by its `name`, or a bind
mount as `./path`. A staged store with no production counterpart is left as staging has it, as
long as every production store is copied somewhere. If a copy fails, production is started again,
staging is not started and the stage cleans up like any failed stage; run `stage` again to retry
(each destination is emptied first) or `unstage`. With `copy_data` set but nothing to copy, `stage`
fails rather than staging on stale data.

`unstage` (and `promote`, which ends with it) removes `-staging` copies of data directories the
production release no longer mounts, logging each one; copies of directories production still
mounts are kept for the next stage. Staging's named volumes are kept. Only staging's own copies
are ever mounted or removed: the copy of an entry production mounts or records as data, or one the
staged slot records that staging created. A `-staging` entry in the project dir that is neither
(release code an older bundle shipped, or an operator's) makes `stage` refuse a release that would
mount it ("is not staging's copy"), and `unstage` reports and leaves it. Rename it in the release.

A stage that fails after installing its release (staging containers fail to start, the staging data
copy fails, Caddy rejects the staging site) cleans up after itself: staging containers, the staging Caddy site and compose files are
removed and the production release's files are put back. `unstage` removes whatever a stage left
behind even if that stage never got as far as recording itself active, so it can always be used to
clean up; with nothing staged it reports `No staging found` and exits 1. If the staging containers
cannot be removed (Docker errors), nothing else is removed: the staging compose files and site stay,
the staging state records `cleanup_incomplete`, and running `unstage` again retries.

Staging is useful for:
- Verifying a new bundle before it goes live
- Testing configuration changes in a production-like environment
- Checking that routing and TLS work correctly

---

## Updating an Existing Project

Upload a new bundle and stage or deploy:

```
scp -O -P 922 myapp-<timestamp>.tar.gz deploy@<host>:
stage myapp
promote myapp
```

For git-based projects, deploy fetches origin and checks out the commit the manifest's `ref`
names now:

```
prod-deploy myapp
```

Promoting, or deploying, recreates production's containers through Compose: expect a restart's
worth of downtime. A `stage` with `staging.copy_data` stops production for the copy.

`stage`, `prod-deploy` and `promote` build `build:` services on the current digest of each base
image (`FROM`). Before the build, the box asks each base's registry which digest its tag names
now (no pull), and the generated overlay pins the build to exactly that digest (a BuildKit named
context), so the build runs on the base the box records. A base image that has not changed is not
downloaded again, and the build cache holds. A base image that cannot be read from its registry
(unreachable, rate-limited, credentials refused, or no such image) fails the deploy before
anything is built or started. `--no-pull` builds each base the box's local image store has
(`docker image ls`) from the store instead, unpinned, and asks the registry only for a base the
store does not have (a base a pulling build fetched is not put there), which it pins. A service whose `FROM` names an image only this
box has sets `build: {pull: false}` in `compose.yml`. `promote` builds on exactly the bases its stage
pinned (see below), so a base image that moved between `stage` and `promote` changes nothing: stage
again to test the newer base. A base the stage left unpinned (`base not tracked`, or built from the
store) is built in the stage's own mode: with `--pull` only if the stage pulled, and never when
`promote --no-pull` is given. `rollback` builds on the bases its target recorded.

A build without `--pull` (`promote --no-pull`, `promote` of a `stage --no-pull`, and `rollback`)
needs no registry for a recorded base the local image store holds at that digest under the tag its
`FROM` names: it is built from the store. A recorded base the store does not hold at that digest
(a pulling build does not put its bases there) stays pinned, and BuildKit fetches it by that digest
from its registry; the command prints which, base by base. A target recorded before digests were
builds from the local image store, as before (CVE_POLICY.md, "Base images and the build cache").

### What a deploy records: the approved digests

A deploy runs the images its release names at once, and records their digests as approved in
the project's supply-chain ledger (`state/supply-chain/ledger/<project>.json`): `prod-deploy`,
`rollback` and the install that resumes one as `deploy`, `promote` as `promote`, and a digest
the release writes itself (`image: postgres:16@sha256:...`, or a `FROM` with a digest) as
`compose`. A deploy is never held by the cooldown (`security.cooldown_hours`), a first deploy of a
new project included: the cooldown holds only unattended changes (the nightly container update,
the base-image rebuild, autofix catching up with upstream). `stage` runs the digests it resolved
in staging, records them in the slot (`.releases/staged/image-digests.json`) and approves nothing.
The `promote` that follows runs and approves exactly those digests and bases, and resolves nothing
again, so a tag that moved since the stage changes nothing (stage again to test the newer image).
`promote` refuses a slot without that record (staged before boxmunge 0.12, or the file removed)
and names `stage <project>`.

Each switch also records its release's digests in the deploy state
(`state/deploy/<project>.json`), and the history entry the next switch adds keeps them. `rollback`
runs and approves the digests its target ran, not what a tag the releases share names now; its
plan says so ("Images: the digests it ran"). A target deployed before digests were recorded has
none, and the plan says its images are read from the box's local image store, as before.

- A registry service runs `<repository>@<digest>`: the digest its compose file writes, or the
  one its local image records after the deploy pulled the images that were missing. A redeploy
  pulls only missing images (`--policy missing`), so it never fetches a tag that moved: that is
  the nightly container update's job, under the cooldown.
- A registry service whose compose ref (and so its repository) is the one its ledger entry
  records keeps its approved digest when the box has that image: the nightly container update
  pulls the approved digest by digest and leaves the tag where the deploy found it, so a
  redeploy (or a deploy that changed something else) must not run the tag's older image again.
  The deploy prints, per service, `keeps the approved sha256:...` or `resolved from the tag
  <ref>` with the reason (no approved digest yet, the ref changed, or a WARNING that the approved
  image is not in the local image store, in which case it runs and approves what the tag names).
  A deploy moves a service to another digest when its compose ref changes (a new tag, or a
  digest written in compose.yml); the nightly update moves it under the cooldown's rules. To run
  the image a tag names on the box now instead, write its digest in compose.yml
  (`image: <ref>@sha256:...`, from `docker image inspect <ref>`) and deploy. This applies to a
  `prod-deploy` and a `stage`, which resolve their digests; a `promote` or `rollback` runs the
  digests it recorded. On the containerd image store, a kept image must be the one the ledger
  recorded; any other is confirmed with the registry, as below.
- An image with no registry digest for its repository (loaded with `docker load`, or built on
  the box under a registry name) cannot be identified, so the deploy is refused before anything
  starts. Run `docker pull <image>`, then the deploy again. On Docker's containerd image store
  (`docker info` shows `io.containerd.snapshotter`), a loaded or built image records a local
  digest under the registry's name too, so the deploy asks the registry whether it serves that
  digest (one manifest read, no pull). It does not ask again for a digest the ledger already
  approves for that same image, so an offline or `--no-pull` redeploy works. If the registry
  serves another digest, the deploy is refused in the same way. If it cannot be reached
  (network, rate limit), the deploy is refused saying so: check the network or retry.
- Each registry base of a build service is recorded as resolved before the build. A `FROM` the
  box cannot pin is printed as a WARNING and is not recorded (`base not tracked`); the build
  resolves that base itself, with `--pull` in a pulling deploy. That is a `FROM` with a build
  ARG that has no value in the build (`FROM ${BASE}` without a default or a `build.args` value),
  a remote build context, or a base built from the local image store (`--no-pull`, a `rollback`,
  or `build: {pull: false}`): a pin would make the build fetch it from its registry.
  The ledger keeps the list (`untracked`), and `security <project>` shows each such base as an
  untrusted base, "base not tracked", with the reason. A base built from the local image store
  keeps the entry an earlier deploy recorded for it. A `FROM` that names one of the build's own
  `build.additional_contexts` is that context: a `docker-image://<image>@<digest>` one is recorded
  as the release's own digest (`compose`), any other kind (`service:`, a directory, a URL) is not
  tracked. A pinned build that builds on a not-tracked one through a `service:` context is built
  with it, with `--pull`.
- Every later start of the project (a restart, `resume`, an upgrade) runs those approved digests,
  and refuses an overlay that does not.

A `stage` takes its bundle out of the inbox, as a deploy does. A `prod-deploy` that finds no new
bundle refuses and says what to run: `promote` for a staged release, or upload the bundle again.
To deploy the installed release again on purpose (for example, to rebuild it on fixed base
images), run:

```
prod-deploy myapp --redeploy
```

A git project has no inbox, so `--redeploy` is refused for it, and the refusal prints the command
that does the same: deploy the installed commit again by naming it with `--ref` (or deploy whatever
its `ref` names now with a bare `prod-deploy myapp`):

```
prod-deploy myapp --ref <deployed commit SHA>
```

A redeploy checks the release as strictly as a new deploy: a release that this boxmunge's rules
refuse (one deployed by an older version, say) has to be fixed and uploaded again (a git project:
fixed in the repository and deployed). `--redeploy` does not take a bundle waiting in the inbox
(it says so), and an install left open is finished first.

A release that stops bind-mounting a data directory (say `./uploads`) does not delete it: the deploy
keeps it and prints `WARNING: uploads/ holds data but this release's compose.yml does not mount it
read-write`. Once neither the running release nor the rollback target needs that data, delete it on
the server as root (`rm -rf /opt/boxmunge/projects/myapp/uploads`, and its `uploads-staging` copy if
there is one). Until then, a bundle that ships an `uploads/` of its own is refused.

---

## Previewing Changes

Before deploying, preview what would change:

```
diff myapp
```

This compares the project directory's files with the newest bundle in the inbox (or the one
`--ref` names: a bundle name or a prefix of its timestamp), and says whether the Caddy config and
Compose overlay would change, without making any changes. It works on bundle projects only: for a
git project it reports that the inbox holds no bundle.

---

## Managing Secrets

Secrets are managed via the CLI. Two scopes are available:

### Project-level secrets

```
secrets set myapp DATABASE_URL=postgres://...
secrets get myapp DATABASE_URL
secrets list myapp
secrets unset myapp OLD_KEY
```

Project secrets are stored in `secrets.env` and injected into the project's containers.

`secrets set myapp KEY` (no `=`) takes the value from stdin instead: at a terminal it asks
without echo, otherwise it reads all of stdin, less one trailing newline (a second line is
refused, not dropped; empty stdin is refused, so an empty value is sent as an empty line).
The value is then in no command line, so `ps` on the box does not show it, and nor does
the deploy shell's command string. `KEY=VALUE` puts the value in the command line of the
`boxmunge-server` process while it runs. The client's `boxmunge secrets set` always sends
the value on stdin. Either way it is stored in plain text in `secrets.env`.

Keys must be environment-variable names (letters, digits and underscores, not starting
with a digit). Values may contain spaces, tabs, `=` and any printable text, but not
newlines or other control characters, which would add lines to the env file. Either
violation is refused with an `ERROR:` and nothing is written. Store a multi-line value
(a PEM key, say) base64-encoded and decode it in the app.

Values are literal: the container receives exactly what you set, and `secrets get`
prints exactly that. `$`, `${VAR}`, ` # `, quotes, backslashes and leading or trailing
spaces are not interpreted. The one value Compose's env-file format cannot carry
literally is one that ends in an odd number of backslashes or has an odd number of
backslashes right before a `'`; `set` refuses it (base64-encode it instead).
Concurrent `set`/`unset` calls on the same scope are serialised, so none is lost.
boxmunge needs Docker Compose 2.35 or newer (older releases cannot run its compose validation):
`install.sh` refuses to install or upgrade with an older one, and `doctor` reports it.
Upgrade with `apt-get install --only-upgrade docker-compose-plugin`.
It needs Docker Engine 28.0.0 or newer too (older engines ignore the `gw_priority` that keeps
a routed service's name lookups on its own project's networks first), refused and reported the
same way, with the command for this box: `apt-get install --only-upgrade docker-ce docker-ce-cli
containerd.io` for a Docker from Docker's apt repository, or, for one from elsewhere (Debian's
`docker.io`, which that command skips), the steps that add Docker's repository and install from
it. The repository installs its current release, possibly a newer major (29.x, with containerd
moving from 1.7 to 2.x): read Docker's release notes first, and run it at a quiet time, since it
restarts the Docker daemon and every container with it. Until then the box installs no boxmunge
release, security releases included.

Secrets set by boxmunge before literal values were stored unquoted, and Compose
interpreted `$`, ` #`, surrounding quotes and spaces in them. Such a value is left
exactly as stored, so containers keep receiving what they did, until you set it again.
`secrets list` and `secrets set` warn which keys these are, and `secrets get` on one
fails, showing the stored text: check what the app expects and `secrets set` it.
(`STAGING_AUTH_USER`/`STAGING_AUTH_PASS` are read, and printed by `get`, as before, so
stage keeps working.) An old value whose quote does not close exactly at the end of its
line can make Compose read the following lines into it. While one exists, other writes
to that scope are refused, since they could alter what containers receive; the error
lists each such key with the `secrets unset`/`secrets set` commands that clear it, one
at a time.
Keys stored before key names were validated (`MY-KEY`, `app.key`) are kept too, since
Compose still passes them on; `list` warns about them. Set the value under a valid name,
update the app, then remove the old one by its exact name: `secrets unset myapp 'MY-KEY'`.

The deploy shell parses each command with shell-style quoting. A command with an
unbalanced quote is rejected (`ERROR: cannot parse command`) rather than guessed at, so
quote a value containing spaces as a whole: `secrets set myapp 'GREETING=hello world'`.

### Host-level secrets

Shared across all projects on the host:

```
secrets set --host PUSHOVER_TOKEN=abc123
secrets get --host PUSHOVER_TOKEN
secrets list --host
secrets unset --host OLD_KEY
```

**Note:** `project.env` ships with the bundle and contains non-secret configuration (a git project sets such values with `secrets set`). `secrets.env` is managed by the CLI and contains credentials. Do not confuse the two.

---

## Managing the Inbox

Bundles uploaded via scp land in the inbox automatically, renamed to
`<project>-<timestamp>.tar.gz`. Use the legacy scp protocol (`scp -O`): SFTP, which OpenSSH 9+ uses
for plain `scp`, is disabled for the deploy user because sftp-server cannot be confined to the inbox.

`prod-deploy` and `stage` take the project's newest bundle, or the one named with `--ref` (the full
bundle name, or a prefix of its timestamp that matches exactly one bundle). A bundle belongs to a
project only when its name is exactly `<project>-<timestamp>.tar.gz`, so deploying `foo` never picks
up a `foo-bar` bundle. Once a bundle is deployed or staged it moves to `inbox/.consumed/`, together
with that project's older bundles. A bundle that fails validation stays in the inbox.

List bundles in the inbox, or one project's (`--json` for machine-readable output):

```
inbox [<project>] [--json]
```

Remove every bundle in the inbox, or one project's, including ones not deployed yet (it asks first
unless `--yes`):

```
inbox clean [<project>] [--yes]
```

---

## Checking Health

Run one project's smoke tests, inside each running container of every service with a `smoke`
script (it also prints the services whose security profile is off or overridden). It writes no
health state; `--json` prints the result as JSON:

```
check myapp
```

The deploy shell's `health` shows the checks that need root, such as `platform-files` and
`backup-signing`, from root's health record (see Health checks below); no sudo is needed.

The `gate` check runs when UI setup has recorded `config/ui.json`. Without that
record it skips, including during upgrade probation: the gate sources installed
on every box do not require a running gate. With the UI configured, a missing,
stopped or restarting `boxmunge-gate` is an error.
If Docker was stopped and started by hand and the gate's unit is enabled but down, root's health check starts it again every 5 minutes, three tries per release (not during boot, while Docker is down or an upgrade or `ui` command runs, or for a gate that is disabled or masked, as after `ui teardown`; a plain `systemctl stop boxmunge-gate` is undone by the next tick); once the tries are used up the row gives `sudo systemctl restart boxmunge-gate.service`.

Run health checks for every registered project:

```
check-all
```

View a dashboard of all projects and their current status:

```
status
```

Get the same dashboard as machine-parseable JSON:

```
status --json
```

Below the table, `status` lists the projects autofix touched: `autofixing: patching <CVEs>`
while a patch runs, and `patched: running image differs from the release (N packages upgraded
for <CVEs>, since <date>)` once one runs, with the next step (bring the fix into the repo, then
deploy). `--json` has `patched` and `autofixing` on every row, null when they do not apply. See
"CVE Policy" below.

A project that has a staged release but has never been deployed to production shows as
`STAGED (not live)` (`"raw_status": "staged"`), and below the table `status` names the next step
(`next_step` in `--json`, null on other rows), from the staged release's state: when it is ready,
`promote <project>` puts it live, or upload a new bundle and run `prod-deploy <project>`; when the
stage did not finish, stage again or `unstage <project>`; when a promote did not finish, run
`promote <project>` again. A staged release that cannot be read shows the project as `ERROR`.
A project with only a directory (secrets set, nothing deployed or staged) shows as
`PRE-REGISTERED`. A project that was deployed but whose `manifest.yml` is gone shows as `ERROR`.

Health checks also run automatically every 5 minutes via a systemd timer. Failures trigger Pushover alerts after the configured threshold.

A project whose manifest or state files cannot be read does not stop the others being checked.
`check-all`, `backup-all`, `status` and `health` print an `ERROR:` line naming the project and the file, write
an error entry to the operational log, and carry on with the rest of the fleet. `status` shows the
project as `ERROR` (`"raw_status": "error"` with an `error` field in `--json`) and exits 1.
This includes a quarantine record (`state/deploy/<project>.quarantined.json`) that is not JSON or
lacks a field boxmunge writes (`quarantined_at`, `cve_id`, `severity`, `effective_severity`,
`explanation`, `image_ref`): `status`, `security` and `security <project>` all name the file in
an `ERROR:` line and exit 1, where `status` used to show the row with `-` placeholders. A scan
does not rewrite an existing record, and lifting the quarantine needs the restart policies it
holds, so repair the file or restore it from a backup.
`check-all` exits at least 1, and records an unreadable manifest in the project's health state so
the normal threshold alert fires with the cause. `check-all` also reports a host config
(`boxmunge.yml`) that cannot be loaded at all (missing, not YAML, no `hostname`), exits at least 1
for it since alerts cannot be sent without it, and still runs the checks. A config that loads but
holds a wrong setting does not change its exit code: see
[A wrong setting in boxmunge.yml](#a-wrong-setting-in-boxmungeyml).

The project registry, `state/projects.txt`, holds one project name per line. Every line is checked
as a project name when it is read. A line that is not one (`../etc`, a reserved name such as `caddy`
or `<x>-staging`) is reported as `projects.txt:<line>` with the reason. The nightly `security scan`
still scans every valid project, then alerts on the bad line and exits 1; `security`, `health` and
`doctor` name it too. Every valid project keeps working: deploys, stages and the other per-project
commands only ask whether their own name is registered, and `project-add`, `project-delete` and
`project-forget` keep the bad line as it is when they rewrite the file. Listings (`project-list`,
`projects.list`) fail naming the line rather than list the registry with it left out. Correct or
delete the line as root.

Names `boxmunge` and `boxmunge-*` already in the registry remain manageable. New
registrations in that namespace are refused. Health leaves its status unchanged and adds
an optional migration recommendation for each existing registration. Upgrade readiness
also recommends a planned move; for aliases, it blocks only an exact collision between a routed
production or staging alias and an actual platform container name, naming the project,
service and conflicting name. Follow the service-rename steps it prints, or the planned
project migration in PROJECT_CONVENTIONS.md. Keep the old signed snapshots: they remain
bound to the old project name. Nothing renames an existing project automatically.
Deploy and stage recheck exact aliases, and plugin installation
checks existing production and staging aliases before publishing the plugin. An ordinary
project whose name equals a platform Compose project (such as `boxmunge-gate`) is refused
at readiness, registration, deploy and stage. Move it to a different project name using the
printed migration steps; do not run Compose down or project-delete on that shared name.

An alert counts as sent only when Pushover accepts it. If it is not delivered, the health check logs why (an `error` entry when the config cannot be read or the Pushover request fails, a `warn` entry when Pushover is not configured) and tries again on the next 5-minute tick until it gets through. Without Pushover keys the `warn` entry is written at most once a day, because the retry would otherwise repeat it every tick; `health` reports the missing keys as the `alerts` warning for as long as they are missing. The same applies to the critical alert for a stopped project and to the RECOVERED notice. Find these entries with `log --component health`.

### Protection tiers

`status` shows, per project, how many services are untrusted (the `SUPPLY CHAIN` column, `N/M
untrusted` or `M protected`; the count per tier is `supply_chain` in `--json`). `security
<project>` shows each service's tier, its approved digest, whether a newer digest is soaking (and
when it clears), soaked (the next container-update applies it) or pending approval, a digest that
failed to apply, and why it has that tier (`supply_chain` in `--json`). A compose-only service
is counted like any other; one that only the ledger still names (neither the manifest nor the
compose files declare it any more) is marked "no longer declared" and not counted. Caddy has a
tier too, in the `supply_chain.summary` action. The tier is derived from the digest ledger and the supply-chain decisions; nobody sets it:

| Tier | Meaning |
|---|---|
| `verified` | The approved digest passed the signature check of a publisher the box trusts for it (the shipped baseline, a host trust or the project's), named with the trust's decision id. |
| `pinned` | The digest changes only by a decision: a pin, the project's manual update stance, a digest written in compose.yml, or `container_updates.enabled: false`. A newer digest shows as soaking, then as pending once soaked, and the why says which hold applies (`pinned` or `manual update stance`). `cooldown_hours: 0` does not change it. |
| `cooldown` | A new digest waits `security.cooldown_hours` after this box first sees it, then the nightly container-update applies it. |
| `built` | The box builds the image (a `build:` service, or one autofix patched). Not a problem: each base shows its own tier, and the counts include the bases by tier. |
| `untrusted` | Nothing protects the next change: the service is not yet identified (no approved digest recorded), its digest drifted, the operator skipped the cooldown or accepted a drift, or `cooldown_hours` is 0 for a service the cooldown would otherwise protect. |

A floating tag (`:latest`, `:edge`, no tag) is flagged next to the tier; it does not change it.
Digest drift is read live from Docker, in one read of every container for the whole view: a
service any of whose containers (a stopped one too) is on another image than its approved
digest's shows `untrusted`, "digest drift". A running
service the ledger has no record of is `untrusted`, "not yet identified", never shown as
protected. Both views read `boxmunge.yml` for the host's cooldown and container-update settings. A
supply-chain fault (that file, or a project's ledger or decisions file, cannot be read; Docker
cannot be asked about digest drift; or a container of the target was created from an image the
local image store no longer has, which the error names: redeploy the project, or remove a
stopped one with `docker rm` as the operator) never
hides anything else: `status` keeps the row's state and quarantine details, shows `ERROR` in
the `SUPPLY CHAIN` column, names the file below the table and in an `ERROR:` line on stderr
(`supply_chain_error` in `--json`, and in `status.get`), and exits 1;
`security <project>` shows the `ERROR:` line in its Supply chain block, the rest of the view
unchanged, and exits 1.

### Caddy's digest

Caddy runs the digest this box approved for it, never whatever its tag names now.
`/opt/boxmunge/caddy/compose.yml` names the tag (`caddy:2-alpine`); the generated
`/opt/boxmunge/caddy/compose.override.yml` (root:deploy, 0640, do not edit) names
`docker.io/library/caddy@<approved digest>`, from Caddy's ledger
(`state/supply-chain/ledger/caddy.json`). Compose merges the override into every command run in
`/opt/boxmunge/caddy` that names no file; a command that names files names both:

```
sudo docker compose -f /opt/boxmunge/caddy/compose.yml -f /opt/boxmunge/caddy/compose.override.yml up -d
```

Every install and upgrade runs the seed (`boxmunge-server _supply-chain-caddy-seed`, as root)
before it starts Caddy. On a fresh install nothing is approved yet, so it approves the release
floor, the digest the release ships in `caddy/floor/compose.yml` and records in its SBOM
(`how: floor`); the bootstrap's first Caddy start already runs that digest. An upgraded box keeps
the digest its Caddy runs. A release that moves Caddy to another tag approves that tag's floor.
Then the seed writes the override. If it cannot (an unreadable ledger, say), the install fails
with an `ERROR:` naming the file, and the Caddy already running keeps running.

### Grandfathered digests

Before the seed, every install and upgrade runs `boxmunge-server _supply-chain-grandfather` (as
root). For each running registry service, Caddy's and every project's production, that its
ledger has no entry for, it records what the container runs. Nothing is pulled, stopped or
restarted, nothing but Caddy is checked over the network, and it is safe to run again. Each service is recorded in one of these ways:

- On Docker's classic image store, the registry digest the running image carries is recorded as
  approved (`how: grandfather`). So an upgraded box keeps the Caddy digest it runs on the
  classic store, and on containerd when Docker Hub confirms it (below); otherwise Caddy moves to
  the release floor.
- On the containerd image store, a locally built or loaded image carries a local digest under
  the registry's name, and only a registry read could tell it apart. So every project's
  registry service is recorded as not yet identified. Caddy is the one service checked over the
  network: one read of `docker.io/library/caddy@<digest>` from Docker Hub. If Docker Hub serves
  that digest, it is approved (`how: grandfather`). If the read fails or returns another digest,
  Caddy is not yet identified, the seed approves the release floor, and the install prints a
  `WARNING:` naming why and notes the step.
- An image with no registry digest for its repository (loaded with `docker load`, or built on
  the box under a registry name) is recorded as not yet identified, and so is one with several
  digests and nothing to choose between them. That night's container-update identifies each one
  recorded as not yet identified.
- A digest the compose file writes is recorded `how: compose`, as a deploy records it.
- Build services and autofix-patched images are not registry images and are skipped.

The command lists, each with its reason, every service it did not record (replicas running
different images, a reference that does not parse, a build under Compose's default
`<project>-<service>` name): a redeploy identifies them.

An entry it wrote itself (`how: grandfather`) is refreshed to whatever the service now runs,
whatever moved it: a rollback and a second upgrade, a hand `docker compose up` that pulled a new
image, or a change of image store. A grandfathered approval was never an operator's or a
deploy's decision, so it does not hold the service back. Moving the daemon from the classic
store to the containerd store gives every image a new ID, so on the next run each grandfathered
project entry drops to not yet identified until the nightly identifies it again (Caddy is
probed, as above). Any other entry is never changed. One that disagrees with what runs is
printed as a `WARNING:`, and the next start runs the approved digest.

Run by hand, the command then renders the compose overlay of each project whose ledger it
changed (under the project's lock; nothing is started), and Caddy's override. A project the
upgrade would leave alone (an open install, a compose file or override this release refuses) is
not rendered and is named: redeploy it. Under the upgrade shim, install.sh passes `--no-render`,
because the shim's `upgrade --apply` regenerates every overlay after the slot swap.

A project whose lock is held is waited for, up to 60 seconds in all across the run. One still
busy after that is not an error: a `WARNING:` names it, says it keeps running unchanged on its
tags (nothing is quarantined or blocked), and that tonight's container-update records its
digests, or, if container updates are disabled for it, `boxmunge prod-deploy <project>
--redeploy`. The command exits 4, and the install notes the step as incomplete so that its next
run retries it.

A target it cannot record (Docker cannot be asked, its ledger is corrupt) is named in an
`ERROR:` line, the others are still recorded, and the install notes the step as incomplete and
carries on. To record it at once, fix the cause and run:

```
sudo boxmunge-server _supply-chain-grandfather
```

### Container updates and the cooldown

The nightly maintenance run's `container-update` (as root) moves each registry service of Caddy
and of every enrolled project to a newer digest only once it has waited out the first-seen
cooldown. For each target it:

1. checks for digest drift: a container running an image the box did not approve. A drifted
   target changes nothing tonight (even when the registry cannot be reached: drift needs none),
   and you get one normal-priority push per drift, not one a night, naming the service, the
   running image and the approved digest, with both ways out: if the change was intended,
   accept it as the supervisor account with
   `boxmunge supply-chain accept-drift <project> <service> --reason "..."`; otherwise run the
   redeploy command it names (for Caddy, the `docker compose ... up -d` above). A new drift,
   or the same one after it was resolved, pushes again. Every container of the service counts,
   a stopped one too: a start that bypasses Compose (a daemon restart under `restart: always`,
   or `docker start`) runs its own image, not the overlay's, so its drift is pushed and blocks
   the target like a running one's.
2. asks the registry which digest each service's tag names now (`docker buildx imagetools
   inspect`, with root's registry credentials; nothing is pulled). A service whose compose.yml
   names a digest itself is not asked: only a deploy moves it. A plugin is a project whose
   compose.yml the plugin lifecycle writes: a registry plugin names its pinned digest, which
   each install, `ui enable` and dashboard update records as approved before it writes the file
   (a ledger that cannot be written refuses the install and leaves the running plugin alone), so
   a plugin the platform moved to a new release is not drift. Before step 1, the nightly also
   brings each registry plugin's approval to the digest root's `plugins.yml` pins (logged as
   "plugin ledger refreshed to its pinned digest", with the old and new digest), never to what
   a container runs; when `plugins.yml` and the plugin's compose.yml pin different images it
   warns and changes nothing (`sudo boxmunge-server plugin heal` publishes the registered
   release again). A source-built plugin runs a local
   image ID that no registry serves, so it is neither asked nor pulled. When the registry cannot be
   reached, is rate-limited or answers anything but a digest, that target fails with
   `probe_failed: <the registry's error>`: nothing is pulled, recorded or recreated, the other
   targets carry on, and `last_status` in `state/container-updates/<target>.json` says `failed`.
3. records each digest it sees with the times this box first and last saw the tag name it, in
   the target's ledger (`state/supply-chain/ledger/<target>.json`). The first time is the
   cooldown's clock: no publisher timestamp is trusted.
4. identifies a service not yet identified (no approved digest) by pulling the digest its tag
   names and comparing image IDs with the running container: the same image is approved
   (`how: grandfather`) and the overlay is written again to run it by digest; another image only
   starts its cooldown, like any new digest. A service approved with no image recorded (Caddy
   as a fresh install's seed leaves it) has the image its container runs recorded on its first
   run, when that is the approved digest's image; nothing is pulled for it.
5. applies a digest once `security.cooldown_hours` have passed since it was first seen (less one
   hour of slack, so the next nightly run applies it rather than the one after: with the nightly
   timer a new digest lands 24 to 48 hours after its publisher pushed it at the default of 24).
   The newest digest that has soaked is applied, even when a newer one is still waiting, but
   only one that stayed published: the box saw its tag still name it at or after the end of its
   cooldown (the tag still names it, or a later run saw it past the window). A digest the tag
   stopped naming earlier (pointed there around one run and moved away, or served that way to
   this box alone) is never applied. Nor is any digest of a tag that names a new digest every
   night: none is seen through its cooldown. Either way the push line says "the tag moved on
   before <digest> finished its cooldown; nothing applied", once per digest (the run after its
   cooldown would have ended; never when the tag is back on the approved digest), and the
   service's soak state is `moved_on` while no newer digest the tag names is soaking. To take such a tag's digests: trust the publisher's signature (a verified digest
   applies the night it is seen), pin the service and `approve` a digest, or follow a less
   volatile tag. A new
   digest whose publisher the box trusts for that image (see "Trusting a publisher" below) is
   checked with cosign first: when its signature verifies it is applied the same night
   (`how: verified`) and the service's tier is `verified`. When the check fails (an unsigned
   image, another signer, the sigstore TUF repository unreachable) the digest waits out the
   cooldown like any other, and the push shows "signature check failed: <cosign's first line>"
   on its line.

Applying pulls `<repository>@<digest>`, so no tag ever moves, then runs the image-user check, the
pre-update backup (when the project has one), approves the digest in the ledger
(`how: cooldown`), renders the project's `compose.boxmunge.yml` (Caddy's
`compose.override.yml`) from the ledger, recreates through the start checks and waits for the
services to be healthy. A digest that does not come back healthy is marked failed in the ledger
and is never offered again, nor is any digest the box saw before it (a tag flapping between two
images cannot bring back one that failed); with `container_updates.strategy:
rollback_to_previous` the previous approval is put back, rendered and recreated (Caddy too),
with `leave_broken` the target stays on the new digest. A Caddy recreate that failed stops the
run before the projects; a Caddy failure that changed nothing (a probe failure, drift) does not.

Before it approves, the run writes `state/supply-chain/inflight/<target>.json`: the approvals it
replaces. A healthy run or a finished rollback removes it. If the run is killed or interrupted
in between (a SIGTERM during the health wait, say), the record stays, and the
`container-updates` health check says "an update of <target> was interrupted at <time>". The
next `container-update` of that target puts the previous approvals back, renders and recreates
on them (from local images; nothing is pulled) and waits for health, before anything else. It
keeps a digest's failure if its health check had already failed, and reports `interrupted: ...
restored <digest>` (never as digest drift), adding when the restored images did not come back
healthy. That run changes nothing more; the following night's run goes on as usual. A service a
deploy, promote or decision approved since, or one no longer in the ledger, is left as it is
("superseded by deploy at <time>; nothing restored"): a stale record never overwrites a newer
approval, and one with nothing left to restore is simply removed. A run killed while
`leave_broken` was recording a failure is rolled back by the next run, the safe side. A service
that was not yet identified goes back to its tag, which must still name the image it ran;
otherwise the run fails with the redeploy command.

A service pinned with a supply-chain pin is not moved: its newer digest is listed as pending. A
service running an autofix patch keeps running its patch: its upstream digest is approved (when
that is the only change, nothing is recreated and no backup is taken), and the nightly autofix's
upstream catch-up that follows moves it once the image is clean.

Only digests first seen after the one a service runs are candidates, with the cooldown off too. After a deploy or rollback
puts a service on an older digest, the newer digests the box has seen become candidates again,
and the nightly run moves it forward once they have soaked. To hold a version, pin it.

The run ends with one quiet "Supply chain tonight" push in plain words, grouped by what happened:
"Could not check" (the probe failed; retried next night, or run `container-update <project>`),
"Held" (a newer image waits behind a pin or the manual update stance; `supply-chain approve
<project> <service>` applies it), "Updated", "Waiting" (soaking, with when it is applied),
"First seen" (the images running now were recorded as the approved baseline; nothing changed),
and which signature checks failed, then any notes. Each group says whether anything is needed
from the operator, and the first line says so for the whole night ("No action needed." or
"Action may be needed"). A group lists at most three services, then "and K more", and image
codes are the first 12 characters of the digest. A night with none of those sends nothing. Project
publisher trusts and untrusts not yet told come in a quiet push of their own, "Publisher trust
changed". `container-update --dry-run` prints each
target's plan and pulls, records and recreates nothing (a service not yet identified is not
pulled to identify it), also for a target the probe or drift blocks. A paused project gets the
same plan in the log; it is not in the nightly push, which lists only what the real run saw.

To change the cooldown, set `security: {cooldown_hours: <hours>}` in `boxmunge.yml` for the host.
A project's manifest may set `security.cooldown_hours` only to lengthen it: the longer of the two
applies. Shortening it, or turning it off, is the operator's, in `boxmunge.yml`. A deploy, stage
or promote refuses a manifest value below the host's, naming both, and `validate` reports it. A
release installed before 0.12 with a lower value keeps the host's cooldown, and `status` and
`supply-chain` print a WARNING that the project's value is ignored. It is a whole number from 0 to
72. `0` in `boxmunge.yml` turns the cooldown off for every project that does not set a longer one:
the newest digest seen is applied the same night, and the tier of every service it would have
protected shows `untrusted`. Above 72 is refused: past about three
days, waiting costs more than it protects (SECURITY.md#cooldown). The cooldown holds only
unattended changes: `prod-deploy`, `stage` and `promote` run the images they name at once.

### When a base image moves

A build service's registry bases (each registry image its build uses that a deploy pinned,
recorded in the project's ledger under `bases`) are judged by the same nightly run. They are its
`FROM` images, the images a `COPY --from=`, `ADD --from=` or `RUN --mount=...,from=` names (not a
stage or the build's own context; pinned, like a `FROM`, by a BuildKit named context of that
ref; the Dockerfile's own `ONBUILD` triggers included, though not those inside a pulled base
image's config, which the box cannot see; a `--from` holding `$` is not tracked, as BuildKit does
not expand it), and its BuildKit frontend (`# syntax=<ref>` at the top of the Dockerfile, or
`build.args.BUILDKIT_SYNTAX`; pinned as `BUILDKIT_SYNTAX: <repository>@<digest>` in the overlay,
and always resolved from its registry, never from the local image store, as BuildKit does). They
are judged for every project it updated that ran to its
end (a build-only project too), after the project's registry services and before its nightly
autofix: each tracked base's tag is asked for its digest (no pull), a new digest is recorded
with when this box first saw it, and it waits out `security.cooldown_hours` like a registry
service's. Never judged, so never the cause of a rebuild: a base the Dockerfile or the build's
own `additional_contexts` pins (it is the release's own), a base the last release took from the
local image store (`--no-pull`, `build: {pull: false}`) and one it could not resolve (an `ARG`
with no value, a remote context); `security <project>` shows those as "base not tracked".
Nothing is judged while an install of the project is open ("bases: not rebuilt: an install is
open" in the nightly push). A probe that fails rebuilds nothing; its push goes out once, until a
night judges the bases again.

Once a base's new digest has soaked, the installed release is built again on it, through the
deploy path: the build, the deploy guard's scan, the user decisions, the start, the smoke
checks. It is the release already installed, never a new one: a bundle project's release in
its project directory, a git project's installed commit SHA (never its ref, which may name a
newer commit). The rebuild pulls nothing by tag: each tracked base is built on the digest the
cooldown passed, every other tracked base on its approved digest, and an untracked base only
from this box's local image store, as its release was built. An untracked base the store does
not have, an untracked frontend, or one the box cannot check (an `ARG` with no value, a remote
context), refuses the rebuild, naming it: run the redeploy command the push names. The rebuild skips the DNS preflight (it
changes no host, so a resolver blip cannot fail a digest). No new rebuild starts once the
nightly autofix window has closed; the next night picks it up. Like any deploy, every rebuild
takes the release's pre-deploy data snapshot (when the project has backups configured; a git
rebuild takes it through its install, each time) and runs the release's `deploy.pre_deploy`
hook, unattended, before its start. A rebuild is refused while any install of the project is
open, an operator's included. The switch drops the project's
autofix pins, as any release switch does; autofix patches the rebuilt image again after its
next scan. On success the base is approved `how: cooldown` in the ledger, and the "Supply chain
tonight" push lists the rebuild.

On a failure the new digest is marked failed and not tried again (a newer digest of the tag
will be, once it has soaked), and a push says what failed:
- Before the start (the build, a known-exploited CVE the deploy guard refuses, a refused user
  decision): production runs as it did; the push names the redeploy command
  (`prod-deploy <project> --redeploy`, for git `prod-deploy <project> --ref <installed SHA>`),
  which builds on each base's current registry digest. A git rebuild's own install is
  abandoned at once while its pre-deploy hook has not run. Past the hook it stays open, starts
  are refused, and an urgent push says so first, with that install's ways out (finish it, or
  roll back to the release it replaced with the data snapshot it took).
- After the start (the smoke test failed): under `container_updates.strategy:
  rollback_to_previous` the release is rebuilt once more on the bases it ran before and their
  approvals are put back; under `leave_broken` it keeps running on the new base. An urgent push
  says which. While the release runs on the failed base, no single command puts the previous
  one back: `prod-deploy --redeploy` builds on the tag's current digest (still the failed one
  while the tag names it), and `rollback` returns to the release before this one with that
  release's older data. The push gives the exact way instead: pin each base in its Dockerfile
  (`FROM <ref>@<previous digest>`) and deploy that release.

No start builds an image (`--pull never --no-build`): if a rebuilt image is later removed from
the store, the next start of its service is refused and names the redeploy, which, as an
explicit deploy, resolves each base afresh rather than waiting out the cooldown.

One build resolves each `FROM` ref once, so a ref two build services share moves only when both
move to the same digest: one whose new digest is still soaking holds it back for both, and the
push says so. Only `security.update_stance: manual` holds a base: every build service's moved
base is then listed as not rebuilt until approved (`(manual update stance)`), and nothing is rebuilt for
it. `supply-chain pin` holds registry services only; it refuses a build service. `container_updates.enabled: false` (in
`boxmunge.yml`, or a project's manifest) turns the rebuild off with the rest of
container-update; a dry run (`container-update --dry-run`) does not judge bases.

### The supply-chain command

`supply-chain` shows every registry service's protection tier and lets you decide about its
digests. The views are read-only; each decision is an audited action, written to
`state/supply-chain/decisions/<project>.json` with your reason and who made it.

```
supply-chain                         # Caddy and every project, then the tier counts
supply-chain myapp                   # one project
supply-chain myapp --json            # the supply_chain.project result (no project: .summary)
```

Each service line gives its tier (see "Protection tiers" above), approved digest, soak state
(`moved_on` included, see above)
(soaking with when its cooldown clears, soaked, or pending a decision), a digest that failed to
apply, and why. A target whose records cannot be read is named in an `ERROR:` line and the view
exits 1; the others are still shown.

**Hold a service: pin, approve, unpin.** These run in the deploy shell and as MCP tools (an
agent may make them: a pin only holds a service, and approve applies only a digest that has
already waited out the cooldown):

```
supply-chain pin myapp db --reason "hold postgres until the migration ships"
supply-chain approve myapp db        # apply db's soaked pending digest now
supply-chain approve myapp           # every held service's
supply-chain unpin myapp db          # back under the cooldown
```

A pinned service stays on its approved digest: the nightly container-update records a newer one
and lists it as pending instead of applying it. `approve` asks the registry what the tag names
now (no pull), then applies the digest the nightly run would have applied were the service not
held (the newest that has soaked), through container-update's own path: pull by digest, the
pre-update backup, recreate, health check, rollback. A digest still soaking is not pending, so
pin then approve is no way round the cooldown. `approve` refuses a service that is not pinned
(container-update applies its digests itself), and refuses, naming what resolves it, a project
not deployed yet, with container updates off, quarantined, paused, migrating or stopped by the
health monitor, an interrupted update, a registry it cannot reach, and digest drift.

Each runs as a job (see "Jobs") under the project's lock: the command prints `job <id> queued`,
follows its output, and exits 0 when it succeeds, 1 when it fails or is refused (`ERROR:`), 2 on
a usage error. Ctrl-C stops following, never the job.

**Set aside a control: skip-cooldown, accept-drift (operator only).** These weaken the
cooldown or the drift check, so only the supervisor account runs them, as root. The deploy shell
refuses them wherever the options sit (as it refuses any `--host`), they are not MCP tools, and
an agent is refused:

```
sudo boxmunge-server supply-chain skip-cooldown myapp --reason "the fix for CVE-..."
sudo boxmunge-server supply-chain skip-cooldown myapp db --reason "..." --digest sha256:<64 hex>
sudo boxmunge-server supply-chain accept-drift myapp web --reason "hotfix pushed by hand"
```

`skip-cooldown` applies now the digest the cooldown holds for the service (or for every soaking
service that is not pinned): what the views and the alerts showed, with no new probe. With
`--digest` (and a service) it applies only if that is still the digest held. On a
CVE-quarantined project it approves the digest and pulls it, starting nothing: then
`security resume myapp` rescans and lifts the quarantine only if the new image clears it.
`accept-drift` approves the digest a drifted service runs now (or every drifted service's), only
when the drift is exactly what the nightly push reported; a named service is refused while
another one drifts too. Both run inline in your session (never queued) under the project's
lock, print `... done (ran inline as the supervisor account; never queued)`, and leave the
service `untrusted` until a later approval replaces the one they made.

**Trusting a publisher: trust, untrust.** A trusted publisher's signed digests skip the
cooldown, the same night; on a held service (a pin, or the manual update stance) it is pending
for `approve` instead, as any digest is. A trust names the publisher, its keyless signing identity (the OIDC `--issuer`, a
`--subject-regexp` anchored `^...$`, in RE2 syntax) and the images it may vouch for
(`--match-prefix`: a repository prefix ending in `/`, or one full repository) and, at the GitHub
Actions issuer, the repository whose workflow signs (`--source-repository owner/name`, checked by
cosign against the certificate: a reusable workflow's subject is the shared workflow file, the
same for every repository that calls it). The project form
runs in the deploy shell and as the MCP tool `supply_chain_trust`; an agent may make it, with the
written attestation agent-help rules ("Trusting a publisher") asks for:

```
supply-chain trust myapp Example --issuer https://token.actions.githubusercontent.com \
    --subject-regexp '^https://github\.com/example/app/\.github/workflows/release\.yml@refs/tags/[^/@]+$' \
    --match-prefix ghcr.io/example/ --source-repository example/app \
    --reason "the app's own images" \
    --attestation "what was checked, and where (URLs)"
supply-chain untrust myapp <decision id>
```

A project trust names one exact signer: the issuer is one literal URL, and the subject regexp is
either the literal identity with its metacharacters escaped, or a workflow identity up to
`@refs/tags/` followed by exactly `[^/@]+`; anything broader (`^.*$`, `.+`, an alternation) is
refused, as is a trust at the GitHub Actions issuer without `--source-repository`. The attestation is one line, 40 to 2000 characters, with at least one `https://` URL.
`trust` first verifies, with cosign, the digest of every service of the project whose image is
under `--match-prefix`: its approved digest, or the newest one seen when it is not yet
identified. It is refused when the identity covers none of the project's images, when any
verification fails (cosign's own words are shown), and when the project already trusts that
identity. Only then is the decision recorded, with the attestation; each approved digest it
verified shows `verified` at once. It prints the decision id and the `untrust` command. The
"Publisher trust changed" push tells you, once, of every project trust and untrust not yet told (a trust then
untrust before the night shows both): who made it, the identity, the images it vouches for
(`--match-prefix`), the first 300 characters of
the attestation, and the command that undoes it. These wait in
`state/supply-chain/notices/<project>.json` until a push carrying them is delivered. Every
real `container-update` run sends them, with container updates on or off (not a dry run, and
not during probation, which only defers them). The audit
log keeps the full call, attestation included.

`untrust` removes the trust and every verification that rested on it, and says which approved
digests it had let past the cooldown: they keep running, and their next change waits out the
cooldown again. Refused for an unknown id, it lists the project's trusts with their ids (the
`verified` tier's reason names the trust too); given a host trust's id it is refused, naming
`untrust --host`, since only the operator removes a host trust. Both run as jobs, like `pin`.

The host-wide forms are the operator's only (the deploy shell refuses any `--host`, and they are
not MCP tools). `trust --host` verifies every approved image on the box the identity covers, and
is refused when there is none; it takes no `--attestation`, as the decision is your own, and
its subject regexp need only be anchored `^...$` (RE2), and `--source-repository` is optional
(recorded and checked when given).

```
sudo boxmunge-server supply-chain trust --host Example --issuer ... --subject-regexp ... \
    --match-prefix ghcr.io/example/ --reason "..."
sudo boxmunge-server supply-chain untrust --host <decision id>
```

They run inline and wait for each project's lock to update its ledger. If `trust --host` cannot
mark a target's ledger it exits 1, saying the trust is in force and only the tier lags. If
`untrust --host` stops part-way (a lock held past ten minutes), run it again: it clears what is
left. Verification needs
egress to the image's registry, Rekor and `tuf-repo-cdn.sigstore.dev` (SECURITY.md#verified).

### The update stance: auto or manual

`security.update_stance` in a project's manifest (project level only; a service block refuses it)
is `auto`, the default, or `manual`. Only those two exact words are accepted: `Manual`, `true` or
an empty value fail manifest validation.

- `auto`: the nightly container-update applies each digest once the cooldown clears it, as above.
- `manual`: every registry service and every build service's bases are held, as if each were
  pinned. The nightly still probes and records first sightings, but a digest that would have
  applied is listed under "Held" instead (`<project>/<service>: <digest> (manual update
  stance)` in the quiet "Supply chain tonight" push), and nothing is pulled or recreated. Every
  service shows the `pinned` tier with the why "manual update stance". `boxmunge supply-chain
  approve <project> [<service>]` applies the pending digests, through the same path as the
  nightly (pull by digest, backup, recreate, health check, rollback). A digest still in its
  cooldown is not pending, so approve does not skip the cooldown under `manual` either.
  The operator's `supply-chain skip-cooldown` still works under `manual`: it is itself an
  explicit approval, and the way to apply a soaking fix early (a quarantined project's, say).

```yaml
security:
  update_stance: manual
```

A pin on a service under `manual` is shown as `pinned` (the pin names its own decision); unpinning
it leaves it held by the stance. A deploy, stage or promote is not held by either stance.
`boxmunge supply-chain approve <project>` with no service approves only the services the project
declares now; a ledger entry for a service it no longer declares is left alone.

Caddy is not a project and has no stance: it keeps updating unattended after the cooldown, even
when every project is `manual`.

Autofix still patches the image a service runs under `manual`: it rebuilds that same image with
fixed OS packages and moves no digest (its upstream catch-up follows only an approved digest).

---

## Reading Logs

View recent logs for a project (all services):

```
logs myapp
```

View logs for a specific service within a project:

```
logs myapp backend
```

Show more lines (default 100):

```
logs myapp --tail 500
```

Live-tail logs (stream new output, press Ctrl-C to stop):

```
logs myapp --follow
```

Read the staged release's containers instead of production's (with any of the options above):

```
logs myapp --staging
logs myapp backend --staging --follow
```

View the last 100 journal lines of the boxmunge systemd units (timers and services):

```
logs --host
```

View the boxmunge operational audit log:

```
logs --boxmunge
```

The operational log records every boxmunge action with timestamp, level, project, and message. It is the first place to check when something happened unexpectedly.

It lives in `/opt/boxmunge/logs/boxmunge.log`. The first write of each UTC day moves the previous day's file to `boxmunge.log.YYYY-MM-DD`; 90 days of archives are kept. `log`, the MCP `log` tool, the action API's `oplog.query` and the health check's 24-hour error count share one reader. It reads the archives their window or `--tail` reaches into, newest first, and stops once `--tail` entries match (`logs --boxmunge` prints the last 100 lines), so nothing drops out at midnight. Writers take `logs/.boxmunge.log.lock`; if it stays held for 5 seconds the entry is dropped with an error on stderr naming the lock, rather than hanging the command. `health` warns (`operational-log`) if the active file's first line is not a log entry, which stops all logging until the file is moved aside.

A line in a log file that is not a JSON entry (torn by a crash, hand-edited, or holding bytes that are not UTF-8) is never skipped silently. `log` prints every entry it can read, then a `WARNING: <file>:<line>: ...` on stderr for each torn line, and exits 1, so `--json` output stays parseable and scripts still notice. The MCP `log` tool returns the same warnings and fails, the action API's `oplog.query` fails naming the line, and the health check's `recent-errors` warns, since a torn line may have been an error. Repair or delete the line named.

A log file or archive that is a symlink, a FIFO or a file with a second hard link is not read: the query fails with an error naming it, as it does for one it has no permission to read. `logs/` is writable by deploy, and boxmunge never writes its log through such a name. Remove it and re-run.

### The action audit log

Every call through the action API that changes something is recorded in `/opt/boxmunge/logs/audit.jsonl`, one JSON object per line: who asked, which action, its parameters (secrets redacted) and the outcome. Refusals are recorded too. The file belongs to `deploy`, mode 0640, and carries the filesystem's append-only attribute (`chattr +a`, shown by `lsattr`): every writer can add lines, but no file operation by `deploy` or any other non-root user can truncate, rewrite, rename or delete it. Only root can set or clear the attribute. That stops casual or accidental tampering and makes tampering without root show (the `audit-log` health check below); it does not stop a deliberate takeover of `deploy`, which is in the root-equivalent `docker` group and can reach root through Docker, clear the attribute and rewrite the log (SECURITY.md, "The audit log is append-only"). The installer sets it (`boxmunge-server _audit-seal`, as root), creating the file if it is missing. A log that is already `deploy`'s, 0640 and append-only is left exactly as it is: the seal never clears its attribute, even for a moment. The attribute governs how the file can be opened, not descriptors already open, so root never clears it on a log that may be held open, and never lets another user reach a new log before it carries the attribute: it creates the log, makes it `deploy`'s and seals it while `logs/` is briefly closed (see below). If the log cannot be written, the call is refused with `unavailable` and nothing runs; no writer ever recreates a missing log.

`boxmunge-audit-rotate.timer` rotates it at 00:15 on the 1st of each month (a month missed while the box was off is rotated at the next boot). As root, it:

1. copies the sealed log into a new archive, `audit.jsonl.YYYY-MM-DD`, which root creates (owner root, group `deploy`, mode 0440, so no other user can write it), sets the attribute on it and checks that the name is still that file;
2. closes `logs/` to every other user for a moment (root's, 0700; its owner and mode are recorded in `upgrade-root/audit-logs-closed` first), copies the lines appended since, removes the old log (clearing its attribute only for that) and creates, hands to `deploy` and seals the new one, then gives `logs/` back its owner and mode;
3. a second later, copies to the archive any line a writer that opened the old log just before the switch wrote to it;
4. deletes archives beyond the newest 12 (only archives it made count: see below), clearing each one's attribute first.

An empty log is left alone. While a rotation runs, root's marker `upgrade-root/audit-rotating` says so, and `health` warns "rotation in progress" instead of reporting the log missing (a marker older than 10 minutes, left by a rotation that was killed, is ignored). A call that tries to write the audit log in the moment `logs/` is closed is refused, as it is when the log is missing. A step that fails is logged and alerted at high priority, naming the step and its fix. If step 1 fails, the active log is unchanged and still sealed: fix the cause, then `sudo systemctl start boxmunge-audit-rotate.service` runs the rotation again. If a name in `logs/` changed under the rotation (the archive replaced or removed before it was sealed, the active log replaced, a file at the name where the new log goes), the rotation stops and calls it tampering: nothing found at that name is sealed, used or removed, and the month's lines stay in a sealed file. For an archive name that is already taken, move that archive aside, then run the rotation again. Seals and rotations never run at once: both hold root's lock `upgrade-root/audit.lock`, and one that finds it held waits up to two minutes, then fails with nothing changed (an install that lands on a rotation simply waits for it). If a run is killed while `logs/` is closed, `deploy` can write nothing there until the next `health` run as root (the 5-minute timer), `_audit-seal` or rotation: whichever comes first, once no seal or rotation holds the lock, gives `logs/` back the owner and mode recorded, and `health` reports that it did as a warning.

`health` reports the log as an error (`audit-log`) when it is missing, is a link or not a plain file, or has lost the attribute: install sets all of these, so the error means a control is off, and an upgrade in probation that finds it rolls back. The fix is `sudo boxmunge-server _audit-seal`. Only archives rotation made count as archives. `deploy` can create any name in `logs/` but cannot set the append-only attribute, so on a host that can set it an archive is an `audit.jsonl.YYYY-MM-DD` file that carries the attribute. Rotation seals each archive before it changes the active log, so no real archive is ever left without it. Archives made before 0.12 are `deploy`'s, mode 0640; later ones are root's, group `deploy`, 0440. Both count.

Any other name of an archive's form is a look-alike: a plain file without the attribute, a day that does not exist, a link, a FIFO, a file with another hard link. It is never counted among the 12 kept, never sealed and never deleted. `_audit-seal` and the rotation warn and alert about it. The warning names the first 10 look-alikes and counts the rest.

What to do depends on the kind:
- **Plain file without the attribute.** It may be a real archive that lost the attribute in a copy or restore: `rsync`, `tar`, `cp` and backup restores do not keep it. If it is one, set the attribute again with `sudo chattr +a <path>`, and from then on it counts again. If it is not, remove it.
- **File with another hard link.** Remove it if it is not an archive.
- **Link, FIFO, or a date that does not exist.** It is not an archive; remove it. Names that deploy plants, whatever their dates, therefore never push a real archive out of the 12 kept, and the seal never makes a forged file look like a real archive.

An archive-named file that cannot be opened or checked for another reason (an I/O error, say) fails the seal. On a host recorded as unable to set the attribute, deploy can delete archives anyway. There an archive is a plain file dated no later than today (UTC), and a later date is a look-alike.

A real archive is never deleted because the clock is wrong. If the clock was behind at rotation, fewer archives are deleted. If it was ahead, the misdated archive still carries the attribute and counts. When its date comes round, that rotation refuses the name as taken (see above).

Some hosts cannot set the attribute at all: a filesystem without it, or a container whose root lacks `CAP_LINUX_IMMUTABLE`. There, install still completes. `_audit-seal` records the reason in `upgrade-root/audit-append-unsupported` (root's, in a directory only root can write), leaves the log `deploy`'s with mode 0640, and prints a warning that `deploy` can rewrite the audit log on this host. `health` then warns, and never errors, so the box can still upgrade. Rotation works the same way but skips the attribute steps. If the host later supports the attribute (the box moved to another filesystem), a run of `_audit-seal` that sets it removes the record. A record root does not own is refused, so `health` still reports an error. Both records are root-only, so `health` run from the deploy shell reports the check as needing root when the log is not sealed; the root health timer gives the verdict.

### Caddy access log

Every site's access log is JSON on the Caddy container's stdout; Caddy's own messages go to its
stderr. Read it as the supervisor user with `docker logs boxmunge-caddy 2>/dev/null` (stdout only).
Docker keeps 5 files of 50 MB (`caddy/compose.yml`). The log has no request or response headers
and no TLS details: it carries the User-Agent as a field of its own and cuts the URI, host, method,
User-Agent and user id to a fixed length, so no client or upstream can make a line long enough to stall CrowdSec. The host's
CrowdSec reads the same stream through the Docker API (`/etc/crowdsec/acquis.d/boxmunge-caddy.yaml`,
stdout only) with boxmunge's parser (`parsers/s01-parse/boxmunge-caddy-logs.yaml`) into the hub's
HTTP scenarios, and never opens a log file Caddy could replace. Every install and upgrade rewrites
those files and CrowdSec's limits drop-in (`MemoryMax` 15% of the host's memory, 256 MiB to
1 GiB, `MemorySwapMax=0` so the bound holds on a box with swap, `GOMEMLIMIT` 80% of it), checks
`boxmunge-caddy` belongs to the platform's
`caddy` compose project, restarts CrowdSec, and fails unless CrowdSec tails `boxmunge-caddy` and a
scanner's Caddy line reaches a scenario. Check it with `cscli metrics` (source
`docker:boxmunge-caddy`).
With `logging.max_age` set, lines past it are blanked in place daily (see
[Caddy's and the containers' logs](#caddys-and-the-containers-logs-json-file)); CrowdSec's reading is
not affected.

SSH logins reach CrowdSec from the journal (`_SYSTEMD_UNIT=ssh.service` in
`/etc/crowdsec/acquis.yaml`). OpenSSH 10 logs failed logins as `sshd-session`, which the hub's
sshd parser on Debian 13 does not read, so every install and upgrade also writes
`parsers/s01-boxmunge/sshd-session.yaml`, which hands those lines to it. The step is incomplete
unless CrowdSec reads sshd's journal and an `sshd-session` failed login reaches
`crowdsecurity/ssh-bf`; the crowdsec block and 401/403 tuning are applied either way. A box whose
`acquis.yaml` has no journalctl source with that filter (one installed with another journalctl
source already there) gets this incomplete note on every upgrade until one is added. Check it
with `sudo cscli explain --type syslog --log '<a line from journalctl -u ssh>'`.

Then `crowdsec-firewall-bouncer`, which puts CrowdSec's bans into the
firewall. The installer asks CrowdSec's local API (at the bouncer's `api_url`) whether the key the
bouncer reads (`/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.local` on Debian's package,
the `.yaml` itself on CrowdSec's own) is accepted. If not, it registers a new bouncer,
`boxmunge-firewall-bouncer-<date>`, and writes its key there, root-only; the registration it
replaces is removed only once the bouncer pulls with the new key. The name is kept in
`crowdsec-firewall-bouncer.yaml.boxmunge-name`; a later run that finds it naming a registration
CrowdSec no longer lists, or not the one pulling (the key was replaced outside boxmunge), forgets it
with a warning and removes nothing. A `boxmunge-firewall-bouncer` registration left from before the
name was kept is not removed: delete it with `sudo cscli bouncers delete <name>` once
`sudo cscli bouncers list` shows another one pulling. It bounds the bouncer
(`MemoryMax=128M`, `MemorySwapMax=0`, `Restart=on-failure`), restarts it only when something
changed or it is not running, and the step is incomplete unless the bouncer has pulled CrowdSec's
decisions within the last 30 seconds (60 after a restart). An accepted key is never replaced, and
a local API that cannot be reached is an error, not a reason to register.
Debian's bouncer drops banned addresses on the input hook only, which traffic to the ports Docker
publishes (Caddy's 80 and 443) never takes: Docker forwards it to the container. So the bouncer
only fills the sets (a block between `# BEGIN boxmunge nftables hooks` and `# END ...` in the
`.local` file; keep your own `nftables` and `blacklists_ipv4/6` keys out of it), and boxmunge's
nftables tables `crowdsec` and `crowdsec6` (`/etc/crowdsec/bouncers/boxmunge-nftables.nft`,
loaded before each bouncer start) drop them on both the input and the forward hook. The step is
incomplete unless both hooks drop the sets and a ban on `192.0.2.1` (a documentation address,
removed again) reaches the set. `sudo nft list chains` shows the four chains. Containers cannot
reach a banned address either: its replies are dropped on the forward hook. Both tables load in
one transaction, and the bouncer needs both sets, so a kernel that refuses `ip6` tables keeps the
bouncer from starting at all; the step then reports it. Each CrowdSec step
that fails is reported as incomplete; under the upgrade shim it warns. `health` (`caddy`) reports
an error for a `boxmunge-caddy` from any other compose project.

Caddy's container has no writable log path: its root filesystem is read-only and nothing is
mounted at `/var/log/caddy`. A `caddy.override.conf` or a hand-placed file in `caddy/sites/` that
writes a log file there stops Caddy from loading its config. Use the log block boxmunge generates
(stdout) instead.

### Which project serves a domain

```
domains                 # every domain, its project, production or staging
domains myapp           # just myapp's
domain www.example.com  # which project serves it
```

The source is each project's manifest `hosts`, the list Caddy's routing is generated from (an
operator's `caddy.override.conf` is not read). While a release is staged, its hosts are served
as `staging.<host>` and listed as staging. Names are compared lowercased, with a trailing dot
ignored. An exact host beats a wildcard host, and a wildcard `*.example.com` matches one label
below it (`a.example.com`, not `a.b.example.com`), as Caddy does; `domain` says when the match
came through the wildcard. A wildcard answer is refused while another project's domains cannot
all be read, naming those projects: one of them may serve the name exactly. A name no project
serves is answered "No project on this box serves ..." and exits 1. A project whose manifest is missing (damaged) or cannot be read is listed with
the reason rather than left out, and `domains` then exits 1. Projects not yet deployed serve
nothing and are not listed. `--json` gives the action API's `domains.list` and `domain.lookup`
results; MCP has the `domains` and `domain` tools.

### A project's certificate log

```
tls-log myapp                            # the last 24 hours
tls-log myapp --domain www.example.com --since 7d
```

`tls-log` reads Caddy's runtime log (the container's stderr, through `docker logs`) and shows the
project's certificate entries: obtaining and renewing, ACME challenges, handshakes that needed a
certificate, from the `tls.*` loggers (`tls.obtain`, `tls.renew`, `tls.issuance.acme`,
`tls.issuance.acme.acme_client`, `tls.cache.maintenance`, `tls.handshake`, ...). Caddy serves every
project, so the log is filtered:

- An entry is shown only if it names at least one domain (`identifier`, `identifiers`, `domain`,
  `names`, `subjects`, `sans`, `server_name`, ...) and every domain it names is one of the
  project's (exactly, after lowercasing; a wildcard host owns its own name `*.example.com`, and a
  handshake's server name goes to whoever serves it). An entry naming two projects' domains is
  shown to neither. With `--domain`, every domain it names must be that one, which must be one of
  the project's: any other is refused as "not one of myapp's domains", without saying whose it is
  (`domain` is the way to ask that).
- A name reaches a project through its wildcard host only while every other project's domains
  are known. Caddy still serves a damaged project (or one whose staged manifest cannot be read)
  from its site file, and one of its unknown hosts may be the exact host that wins. Until that
  project is fixed, `--domain` with a name under the wildcard is refused, handshakes under the
  wildcard are not shown, and the result's `warning` (printed as `WARNING:`) says so. It also
  says when some of the project's own domains (a staged release's) cannot be read.
- Only these fields are shown: time, level, logger, message, the domains, `error`, the ACME
  `problem` (its type and detail), `attempt`, `retrying_in`, `remaining` (seconds) and
  `challenge_type`. Account emails, account and order URLs and CA directories are dropped.
- In the message, error and problem, URLs and email addresses are replaced with `(url withheld)`
  and `(email withheld)`, and text that still names a host the project does not serve is replaced
  whole with `(withheld: names a domain outside this project)`. Any run of letters, digits and
  `_.*-` that has a dot and a label starting with a letter counts as a host, with punctuation at
  its ends ignored (`..example.net`, `example.net_` and `example.net.1` all name `example.net`).
  Caddy's ACME CA hosts (Let's Encrypt, its staging CA, ZeroSSL, and their issuer keys) and
  `_acme-challenge.<a name the project serves, or its wildcard's base>` are allowed; a name under
  the project's wildcard host counts as its own under the rule below. Each text is cut at 2000 characters,
  ending ` (cut)`.
- Entries naming no domain, other loggers and lines that are not JSON are dropped; the summary
  line counts them, and never shows them.

Caddy's retry notices ("will retry", with the attempt number) name no domain, so they are not
shown; the failure before each retry ("could not get certificate from issuer") is. At most the
newest 500 entries are shown, and the summary says how many older ones were left out. `--since`
takes `30m`, `6h` or `7d` (at most `90d`, though docker keeps only 5 files of 50 MB of Caddy's
output). docker reads the whole window, the access log included, and boxmunge keeps only the
runtime log, so the window is never shortened by a busy site. More than 16 MiB of runtime log in
the window is refused with a request for a shorter window rather than cut. If docker cannot read the log (Caddy's container is gone, docker is not
running) the command says so and exits 1. `--json` gives the action API's `project.tls_log`
result; MCP has the `tls_log` tool.

---

## Backups

Back up a single project (dump, encrypt, store locally). The dump command has 10 minutes
(as does a restore's `restore_command`). Past that the backup fails, the command's process
group is killed inside the container (the error names the group, or says the kill could not be
verified and the command may still be running), and the project lock is released. A dump command
that starts its own session (`setsid`) leaves that group and escapes the kill: keep dump commands
in the foreground. Killing the client side
narrows but does not eliminate server-side lock collisions: a database such as Postgres
notices the dead client only on its next socket I/O, so its locks can outlive the kill briefly. A backup stopped by SIGTERM
(`systemctl stop`, shutdown) cleans up the same way. A plaintext dump left by a process that
could not clean up (SIGKILL, power loss) is removed, and logged, by the project's next backup
or restore, as are its encryption and signature temp files (`.encrypt-*.tmp`, `.sig-*.tmp`) and
a signature file whose snapshot is gone:

```
backup myapp
```

Back up all configured projects (this is what the 02:00 timer runs):

```
backup-all
```

Copy all local encrypted backups to the configured off-box remote (the 03:00 timer runs this), or one project's:

```
backup-sync
backup-sync myapp
```

### Snapshot kinds and retention

Every snapshot is named `<project>-<UTC timestamp>-<unique>-<kind>.tar.gz.age`, for example `myapp-2026-03-30T020000-9f3c1a7e-nightly.tar.gz.age`. The unique part is eight random hex digits, so two backups in the same second (or one taken after the clock stepped back) get different names, and a stored snapshot is never overwritten: a backup whose name is somehow taken fails and leaves the stored file alone. Snapshots taken before 0.11.9 have no unique part (`myapp-2026-03-30T020000-nightly.tar.gz.age`); they are listed, restored and pruned as before. Retention is counted separately for each kind, per project, so one kind never evicts another:

| Kind | Taken by | Local copies kept |
|---|---|---|
| `nightly` | `backup-all` (the 02:00 timer) | `backup.retention` in the manifest (default 7) |
| `predeploy` | the pre-deploy snapshot of `prod-deploy` and `promote` (`deploy.snapshot_before_deploy`) | 5 |
| `premigrate` | `userns-migrate`, before its downtime (not for a paused project) | 2 |
| `prechown` | `data chown`, before it stops the service; when that is the backup service and it has not run since, the next deploy uses it as its pre-deploy snapshot | 3 |
| `prepause` | `pause`, before it stops the project (unless `--no-snapshot`); while the backup service has not run since, the deploy that ends the pause (`resume --no-start`) uses it as its pre-deploy snapshot | 3 |
| `preupdate` | the nightly container update (the second step of the maintenance run), only when a pulled image changed and the project is about to be recreated | 3 |
| `prerestore` | `restore`, a safety snapshot of the data about to be replaced (unless `--no-safety-snapshot`) | 3 |
| `manual` | `backup <project>`, the MCP `backup` tool, the console, `self-test` | 5 |

After each backup, the oldest snapshots of that kind beyond its count are deleted, each with its signature file, except a snapshot something is paired with: the one the kept previous release's rollback restores, an open install's, and the one `pause` or `data chown` recorded for the next deploy. Those stay however many newer ones arrive, so a run of failed deploy attempts cannot evict the snapshot `rollback` needs. Those records are `.releases/previous.json`, `.releases/install.json` and the `pending_snapshot` entry in `state/deploy/<project>.json`. If one of them is malformed or unreadable (corrupt JSON, not UTF-8, a link or other non-regular file), no snapshot of that project is pruned: each backup still succeeds but logs a WARN naming the record, so the nightly run warns every night and that kind's snapshots accumulate until the record is fixed or removed. The next backup after that prunes as usual. Nothing is pruned either while any snapshot of the project is named for a time more than ten minutes ahead of the clock (the clock ran ahead when it was taken, or has stepped back since): retention goes by the time in each name, and with such a snapshot present every new one would sort as the oldest and be the one deleted. Each backup then logs a WARN naming the latest such snapshot, and `health` (`backup-freshness`) reports the project. Pruning resumes when the clock passes those names, or once you move the files out of `backups/`: move each snapshot's `.sig` file with it, or the next backup removes the signature it finds without its snapshot. Archives from before kinds existed (`<project>-<timestamp>.tar.gz.age`) count as `nightly` and age out as new nightly backups arrive. Other files in `backups/` are never touched. `backup.retention` must be a whole number of at least 1. `validate`, `stage`, `promote` and `prod-deploy` refuse anything else; a project that already has a bad value keeps running through an upgrade (it is a warning there), but its backups fail before they dump until it is fixed.

### Signed backups

Every snapshot carries a signature from the box that took it, and `restore`, `test-restore` and
`rollback` check it before they use the snapshot. This section is the whole of it: what a
signature means, the key, how signing and refusals behave, trusting another box's key,
`--allow-unsigned`, the adoption of snapshots that predate signing, the `backup-signing` health
check, and what the off-site copy holds. The refusals themselves are listed in "Restore
refusals" below; the trust model's side of it is "The backup signer" in `TRUST_MODEL.md`.

#### What a signature means

A signature means **this box made or accepted this snapshot, under this name, for this project,
and its bytes have not changed since**. It does not mean the data was sound or untouched before
it was signed. deploy makes the backups and asks root's signer for the signatures, so an account
that controls deploy can still have content of its choosing signed. What the signature protects
against is a copy that changes after the box has signed it: in the off-site store, in `backups/`
afterwards, or a file swapped in from another project, name or box. It is not a defence against
a compromised deploy account (see "What a compromised deploy can and cannot do" in
`TRUST_MODEL.md`).

#### The backup signing key

Each box has its own backup signing key, so its snapshots can carry a signature that says this
box made them. The installer creates the key on a box that has none. The key is an Ed25519 key
made by OpenSSH's `ssh-keygen`. It is kept at `config/signing/backup-signing.key` (the directory
is root:root 0700, the key root 0600). No other user and no container can read it: not deploy,
not a project. The public half is in `config/backup-signing.pub` (root:deploy 0640). That file
also holds the box ID: 128 random bits, with no time in it. The box ID is the only thing that
identifies the box: no
hostname or label is recorded.

Signing is done by root, through `bin/boxmunge-backup-sign`. deploy reaches it only through its
sudo rule. The signer signs one file per call: an encrypted snapshot in a project's `backups/`.
It records the file's sha256 and size, its name, the project (taken from the directory the file
is in), the box ID and the time. It hands the signature back to the caller and writes nothing
itself. The largest file it will sign is set by `backup_signing.max_size` (below).

Show the key, its fingerprint and the box ID (the deploy shell allows this):

```
backup-key show
```

Copy the lines it prints into your recovery notes, next to `backup.key`. The signing key is not
secret. Keep it somewhere the off-site store cannot change: it is what proves which snapshots
this box made. The `ssh-ed25519` line is the same key in OpenSSH's form, so a signature can be
checked by hand with `ssh-keygen -Y verify` (namespace `boxmunge-backup-signature-v1`).

Make a new key, keeping the same box ID (root only):

```
sudo boxmunge-server backup-key rotate
sudo boxmunge-server backup-key rotate --distrust-old
```

After a plain rotation the old key is retired but still trusted, so snapshots it signed keep
restoring. Use `--distrust-old` after a compromise of the deploy account: deploy could have had
signatures made for content of its choosing. Snapshots signed by a distrusted key then need the
old key given explicitly. Take fresh backups after any rotation (`backup-all`). Rotation also
repairs a lost key: if `config/signing/backup-signing.key` is gone, `rotate` makes a new one
under the same box ID.

The keys of other boxes, for example the box this one replaced, are trusted only if root lists
them in `boxmunge.yml`. No command writes this block, and the installer never changes it:

```yaml
backup_signing:
  trusted:
    - key: bmsig-ed25519:...   # as `backup-key show` prints it on that box
      label: old box           # your own note; optional
  max_size: 100G               # the largest snapshot the signer signs (M or G); default 100G
```

If the key or its record is missing, has the wrong mode, or the two do not match, the installer
stops a hand-run install and names the fix. Under an upgrade, the upgrade is not failed:
`install.sh` warns and is re-run by the next upgrade. To check by hand:
`sudo boxmunge-server _backup-key-ensure`. It makes the key on a box that has none. Otherwise it
checks that the key and its record match, and names the fix when they do not. To also check
that the signer can sign (ssh-keygen present, key usable), run
`sudo /opt/boxmunge/bin/boxmunge-backup-sign check`. It prints the fingerprint and box ID. Any other
arguments, `--help` included, get its usage line and exit 64.

#### Signed snapshots

Every snapshot is signed by the box when it is taken, whatever its kind: nightly, pre-deploy,
pre-update, manual, pre-restore, pre-migrate, pre-chown and pre-pause. The signature is a small
file beside the snapshot, `<snapshot>.sig` (for example
`myapp-2026-03-30T020000-9f3c1a7e-nightly.tar.gz.age.sig`), owned by deploy, mode 0600. The
snapshot itself is still a plain age file: `age -d` by hand works as before.

The signature covers a statement of what the file is: its name, sha256 and size, the project
(taken from the directory the file was in), the box ID, and when it was signed. It says that this
box produced the snapshot, under that name, for that project, and that it has not changed
since. It does not say the data was sound when it was taken: deploy makes the backups and asks
for the signatures, so an account that controls deploy can have content of its choosing signed.

A backup is encrypted to a temporary file, signed, and only then given its name, the signature
first. So a snapshot in `backups/` always has its signature. If signing fails, nothing is
published, the temporary file is removed, and the backup fails with the cause (`Snapshot not
stored: the backup signer did not sign it: ...`), like any other failed backup: `backup-all`
records it and sends the usual `scheduled backup failed` alert. Before it dumps anything, each
backup checks that the signer can sign (`backup-all` checks once per run). A signer that
cannot, for example because deploy's sudo rule is missing or the key is unreadable, fails the
backup before the dump, so no service is stopped for a snapshot that could not be kept
(`Snapshot not taken (nothing was dumped): the backup signer cannot sign: ...`). The message
names the fix. What a snapshot that cannot be signed does to the operation that wanted it:

| Operation | What happens |
|---|---|
| `restore` (its safety snapshot), `data chown`, `pause` | stops before it starts or stops anything, as any failure of that snapshot does |
| `container-update` and autofix (the pre-update snapshot) | that project's update is aborted, as for any failed pre-update backup: fix the signer, then the next run updates it |
| `prod-deploy` (the pre-deploy snapshot) | the deploy continues without a data snapshot, as for any failed pre-deploy backup, but loudly: `WARN: Pre-deploy backup NOT taken: the backup signer is not available (...). Fix: ...`. It is recorded as a failed backup (`backup-freshness` reports it until a good backup) and alerted at once. A rollback of that deploy cannot restore data |
| a platform upgrade | goes on. `boxmunge upgrade` run directly, not through the upgrade shim, skips its self-test, whose canary backup needs the signer, with a warning naming the fix. A signing problem never fails or rolls back an upgrade |

A snapshot and its signature are one unit: retention prunes them together, `backup-sync` copies
both, and `project-delete` removes both.

#### Restoring, trusting other keys, and `--allow-unsigned`

`restore`, `test-restore` and `rollback` use a snapshot only if its signature file is by a
trusted key and matches the file (the whole list of refusals, with the fix for each, is "Restore
refusals" below). The trusted keys are this box's key, its retired keys (not those retired with
`--distrust-old`), and the keys root lists under `backup_signing.trusted` in `boxmunge.yml`.

- **Another box's snapshots** (a replaced box, or a copy fetched from off-site): for one run, add
  `--trust-key bmsig-ed25519:...` (the key as `backup-key show` prints it on that box). It is
  written nowhere. To trust the key for good, root adds it to `backup_signing.trusted` (above);
  the file is edited by hand and no command writes it.
- **No signature file at all**: `--allow-unsigned`, with the snapshot's name, for that one run. An
  unsigned snapshot is never picked as "most recent".
- **Rollback and `self-test`** take neither flag, and the API and MCP cannot pass them for an
  agent (`allow_unsigned` and `trust_key` need the govern tier). A rollback whose snapshot would
  be refused stops before it installs anything.

#### Snapshots from before signing: adoption at the upgrade

Snapshots taken before the release that introduced signing have no signature file, so the first
rollback after that upgrade would need `--allow-unsigned` for every one. To avoid that,
`upgrade --apply` signs them once, as root, at the upgrade from a release that predates signing
(and at a re-upgrade after a rollback to one), newest first, and `restore` shows each as
"Adopted (signed `<time>`; not signed when taken)". A box that already signs adopts nothing, and nothing adopts at
any other time, except the leftovers recorded at that upgrade (below).

Adoption is not the same as signing at backup time. It endorses the bytes that were in `backups/`
at the upgrade, including a file placed there by hand or by deploy before then. It skips, with a
warning, a file that is a link or has another hard link, is not the platform owner's, is over
`backup_signing.max_size`, is dated after the upgrade, or changed while it was listed; a skipped
file needs `--allow-unsigned` to restore. A project whose lock was held, whose signing failed for
a reason other than its files, or that the upgrade's time budget (two minutes) did not reach is
recorded in root's `upgrade-root/adopt-pending.json`, and root's `check-all` (every five
minutes) signs those snapshots, and only those, under the same checks. The record holds at most
5000, shared among projects so that each keeps its newest; any that had no room stay unsigned and
are named in the upgrade output. The `backup-signing` health check names what is still waiting,
and what had no room until the retry is done. Nothing here fails or rolls back the upgrade.

#### Health check: `backup-signing`

`health` includes a `backup-signing` check. Root's health timer runs it every 5 minutes and records the result, which the deploy shell's `health` shows with its age; an upgrade's probation runs it too. It only ever reports `ok` or a warning: a signing problem never rolls back an
upgrade that is on probation, and it needs no baseline from before the release that introduced
it. As deploy (the deploy shell) it is skipped, with a pointer to run it as root. A backup that
fails because the signer cannot sign already sends the usual `scheduled backup failed` alert;
the check adds no alert of its own, so check `health` after an upgrade. What each warning means
and what to do:

| Warning | What to do |
|---|---|
| `the backup signer cannot sign (...)`, with a cause: the signing key or `config/backup-signing.pub` missing, unreadable, with the wrong mode or not matching; `bin/boxmunge-backup-sign` missing or failing | The message names the fix. For a lost or damaged key or record: `sudo boxmunge-server backup-key rotate` (same box ID), then `backup-all`. If the wrapper is missing, an upgrade or the release's `install.sh` as root writes it |
| `<sudoers file> has no entry for the backup signer` | deploy's backups cannot be signed. `sudo /opt/boxmunge/bin/boxmunge-upgrade install-sudoers` rewrites the rule. `platform-files` reports the rule's other faults |
| `N snapshot(s) of M project(s) (...) still wait to be signed after the upgrade` | Root's `check-all` retries them; if one is never adopted (a file that cannot be hashed in time, or that changed) it needs `--allow-unsigned` to restore. A damaged `upgrade-root/adopt-pending.json` is named: repair or remove the file |
| `N snapshot(s) of M project(s) (...) were not queued for adoption because the pending list holds at most 5000` | The upgrade queued the newest of each project; these older ones stay unsigned and need `restore <project> <snapshot> --allow-unsigned`. Take a new backup of each project named; they age out with retention. The line goes once the retry is done |
| `<project>: its newest snapshot <name> has no signature file` | Shown only when that snapshot is not queued for adoption. `backup <project>` makes a signed snapshot. A snapshot with no signature file in `backups/` was put there by hand, copied without its `.sig` file, or predates signing and was not adopted |
| (information, not a warning) `N older snapshot(s) wait in the adoption queue` | Queued at the upgrade: the health timer's `check-all` (every 5 minutes, as root) signs them, and the count drops as it does. Nothing to do |
| (information, not a warning) `N older snapshot(s) have no signature file and are not queued` | Those need `--allow-unsigned` to restore. Take a new backup; they age out with retention. (While the adoption record cannot be read, the line leaves out `and are not queued`: the record's own problem is named first) |

A problem in the `backup_signing` block of `boxmunge.yml` (a malformed `trusted` entry or
`max_size`) is reported by the `host-config` check.

#### Off-site copies and signature files

`backup-sync` copies each snapshot's `.sig` file with it (see "Off-site copies"). Keep the
signing key's public half in your recovery notes, off the box: the signature proves a copy
fetched back is what the box signed only if you know which key to trust. A copy fetched back
without its `.sig` file restores only with `--allow-unsigned`. Give a snapshot and its `.sig`
file the same lifecycle rule.

#### Failure behaviour at a glance

| Situation | Result |
|---|---|
| The signer cannot sign when a backup starts | the backup fails before it dumps anything; `backup-all` alerts. The pre-deploy snapshot of `prod-deploy` is skipped with a loud warning, and the deploy goes on (table above) |
| Signing fails after the dump | nothing is published; the temp files are removed; the backup fails with the cause |
| `restore`, `test-restore` or `rollback` finds no signature, an untrusted key, or altered contents | refused before anything is stopped or changed, with exit code 3 (the cause and fix in "Restore refusals") |
| A platform upgrade and the signer | it goes on (`boxmunge upgrade` run directly, not through the upgrade shim, skips its self-test with a warning); a signing problem never fails or rolls back an upgrade |
| Adoption cannot sign a project's snapshots at the upgrade | they are recorded and retried by `check-all`; the upgrade goes on |
| `backup-signing` health check finds a problem | a warning (never an error): no rollback of a release on probation |

### When a backup fails or goes stale

How fresh a project's backups are is read from the snapshots in its `backups/` directory: the newest one's name says when it was taken. That needs no record, so a box upgraded to 0.11.9 with yesterday's snapshots is fresh at once, and a project whose backups stop is caught even when nothing can be recorded. What no snapshot shows is recorded per project in `state/backup/<project>.json`, and in `state/backup-sync.json` for the sync as a whole: a continuing failure and its cause, a night the project was rightly skipped, when its snapshots were last copied off-site, and which alerts went out.

| What happened | What you get |
|---|---|
| `backup-all` (the 02:00 timer, or run by hand) could not back up a project | a Pushover alert naming the project and the cause, once for as long as it keeps failing. A good backup, also `backup <project>` by hand, ends it; a later failure alerts again |
| a project with a backup configured has no snapshot at all | `health` warns (`backup-freshness`): `<project>: no backup yet` |
| a project with a backup configured has never had a snapshot | the same warning, and a priority-1 alert once it has been seen that way for over 50 hours (the clock starts at the first `backup-all` or health check that sees it) |
| the newest snapshot of a project is over 26 hours old | `health` warns (`backup-freshness`) |
| it is over 50 hours old (two missed nights) | a priority-1 alert, once, with the cause if the scheduled backup is failing |
| the all-projects `backup-sync` (the 03:00 timer, or run by hand) failed | an alert with rclone's error, once for as long as it keeps failing |
| `backup_remote` is set and no sync has copied a project's snapshots yet | `health` warns (`backup-freshness`): `<project>: no successful off-site sync recorded yet`. On a box just upgraded to 0.11.9 this shows until the next 03:00 sync, or `backup-sync` by hand |
| a snapshot has waited over 26 hours for its off-site copy | `health` warns (`backup-freshness`) |
| it has waited over 50 hours | a priority-1 alert, once |
| a backup or sync could not record its result (`state/backup/` is full, read-only or not writable) | the backup's own result stands, and that run sends one `Backup state cannot be written` alert with what was not recorded and the error. `health` warns (`backup-freshness`) with what it can see of the cause |

A paused, quarantined or mid-migration project is not due a backup: it is not reported as stale while that lasts, and the night it was skipped counts as a good night afterwards. A project with `backup.type: none` is never reported. The off-site rows apply only once `backup_remote` is set, and their clock starts at the first scheduled `backup-sync` that runs with it. `backup-sync <project>` records that project's copy but does not alert when it fails: it prints the error to you.

An alert counts as sent only when Pushover accepts it. One that was not delivered is tried again by the next 5-minute health check, which is also what sends the 50-hour alerts on time. A record that cannot be read (damaged, or holding a time before 2020 or more than two days ahead of the clock) is reported by `backup-freshness` for that project, and the project's next backup rewrites it, dropping only the entries that are wrong; the other projects are checked as usual.

Each alert is marked as sent before it goes out, and unmarked if Pushover refuses it. While `state/backup/` cannot be written that mark cannot be made, so the 5-minute health check holds the alert instead of repeating it every five minutes: it logs what it held (`log --component backup --level error`). The same goes when it cannot open its lock file in `state/backup/`, for instance on a filesystem that went read-only. The nightly `backup-all` and `backup-sync` still send what is due, once a night, along with the `Backup state cannot be written` alert. Make the directory writable and the held alerts go out on the next check.

`backup-freshness` looks at `state/backup/` without writing to it and warns when it sees a likely cause: a read-only filesystem, no space or inodes left, a directory the user running `health` cannot write, or a lock file (`.lock`, `.alerts.lock`) that is not a regular file. It says the alerts *may* be held because it reports what that user sees: root's health check can write where deploy cannot. The log line above is the record of what was actually held.

If a snapshot was stored but the server could not confirm it was flushed to disk, the backup fails and says so (`The snapshot ... is in place, but it could not be confirmed flushed to disk`): the file is there and restorable, and the next good backup ends the failure.

### Off-site copies

`backup-sync` uses `rclone copy`, not `rclone sync`. The remote is an archive, not a mirror: a local prune never deletes an off-site copy, and neither does `project-delete` itself. Bound the archive either with `backup_remote_max_age` (boxmunge expires it, see [Off-site expiry](#off-site-expiry)) or with a lifecycle rule on the bucket (for example, expire objects after 90 days) and `backup_remote_lifecycle: external`. The layout on the remote is `<backup_remote>/<project>/backups/<snapshot>`, with each snapshot's signature `<snapshot>.sig` beside it, for both the full sync and `backup-sync <project>`. Give both the same lifecycle rule (a rule by age does), and when you copy a snapshot back from the remote, copy its `.sig` with it.

#### Off-site expiry

With `backup_remote_max_age` set, the nightly all-projects `backup-sync` expires the off-site archive after a successful copy, and never otherwise. `backup-sync <project>` only copies.

**`backup_remote` must be this box's own path.** Two boxes writing one path, or a rebuilt box pointed at its predecessor's path, would each see the other's projects as missing from the box. boxmunge keeps such projects' newest snapshots and warns about them, but give each box its own path (for example `offsite:my-bucket/<hostname>`).

- It lists the remote with the copy's own pattern (`<project>/backups/<snapshot>` and its `.sig`). Nothing else at the remote is considered or deleted, and a name that does not parse as a snapshot is left alone.
- Age comes from the time in the snapshot's name, not the remote's modification time.
- For each project on the box it keeps the newest snapshot and the newest signed one ("signed" means its `.sig` is there; expiry does not verify it), and every snapshot still on the box (the next copy would only upload it again: set `backup_max_age` to bound both). The limit is measured back from the project's newest snapshot when that is older than now, so a clock that jumps ahead, or a project no longer backed up, keeps the history the limit spans. It deletes each other snapshot older than the limit.
- A project that `project-delete` deleted on this box expires fully: every snapshot older than the limit goes, newest included. `project-delete` records the deletion in `state/backup/offsite-deleted/<project>.json`; the record is removed once nothing of the project is left off-site, or when the project is back on the box. A project missing from the box with no such record is kept like a present one, with a nightly warning (`Off-site project X has no local project and no recorded deletion`). The log line counts deleted projects' snapshots separately (`deleted projects: N snapshots`).
- Deletion runs in two passes, all the expired snapshots and then the signatures, so an interruption never leaves a snapshot without its `.sig`. A `.sig` is never deleted while its snapshot is kept; a lone `.sig` older than the limit, whose snapshot is gone, is deleted.
- A project with a snapshot named ahead of the clock is left alone and named in a warning.
- A listing that fails, cannot be read, or lacks a snapshot the box holds deletes nothing; so does a `projects/` or a project's `backups/` that cannot be listed. Neither does a wrong `backup_remote_max_age`. In each case the copy still runs and the run is reported as failed.
- A second all-projects `backup-sync` that starts while one is expiring skips expiry, saying so in the log; it does not fail.
- Preservation holds on `offsite` are honoured: a held project's snapshots (every project's, for a box hold) are not deleted, and the log line ends `held: N snapshots kept (<projects>)`. `backup-sync` runs as deploy, which cannot read the holds record, so root keeps a mirror of only the holds' scope in `config/offsite-holds.json` (root's, 0640): `hold start`, `renew` and `end` rewrite it (a hold whose mirror cannot be written is not started), and so does every `retention-apply` run, which makes **off-site expiry depend on the daily `boxmunge-log-retention` timer** (installed and enabled on every box). A `backup-sync` already expiring when a hold starts may not see it. If the mirror is missing, not root's, writable by anyone else, a link, unreadable, not as boxmunge writes it, more than 3 days old or dated more than 10 minutes ahead of the clock, or if `config/` is not root's or is writable by anyone else, nothing is deleted and the run fails with the usual alert saying why; `sudo boxmunge-server retention-apply` rewrites it. A holds record that cannot be read is mirrored as a box hold.
- The count goes to the log (`Expired N off-site snapshot(s) older than D days (deleted projects: M snapshots)`). When expiry fails after a good copy, the run exits 1 and reports it like a failed sync (alert, `backup-freshness` warning), with the cause after `The copy completed, but`. The copy itself is recorded as done.

Backend notes: on S3 with versioning a delete leaves a noncurrent version, so the bucket also needs a noncurrent-version expiry rule. On B2 a delete hides the file unless the remote sets `hard_delete = true` in `rclone.conf`. `backup_remote_lifecycle: external` is an acknowledgement; boxmunge does not check the bucket's rule.

The copy runs with `--immutable`. A snapshot is written once, under a unique name, and never rewritten, so a remote object with the same name but different content is not a normal event: it means the remote copy differs from the local file. The sync refuses to overwrite it and fails, naming the object, with the usual failure alert and `backup-freshness` warning. Investigate before syncing again: compare the two copies, and check who has write access to the remote. Nothing in boxmunge rewrites an off-site object in place.

On a box with no `backup_remote` the nightly all-projects `backup-sync` prints `No remote backup configured; nothing to sync.` and exits 0: no failed unit and no alert. `health` warns under `offsite-backup` while no remote is set. Setting `backup_remote` is all it takes to start copying; a remote that is set but fails (bad name, unreachable, rejected credentials) still fails and alerts. `backup-sync <project>` with no remote is an error, since you asked for a copy.

age and rclone run only inside the `boxmunge-system` container. If it is not running, `backup`, `backup-all`, `restore`, `test-restore` and `backup-sync` fail with an error rather than falling back to host tools. Start it with:

```
sudo docker compose -f /opt/boxmunge/system/compose.yml up -d --build
```

#### Identity backups off-box

On a box with identity in use, root's identity backups go to `<backup_remote>/_identity/` as their own stream: each realm's encrypted snapshots, one `latest.jsonl` copy per journal, each realm's `head.json`, and `_instance/head.json`. That last one says how far the instance journal, which records every retired realm, had got; a restore checks the journal against it, so a retired realm can't come back unnoticed. This stream is not copy-only, unlike `backup-sync` above: it replaces the earlier copy-only wording for identity backups. The box keeps the off-box store bounded the way it keeps its own, so it overwrites `latest.jsonl` and `head.json` and deletes the snapshots its local retention prunes.

- **Pruning needs delete rights.** The box deletes off-box only objects it uploaded itself, and it runs deletes after every copy. With an append-only or object-lock credential, the deletes fail harmlessly: each one is a warning, retried on the next run, and it never holds a copy back. The growth is then bounded only by the remote's lifecycle rules, so give the `_identity/` prefix one.
- **Records are signed.** Every `.json` record, `head.json` and `latest.jsonl.json` is signed with the box's backup signing key, the same key that signs project snapshots, and binds the hash of the encrypted file beside it. A restore refuses an unsigned or altered record. If a record is signed by a key this box doesn't trust (a rebuilt box whose signing key wasn't restored, or a different key), the restore shows that key's fingerprint and goes on only once you type its first 8 characters (after `SHA256:`): compare it with your recovery notes first. Put back the previous box's `config/signing/` key and `config/backup-signing.pub` record to avoid that question. A signature shows who wrote a record, not that it is the newest: an older record, validly signed, could be put back in place of a newer one. Protection against that comes from the remote: turn on object versioning or object lock for the bucket.
- **Overwrites are guarded.** `latest.jsonl` and `head.json` are overwritten only while the off-box copy is the one this box last wrote, and `head.json` never moves to a lower journal entry, except `_instance/head.json` once you have accepted the loss of the entries it names. Otherwise the new copy is stored under its own name, nothing is overwritten, and health shows an error. Of those extra copies, only the first and the newest are kept.
- **Before the store is replaced.** A restore first has the identity service write every waiting entry to the realm's journal. If some can't be written (a full disk, for example), it tells you how many; if the realm's store is damaged or newer than the identity service, it says it can't tell, so a restore of such a realm always asks. It also asks when the identity service reports that it couldn't write that realm's entries or read its journal. Restoring loses entries that weren't written, which can be revocations, so it goes on only when you type the realm name, never with `--yes`. Nothing has changed at that point, so you can free disk space and run it again. An entry that starts waiting after this check is written when the identity service stops, or the restore's last step reports the gap and asks.
- **If the box stops during a restore.** Once a restore starts replacing the realm's store, it records that the identity service is stopped for it, so after a power cut the service doesn't start on a half-placed store and every realm stays paused. `boxmunge health` gives the command: run the same restore again. It works with the service stopped, places everything again and starts the service. If the box stopped later, while the restore was finishing, the service runs, only that realm waits, and health names it with the same command.
- **Snapshots in the five-minute run.** One run takes new snapshots for at most five minutes, the realms with the oldest one first; the others follow in the next run, so a box with large realms on a slow disk still copies its journals each time. A realm over 4 GiB, or one that can't be copied in 100 seconds, gets no snapshot, and health says so: back up the whole `/opt/boxmunge/identity/` directory with the service stopped (`sudo systemctl stop boxmunge-idp.service`), or use a faster disk.
- **After a rebuild or a rollback.** A restore always reads the off-box head and journal copies and uses the newer of the box's and the off-box ones. It places a newer journal copy over a rolled-back journal only when the copy extends it. When something may be missing, it says exactly what and asks for each on its own, with the realm name typed every time: an instance journal without the newest entry recorded (a realm you retired may no longer be known as retired), a realm journal without the newest entry recorded, and a gap between the snapshot and the journal (revocations that can't be re-applied). `--yes` accepts none of them. A successful `identity restore` adopts the off-box records it checked as this box's own. To adopt them without a restore, run `sudo boxmunge-server identity offbox-adopt <realm>`, which shows them and asks for the realm name. If you decline or leave a restore that found the instance journal's newest entry missing, health keeps reporting it until a restore finishes or you accept the loss with that command.
- **Restore before you deploy on a rebuilt box.** The identity service knows only the realms its instance journal names, and a journal can't be merged with another. While the rebuilt box's identity service has no realm yet, a restore puts the previous box's journal down. Once a project with `identity:` was deployed there first, the journal has entries of its own, and a restore of a realm from the previous box stops before changing anything. To go on, set the new identity data aside and start from an empty service. **Everything created in identity on the rebuilt box is given up** (its users, passkeys and invitations). Sign-in for the projects already deployed stays down from here until they are deployed again. As root, as one command:

  ```
  mkdir -m 0700 /opt/boxmunge/identity.set-aside &&
  systemctl disable --now boxmunge-idp.service &&
  mv /opt/boxmunge/identity /opt/boxmunge/config/identity/realms.json /opt/boxmunge/identity.set-aside/ &&
  systemctl enable --now boxmunge-idp.service
  ```

  If `identity.set-aside` exists already, its first line fails and nothing is stopped or moved: look at what an earlier run kept there, and rename that directory before you run it again. The set-aside also takes this box's own `backups/`: its snapshots and journal copies, any copy fetched from off the box, the upload ledger and the record of image switches.

  Then restore each realm, choosing a snapshot from before the rebuild, and deploy the projects with `identity:` again. Restores then read the off-box copies. An off-box run in between may report that the `_instance` journal copy or `head.json` wasn't overwritten; the restore adopts the off-box records, which clears that. Delete `identity.set-aside` once every realm works.

  Without an off-box store, first copy in the previous box's `backups/<realm>/` directories and `backups/_instance/`. Copy only those directories, not the files beside them (`state.json`, `image-switches.json`, `tick-skipped.json`): they describe the previous box's uploads, image switches and backup runs. Root opens only directories that are root's own with mode 0700, and `backups/` may not exist yet. As root, with the copies in `/root/previous-backups/`:

  ```
  install -d -m 0700 -o root -g root /opt/boxmunge/identity/backups &&
  cp -R /root/previous-backups/. /opt/boxmunge/identity/backups/ &&
  chown -R root:root /opt/boxmunge/identity/backups &&
  chmod -R go= /opt/boxmunge/identity/backups
  ```

  Either way you need the previous box's age key (`config/backup.key`), which decrypts the copies, and its signing key (`config/signing/` and `config/backup-signing.pub`), which vouches for the off-box records.
- **Undo a set-aside, or finish one that stopped half-way.** This puts back whatever `identity.set-aside` holds, `identity/` and `realms.json`, and starts the service. Anything created in their place since then is moved to a new `identity.unused.*` directory, not overwritten. It can be run again if it stops part-way, and with nothing set aside it only starts the service. Other files in `identity.set-aside` are left there, and it says so. As root, as one command:

  ```
  ( set -e
    cd /opt/boxmunge
    if [ -e identity.set-aside/identity ] || [ -e identity.set-aside/realms.json ]; then
      unused=$(mktemp -d identity.unused.XXXXXX)
      systemctl disable --now boxmunge-idp.service
      for place in identity config/identity/realms.json; do
        kept=identity.set-aside/${place##*/}
        if [ -e "$kept" ]; then
          if [ -e "$place" ]; then mv "$place" "$unused/"; fi
          mv "$kept" "$place"
        fi
      done
      rmdir "$unused" 2>/dev/null || true
    fi
    if [ -d identity.set-aside ]; then
      rmdir identity.set-aside || echo "identity.set-aside still holds other files; look at them" >&2
    fi
    systemctl enable --now boxmunge-idp.service )
  ```

  Then run `sudo boxmunge-server identity reconcile <realm>` for each realm, and delete any `identity.unused.*` once sign-in works. To set the data aside after all, run the set-aside command again.
- **When the instance journal really lost entries** (a box put back from an old VM image, say), health shows an error at every run until you accept it: by typing the realm name when a restore asks, which counts once that restore finishes, or with `sudo boxmunge-server identity offbox-adopt <realm>` (any realm on the box) when nothing needs restoring. It says which entry is lost. From the next five-minute run the recorded newest entry follows the journal the service has now, here and off the box. The entry given up stays in the log and in `/opt/boxmunge/identity/backups/_instance/head.json`, which root can read. A later loss is a new error.
- **A rebuilt box leaves the previous box's off-box objects in place**, because its upload ledger starts empty. Remove them by hand, or let the remote's lifecycle rule expire them.
- **The records aren't encrypted.** They show realm names, realm IDs, journal entry counts and times, but no user data or secrets.

#### Setting up the remote

`backup-sync` needs a remote: `backup_remote` in `boxmunge.yml` (a path of this box's own, such as `offsite:my-bucket/box1`), a section of that name in `/opt/boxmunge/config/rclone/rclone.conf`, and a retention setting. One command, as the supervisor account, sets all three, and proves the remote works first:

```
sudo boxmunge-server backup-remote set
```

It asks for the backend (`b2` or `s3`), the bucket, the key ID and the key (typed without echo), and for S3 the region. Use an application key scoped to this one bucket (on B2 a key restricted to the bucket; on S3 an IAM policy for the bucket only), so a box that is compromised cannot reach your other buckets. The path inside the bucket defaults to this box's `hostname`, and retention to `backup_remote_max_age: 35d`; answer `external` instead to have the bucket's own lifecycle rule expire snapshots (`backup_remote_lifecycle: external`). Before writing anything it runs rclone where `backup-sync` runs it, in the `boxmunge-system` container: it lists the bucket and the target path, then writes, reads back and deletes a small test file under the path. The candidate `boxmunge.yml` is checked as `load_config` checks it before the probe, so a setting that would make it invalid is refused first. The candidate config goes to the container on stdin, into a 0600 file in the container's private `/tmp`, and is removed afterwards; the key is never on a command line.

- **The check fails:** nothing is changed. The error says which step failed (listing, writing, reading back, deleting), what that most likely means (key rejected, bucket missing, remote unreachable) and rclone's own lines, with the key struck out.
- **The check passes:** it writes the `[offsite]` section into `rclone.conf` and the keys into `boxmunge.yml`, each by an atomic rename that keeps the file's owner and mode (`rclone.conf` stays `root:deploy` 0640; a wider mode is narrowed to 0640). Other sections of `rclone.conf`, and the rest of `boxmunge.yml` with its comments, are kept as written. On B2 with a max age the section sets `hard_delete = true`, so expired snapshots are deleted rather than hidden. The change is logged (`log --component backup-remote`), without the key.
- **A key that may not delete:** with a max age that fails the check, since the nightly expiry deletes. With `external` it is fine (an append-only key is a sound choice): the test file stays, and the command says where.
- **A target path that already holds files** (other than this box's current `backup_remote`) is named with a warning: two boxes on one path expire each other's snapshots. At a terminal it asks; `--yes` goes on; without a terminal and `--yes` it refuses.
- **Replacing a remote** (a different `backup_remote`, or an existing section of the same name) shows what is replaced and asks first; `--yes` skips the question. Snapshots already at the old path are not moved.

For scripts, give every value as a flag and the key on stdin or in a file:

```
printf '%s\n' "$KEY" | sudo boxmunge-server backup-remote set --backend b2 \
    --bucket my-bucket --key-id 005abc... --key-stdin --max-age 35d --yes
```

(`--key-file FILE` reads it from a file; `--path`, `--remote-name` (default `offsite`), `--lifecycle-external`, and for S3 `--region`, `--provider` (default `AWS`) and `--endpoint` are the other flags.) With no terminal, a value that is missing is refused, naming the flag; that includes the retention, which must be given as `--max-age` or `--lifecycle-external` (35d is only offered as the default at a terminal).

`backup-remote show` (also in the deploy shell) prints the remote, backend, bucket and path, the retention and the last all-projects sync: when it last succeeded, and a failure in progress with its cause. The key ID shows only its last four characters, and the key only as `set`. Run as deploy it still shows everything but the backend and keys when it cannot read `rclone.conf`.

The 03:00 `backup-sync` then copies the snapshots; run `backup-sync` in the deploy shell to copy them at once.

#### Setting up off-site backup by hand

For a backend `backup-remote set` does not offer, edit the files as root. Add the remote to `/opt/boxmunge/config/rclone/rclone.conf` (which `install.sh` creates empty, `root:deploy`, mode 0640), for example:

```ini
[offsite]
type = s3
provider = AWS
access_key_id = ...
secret_access_key = ...
region = eu-west-1
```

Then set `backup_remote: offsite:<bucket>/<this box's path>` in `boxmunge.yml`, with `backup_remote_max_age` (for example `35d`) or `backup_remote_lifecycle: external`, and run `backup-sync` to check it. The directory is mounted read-only into the `boxmunge-system` container, so edits take effect on the next sync without a restart. Backends that rewrite their config to refresh OAuth tokens cannot save the refreshed token there; prefer static-key backends (S3, B2 and similar).

### Recovery rehearsal

`rehearse <project>` restores the project's off-site backup into a separate copy of the project,
runs the app's own checks on it, records the result and removes the copy. The running project is
only read. Once `backup_remote` is set this also happens by itself: every Thursday (13:30, up to an
hour later) `boxmunge-rehearsal.timer` takes one project, the one that has waited longest.
`rehearse schedule off` stops the weekly run, `rehearse schedule on` starts it again, and
`rehearse schedule` shows which project is next.
A project that keeps no backups (`type: none`) has no turn, and a new one waits for its first backup.
A plugin with data has no turn either, and `rehearse <plugin>` is skipped: its data is backed up, but a rehearsal
needs the `restore_command` an app's manifest has.

`rehearse schedule off <project>` leaves one project out of the weekly run, and `on <project>`
takes it back in. Use it for a project no rehearsal can pass, because of a file it cannot copy, say, or a
smoke test that needs another service. The other projects keep their turns. `health` and `status` say
that it is off, with its last result, and give no warning about it. `rehearse <project>` still works. The
switch goes when the project is deleted; a new project of the same name starts with it on.

A rehearsal

1. takes the newest snapshot the remote holds (`--snapshot <name>` asks for another), reads it from
   the remote, never from the box's own `backups/`, and writes nothing there;
2. checks its signature, decrypts it and reads it to the end;
3. writes a Compose project of its own, `<project>-rehearsal`: new internal networks and new
   volumes, no ports, no fixed container names, no proxy, no way out of the box. Files the services
   read are copied, with their owner and mode; a directory a service writes starts empty. Each
   service runs the image ID production's tag names at that moment, nothing is pulled or built, and
   the IDs are in the record. What Docker Compose makes of it is
   compared with production and staging before anything starts;
4. starts the backup service on empty data, waits until it is ready (healthy if it has a
   healthcheck, and listening on a port other services can reach if its image or Compose file
   exposes one; for up to about two minutes), runs the manifest's `restore_command`, then starts the
   services that have a smoke test, and those they depend on, afresh on the restored data;
5. runs each smoke test, and looks at each container's state and healthcheck.

| Result | Meaning | Exit code |
|---|---|---|
| passed | the snapshot restored and every check passed. Without a smoke test the result says that only the restore was shown | 0 |
| failed | the snapshot could not be opened, the restore command failed, or a check failed on the restored data; the check is named | 1 |
| missing | the remote holds no backup, or not the newest one this box copied there | 1 |
| deferred | too little free disk or memory; nothing was started | 75 |
| skipped | an upgrade is running or in its trial period, a user-namespace migration is open, or nothing has been copied off-site yet | 75 |
| could not run | nothing was shown either way: the remote could not be reached or the newest snapshot is still being copied to it, an image is gone from the box, Docker has no free address range for the copy, the copy could not be made separate, free disk fell below 2 GB during the run, 30 minutes passed, or the run was interrupted | 75 |

A `--snapshot` name the remote does not hold is refused, with exit code 2: nothing is run or
recorded, and `health` gives no warning about it.

A newest snapshot without its signature on the remote counts as still being copied while
`backup-sync` runs, and until the snapshot is 6 hours old. After that it is a failure. An older
snapshot is never used in its place.

If Docker has no free address range, remove networks nothing uses (`docker network ls`), or give it
more with `default-address-pools` in `/etc/docker/daemon.json`.

Only a run of the newest backup off-site counts for `health`: its pass moves the date of the last
pass, and its failure, or a missing backup, stands until the newest passes. What an older one does
(`--snapshot <name>`) says nothing about the newest, so a run of it only gives its own result.

Each result also lists what it did not show: the copy has no way out, so nothing the app does with
other services was tried; data the backup does not hold started empty; the version
running now was used, even for a backup from before the last deploy; signing in through the box's
identity service was not tried. A smoke test that needs another service, on the internet or in
another project, therefore fails in a rehearsal; `rehearse schedule off <project>` keeps such a
project out of the weekly run.

A project is refused, by the name of the setting, when a separate copy cannot have what it uses:
host namespaces, devices, `privileged`, a mount from outside the project's directory, a single
file that a service writes, `network_mode: host`, or more than 256 MB of files to copy. That is
"could not run", not a failure of the backup.

So is a file or directory a service reads that belongs to another user and is private to that user
or its group (mode 0600 or 0640, say): `deploy`, which runs the rehearsal, cannot read it or cannot
give the copy the same owner. The result names the file. Every rehearsal of that project ends this
way until it changes, and `health` warns from the second. Files a bundle ships are not affected, as
each deploy installs them as `deploy`'s; it takes one put on the box by hand, or written earlier by
a container. Either

- for a password, a key, or any file that holds one, set the value with `secrets set` and let the
  app read it from its environment. An app that insists on a private file of its own can make one
  from that value when it starts; or
- only for a file with nothing secret in it, ship it in the bundle, readable by everyone, and mount
  it from there read-only.

If the file must stay as it is, `rehearse schedule off <project>` leaves the project out of the
weekly run.

A rehearsal runs one at a time, and makes way for an upgrade within seconds. Its own process has low
CPU and disk priority; its containers have a low share of the CPU, but write to disk like any other.
It starts only with free disk of three times the snapshot plus 3 GB, and is stopped as soon as the
disk of `/opt/boxmunge` or Docker's data has less than 2 GB free. It
holds the project's lock only while it copies settings, not while it restores. Everything it makes
carries a label of its own, and only what has that label and belongs to `<project>-rehearsal` is
removed. What a power cut or a kill
leaves is removed by the next health check or rehearsal.

`health` reports it under `recovery-rehearsal`, and `status` in one line; a project key's `status`
covers its own projects only. It is a warning at most: when a project's newest backup failed its last
rehearsal or was missing, when two rehearsals in a row showed nothing, when none has passed for 21
days (a week more for each further project) while the weekly run is on, or when a record is damaged.
A weekly run that fails also sends one alert for as long as it keeps failing,
and one when it passes again. The alert says whether the backup could not be restored, or was
restored and the app's checks then failed in the copy. What the app prints is kept and sent without
the values of the project's environment and secrets: those of six characters or more, and those of
three to five, as whole words, when the variable's name contains `PASS`, `SECRET`, `TOKEN` or `KEY`,
or the value comes from a Compose secret or is the password in a URL.

The records are in `state/recovery/<project>.json`. If one is damaged, `health` names the file, and
that project is not rehearsed until you remove it; the next rehearsal writes it again. The other
projects keep their turns.

### Restoring

Restore from the most recent backup (it names the snapshot, who signed it and when it was taken,
and asks first; `--yes` skips the prompt):

```
restore myapp
```

"Most recent" is the newest time a trusted signature gives, not the newest file: a snapshot with
no signature file, or one signed by a key this box does not trust, is never picked on its own, and
each one passed over is named with why. Name it to use it (below).

Restore from a specific snapshot:

```
restore myapp myapp-2026-03-30T020000-nightly.tar.gz.age
```

Before `restore` stops, writes or decrypts anything, it checks the snapshot against its signature
file (`<snapshot>.sig`, beside it): the signature is by a trusted key, it was made for this
project and this file name, and the file has the size that was signed. The file is opened
once; age reads it through a hash, and the decrypted data is used only if what age read is
exactly what was signed (a file changed after the check, even while age reads it, is refused). See "Restore refusals" below for what each
refusal means. It then decrypts the snapshot and checks that it unpacks: it must be
non-empty, a gzip stream must decompress to the end, and a tar archive must list. It then takes a
safety snapshot of the current data, named `myapp-<timestamp>-prerestore.tar.gz.age` (the three newest are kept). If either
step fails, production is left running and untouched. Only then does it stop the project, restore
the data (the `restore_command` is limited to 10 minutes), and start every service again. The
`restore_command` runs once the backup service is ready: healthy if it has a healthcheck, and
listening on a port other services can reach if it exposes one. A database on an empty volume first
sets itself up on a temporary server, and `restore` waits for the real one. A service that exposes a
port but opens none is restored into after about two minutes, and the output says so. The
backup service, which ran the `restore_command`, is recreated rather than left running, so an
application that holds its data open (SQLite, say) starts over on the restored files. The
services are started again whether the restore succeeded or failed. When it fails, the error names
the safety snapshot so you can put the previous data back:

```
restore myapp myapp-2026-10-13T120000-prerestore.tar.gz.age
```

The safety snapshot needs the backup service to be running and `backup.dump_command` to be set. If
it cannot be taken (for example, the database is down, which is why you are restoring), the restore
stops with an error. To restore anyway, without a safety snapshot:

```
restore myapp myapp-2026-03-30T020000.tar.gz.age --no-safety-snapshot
```

`restore` refuses a paused or CVE-quarantined project (`resume` or `security resume` it first). A
project the health monitor stopped gets its data back but stays stopped: only the backup service is
started, for the safety snapshot and the restore, and every service is stopped again afterwards,
whether or not the restore succeeded. Then run `recover myapp`, which starts it on the restored data
and runs the smoke test that clears the stop.

Safety snapshots are kept separately: the three newest `prerestore` snapshots per project.

Check that the newest signed snapshot passes the same signature check, decrypts and is not empty
(nothing is restored and the `restore_command` is not run, so this does not prove an end-to-end
restore; see "Proving Backup/Restore Works"). Name a snapshot to check that one; the two flags
below work the same way:

```
test-restore myapp
test-restore myapp myapp-2026-03-30T020000-nightly.tar.gz.age
```

#### Restore refusals

A plugin's own data (`/data`) is backed up like a project's, but there is no command yet that puts it
back: `restore <plugin>` stops with "No backup configuration found in manifest" and changes nothing.

A refused snapshot stops `restore` (and `test-restore`) with exit code 3, before anything is
stopped or restored (altered contents are found as age reads them; what it decrypted is
discarded). The message names the cause and what to do. The trusted keys are
this box's key, its retired keys (unless retired with `--distrust-old`), and the keys root lists
under `backup_signing.trusted` in `boxmunge.yml` (see "The backup signing key").

| Cause | What to do |
|---|---|
| No signature file (taken on another box, a copy fetched back from off-site from before backups were signed, or taken before this box signed backups and not adopted) | If you know where it came from: `restore myapp <snapshot> --allow-unsigned` |
| Signed by a key this box does not trust (another box's) | Compare the fingerprint in the message with `backup-key show` on the box that made it, then `restore myapp <snapshot> --trust-key bmsig-ed25519:...`. To trust it for good, root adds it to `backup_signing.trusted` |
| Signed by this box's retired key, which it no longer trusts (retired with `--distrust-old`) | Prefer a snapshot signed since the rotation. If you are sure this one predates the reason for distrusting the key, the message gives the exact `--trust-key` run for it |
| Contents or size differ from what was signed (altered or truncated, even after the check) | No flag overrides this. Use another snapshot, or fetch an intact copy of both files |
| Signed for another project, under another file name, or for another box ID with this box's key | No flag overrides this: a snapshot put in another's place |
| Signature file broken, truncated, over 4 KiB, a link, of a newer format version, or with signed times that are not real dates | No flag overrides this. A newer format needs this box upgraded first |
| The name is not one of the project's snapshot names | Name a file the listing shows |
| No signing record (`config/backup-signing.pub`) | Restore it from your recovery notes, or `sudo boxmunge-server backup-key rotate` |

Both flags apply to that one run only. Nothing is written for them: `--trust-key` never adds the
key anywhere, so the next run refuses it again unless root has added it to `boxmunge.yml`. An
unsigned snapshot needs the flag and its name every time; it is never picked by default. Snapshots
that were on the box when the release that introduced signing was installed are adopted (see
"Snapshots from before signing" above). `backups.list` (API and
MCP) gives each snapshot's status: `signed`, `adopted`, `unsigned`, `untrusted`, `invalid`
(refused whatever the flags), `future` (signed, but dated ahead of the clock: never picked by
default, only by name) or `unknown` (the trusted keys cannot be read, for example with no
signing record).

Rollback and `self-test` restore without either flag, and the API and MCP may not pass them on an
agent's behalf (`allow_unsigned` and `trust_key` need the govern tier; the MCP `restore` tool takes
neither). `rollback` shows who signed its snapshot in its plan and, before it installs anything,
checks the snapshot as its restore will, contents included: a snapshot that would be refused (no
signature file, an untrusted key, altered contents) stops the rollback at once, with nothing
installed and nothing changed. That check reads the whole snapshot once (a few seconds per GiB)
before the restore reads it again.

---

## Rolling Back

Undo the last deploy -- put back the previous release's code and the data snapshot taken just
before the deploy replaced it:

```
rollback myapp
```

You will be shown the release and the snapshot that will be restored, and asked to confirm before
anything changes (`--yes` skips the prompt).

How it works for a bundle project: every deploy that replaces a release keeps the outgoing code in
`projects/<project>/.releases/previous/`, with `previous.json` recording its bundle name and the
pre-deploy data snapshot. Rollback validates that release again (manifest, identity, compose
hardening), installs it, restores the snapshot, and starts it. Secrets, suppressions, `data/` and
`backups/` are never part of a release, so they are not rolled back. For a promoted staging
release, the previous release is the production release that `promote` replaced. A git project
checks out the commit the last deploy replaced (or the one an open install replaced) and restores
the snapshot taken before that deploy, in the same recorded steps.

A deploy that fails after it started the new release's containers still counts as having replaced
the old one, since production may be running the new code: rollback returns to the release it
replaced, with the snapshot taken just before. Deploying the same release again (a retry) keeps that
pairing, rather than pairing the old release with data the new one may already have changed.

Rollback refuses, with the reason, instead of doing half a rollback:

- after a first deploy, or once a rollback has used the previous release (there is no older release
  to go back to; deploy a known-good bundle instead);
- when the project has backups configured but no snapshot was taken before the last deploy (the
  backup failed, or wrote none, as a CVE-quarantined project's backup does; `--no-snapshot` was
  used; or the manifest sets `deploy.snapshot_before_deploy: false`), or that snapshot is no longer
  in `backups/`;
- while the project is paused or CVE-quarantined (`resume` or `security resume` it first);
- while an install is open whose pre-deploy hook has not run yet: nothing reached production's
  containers or data, so `prod-deploy <project> --abandon` puts the old files back instead (see
  "An interrupted or failed install").

A project with `backup.type: none` rolls back its code only.

Rollback rebuilds the previous release's `build:` services without `--pull`, so it works when the
registry cannot be reached, provided each base image is in the box's local image store
(`docker image ls`; a base that only a pulling build fetched is not, and still needs its
registry). The rollback approves the digests the restored release runs, as a deploy does
("What a deploy records: the approved digests"). The rebuild uses that local base, which can be older than the base the release ran on
before. Run `prod-deploy <project> --redeploy` afterwards to rebuild the rolled-back release on
current base images (a git project: `prod-deploy <project> --ref <commit>`). The redeploy checks
the release as strictly as a new deploy, where the rollback kept the recorded decisions a release
from an older boxmunge does not make, so such a release can be refused.

A rollback records each step, so a rerun after a crash carries on where it
stopped. One window remains: if the machine crashes in the seconds after the
snapshot was restored but before that is recorded, the rerun restores the
snapshot again, and anything written to the data in those seconds is lost.

## An interrupted or failed install

Every production install (`prod-deploy`, `rollback`, `promote`, bundle or git) is
recorded in `<project>/.releases/install.json` until it finishes. While it is
open, nothing else starts the project's containers: upgrades, `resume`,
`recover`, container updates, `restore`, `stage` and `data adopt` (while the service runs)
refuse and say why; `data chown` still works, on the installed release. A
`promote` does not wait: it resumes its own open install, and over another
command's it deploys the staged release as a fix (the last option below).

A bundle or git deploy that is refused after its files are installed, but before its pre-deploy
hook runs, leaves the install open too: a service whose user cannot be decided or would change over
data the old user owns, an empty named volume about to replace a full anonymous one, a read-only
bind a remapped container cannot read, or an image that does not build or pull. Production keeps
its old containers. The refusal says what to fix (`data chown`, or `prod-deploy <project>
--abandon` and then `data adopt`); then deploy again.
The alert names your options:

- run the same command again (`prod-deploy <project> --ref <bundle or full SHA>`,
  `rollback <project>` or `promote <project>`): it carries on from where it
  stopped, with the data snapshot it took before it started (once the new
  release's containers may have started, the pre-deploy hook is not run again);
- `prod-deploy <project> --abandon`, while nothing has reached production's
  data: the old release's files go back (a first deploy's code is removed; a
  git project checks the replaced commit out again, and a first git deploy's
  checkout stays, with nothing running it);
  containers and data were never touched, and a staged release stays staged
  and promotable. If it is interrupted, run it again;
- `rollback <project>`, once a pre-deploy hook may have run (this install's,
  or an earlier attempt's it replaced): the old release with the snapshot taken
  before the first attempt;
- or deploy a fix (another bundle or commit, or `promote`): it keeps the same rollback target and
  snapshot, and it can no longer be abandoned once an earlier attempt's hook
  ran. This is also the way out of a first deploy whose hook keeps failing.

While an install is open the health check runs no smoke and takes no critical
action (the install may already have replaced the smoke scripts): `check-all`
reports the project as `WARNING (install open: ...)`, naming these options.

A start refused or failed before `docker compose up` ran (a start check, an image missing from
the local image store, preparing the storage) changes no container: production still runs the old
release, the deploy state still names it, and the install stays open at `switching` with these
options. A failure once `compose up` has run (compose, Caddy or the smoke test) closes the install:
production may run the new release, and `rollback` returns to the old one.

While an install is open, backups use the manifest and compose file of the
release the containers still run, and are skipped with an alert when that is
ambiguous (an attempt may have started its containers). A platform upgrade
leaves the project alone: its configs are not regenerated and it is not
restarted, and the upgrade alerts about it.

If the record no longer matches the files (after a platform rollback, or a hand
edit), it is reported as stale and nothing is resumed automatically: check that
production is what `.releases/live.json` says (for a git project, what `repo/` has checked out), then, as root, run
`boxmunge-server install-txn <project> --drop`. It refuses a record that still
matches the files; use one of the options above for that. A record that cannot be read at
all is dropped the same way.

---

## Deleting a Project

```
project-delete myapp
```

It lists what will go and asks first (`--yes` skips the prompt). In order, it removes the production
and staging containers and the images boxmunge built for them, the Caddy site configs (then reloads
Caddy), every piece of per-project state (health, deploy, pause and quarantine markers, CVE scan
state, staging state, container-update state, alert records, and the supply-chain ledger, decisions
and in-progress update record), and the project directory
(including its local backups). It then removes the name from the allowlist. It also ends the access
that project keys and plugins had to the project. A project later created
with the same name starts clean of that state, not paused or quarantined. Off-site copies made by
`backup-sync` are kept; `project-delete` records the deletion, so with `backup_remote_max_age` set
the nightly sync expires each of them, newest included, once it is older than the limit (see
[Off-site expiry](#off-site-expiry)). The project's named Docker volumes are kept: a project later created with
the same name and volume names mounts them again, so remove them with `docker volume rm` (as the
supervisor user) when their data is not wanted. If the Caddy reload fails, the delete still finishes
but exits 1: the project's routes stay live until the next successful reload.

The containers are removed first. If that fails, `project-delete` stops with an error and deletes
nothing, so the compose files are still there for a retry. Fix the cause (usually Docker) and run it
again. If the containers are already gone and the error persists, delete anyway with:

```
project-delete myapp --force
```

`--force` warns that containers named `myapp-*` may still be running. Check with `docker ps` as the
supervisor user.

Data the containers wrote belongs to their users, so directories you cannot remove yourself are
emptied first by the data helper (the container `stage` copies data with). If that fails,
`project-delete` stops with an error and the project stays registered; run it again once the cause
is fixed. The helper is not used while any container of the project or its staging still exists
(including `compose run` containers and ones a forced delete left behind): the delete then fails,
naming them, until you remove them with `docker rm -f`.

A name still registered after its project directory is gone (`doctor` and `health` warn about
it) is cleared by running `project-delete` again, or by the supervisor with
`sudo boxmunge-server project-forget myapp`, which drops the entry and the leftover state files
but keeps the project's Docker volumes (see "Host doctor reports problems").

## Service Users After an Upgrade

Projects deployed before boxmunge decided who each service runs as keep running as their images
say; health warns `service-users` for them until each one's next deploy decides (see
PROJECT_CONVENTIONS.md, "Who a service runs as"). Every deploy refuses a registry service whose
image sets no non-root `USER`, unless compose.yml gives it a `user:`, it is on `profile: off`, or
the manifest declares `services.<svc>.security: {user: ..., reason: ...}` (a reason is required
for `root` and `image`); the refusal prints the lines to add. Run
`boxmunge doctor` first: it lists every such service on the box, so you can add them all before
deploying. A `build:` service with no `USER` moves to 10001:10001 at that deploy; if it keeps data
the old user owns, the deploy is refused until `data chown <project> <service> 10001:10001` (or a
`security.user` that keeps the old user). `data chown` first takes the project's backup snapshot
(`prechown`) while the service still runs; if that backup fails it refuses and changes nothing
(fix the backup, or add `--no-snapshot` to go on without one: a rollback of the next deploy then
cannot restore data), and a project with `backup.type: none` skips it, saying so. When the
backup service is not running (the project is CVE-quarantined, paused or stopped by the health
monitor, or the service is stopped), its data is at rest, and the dump runs in a one-off
container of the image the service's stopped container runs, as its user, over its mounts, with
no network, no ports, no stdin and none of its `post_start`/`pre_stop` hooks, only for the dump
(`sh` is its entrypoint, so the service itself never starts); the output says so. A dump that
needs its service running (`pg_dump`) cannot run that way: the refusal then names the state's own
way out first (an open install's own options, `security resume`, `resume`, `recover`, or a deploy
that starts the service), and `--no-snapshot` only last. Then it stops the service, gives its read-write
binds and named volumes, and staging's own copies of them (`<entry>-staging`, the
`<project>-staging` volumes), to the new user, records the user and regenerates the compose
overlay with it, so whatever starts the service next runs it as the new user. It leaves the
service stopped, with its restart policy held at "no" (as a pause holds a project's) until
boxmunge starts it again, so a reboot does not bring it back first; that start gives it its
release's own policy. Deploy straight after. While
staging has a container of the service, `data chown` refuses and names `unstage <project>` (it
keeps the copies). A stage with `staging.copy_data` gives each store it copies to the user the
staged release runs its service as, so staging tries a new user before production's data changes
hands. A stage refuses a service whose user does not own the rest of staging's data (stores the
copy did not fill outlive stages): `data chown <project> <service> <uid>:<gid> --staging` keeps
that data, giving staging's copies alone to that user and changing nothing of production's; or
`unstage <project>` (which keeps them) and remove them as the refusal says, then stage again. A start that would run the overlay or a container as it was before the users
record changed (the overlay could not be regenerated, or an install was open) is refused, naming
`prod-deploy`. When the stopped service is the backup
service, that deploy's own dump has nothing to run in, so its pre-deploy step uses the `prechown`
snapshot instead, saying so and how old it is, and a rollback of that deploy restores the data as
it was before the ownership change. A rollback does not revert the ownership: the data stays
owned by the new user, while the restored release runs as its own manifest says (as the recorded
user when it says nothing), so one that ran as another non-root user may not be able to write it.
The deploy uses the snapshot only while Docker shows the service has not run since: if a
container of it runs, has started since (a `docker start`, `recover`), or was removed (other
than by the health monitor's critical stop, which notes the containers it removes) or recreated,
the deploy says so, drops it and takes its own snapshot
(warning, as for any failed backup, when the service is stopped). A second `data chown` before
the deploy keeps the first snapshot on the same terms. It is not kept for the deploy when another
service mounts the same data read-write, since that service can change it meanwhile; nor when
another service is the backup service: that one keeps running and the deploy takes its own
snapshot as usual. A refused deploy of a new bundle leaves its install open (see
[An interrupted or failed install](#an-interrupted-or-failed-install)); `data chown` works on the
release it installed, and `prod-deploy <project>` then finishes it, pairing its rollback with the
snapshot that install took before the chown.

## Naming an Anonymous Volume

A service that mounts a path with no volume name (`- /var/lib/postgresql/data`, or an image
`VOLUME` no named mount covers) keeps its data in an anonymous volume, which survives only because
Compose hands it from one container to the next; `compose down -v` or a recreate elsewhere loses
it. Give it a name without losing the data:

```
data adopt myapp db:/var/lib/postgresql/data pgdata
```

This stops the service's containers, creates the volume `myapp_pgdata` labelled as Compose labels
its own, copies the anonymous volume into it (owners kept), and starts the containers again. Then
add `pgdata:/var/lib/postgresql/data` to the service's `volumes` (and `pgdata: {}` under top-level
`volumes`) and deploy. To use a `writable.persistent` entry instead, adopt with the name the
platform gives it, `<project>_<entry name>` (`data adopt myapp db:/var/lib/postgresql/data
myapp_pgdata` for an entry named `pgdata`); otherwise the deploy starts on a new, empty volume. The
anonymous volume is left in place; remove it once the service runs on the named one. `data adopt`
refuses a path that is already a named volume, and a target volume that exists with data or without
Compose's labels. If the stop or the copy fails, the new volume is removed and the containers
started again.

Adopt before deploying the release that names the volume. Deploying it first is refused (the
service would start on the empty named volume) and leaves the install open, and while it is
open `data adopt` refuses up front, before it stops anything: run `prod-deploy myapp --abandon`, then `data adopt`, then deploy
again.

---

## Concurrent Operations

Every command that changes a project holds that project's lock while it works: `prod-deploy`,
`stage`, `promote`, `unstage`, `rollback`, `restore`, `backup`, `pause`, `resume`, `recover`,
`project-delete`, `data adopt`, `data chown`, `prod-deploy --abandon`, `security resume`, and, run
as root, `install-txn --drop` and `project-forget`, the daily `container-update`
(for the whole backup, pull, recreate, and rollback sequence), the CVE scan, the platform upgrade
(each project's manifest migration and its restart), and the 5-minute health check. Only one of them
runs against a project at a time.

If another operation holds the lock, an operator command fails at once and changes nothing:

```text
ERROR: Another operation is in progress for 'myapp'. Try again shortly.
```

Confirmation prompts are answered before the lock is taken, and the checks that decide whether the
command may act (paused, CVE-quarantined, monitor-stopped) are repeated once the lock is held. A
pause or quarantine that lands while you are answering the prompt, or that finishes just before a
waiting command gets the lock, therefore still wins: `prod-deploy`, `stage`, `promote`, `rollback`,
`restore` and `backup` refuse, and the upgrade restart and health check leave the project alone.
A `promote` holds the one lock across its deploy and the staging teardown that follows it.

Timers treat a held lock as routine, not as a failure. The 5-minute health check skips the project
for that tick. `container-update` logs a warning (`Skipped myapp: project lock held by another
operation`), tries the project once more after the other targets, and otherwise leaves it for the
next day's run. A skip does not fail the run or send a Pushover alert. Nothing is recorded for a
skipped project, so one that is skipped day after day shows up as stale in `health`
(`container-updates`).

Webhook POSTs and the `resume` smoke-failure alert are sent without holding the project lock, so a
slow or unreachable endpoint cannot block other operations. A failed webhook delivery is logged as a
warning (scheme and host only, never the URL path) and does not fail the command.
Set a per-webhook `secret` to sign POSTs with HMAC-SHA256; see
[WEBHOOKS.md](WEBHOOKS.md) for headers, receiver verification and migration. Existing unsigned
entries keep delivering with an explicit configuration warning; invalid explicit secrets never
fall back to unsigned delivery.

A job (see [Jobs](#jobs)) does not fail at once on a held lock: it waits up to 2 minutes for it.

---

## Jobs

A job is an action boxmunge runs in the background, outside your SSH session: `project.backup`,
`project.restore`, `project.stage`, `project.promote`, `project.unstage`, `project.deploy`,
`project.rollback`, `project.pause`, `project.resume`, and the govern actions `project.recover` and
`project.abandon_install`. Closing the session does not stop it. The job runner
(`boxmunge-jobs.path` and `boxmunge-jobs.service`) starts one worker per queued job, at most 4 at a
time and one at a time per project (a backup queued behind a running restore of the same project
waits for it), and the worker takes the project lock, runs the action and records the outcome. Every call is
recorded in the action audit log, with the job's id. The direct commands (`backup`, `stage`,
`prod-deploy` and the rest) still run in your session, as before.

### Starting and following a job

```bash
boxmunge job run project.backup '{"project":"myapp"}'
```

The parameters are one JSON object (quote it for the shell); `project.deploy` takes the same choices
as `prod-deploy`, e.g. `'{"project":"myapp","no_pull":true}'`. The command prints
`job <id> queued`, then follows the job: its output and its steps (`[lock] started: waiting for
myapp's lock, held by ...`) as they come, once a second. It ends with `job <id> succeeded` and the
result (exit 0), or `ERROR: <code>: <message>` (exit 1). A call refused before it is queued (an
unknown project, parameters that do not match, an upgrade running) prints `ERROR: <code>: <reason>`,
queues nothing, and exits 1; a usage error exits 2.

In a one-shot `ssh deploy@<host> job run ...` the deploy shell splits the command line a second
time, which strips the JSON's double quotes; quote the whole command once more
(`ssh deploy@<host> "job run project.backup '{\"project\":\"myapp\"}'"`), or run it in an
interactive session. `job run` recognises stripped quotes and says so.

`--detach` queues the job and returns at once. Ctrl-C while following stops following, never the
job, and prints the command that picks it up again:

```bash
boxmunge job show <id> --events    # the record and everything it printed
boxmunge job show <id> --json      # the record as JSON
boxmunge jobs                      # the newest 50 jobs
boxmunge jobs --running            # every queued and running job
boxmunge jobs --project myapp
```

If a job is still queued after 30 seconds, the follower says once why it is likely waiting:
`waiting for job <id> (<action>) on <project> to finish` when another job of the same project is
running, `waiting for one of the 4 running jobs to finish` when every runner slot is busy, and,
with nothing running, `still queued after 30 s: is the job runner active? systemctl status
boxmunge-jobs.path`. For the last, check the unit (as the supervisor) and `boxmunge health`
(`jobs-runner`); once the runner is active, the job starts.

### busy: the project lock stayed held

A job waits up to 2 minutes for its project's lock, long enough for a health tick or a CVE scan to
finish, but short enough that a command someone is running is reported to you instead of waited
out. While it waits, `[lock] started` names what holds the lock. If the lock is still held after
2 minutes, the job fails `busy` and runs none of the action: the message names the holder (e.g.
`pid 4242: boxmunge backup myapp`) and ends with the exact command that retries it, such as
`boxmunge job run project.backup '{"project":"myapp"}'`. Run it once the holder has finished.

### Output that was cut off

A job's output is everything the action and the commands it starts print. If a process it started
keeps that output open after the action's work has ended (a `docker compose logs -f` left running,
a hung build step), the worker waits 5 seconds, then finishes the job anyway and says `Output was
cut off: ...` in the events and in the error of a failed job. The outcome stands; anything that
process printed later is not shown. A failed command's error quotes the last lines of its output
and ends `Full output: boxmunge job show <id> --events`.

### A job stopped by SIGTERM

A service stop or a shutdown sends the worker SIGTERM. The job fails, and the message says how far
it got:

- **Stopped before it started** (it was waiting for the lock): nothing was changed. The message
  ends with the command that runs it again.
- **Stopped mid-work**: it may have done part of its work, and it is never run again
  automatically. The message, and a high-priority alert, give the way out for that action: for
  example `run 'boxmunge backup myapp' again`, or, for a deploy that left an install open, that
  install's own options (rerun it, `prod-deploy myapp --abandon`, or `rollback myapp`), as
  [An interrupted or failed install](#an-interrupted-or-failed-install) describes.
- **Stopped after its work finished**, while its follow-up steps ran: the outcome stands, and the
  message says that some of those steps may not have run.

### worker_lost

If the worker disappears without finishing (the box restarted, or the worker was killed), the job
fails with `worker_lost`. `job show` and `jobs` report it as soon as the worker is gone, and the
runner writes the failure and sends an alert. A lost job is never re-run: a half-done
action must not repeat itself. The alert names the way out for that action, as for a job stopped
mid-work; for a deploy that left an install open, the install's options. Check what it changed
(`boxmunge status myapp`, `boxmunge job show <id> --events`), then follow the alert.

### expired

A job still queued 2 hours after it was created (it waited out a platform rollback, or a job runner
that was down) is failed with `expired` and never run, with an alert. Its message names when it was
queued and the `boxmunge job run ...` command that makes the same call again, if it is still wanted.

### A job's audit lines

A job writes two audit lines with its id: `accepted` when it is queued, and its outcome once it has
finished. If the worker dies while moving the finished record out of the queue, the runner completes
the move and writes the outcome line from the record (without the parameters, which the
`accepted` line carries), and logs that it recovered it. One narrow window remains: a worker that
dies after the move but before it appends the outcome line leaves a finished job whose record holds
the outcome while the audit log shows only `accepted`. `boxmunge job show <id>` is then the record
of what happened.

### Upgrades and jobs

A platform upgrade and jobs never overlap:

- While an upgrade runs, new jobs are refused (`unavailable`: `boxmunge is being upgraded, so new
  jobs are refused until the upgrade finishes ...`). Run the same `job run` again once it has
  finished (`boxmunge log --component upgrade`). The probation check after an upgrade refuses
  them only while it changes a slot or the systemd units (a rollback or promotion), not for the
  whole probation.
- An upgrade waits up to 60 minutes for running jobs to finish, printing `Waiting up to 60 minutes
  for running jobs to finish`; if they are still running then, it installs nothing and stops (see
  UPGRADING.md).
- A job queued just as an upgrade started stays queued and runs after the upgrade, once, on the new
  code: the runner restarts on the installed release before starting it. The upgrade to 0.14.1 is an
  exception: a job you had queued over SSH fails without running anything. Run it again.

---

## Pause and Resume

Take a project offline temporarily without tearing it down. Visitors see a styled 503 maintenance page branded "Scheduled maintenance" -- not a broken site.
Every path, including deep links and `/healthz`, returns the same page with
`Retry-After: 3600`, for any request method (HEAD returns headers only).

Use pause for planned maintenance, post-incident triage, or while you reconfigure something risky:

```
boxmunge pause myapp --reason "rolling key rotation"
```

Before it stops anything, `pause` takes a data snapshot of the running project (kind `prepause`): a
deploy that ends the pause (see `resume --no-start` below) cannot dump stopped containers, so it
uses that snapshot as its pre-deploy snapshot and its rollback can restore the data. If the
snapshot fails, `pause` refuses and changes nothing; `pause myapp --no-snapshot` pauses without
one, giving up that data rollback. Use `--no-snapshot` for an emergency pause, when the site must
go down now and a dump would take too long or cannot run. A CVE-quarantined or monitor-stopped
project has nothing running to dump, so `pause` takes no snapshot there and says so.

Containers are stopped via `docker compose stop`, so state is preserved on disk and resume is fast. While paused:

- Health checks, scheduled backups, and container-update sweeps skip the project
- `prod-deploy`, `stage`, and `promote` refuse to run against it, naming `resume` (after `resume
  --no-start`, below, they are accepted)
- `backup-sync` continues (it only copies; existing off-box snapshots are never removed)
- Platform upgrades keep it paused: the maintenance page stays in place and the containers stay stopped
- A Docker restart or reboot keeps it stopped: pause sets each container's restart policy to `no` (saving the original), and `resume` restores the originals before starting the containers

Platform stops omit Compose `pre_stop` and `post_start` hooks. This applies to pause,
quarantine, critical health stops, restore, unstage, staging-slot cleanup, project deletion
and self-test teardown. A private overlay resets both hook lists for services named by the
existing containers' Compose labels, limited to services the current Compose files define.
Containers whose service was removed are stopped directly and retained, unless a teardown
requests `--remove-orphans`, in which case Compose removes them.
Put required shutdown work in the container's normal signal handling.

If container discovery, overlay preparation or Compose fails, boxmunge attempts a direct
Docker stop of every project container, and removal for a teardown. It still reports the
operation as incomplete. Repair the reported cause and retry the command; use the
`docker ps -a --filter label=com.docker.compose.project=<project>` command in the error to
check remaining containers, and check the project's networks and volumes. Self-test keeps
its project files when teardown fails so the next run can retry.
Restore refuses to write data after an incomplete stop and still attempts to return the
project to its previous running or stopped state. When a critical health teardown reports
an error but no containers remain running, the monitor keeps the project stopped for
`recover` and records the incomplete teardown in its failure reason.

The pause is recorded first, so automation leaves the project alone from the start, but it is only
marked complete once the maintenance page is live, the containers are stopped and their restart
policies are held. If a step fails (Caddy cannot reload, `docker compose stop` errors), `pause`
exits 1 with `ERROR: Pausing 'myapp' is incomplete: ...`: the project counts as paused, but may
still be serving or running. Fix the cause and run `pause myapp` again to finish it (an incomplete
pause is the one case where pausing a paused project is accepted), or `resume myapp`. The pause
record names its `prepause` snapshot, so the run that finishes it still pairs that snapshot with
the deploy that ends the pause, as long as Docker shows the backup service has not run since. If
the service is still running (the stop failed), it takes a new snapshot instead; if it ran and
stopped again, the first snapshot stays in `backups/` for a manual restore and nothing is paired,
which it says. Until then
`status` shows it as `PAUSED (incomplete)`, `health` warns about it under `lifecycle`, and
`container-update` logs that it may still be serving on images it does not update while paused.

`pause` is refused while an install is open (`.releases/install.json`, see "An interrupted or
failed install"): its ways out are a deploy, a rollback or `--abandon`, and a pause would refuse
the first two. The refusal names them; pause once the install is finished. A project paused over an
open install by an earlier boxmunge is refused by `resume` too (only the install may start
production); `resume myapp --no-start` (below) hands the pause to the install's own rerun or to a
fix-forward deploy.

To bring it back:

```
boxmunge resume myapp
```

A project whose stopped containers were created before the current mount rules (boxmunge 0.10.x
accepted a read-write mount of the project directory, `.:/app`) cannot simply be started again,
and a deploy is refused while it is paused, so `resume` recreates its containers from the deployed
files instead (it says so). It still refuses files that changed since the deploy.

### When only a deploy can fix it: `resume --no-start`

`resume` refuses to start a release whose files are not the ones deployed: a compose file or
manifest edited in place, a mount the deploy did not record, a file this boxmunge's validator now
rejects, a missing bind-source record, an image no longer in the local store, an open install.
The fix is a deploy, which a pause refuses, so each of those refusals names the way out:

```
boxmunge resume myapp --no-start    # starts nothing
boxmunge prod-deploy myapp --redeploy   # or prod-deploy after an upload, or promote;
                                        # ends the pause once its containers start
```

For a git project the second line is `boxmunge prod-deploy myapp --ref <deployed commit SHA>`
(or a bare `prod-deploy myapp` for the newest commit on its ref): `--redeploy` is for bundle
projects only.

`--no-start` hands the pause to the next deploy. Until that deploy starts the containers, the
project stays paused for everything else: the maintenance page stays up, the containers stay
stopped with their restart policies held (a reboot does not start them), health checks, backups,
container updates and upgrade restarts skip it, and `status` shows `PAUSED (awaiting deploy)`
(`health` warns about it under `lifecycle`). `prod-deploy` and `promote` are accepted (`stage` too,
which leaves the pause to the promote). The deploy uses the pause's snapshot as its pre-deploy
snapshot, keeps the maintenance page while it prepares, and once `docker compose up` has started
the containers gives them their restart policies back and ends the pause. A deploy that stops
before that leaves it paused and awaiting a deploy; one whose `compose up` fails part-way stops
what it started again and keeps the pause. A CVE-quarantined project that is also paused takes
the same way: its deploy is scanned first, and a clean one also lifts the quarantine. `rollback`
is accepted too (not for a quarantined project): it restores the paired data with the project left
stopped, and its start ends the pause. So a deploy that fails after `--no-start` can be rolled back
to the previous release with the data the pause's snapshot saved. `resume myapp` still works if the
cause goes away. `--no-start` also takes a pause that did not finish while an install is open (`pause` itself
is refused then).

`resume` starts the digests the project's ledger approved: before the start it pulls each
registry service as `<repository>@<approved digest>` (never its tag), so the project comes back on
exactly the images it was approved to run, present again if they were pruned. It fetches no newer
image: a fix published while the project was paused arrives through the nightly `container-update`,
after the cooldown (see [Container updates and the cooldown](#container-updates-and-the-cooldown)), or through a deploy. A service
not yet identified (no approved digest) is not pulled; resume says so, and it starts on its local
image until `container-update` identifies it.

If the registry is unreachable and you need the site up now:

```
boxmunge resume myapp --skip-security-checks
```

This skips the pull. The start still runs the approved digests, from the local image store (no
start pulls), so when one of them is not on the box the resume is refused before it starts
anything: run `resume myapp` without the flag once the registry answers. When a pull fails and
every approved image is on the box, the error says the flag will resume on them.

### Caddy maintenance-dir mount

The styled 503 page is served by Caddy from `/etc/caddy/maintenance` (mounted from `/opt/boxmunge/caddy/maintenance/` on the host). The mount is fixed in `caddy/compose.yml`. Do not hand-edit the Caddy compose files: every `install.sh` run (fresh install or upgrade) replaces `compose.yml` with the bundled one, rewrites `compose.override.yml` (see [Caddy's digest](#caddys-digest)) and runs `docker compose up -d` with both, which recreates Caddy whenever its definition differs from the running container.

If the maintenance page does not render after an upgrade, force a Caddy recreate explicitly:

```
sudo docker compose -f /opt/boxmunge/caddy/compose.yml -f /opt/boxmunge/caddy/compose.override.yml up -d --force-recreate
```

Then `curl -I https://your-paused-host/` and confirm it returns `HTTP/1.1 503` with `Retry-After: 3600`.

---

## Host Maintenance

SSH is key-only for every account, with forwarding off, through
`/etc/ssh/sshd_config.d/00-boxmunge.conf`, which every install and installer-changing upgrade
rewrites and checks with `sshd -t`; a keyboard-interactive second factor makes the install fail
(use a FIDO2 key instead). TRUST_MODEL.md, "SSH access", has the details; `health` reports the file
(`sshd-hardening`, `sshd-deploy-env`).

Verify the host is correctly configured:

```
doctor
```

Send a test notification to every alert channel (Pushover and any in `alerts.channels`),
with one line per channel saying whether it was delivered and, if not, why:

```
test-alert
```

Show Caddy's container, its sites, and each host's certificate (issuer, expiry, or why there is
none; see "When a certificate does not arrive"):

```
caddy-status
```

See all projects, status, last-check and deployed-at timestamps:

```
status
```

List the project allowlist (registered project names):

```
project-list
```

### Private registry credentials

boxmunge runs Compose without `HOME` or `DOCKER_CONFIG` (see TRUST_MODEL.md, "Compose interpolation"). So the docker CLI reads the registry credentials of the Unix user running the command, found through the password database. What the caller's environment says does not matter:

| Who runs Compose | Credentials used |
|---|---|
| deploy (`prod-deploy`, `stage`, `resume`, `restore`, ...) | `/home/deploy/.docker/config.json` |
| root (the nightly maintenance run's container update and the other timers, upgrades, `sudo boxmunge ...`) | `/root/.docker/config.json` |

A project that pulls from a private registry needs a login for both users. Run these as `supervisor`:

```bash
sudo -u deploy -H docker login registry.example.com
sudo -H docker login registry.example.com
```

A login missing for one user fails noisily ("pull access denied") on that user's runs. Nothing falls back to the other user's file. The two are kept separate on purpose: a single directory shared by both would have to be writable by deploy (buildx keeps state there), and root would then run plugins and credential helpers that deploy could replace.

---

## Troubleshooting

### Project won't start

Check the project logs for error output:

```
logs myapp
logs myapp backend
```

Validate the manifest and compose file for problems:

```
validate myapp
```

Preview the current project state:

```
diff myapp
```

If deeper investigation is needed (inspecting files, Docker state, system config), this requires the **supervisor** user.

---

### "start refused" alert

Every start of a project's containers (deploy, stage, upgrade restarts,
container updates, `recover`, `resume`, `security resume`, `restore`)
first re-validates the project's files — the same check deploy runs, over
every profile — checks each bind source without following symlinks, and
confirms every file boxmunge reads (the compose files, the manifest,
`.env`, the generated overlay, and whatever `compose.yml` includes,
extends or names in `env_file`/`label_file`) still hashes to what deploy
recorded. When a check fails, nothing is started or recreated, the running
containers are left alone, and a high-priority alert names the reason. The
alert for one project and reason repeats at most once a day once it has
been delivered (so a timer does not page every run); one Pushover did not
take is sent again at the next refusal. The refusal is logged every time:

- **"an install of <ref> ... is open at phase <phase>"** — a deploy or
  rollback stopped part-way, so the project directory may hold a
  half-installed release. The alert names the options for that phase; see
  "An interrupted or failed install". This alert does not mean tampering.
- **A compose or manifest error** — the files changed since the deploy, or
  this boxmunge release validates more strictly. Fix the file and deploy.
- **"... is a symlink", "is now a file", "does not exist", "is outside the
  project"** — a bind source changed since the deploy. If nobody on the
  box changed it, treat the project as compromised: inspect it as
  `supervisor` before redeploying.
- **"control file ... changed since the project was deployed"** — a file
  boxmunge reads (compose, manifest, `.env`, the overlay, an include or
  env/label file) is not what deploy recorded. A tampered manifest
  (`security.profile: off`) or compose is caught here even when it still
  validates. Redeploy to run the new content (for a staged copy, stage
  again). A platform upgrade refuses such a project too, before it
  regenerates anything for it: its Caddy site and overlay stay as they
  were, so its routing does not change. The upgrade renews the record only
  for the overlay it regenerates (and a manifest it migrates from the one
  deployed), never for a file changed since the deploy.
- **"control file ... is newly tracked"** — this boxmunge reads a file
  the project's record does not cover yet (for example the `.env` of an
  included file's directory). Redeploy (or stage again) to record it.
- **"redeploy to replace it"** — the project's running containers mount
  the project directory, or a file boxmunge reads, read-write (a project
  deployed before this rule). A plain restart would re-run the compromised
  mount; redeploy with the mount made read-only (see SECURITY.md).
- **"was not mounted when the project was last deployed"** or **"no record
  of the bind sources"** — the mounts differ from the last deploy (or the
  project predates the record and no upgrade has run since). Deploy the
  project to start it with its current mounts.

A socket or FIFO an application keeps in a data directory is an allowed
bind source. An in-project symlink used as a bind source is refused
(fail-closed, since a container could repoint it); mount the real path.
A control file that is a symlink staying inside the project (a git
project's `compose.yml` and `manifest.yml` link into `repo/`) is hashed
through its target, so repointing or rewriting it is caught; a control
file linking outside the project is refused.

---

### Manifest validation rejects a wildcard host

If `validate` or `prod-deploy` reports `wildcard host '*.example.com' requires 'allow_wildcard_hosts: true' at the manifest top level`, that's the deliberate opt-in gate for wildcards. boxmunge runs single-tenant, but a wildcard on one project can still capture traffic intended for adjacent projects on the same Caddy. Add the flag explicitly when you mean it:

```yaml
allow_wildcard_hosts: true
hosts:
  - "*.example.com"
```

Plain hostnames don't need the flag. See `SECURITY.md` for the routing-isolation trade-off.

A project with a wildcard host cannot be staged: staging serves `staging.<host>`, and no certificate can be issued for `staging.*.example.com`. `stage` refuses it before anything changes; deploy the release with `prod-deploy <project> --ref <bundle or git ref>`.

---

### Container crash-loops with "Read-only file system" (v0.9+)

v0.9 makes read-only rootfs an active default. If your container writes to a path outside `/tmp` (e.g. nginx writes `/var/cache/nginx/client_temp`, postgres writes `/var/lib/postgresql/data`, your app writes `/var/log/myapp/...`), the first write fails and the container exits with `Read-only file system`.

Boxmunge surfaces this automatically. Three places to look:

- **Deploy output** — an 8-second post-`compose up` scan emits a `[HINT]` block naming the offending path:

  ```text
  [HINT] services.web reports read-only filesystem errors for path(s) '/var/cache/nginx'.
         Add the path(s) to manifest.yml at services.web.writable.ephemeral
         (or .persistent if data should survive restart). See: agent-help writable.
  ```

- **Smoke-failure output** — when a smoke test fails and recent logs contain a read-only-fs error, the failure message is enriched with the same hint.
- **`boxmunge logs <project>`** — non-follow mode appends a writable-hint postscript when the captured buffer contains read-only-fs errors.

Fix it by declaring the write path under `services.<name>.writable` in the manifest:

```yaml
schema_version: 3
services:
  web:
    writable:
      ephemeral:           # tmpfs — wiped on container restart
        - /var/cache/nginx
        - /var/run
      persistent:          # named docker volumes — survive restart
        - name: dbdata
          mount: /var/lib/postgresql/data
```

Then `prod-deploy` (or `upgrade`) the project. The overlay generator regenerates `compose.boxmunge.yml` with the requested tmpfs/volumes, and the container starts cleanly.

#### Externally-managed services

If the app needs unusual writability that boxmunge's abstraction doesn't model (bind mounts inside the project, esoteric tmpfs options), opt out of manifest management for that service:

```yaml
services:
  legacy:
    writable:
      external: true        # boxmunge defers all tmpfs/volumes to your compose.yml
```

This declares "I'll handle writability via compose.yml directly for this service." Boxmunge emits no tmpfs (not even `/tmp`) and no volumes. Compose-side `tmpfs:` and `volumes:` declarations are taken from compose.yml, and still pass the usual compose validation (a bind source must be inside the project). An `[INFO]` warning fires every deploy as a visible reminder of the delegated state.

`read_only: true` still applies under `external` — to opt out of read-only rootfs separately, declare `read_only: false` in compose.yml (which emits a `[WARNING]` every deploy and incurs a CVE hardening penalty).

#### Conflict errors

If compose.yml declares `tmpfs:` or named `volumes:` for a service while the manifest has no `writable:` block (or has `ephemeral/persistent` already), deploy fails:

```
ERROR: services.web: compose.yml declares tmpfs but the manifest has no writable: block for this service.
Boxmunge owns this surface by default. Declare paths in services.web.writable.ephemeral (for tmpfs)
or services.web.writable.persistent (for named volumes), or set services.web.writable.external: true
to manage writability in compose.yml directly.
```

Pick one: declare in manifest, restructure the conflict away, or switch the service to `writable.external: true`.

`boxmunge security <project>` shows the per-service writable state (default / manifest-managed (N ephemeral, M persistent) / externally-managed) at a glance.

---

### "the local image store no longer has the image" a container was created from

`check`, `security scan`, `container-update` or `resume` fails with this for a project on a
box that uses Docker's containerd image store. A build replaced the image the container's
name points at while the container kept running: Docker names a build by its image index,
which a new provenance attestation changes even when every layer came from cache, and
Compose, which compares the image's platform manifest, left the container as it was. Then
nothing named the old index, so Docker dropped it. Before 0.11.3 every upgrade restart did
this, because it rebuilt each project's `build:` services; a `docker compose build` by hand
does it too.

The project's next start recreates a running container like this from the image its name
points at (the same image, which is why Compose left it): `prod-deploy <project> --redeploy`
(a git project: `prod-deploy <project> --ref <its deployed commit>`), or the next upgrade's
restart. The start logs a warning naming the container. A stopped one is not
recreated; the **supervisor** removes it (`docker rm <container>`) and the next start
creates it again.

An image that is still there but has no name left (an upgrade from 0.10 to 0.11.0–0.11.2
took the old name off an image a container still ran) is named again,
`boxmunge.invalid/<project>/<service>`, by the next overlay regeneration or start, before
anything is started: by its container's own image ID, so only the image that container's
deploy built is ever named.

---

### Smoke script fails after upgrade with "permission denied" on `ping` or `traceroute`

v0.5 hardening drops `NET_RAW` from every container by default — so `ping`, `traceroute`, and a handful of HTTP probe libraries that fall back to ICMP will fail with `Operation not permitted`. Most apps do not need `NET_RAW`; if your smoke script genuinely does, opt back in by adding to the project manifest:

```yaml
security:
  cap_add: [NET_RAW]
```

Place at the project level to apply to every service, or under a specific service to scope. After redeploying, `security <project>` will show `NET_RAW` no longer in `cap_drop` and present in `cap_add`. See `agent-help security` for the full hardening model.

---

### Locked out: CrowdSec banned your address

Symptom: SSH stops answering from your address while the box is fine from elsewhere.
CrowdSec bans an address that sends `POST` requests answered 401 or 403 more than 30 times in quick
succession; the ban lasts 10 minutes (other scenarios keep the 4 hour default). The usual cause is a
client or script that retries instantly on a 401 instead of backing off.

1. From another address (or the provider's console), log in to the box.
2. See the ban and why: `sudo cscli decisions list --ip <ip>` and `sudo cscli alerts list --ip <ip>`.
3. Lift it: `sudo boxmunge-server unban <ip>`. It refuses ranges and IPv4-mapped IPv6 addresses
   (give the IPv4 form, as the error says), and exits 1 if there was no active decision. CrowdSec's
   `decisions delete --ip` also removes any range ban containing the address (such as a /24 from
   the community blocklist), so when one does, unban refuses and names it with the
   `sudo cscli decisions delete --range <range>` command to run if you mean to lift the whole
   range. If boxmunge cannot run, first aid: `sudo cscli decisions delete --ip <ip>` (this
   lifts range bans too).
4. Stop it recurring for an address you control: `sudo boxmunge-server trust-ip add <ip>`. It lifts
   the ban too, so it can replace step 3, and it covers fail2ban as well (see "CrowdSec settings"). If boxmunge cannot
   run, first aid: create `/etc/crowdsec/parsers/s02-enrich/my-allowlist.yaml` (not
   `boxmunge-operator-allowlist.yaml`, which `_crowdsec-apply` overwrites) containing

   ```yaml
   name: my/allowlist
   description: "my addresses"
   whitelist:
     reason: "operator"
     ip: ["203.0.113.7"]
   ```

   then `sudo systemctl reload crowdsec`.
5. Fix the client so it stops retrying on 401.

### Caddy isn't routing

Check Caddy's status and active sites:

```
caddy-status
```

Check which project serves the domain, and its certificate log:

```
domain www.example.com
tls-log myapp --domain www.example.com
```

A host without a certificate: see "When a certificate does not arrive" (`certs retry myapp` once
DNS points here; a redeploy does not retry it).

Check the project's health and routing config:

```
check myapp
validate myapp
```

If the config looks stale, redeploy the installed release to regenerate it:

```
prod-deploy myapp --redeploy                      # a bundle project
prod-deploy myapp --ref <deployed commit SHA>     # a git project
```

If deeper Caddy investigation is needed (container logs, config file inspection), this requires the **supervisor** user.

---

### Project in CRITICAL (stopped) state

This state means the smoke test exited with code 2 -- a critical failure that caused boxmunge to stop the project containers. The project will not restart automatically.

The stop is sticky. Later 5-minute health checks do not run smoke against the stopped project, do not change its recorded failure reason, and do not send more alerts. The daily `container-update` skips it rather than recreating it, and a platform upgrade does not restart it either (the upgrade output lists it under `Not restarted (stopped by the health monitor ...)`). `check-all` reports it as `CRITICAL (stopped by the health monitor ...)`, and `health` lists it under `lifecycle` as `monitor-stopped`. The stop stays in place until you run `recover`, or until a later deploy, rollback, or resume starts the project successfully. A CVE quarantine lifted from it (by the scan or by `security resume`) leaves it stopped: `recover` brings it back.

Check the dashboard to confirm the state:

```
status
```

Check logs from just before the containers were stopped:

```
logs myapp --tail 200
```

Once you have identified and fixed the underlying issue, restart the same build with `recover` (no image pull, no rebuild; it restores routing and runs the smoke test). If the fix is restoring data, run `restore` first: it leaves the project stopped for `recover`.

```
recover myapp
```

Or, if the fix needs new code, upload the fixed bundle and deploy it:

```
prod-deploy myapp
```

---

### Host doctor reports problems

Run doctor to see the current list of issues:

```
doctor
```

Each item in the output is labelled PASS, WARN, or FAIL with a description; `doctor` exits 1 when
any item is FAIL. Address each FAIL, then each WARN, then re-run `doctor`.

Issues requiring system-level investigation or repair (systemd timers, file permissions, Caddy container state) require the **supervisor** user.

**"Deploy can write <directory>" FAIL** (for example `state/scans`). A directory the deploy shell
writes (`state/scans`, `state/health`, `state/deploy`, the other per-project state directories,
`projects/<name>/security`) is not the deploy user's, so a command in the deploy shell fails
there: `security scan` with "Permission denied". Doctor prints the fix
(`sudo chown -R deploy:deploy <directory>`), to run as the supervisor.

**"MCP package installed" FAIL.** The live environment lacks the `mcp` package, so agents cannot
reach the box over MCP; usually an upgrade run by an older release's shim (see "Agent Access via
MCP"). Run `upgrade --repair-deps` from the deploy shell (as the supervisor:
`sudo /opt/boxmunge/bin/boxmunge-upgrade repair-deps`), also during probation, then re-run
`doctor`. If it fails, it says why: a failed download or verification changes nothing; after a
pip failure (network, disk space), fix the cause and run it again.

**"Project <name> registered" WARN.** The project was deployed (it still has deploy, scan or
health state) but `projects/<name>/` is gone: a removal that did not finish. `health` warns the same
under `registry`. A name added and never deployed is not warned about (`health` lists it as
awaiting its first deploy). Drop the entry as the supervisor with
`sudo boxmunge-server project-forget <name>`, which removes the entry and the project's leftover
state files and keeps its Docker volumes. It is refused while the directory or any container of the
project (or its staging) exists; `project-delete` is the way to remove a project that is still
there.

---

### docker-userns reports an error

A migration stopped part-way, or the daemon is not remapped as `boxmunge.yml` records (deploys are
refused until that is fixed). The migration journal is root-only, so the migration states appear
only in root's `check-all` and `sudo boxmunge health`; a migration still running is a warning
(`migration running`, projects on the maintenance page). If the check names a migration phase, the
supervisor user resumes it (`sudo /opt/boxmunge/bin/boxmunge-upgrade userns-migrate`) or undoes it
(`userns-rollback`); until then every project command refuses, naming that command, and the boxmunge
timers stay disabled.
Otherwise Docker restarted without `userns-remap`, on another storage driver or with another data
root: the supervisor user compares `/etc/docker/daemon.json` with the keys in
[User-namespace remapping](#user-namespace-remapping) and `docker info`, puts the file back and
restarts Docker. A `caddy/Caddyfile` that is not world-readable is fixed with the `chmod` the check
prints.

### Docker will not start after a power cut during userns-migrate or userns-rollback

`journalctl -u docker` shows `panic: assertion failed: Page expected to be: N, but self identifies
as 0`: one of the daemon's bolt databases was torn by the cut. Find it among the `*.db` files under
`/var/lib/docker` (the remapped root `/var/lib/docker/<S>.<S>` included) that changed in the seconds
before the cut (`sudo find /var/lib/docker -name '*.db' -newermt '<time of the cut>'`), or with
`bbolt check <file>` where Go's bbolt tool is installed.

- BuildKit's databases (`<root>/buildkit/*.db`) are its build cache and history, written without
  syncing, so a cut can tear them. Move the torn one aside (`sudo mv <file> <file>.torn`), run
  `sudo systemctl reset-failed docker.socket docker.service && sudo systemctl start docker`, then run
  the same userns command again. Only cached build steps are lost.
- Any other database (`<root>/network/files/local-kv.db`, `<root>/volumes/metadata.db`) is not a
  cache, and Docker syncs it, so a torn one means the disk lost writes it had confirmed: check the disk
  (`dmesg`). Do not delete it or run the command again. Neither `userns-migrate` nor `userns-rollback`
  can go on without the daemon that panics, so restore the projects from their `premigrate` backups
  (synced off-site before the downtime) on a repaired Docker instead.

---

### Need to recover from a bad deploy

**Option 1: Rollback** (fastest if the previous state was good)

```
rollback myapp
```

**Option 2: Deploy a known-good bundle or ref**

Upload a known-good bundle and deploy it, or deploy a specific git ref:

```
prod-deploy myapp --ref v1.1.4
```

---

## Verifying Platform Health

Run a non-destructive audit:

```
health
health --json
```

Exit codes: 0 = healthy, 1 = warnings, 2 = issues requiring attention. Run it after any change to
the box and whenever an alert arrives. A check that cannot run reports `SKIP`, which does not
affect the exit code. The MCP `health` tool runs the same checks.

**No sudo needed: root's health record.** Some checks need root: they ask `sshd -T`, nftables,
fail2ban or `cscli`, or read files only root may read (the signing key, the preservation holds,
the Docker patch record). Every 5 minutes the health timer's `check-all`, which runs as root, runs
those checks and writes what they found to `state/root-health.json` (root's, mode 0640, group
deploy): each check's name, status and one-line detail, and the time. The deploy shell's `health`
(and `doctor`) runs its own checks live and, for each root check it could not make, or that root
found worse, shows root's result with its age, for example `(root's check, 3 min ago)`. Before
writing, root scrubs every detail of secret-shaped text (private keys, tokens, JWTs, a URL's
`user:password@`, `name = value` pairs under credential-like names) and of this box's secret
values in plain, URL-encoded and shell-quoted form (host `secrets.env`, `rclone.conf`,
credentials in `boxmunge.yml`), so the record never holds a secret; if one of those files cannot
be read or parsed, no record is written. The deploy shell can delete or rename the file but
cannot write one root's way, so `health` trusts only a file owned by root that group and other
cannot write, with well-formed entries, dated no more than a minute ahead. One limit remains:
deploy can rename the current file aside and back, so `health` may show root's results from up
to 15 minutes ago; the age beside each result says how old they are. When the record is missing,
untrusted or older than 15 minutes, `health` shows one warning, `root-health-record`, saying so (a record that
old means the root health timer is not running, or its write fails; the operational log's
`check-all` entries say which) and shows the root checks as `SKIP`, never old results.
`sudo boxmunge-server health` still runs every check live as root.

Outside an upgrade nothing else runs `health` on a schedule: the 5-minute health timer runs
`check-all` (the per-project checks and alerts, and root's health record). A platform upgrade runs
`health --json` as root: once with
the previous release just before it starts (180-second budget), once right after it switches to
the new release (60 seconds), then on every health-timer fire for the 6-hour probation that
follows (`boxmunge-upgrade check-probation`, 180 seconds). An error in a check that did not fail
before the upgrade rolls the platform back to the previous release and blocklists the new one, so
auto-update does not retry it (a newer release supersedes it by itself; to retry it now, run
`upgrade --clear-blocklist <version>` from the deploy shell, then `upgrade`). An error that was already there before the upgrade is logged but does not roll back
(rolling back would not fix it); if `health` gave no report before the upgrade, every error
counts. Warnings keep the release. The output must be a valid report: a `health` that crashes
before it (a module that cannot be imported, say), prints something else, or exits with a code
its checks do not mean gives no verdict, and two probation runs in a row without one roll back.
One that runs past its budget is retried on the next fire; six in a row (half an hour) roll back,
unless `health` also ran past its budget before the upgrade. On probation a new error rolls back
only when the same check reports it on two runs in a row: one run can catch a check mid-change (a
timer whose job is just finishing). The first time is logged with what the check said; a run
without a new error clears it.

| Check | Warns (or errors) when | What to do |
|---|---|---|
| `docker`, `caddy`, `system-container` | Docker, the Caddy container or the boxmunge-system container is missing or not running, or Caddy is restarting, on two probes 5 seconds apart (error; a container being recreated, as container-update does to Caddy, passes the second probe); Caddy runs but is starting or unhealthy, or a probe timed out or failed for another reason (warning) | `doctor`, then the supervisor user restarts the component |
| `system-container` | boxmunge-system runs an image built from an older definition than `/opt/boxmunge/system` (an upgrade's rebuild failed, so it still has the previous Alpine, age and rclone; warning, backups still work) | fix what stopped the build (the upgrade's output says), then the supervisor user runs `sudo docker compose -f /opt/boxmunge/system/compose.yml up -d --build`; the next upgrade also retries it |
| `permissions`, `age-key` | the backup key or host secrets have the wrong mode, or the backup key is missing or invalid | fix as the supervisor user |
| `project-containers`, `lifecycle` | a deployed project has no running containers, or is quarantined or stopped by the health monitor, or its state cannot be read (warning; the detail names the file and the fix) | `check <project>`, `logs <project>`, `recover <project>` |
| `config-drift` | a project's Caddy site config differs from what its manifest generates, or its manifest cannot be read | redeploy the project; `validate <project>` names a manifest problem |
| `overlay-regen` | an upgrade could not regenerate a project because its lock stayed held through the wait and a retry, so it is recorded as pending regeneration (root's `upgrade-root/regen-pending.json`, which needs root to read); or a project's `compose.boxmunge.yml` predates this release's overlay rules (its first line names the rules' generation and the release that wrote it). Either can fail the project's next start, after a Docker daemon restart say (warning). The Docker patch waits only for a recorded project whose overlay is below this release's rules; a project the upgrade left as is (`LEFT AS IS`: an open install, an unreadable record) or refused is not recorded, so it warns here but does not hold the patch | run the redeploy the detail names (`prod-deploy <project> --redeploy`, or `--ref` for a git project). Once it rewrites the overlay, the entry is no longer counted, though it stays in the file until the next upgrade rewrites the record |
| `recent-errors` | more than 10 errors in the log in the last 24 hours, or torn lines in the log that may have been errors | `log --level error --since 24h --all` (`log --since 24h` lists torn lines) |
| `alerts` | Pushover is not configured, or `boxmunge.yml` cannot be loaded, so nothing on this box can alert you | see [Alerts not configured](#alerts-not-configured) |
| `host-config` | a setting in `boxmunge.yml` is of the wrong type or out of range (warning; the detail names each setting, never its value) | see [A wrong setting in boxmunge.yml](#a-wrong-setting-in-boxmungeyml) |
| `container-updates` | the daily container update failed for a target (also when a service it updates has no container, so its running image is unknown, when the registry probe failed, or when a service runs a digest the box did not approve), or has not run for 48 hours | `log --component container-update`; the entry ends with the command's own error output. See [Container updates and the cooldown](#container-updates-and-the-cooldown) |
| `backup-freshness` | a deployed project with a backup configured has no snapshot yet or none within 26 hours, its last scheduled backup failed, it has snapshots dated ahead of the clock (they stop pruning); with `backup_remote` set, no sync has copied its snapshots yet or one has waited over 26 hours for its copy, or the all-projects sync is failing; a backup record cannot be read, or `state/backup/` looks unwritable | the detail names the project and the cause; fix it, then `backup <project>` or `backup-sync`. See [When a backup fails or goes stale](#when-a-backup-fails-or-goes-stale) |
| `offsite-backup` | `backup_remote` is not set, so every snapshot stays on this box and losing the box loses them (warning only; it never holds or rolls back an upgrade) | set up off-site backup in the dashboard (Settings, Off-site), or see [Off-site copies](#off-site-copies). Or accept the warning |
| `offsite-retention` | `backup_remote` is set and neither `backup_remote_max_age` nor `backup_remote_lifecycle: external` is | set one of them, or leave the archive unbounded and accept the warning. See [Retention settings](#retention-settings-in-boxmungeyml) |
| `retention-bounds` | `logging.max_age` is set but the log bounds were never applied, last ran over 2 days ago, applied another value, or could not bound a source (the detail names it and why); or journald's retention drop-in is missing, or still installed with the setting unset (warning only; run as deploy, only the drop-in is checked) | nothing to run for a setting not applied yet: the daily log-retention run (04:30) applies it; for a source it cannot bound, fix what the detail names and that run applies it. See [Retention settings](#retention-settings-in-boxmungeyml) |
| `retention-holds` | a preservation hold is open (the detail names each id, box or project, and its age; never its reason), one has gone 90 days since it was started or last renewed (`NOT RENEWED IN 90 DAYS`; root's health timer also sends a Pushover alert, priority 0, at most once a day per hold), or the holds record cannot be read, so the log retention run prunes nothing (alerted the same way). Warning only; run as deploy, the check is skipped (the record is root's) | renew the hold if it is still needed (`sudo boxmunge-server hold renew <id>`) or end it (`sudo boxmunge-server hold end <id>`); for an unreadable record, the detail names the problem. See [Preservation holds](#preservation-holds) |
| `platform-updates` | a security release cannot be installed automatically, or the version-check service has given no usable answer for 48 hours. A newer release track, or an ordinary release that needs a manual upgrade, is added to the detail with the status unchanged | see [Upgrading the Platform](#upgrading-the-platform) |
| `upgrade-probation` | a platform upgrade's probation expired more than 30 minutes ago and the health timer has not promoted it, or `probation.json` cannot be read | the supervisor user runs `sudo /opt/boxmunge/bin/boxmunge-upgrade check-probation` to see why; `sudo rm /opt/boxmunge/upgrade-state/probation.json` accepts the release, as does `backup <project>` from the deploy shell when it can read the file |
| `upgrade-slot` | `upgrade-state/active-slot` does not agree with root's `env-active` symlink outside an interrupted swap, so every upgrade and `check-probation` refuses to run (the refusal is also in `log --level error`) | unless an upgrade is running, the supervisor user puts back the slot `env-active` names, as the warning shows: `echo a \| sudo tee /opt/boxmunge/upgrade-state/active-slot` |
| `platform-files` | something root runs is no longer root's alone: `/opt/boxmunge` itself, `bin/` or anything under it, or anything in the venv slots `env-a` and `env-b` (walked without following links) is owned by another user or writable by group or other; `env-active` is not root's link to `env-a` or `env-b`; or deploy's sudo rule, `/etc/sudoers.d/boxmunge-deploy`, is missing, a link, not root's mode 0440, or lacks its `Defaults!BOXMUNGE_DEPLOY_CMDS env_reset, !setenv, secure_path=...` line (warning, never an error, so it cannot roll an upgrade back; deploy's own `health` skips it, since only root can read the sudo rule) | boxmunge never makes these writable to anyone but root, so first find out what did. Then the supervisor user puts it back as the detail says: `sudo chown -R root:root <path>` and `sudo chmod -R go-w <path>` (for a single file, without `-R`), `sudo chmod 0440` for the sudo rule, or `sudo /opt/boxmunge/bin/boxmunge-upgrade install-sudoers` to rewrite the rule |
| `backup-signing` | the backup signer cannot sign, deploy's sudo rule lacks its entry, snapshots still wait to be adopted after an upgrade, or a project's newest snapshot has no signature file (a warning only, never an upgrade rollback; skipped in the deploy shell) | the detail names the fix; see "Health check: `backup-signing`" under [Signed backups](#signed-backups) |
| `docker-userns` | During the soak, ok with its deadline and automatic commit if healthy; past 48 hours, warns with the reason automatic commit is blocked. Docker does not remap user namespaces yet, remaps them with another identity, or a source cannot be read on a box boxmunge has not remapped (warning; deploys go on); or the record or `daemon.json` claims boxmunge's remap and a source disagrees, or a remapped box's `caddy/Caddyfile` is not a world-readable regular file (error, alerted once a day) | see [User-namespace remapping](#user-namespace-remapping) |
| `self-test` | shows when the self-test last passed. Warns (never an error) when the last backup or restore of the built-in test project went wrong and no run has passed since; when it could not run three times in a row; when none has passed for 21 days while the weekly run is on; when its stored result, `state/self-test.json`, cannot be read; or when an interrupted run left its marker (`projects/boxmunge-selftest/.self-test-canary`) more than 30 minutes ago. A box that has not reached its first weekly run is ok | run `boxmunge self-test`: it clears what an interrupted run left, then runs as usual and stores a new result. For a result that cannot be read, remove the file the detail names. See [Proving Backup/Restore Works](#proving-backuprestore-works) |
| `security-profiles` | a service runs with `profile: off` | review the reason in its manifest |
| `service-users` | a deployed project's services have no recorded user yet (its next deploy decides them, and refuses an undeclared root registry image) | `doctor` lists the lines to add; see [Service Users After an Upgrade](#service-users-after-an-upgrade) |
| `registry` | a registered project's directory is gone but its deploy, scan or health state is not (a removal that did not finish); a name never deployed is ok | the supervisor user runs `sudo boxmunge-server project-forget <project>` |
| `sshd-hardening`, `sshd-deploy-env` | `00-boxmunge.conf` is missing, or `sshd -T` shows a setting the installer proves not in force, a later setting widening what deploy accepts, or deploy's sessions not forced through the restricted shell (error; `sshd-deploy-env` needs root); the file differs but sshd enforces everything, or sshd reads deploy's keys from another file (warning); `sshd -T` itself fails: an error in `sshd-hardening` when the file differs, a warning otherwise; `sshd -T` does not answer in time or cannot be started (warning) | the supervisor user re-runs the installer, or removes the widening setting; `sudo sshd -t` names a config error |
| `operational-log` | the active log file's first line is not a log entry, which stops all logging | move the file aside (see [Reading Logs](#reading-logs)) |
| `audit-log` | `logs/audit.jsonl` is missing, a link or not a plain file, or has lost its append-only attribute on a host that supports it, (error: every audited call is refused, or the log can be rewritten); `logs/` left closed by a rotation or seal that was stopped, which it gives back (warning); on a host recorded as unable to set the attribute, a warning naming the reason; while the monthly rotation switches to a new log, a warning (`rotation in progress`) | the supervisor user runs `sudo boxmunge-server _audit-seal`; see [The action audit log](#the-action-audit-log) |
| `jobs-runner` | the job runner's path unit, `boxmunge-jobs.path`, is not active, so no queued job starts (error: install enables it). The detail gives its result; `unit-start-limit-hit` means the runner failed to start 20 times in 10 minutes and systemd stopped starting it. A warning when a job has been queued for more than 10 minutes without starting, or a record in `state/jobs/queue/` cannot be read | the supervisor user runs `sudo systemctl reset-failed boxmunge-jobs.path boxmunge-jobs.service && sudo systemctl start boxmunge-jobs.path`, then `journalctl -u boxmunge-jobs.service` says why the runner failed |
| `cve-scan` | a deployed project has not been scanned for 36 hours, was never scanned, or its last scan was incomplete. Deploys do not record a scan here (the deploy guard checks the release's images before it starts), so a project deployed since its last scan keeps that scan's result until the nightly scan; an incomplete scan made before the project's last deploy or start is reported as `the last scan predates the last deploy or start (...)`, followed by `and was incomplete then (...)` for any reason that is not a missing container: a missing container may be fixed by that start, so it is not repeated | the nightly scan clears it, or `security scan <project>` now; see `agent-help cve` |
| `kev-watch` | the KEV watch has not run for 75 minutes (or its timer is installed and it has never run), its record cannot be read, or a known-exploited source that is turned on (the EU list, VulnCheck) is stale or was never fetched, or CISA's catalog went stale while the box waited to take a list with CVEs missing | the supervisor user runs `systemctl status boxmunge-kev-watch.timer`; for a source, the row says why its list was not refreshed and what to do, or when the box settles it by itself. See `agent-help cve`, "Known-exploited sources" |
| `cve-hardening` | under posture `strict` or `paranoid`, a finding will quarantine from 0.12 because a compose-only service lacks `read_only: true` (or the manifest adds `cap_add` / `no_new_privileges: false`); not quarantined now | add `read_only: true` in compose.yml, or declare the service in the manifest; to accept the risk instead, suppress the CVE after review or choose `security.posture: balanced` (KEV-only quarantine); `security <project>` names it |
| `autofix-queue` | an urgent autofix has waited 2 hours since it was found without starting (the autofix unit does not start, or another operation keeps holding the project), or a queue entry cannot be read | the supervisor user runs `journalctl -u boxmunge-autofix` and `systemctl start boxmunge-autofix.service`; `log --component autofix` says why. The scans have stopped holding the quarantine back |
| `ufw`, `crowdsec`, `aide`, `auditd`, `sysctl` | a host hardening component is off or misconfigured; `crowdsec` also warns while active when systemd has restarted it after a failure (its memory bound killing it among the causes; the count clears when it is restarted by hand); `aide` also warns when a new box's first database was not built (while it is being built the row is OK) | `doctor`, then the supervisor user; `journalctl -u crowdsec`; for a first AIDE database, `sudo boxmunge-server _aide-rebaseline`, after the command the row names if a part of AIDE is missing |
| `auditd` (`audit-rules.service failed to load the audit rules`) | auditd is down because its rules did not load. A Debian 13 box installed by an earlier release is in this state from the install: the rules watch `/opt/boxmunge/bin`, which that installer created only after loading them. The installer now loads them after creating `/opt/boxmunge` and stops with the units' status if auditd does not run with them; only when `auditctl -s` finds the kernel's audit subsystem unusable does it warn and carry on | `journalctl -u audit-rules` says why; once the cause is gone (on such a box it already is), the supervisor user runs `sudo systemctl restart audit-rules auditd`. A reboot also starts both |
| `crowdsec-bouncer` | `crowdsec-firewall-bouncer` is not active, so CrowdSec's bans do not reach the firewall, or (as root) no firewall bouncer registered with CrowdSec has pulled its decisions (warning; skipped on a box without CrowdSec) | the supervisor user runs `sudo systemctl status crowdsec-firewall-bouncer` and `sudo cscli bouncers list`, then re-runs the installer, which registers it if CrowdSec refuses its key and checks it pulls |
| `crowdsec-firewall` | nftables table `crowdsec` or `crowdsec6` is not loaded, or does not drop CrowdSec's bans on both the input and the forward hook, so a banned address can still reach the host or the ports Docker publishes (warning; needs root) | the supervisor user runs `sudo nft list chains` and `sudo systemctl status crowdsec-firewall-bouncer`, then re-runs the installer, which loads the tables and checks a ban reaches them |
| `crowdsec-online` | the installer's hub step has steps pending because CrowdSec's servers refused or could not be reached (the detail names them, the last error and when the next attempt is allowed; needs root), or the box is not yet registered with CrowdSec's central API and no attempt is recorded (needs root), or `crowdsec.service` is failed or waiting to be restarted after a crash (warning; skipped on a box without CrowdSec) | for pending steps nothing: the next `install.sh` run after the time shown retries (an upgrade, or the supervisor user re-running the installer); see [CrowdSec and its servers](#crowdsec-and-its-servers). For the unit, `sudo journalctl -u crowdsec`, then `sudo systemctl restart crowdsec` |
| `crowdsec-sshd` | `/etc/crowdsec/parsers/s01-boxmunge/sshd-session.yaml` is missing, so CrowdSec's SSH scenarios see no failed login (OpenSSH logs them as `sshd-session`) (warning) | the supervisor user re-runs the installer, which writes it and checks a failed login reaches `crowdsecurity/ssh-bf` |
| `fail2ban` | fail2ban's sshd jail is not running, so nothing bans repeated SSH login failures (warning; needs root). A jail you turned off in `jail.local` stays off: the installer says so, and this warns | the supervisor user runs `sudo journalctl -u fail2ban`, then re-runs the installer, which puts the jail on the systemd journal and checks it runs |
| `trusted-addresses` | fail2ban or CrowdSec does not follow the `crowdsec.allowlist` in `boxmunge.yml`, usually after a change that did not finish or an edit by hand (warning): `sudo boxmunge-server trust-ip apply`. With nothing on the list it is ok and says how to add your address |
| `disk-space` | the filesystem holding `/opt/boxmunge`, the one holding Docker's data or (when it exists on a filesystem of its own) the one holding `/var/lib/containerd` has under 5 GB free (warning) or under 1 GB (error), or its free space could not be read (warning). Under 1 GB is a warning while an upgrade is on probation, because going back to the previous release frees nothing | see [Disk space](#disk-space) |
| `swap` | no swap is on (warning; skipped with `swap: {managed: false}`) | the supervisor user re-runs the installer, which makes `/swapfile`; see [Swap](#swap) |
| `build-userns` | the kernel refuses unprivileged user namespaces, which each project's rootless build worker needs, so every build would fail (warning; Debian 13 allows them by default) | set the named value back in `/etc/sysctl.d/` and run `sudo sysctl --system` |
| `build-account` | the system account `boxmunge-build`, which every project's build worker runs as, is missing or unusable, so every build would fail; or, on a box that does not remap, another account's subordinate ids or id fall in the account's reserved block of build-step ids (warning) | do what the detail says; for a missing account, run the release's `install.sh` again (every upgrade does) |
| `recovery-rehearsal` | a project's newest off-site backup did not pass its last rehearsal or is missing from the remote, a rehearsal record is damaged, two rehearsals in a row showed nothing, none has passed for weeks while the weekly run is on, or a copy is not cleared up yet (warning) | see [Recovery rehearsal](#recovery-rehearsal); `rehearse <project>` tries again, `rehearse schedule off <project>` leaves a project out |
| `auto-updates` | OS security updates are not being fetched or installed | see [OS security updates](#os-security-updates) |
| `docker-patching` | Docker is held for manual patching (`host_patching.docker: manual`) and an update is pending; the last window run failed or was rolled back; or an update has been pending for more than 2 nights (the window kept being deferred). The detail also names a newer Engine major when one is available | see [Docker patching](#docker-patching) |
| `timers` | any boxmunge timer (health, backup, backup-sync, auto-update, maintenance, kev-watch, audit-rotate, docker-patch, log-retention, userns-commit, rehearsal, self-test) is inactive (warning); or `boxmunge-userns-commit.service` failed (error) | for an inactive timer, the supervisor user runs `systemctl enable --now <timer>`; for a failed commit, inspect `journalctl -u boxmunge-userns-commit.service`, fix the cause, then retry the service |

Because an error during probation that was not there before the upgrade rolls it back, only three
things report an error. One is a
platform component a probe saw broken: Docker not running (`docker info` fails) or its CLI
missing, Caddy missing, stopped, restarting or from another compose project, the system container
missing or wrong (a missing, stopped or restarting container only if a second probe 5 seconds later
agrees), the backup key missing or unreadable, sshd's drop-in changed or widened, the
firewall off or not installed, the userns remap inconsistent, or the automatic userns commit
service failed. Another is a platform control
install sets being off: the audit log missing, linked, or without its append-only attribute on a
host that supports it (`audit-log`; a host recorded as unable to set the attribute, or a rotation
in progress, warns). The third is a defect in the release's own code: a check whose module cannot be imported, or that hits a missing name or module
attribute or a syntax error, is an error naming what is broken, so the release is rolled back.
Everything else warns:

- a project whose files cannot be read (its manifest, a torn quarantine or pause marker, a
  directory named `<x>-staging` from before 0.10.1) is named under `lifecycle`,
  `project-containers` or `config-drift` with the cause and the fix, and the rest of the report
  still runs;
- a probe that does not answer in time (`docker info`, `docker inspect`, `ufw status`, `sshd -T`,
  `docker ps`) warns, naming the command: a busy host is not a broken platform. So does
  `ufw status` failing (often a held xtables lock), since it says nothing about the firewall;
- any other exception from a check (bad data it did not expect, say) warns with the exception and
  is logged (`log --component health`) instead of crashing the report.

### User-namespace remapping

Docker user-namespace remapping is required from 0.13.0. Upgrade an existing box to
0.12.10 first; its upgrade shim migrates Docker automatically during the upgrade to
0.13.0, after the upgrade preflight and before the stash and release swap. Each site is
unavailable for roughly one to two minutes while Docker switches storage (about 70-80 s
on a test box), on top of the usual restart. Visitors may first get an empty 502,
then no answer; the 503 maintenance page appears only near the end. A later 0.12.x
bridge release may improve this. An already remapped box
skips it without resetting an existing soak or restarting projects again. Auto-update does not cross into 0.13.x;
run `upgrade-howto --version 0.13.0`, `upgrade-check --version 0.13.0`, then explicitly
`upgrade --target 0.13.0`.

If the box crashes or loses power while the migration is switching Docker storage,
sites stay down until someone with sudo access runs the printed recovery command:
`sudo /opt/boxmunge/bin/boxmunge-upgrade userns-migrate` to resume, or
`sudo /opt/boxmunge/bin/boxmunge-upgrade userns-rollback` to undo it. Then re-run the
upgrade. Re-running the upgrade alone refuses and prints those commands; it does
not resume the migration itself. Automatic resume is deferred to a later 0.12.x bridge.

If the box crashes just after switching to the new release, the health timer
finishes or rolls back the upgrade within minutes. If the upgrade instead prints
`sudo systemctl restart boxmunge-health.timer` as the remedy, run it, then wait for
the health timer to finish recovery.

A platform rollback from 0.13 to 0.12.10 on a box with the UI enabled stops the UI
and plugins. Their config and data are kept. 0.12.10 may print `REFUSED` lines for
plugin projects; that is expected.

Plugins, the UI and app keys need a remapped box. New plugin installations, UI setup
and app-key provisioning or rotation wait until the migration is committed. During
the 48-hour soak the refusal names the automatic commit time; existing runtime
services keep working. The migration that 0.12.10 runs, and its rollback, refuse while
any plugin, UI state or app key exists (the empty `config/ui-state` directory every
0.13 install makes does not count, so a box back on 0.12 after a failed 0.13 probation
can still roll back); remove plugins with `plugin remove`, app keys with
`ui app-keys remove`, and UI state with `ui teardown` on 0.13 or later first (a box back on
0.12 has no such commands: the supervisor removes each path the refusal names with
`sudo rm -r <path>`). Those removals work
on a box that is not remapped yet: `plugin remove` then says so and
use the unshifted ids, once the journal and every remap source agree the box was never
remapped (or was rolled back). `plugin install`, `plugin heal` and UI setup still
refuse. During the soak nothing new can be set up, so nothing new blocks a rollback.

The migration needs free space for image tarballs, their import, rollback tarballs
and orphan archives, plus 10%; its preflight reports the actual need. With
`backup_remote` configured, backups sync off-site before downtime. Without one,
local pre-migration backups and the 48-hour rollback cannot protect against disk
loss. Type the full `YES` at the prompt, or have the supervisor run the target
command with `--accept-no-offsite-backup`. The generic `--yes` flag is not an
acknowledgement. Health keeps an off-site warning until `backup_remote` is set.

When Docker remaps user namespaces, container uid N is host uid S+N, where S is the start of the
`boxmunge-remap` user's one range of 65536 ids in `/etc/subuid` and `/etc/subgid`. A container's
root is then an unprivileged host user. The box records S in `/opt/boxmunge/config/boxmunge.yml`:

```yaml
userns:
  name: boxmunge-remap
  offset: 1048576
```

Only root writes this record. `docker-userns` (in `health` and `doctor`) checks it against every
other source on each run: `/etc/subuid` and `/etc/subgid` (exactly one range of 65536 at S),
`userns-remap` in `/etc/docker/daemon.json` (`boxmunge-remap:boxmunge-remap`), and the running
daemon (remapped, `overlay2` storage, data root ending in `/S.S`).

- **Freshly installed:** remapped from the first boot. `init-host.sh` creates `boxmunge-remap`
  and its ranges, writes `daemon.json` before Docker first starts, records S, and journals the
  migration as committed, so there is nothing to migrate. Before it changes anything, it refuses a
  host whose Docker already has containers or volumes, and a `daemon.json` it did not write.
- **Not migrated:** upgrade through the 0.12.10 bridge before using 0.13.0; the upgrade migrates it.
  New plugin, UI and app-key setup refuses until remapping is recorded and committed.
- **A source cannot be read** (for example a `daemon.json` only root can read) on a box where neither
  the record nor `daemon.json` names `boxmunge-remap`: a warning naming the file. Deploys go on under
  the unremapped rules.
- **Docker already remaps with another identity** (`"userns-remap": "default"` or your own user) and
  the box has no record: a warning. Deploys go on, and the host-namespace rules below apply, because
  the running daemon is remapped. The migration refuses another identity. To use boxmunge's, remove
  `userns-remap` from `daemon.json` and restart Docker as the supervisor user; containers, images and
  volumes made under the old remap stay behind in `/var/lib/docker/<uid>.<gid>/`, so redeploy each
  project (`data adopt` cannot reach them) before you migrate. `"userns-remap": ""` is Docker's
  "off" and counts as not remapped.
- **The record or `daemon.json` claims boxmunge's remap and any source disagrees:** an error naming
  each source, alerted once a day, and the compose validator refuses to deploy until it is fixed,
  because it cannot tell which rules apply. The usual cause is a daemon restarted with another
  `daemon.json`; restore the file and restart Docker as the supervisor user.

On a remapped box, `privileged: true` and `pid`, `network_mode` or `ipc` set to `host` are refused
even under `profile: "off"`: the remapped daemon cannot start such a container. A compose `user:` id
above 65535 is refused there too; before the migration it is a logged warning, and the migration's
check refuses the project until the id is in range.

The boxmunge-system container (age and rclone) runs in the host user namespace
(`userns_mode: host` in `system/compose.yml`) as the deploy user, so it can read the backup key and
write as deploy. On a remapped box (or when the remap state cannot be read), backups, restores,
backup-sync and the `system-container` check in `health` and `doctor` refuse a system container that
runs remapped and print the command that recreates it.

Caddy runs remapped as container root. Its access log goes to its stdout, so no writable bind mount
is needed (see [Caddy access log](#caddy-access-log)). Caddy reads `caddy/Caddyfile` through the
"other" permission bits, so the file is 0644 (`caddy/` itself stays 0750); `docker-userns` reports
an error, with the `chmod`, when it is not.

#### Migrating an existing box

The supervisor user runs the migration through the upgrade shim, at a time chosen for the downtime
(none of these is open to the deploy user):

```bash
sudo /opt/boxmunge/bin/boxmunge-upgrade userns-migrate --check   # read-only report
sudo /opt/boxmunge/bin/boxmunge-upgrade userns-migrate           # run, or resume, the migration
sudo /opt/boxmunge/bin/boxmunge-upgrade userns-rollback          # undo it (uncommitted or stopped part-way)
sudo /opt/boxmunge/bin/boxmunge-upgrade userns-commit            # after the 48-hour soak: delete the old root
```

`--check` changes nothing and always exits 0; its last line is the verdict (what stops it, such as a
daemon that does not answer, is a refusal too). After a migration that stopped before its daemon
switch, it first names the commands that resume or undo it, then runs the checks the resume runs
again (images included); if the switch itself was interrupted, the resume puts the old daemon back
before its checks, so `--check` says so instead. Each `REFUSED:` line names one offender and what to
do. It refuses, among others: Docker older than 28.0; a `daemon.json` with another `data-root`,
`storage-driver`, `userns-remap` or `containerd-snapshotter: true`, with `containerd-namespace`, or
with a `containerd` socket other than the system one; a containerd image store on a containerd other
than dockerd's own or the system one at `/run/containerd/containerd.sock`, or in a namespace other
than `moby`; an open upgrade probation, an
interrupted upgrade, an open install transaction, a staged release (promote or unstage it), a 0.10.1
stage, or a half-applied pause or quarantine; plugins, UI configuration or app keys (remove them
before migrating or rolling back: on 0.13 or later with `plugin remove`, `ui app-keys remove` and
`ui teardown`; on a box back on 0.12, which has no such commands, the supervisor removes each path
the refusal names by hand with `sudo rm -r <path>`); a container boxmunge does not run;
privileged or host-namespace services; an attached anonymous volume holding data (adopt it with
`data adopt`); an image or data file owned by an id above
65535; ACLs, file capabilities, immutable files, device nodes, mounts or outside hard links in data;
a read-only bind that is not world-readable; a compose `user:` above 65535; a service that runs as
its image's root in a project whose users were never decided (add the `security: {user: ...}` line
it prints, deploy, then migrate); too little free space for the image tarballs, their import and a
rollback's tarballs and orphan archives, plus 10%; and a registry that does not answer for an image run by digest: `docker load`
keeps no digests, so such images are pulled again by digest once their layers are loaded, during the
downtime. So is the approved digest (`<repository>@sha256:...`, never the tag) of every service the
bring-up starts, and Caddy's, since every start runs it and none pulls. A paused project's are
left to `resume`, which pulls them; a quarantined or monitor-stopped project's are pulled after the
bring-up (`security resume` and `recover` pull nothing), and a failure there is reported for that
project in the migration's final report without stopping the rest. On the classic (graph-driver) store a digest the store still resolves is not pulled, so
a rollback onto the kept old store needs no registry; on the containerd store every one is pulled,
since a loaded image there can carry a local digest that identifies nothing. A registry that rate
limits the pull stops the step with `rate limited by <registry>; wait and run the same command
again`. `NOTE:` lines report the prior store and the estimated downtime.

An anonymous volume with data that no container uses is archived to
`/opt/boxmunge/upgrade-root/userns-orphans/<id>.tar`, root-only, with numeric owners and
extended attributes. The archive is verified before the volume is removed; its path is
printed, journalled and included in the completion alert. Keep these archives until their
contents are no longer needed.

To get an orphan's data back, first look inside: `sudo tar --list --verbose --numeric-owner
--file /opt/boxmunge/upgrade-root/userns-orphans/<id>.tar`. The archive holds the volume's
contents (paths start at `./`) with the numeric owners they had on the unremapped daemon. On a
remapped box those ids must be shifted by the remap offset (`userns: offset:` in
`boxmunge.yml`). Let the remapped daemon do it: extract inside a throwaway container, where
each id N is written as N plus the offset, as the service expects. Do not extract into the
volume's directory on the host: the files would keep unshifted owners the container cannot
map. The image is the one the canary is built from (`canary/Dockerfile`), pinned by digest and
with GNU tar: a box that has run `self-test` has it, and otherwise `docker run` pulls exactly
that digest. The archive is root-only, so `sudo cat` reads it (a `<` redirect would be opened
by your own shell, and refused):

```bash
sudo docker volume create <new-volume>
sudo cat /opt/boxmunge/upgrade-root/userns-orphans/<id>.tar \
    | sudo docker run --rm -i --network none -v <new-volume>:/data \
        python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 \
        tar --extract --file - --directory /data --numeric-owner --same-owner \
            --same-permissions --xattrs --xattrs-include='*' --acls
```

`--xattrs-include='*'` is needed because GNU tar restores only some extended attributes by
default. Entries owned by an id above 65535 cannot be mapped and fail; tar names them. On a box
that is not remapped (before the migration, or after `userns-rollback`), the ids need no
shift: extract on the host into the volume's directory with the same options:

```bash
sudo docker volume create <new-volume>
sudo tar --extract --file /opt/boxmunge/upgrade-root/userns-orphans/<id>.tar \
    --directory "$(sudo docker volume inspect --format '{{.Mountpoint}}' <new-volume>)" \
    --numeric-owner --same-owner --same-permissions --xattrs --xattrs-include='*' --acls
```

Then mount the volume where a service needs it, or copy out the files you want. For a
disk-space refusal, free space on the filesystem the
report names, or run `sudo docker image prune -a -f`: this removes images no container uses,
which are pulled or rebuilt when next needed. Then retry.

Without `backup_remote`, the preflight prints a note and the upgrade asks for exactly `YES`
through the terminal before detaching. Local pre-migration backups and the 48-hour rollback
do not protect against disk loss. Any other answer aborts. Without a terminal, the supervisor
can acknowledge explicitly with either command below; deploy cannot use this flag:

```bash
sudo /opt/boxmunge/bin/boxmunge-upgrade target 0.13.0 --accept-no-offsite-backup
sudo /opt/boxmunge/bin/boxmunge-upgrade userns-migrate --accept-no-offsite-backup
```

The acknowledgement is recorded in the action audit log, operational log and migration
journal. Its root-only preparation record expires after 24 hours and only applies while
no off-site remote is configured. No generic confirmation flag substitutes for it.

`userns-migrate` takes every project lock, runs the checks again, saves every image to
`/var/lib/boxmunge-userns/images/`, backs up every project (`premigrate`, the last two kept), syncs
the backups off-site when a remote is configured and checks the free space again. Downtime starts there: it disables the
boxmunge timers (a reboot does not start them) and stops every container, switches the daemon (the
stopped daemon's bridge interfaces are deleted, as a reboot would; Docker makes them again), loads
the images, moves each volume into the remapped root, shifts the owners of volume and bind data by
S, makes `caddy/Caddyfile` 0644, and brings each project back behind the maintenance page until its
smoke tests pass. A project that does not come back stays on the maintenance page; the others carry
on. Then the timers are enabled again and CrowdSec is restarted and checked to tail the new Caddy.
If the remapped daemon does not start, the original `daemon.json` is put back and the box restarts
on its untouched old root, timers included; fix the cause (an edit to `daemon.json` is kept, as long
as it names no `userns-remap`) and run it again; the next attempt makes the pre-migration backups
afresh.

After the preflight passes, project build workers and their caches are removed. Each project's
next build creates a new worker and may pull the BuildKit image again (about 250 MB). A migration
from Docker's containerd image store uses `overlay2` for the remapped daemon; the original store
is retained until commit for rollback.

From the moment the downtime starts until the box runs again, `/opt/boxmunge/userns-migrating`
exists, and every command that could change a project (deploy, stage, unstage, promote, rollback,
restore, pause and resume, recover, security resume and scan, backups, container-update,
project-delete, data adopt and chown, self-test) refuses, naming the command that finishes the migration; so do the
timers' commands after a reboot. Every step is journalled in the root-only
`/opt/boxmunge/upgrade-root/userns-migration.json`. After any failure, kill or power cut, run the
same command again to resume, or `userns-rollback` to put the box back. `docker-userns` reports a
running migration as a warning and one stopped part-way as an error naming the command that finishes
it. An upgrade refuses until the supervisor recovers an interrupted migration with
`userns-migrate` (to resume) or `userns-rollback`; an interrupted rollback must be finished
with `userns-rollback`. Then re-run the upgrade. Rollback restores data from what the remapped
daemon holds now, including volumes and images created during the soak. Restart targets come
from the journal's pre-migration inventory; projects deployed later are reported as not started,
with their redeploy commands. A missing forward inventory is refused. Rollback refuses while
`daemon.json` differs from the one the migration wrote (put your change into the original as well,
or put the migration's file back), and gives the original back with its mode.

`userns-rollback` exits 0 when recovery completes without failed projects. Exit 4
also means recovery completed: the prior store is restored, timers are restored,
the migration marker is cleared, and the journal records `rollback/rolled-back`.
It prints `Rolled back to the prior store; N project(s) did not come back:` naming the
failed projects, and repeats that line as its last line, below the start-up output. Each failure includes its saved error, logs command
and redeploy command; fix those projects individually. Deliberately held or deleted
projects are reported as left down and do not cause exit 4. Exit 1 means recovery
was refused or stopped before completion; follow the printed recovery instructions.
The shim preserves these statuses. Repeating a completed rollback changes nothing:
it reports the saved summary and failures again, exiting 4 while failed projects
remain listed in that journal, even if they have since been repaired separately.
It does not retry projects or refresh their recorded statuses.

After a clean 48-hour soak, the hourly `boxmunge-userns-commit.timer` runs
`boxmunge-upgrade userns-commit --auto`. It checks the five-minute health ledger
(`upgrade-root/userns-soak.json`), requires a fresh complete health report and no recent errors,
and waits while probation, an interrupted upgrade, running jobs or another lock holder is present.
It also needs 48 hours of continuous coverage by that ledger: the ledger starts at the first
health tick after the migration (on a box migrated by 0.12.10, the first tick under 0.13), and any
silence of over an hour (the box powered off, the health timer stopped, the clock moved) starts
the 48 hours again. A stale record, a short coverage window or a failed check prevents commit,
names the reason in health, and alerts at most once a day. To commit sooner, check `health`, then
run `sudo /opt/boxmunge/bin/boxmunge-upgrade userns-commit`.
Unexpected failures leave the service failed and appear in health's `timers` row.
Manual `userns-commit` remains available. Commit deletes the old root's images and data
(on the system containerd: everything in the old daemon's `moby` namespace, which it then checks is
empty); it refuses while a volume in the old root still holds data the migration did not carry, or
while the remapped daemon is not on the old daemon's containerd beside its namespace (as
`moby-<S>.<S>`), and there is
no rollback once it has begun (a commit stopped part-way is finished by running it again; no upgrade
runs meanwhile). An applied migration not committed after seven days is a daily warning. While the
box is remapped, `force-target` refuses releases before 0.11.0. A platform probation
rollback to 0.12.10 keeps Docker remapped and keeps the migration's start time; automatic commit
then needs 48 hours of continuous health coverage after 0.13 is back. Docker 29
containerd-store migrations use overlay2; build workers re-pull their image (about 250 MB).

### Alert channels

Alerts go to Pushover and, from 0.13.6, to any of these as well: ntfy, Telegram, Discord,
Slack, and a generic webhook. The `pushover:` block stays as it is and is the channel named
`pushover`; it is never rewritten. Other channels are an optional list in
`/opt/boxmunge/config/boxmunge.yml`, one example per type:

```yaml
alerts:
  channels:
    - {name: phone, type: ntfy, server: "https://ntfy.sh", topic: "<topic>", token: "<token>"}
    - {name: tg, type: telegram, bot_token: "<id>:<token>", chat_id: "-100123"}
    - {name: ops, type: discord, webhook_url: "https://discord.com/api/webhooks/<id>/<token>"}
    - {name: team, type: slack, webhook_url: "https://hooks.slack.com/services/<path>"}
    - {name: hook, type: webhook, webhook_url: "https://example.com/alerts", hmac_secret: "<64 hex>"}
```

- `name` is 1 to 32 lowercase letters, digits or `-`, starting with a letter or digit, unique,
  and not `pushover`. It defaults to the type.
- ntfy: `topic` is required; `server` defaults to `https://ntfy.sh`; `token` is optional.
  On ntfy.sh the topic is the access control, so pick one that cannot be guessed.
- Telegram: `bot_token` (as BotFather gives it) and `chat_id` (a number, groups start with
  `-`, or `@channelname`).
- Discord and Slack: `webhook_url` must be that service's own webhook URL.
- webhook: `webhook_url`, and an optional `hmac_secret` (64 hex characters; generate one with
  `openssl rand -hex 32`).
- Any other key, a missing field, a bad value or a repeated name is a wrong setting: the host
  config check names it. That entry is skipped and its `alert-channel-<name>` row warns; the
  other channels still send.

**Routing.** Every alert goes to every channel, in parallel. boxmunge's priority is
Pushover's -2 to 2, mapped per channel: ntfy sends priority + 3 (1 to 5); Telegram sends below 0
silently and prefixes the title with `[high]` from 1; Discord does the same (silent below 0);
Slack only adds the `[high]` prefix; a webhook receives the integer as it is.

**Delivery.** An alert counts as delivered if at least one channel took it. Each channel
that failed is logged as an error naming the channel, its type and the reason (a status code,
host or error class, never a URL path or response body). `health` shows one
`alert-channel-<name>` row per channel: ok, ok but never used, or a warning with the reason
and time of the last failure. The `alerts` row warns when no channel is configured, or when
every channel's last attempt failed. With no channel configured, the once-a-day warning
described above still applies.

**Limits.** Each attempt has one 10 second limit covering DNS, connecting, TLS and the whole
answer, so an alert takes at most about 10 seconds.
Per channel, sends are spaced by 1 second (Telegram, Slack) or 2 seconds (Discord). When a
service answers HTTP 429, the channel is not called until its `Retry-After` time (60 seconds
if absent, at most an hour); it reports `rate limited until HH:MM UTC`, counts as a failure,
and the alert is tried again on the next run. Pushover is the exception: it does not back off
on a 429, and any failure reads only "Pushover request failed".

**Health records.** Each channel's last attempt is kept in `state/alert-channels/<name>.json`,
written by root. `health` and the dashboard trust it only as root wrote it (owned by root, not
writable by group or other, not dated in the future); otherwise the row says it is not trusted
and to remove the file. A
channel with no record from root, in a boxmunge.yml unchanged for a day, warns too (removing the
file cannot hide a failing channel); a test alert from the dashboard, or `test-alert` run as root,
writes one. An alert sent as deploy keeps its own `<name>.deploy.json`, read only
for a 429's backoff; every backoff, whoever wrote it, is capped at an hour from now.

**Webhook payload.** A POST of `application/json`:

```json
{"box": "box1.example.com", "title": "...", "message": "...", "priority": 1,
 "component": "health", "time": "2026-12-19T10:00:00Z"}
```

With `hmac_secret` set it carries `Boxmunge-Webhook-Timestamp` and
`Boxmunge-Webhook-Signature: v1=<hex>`, where the signature is HMAC-SHA256 of
`<timestamp>.<body>` with the secret as the key: the same scheme as event webhooks (see
[WEBHOOKS.md](WEBHOOKS.md) for receiver verification).

**Network rules.** Every channel's request goes through one checked path. URLs must be
`https`, with no user name or password in them. `http`, or an address in a private range (RFC
1918, 100.64.0.0/10, fc00::/7), works only with `allow_private: true` (ntfy and webhook
only). Loopback, link-local (including 169.254.169.254), multicast, reserved and the IPv6
transition ranges (NAT64 64:ff9b::/96, 6to4 2002::/16, Teredo 2001::/32) are never allowed.
URLs must be plain ASCII (a non-ASCII host in its `xn--` form, the path percent-encoded). The host name is resolved once and the connection goes to the address that was
checked. Redirects are not followed; a 3xx answer is a failure.

**Secrets** (the ntfy topic and token, the Telegram bot token, webhook URLs, the HMAC secret,
and Pushover's keys) are write-only. `health`, logs, the dashboard and the API show only their
last 4 characters (`****abcd`), or `short; hidden` for a short value.

The dashboard can add, remove and test channels, with a fresh passkey approval for each
change; a new channel is test-sent first and saved only if the test is delivered.

### Alerts not configured

`alerts` warns when `pushover.user_key` or `pushover.app_token` is missing from
`/opt/boxmunge/config/boxmunge.yml`. Until both are set, health failures, CVE quarantines, failed
container updates, blocked security releases and failing OS updates reach nobody. They are still
logged, and the "Pushover is not configured" log line appears at most once a day. Set the keys as
the supervisor user:

```yaml
pushover:
  user_key: <your user key>
  app_token: <the application token>
```

Then run `test-alert` to confirm a notification arrives. Pushover is one of several
channels; with none configured, `alerts` warns as above (see [Alert channels](#alert-channels)).

`alerts` also warns when `boxmunge.yml` cannot be loaded at all, or `pushover` is not a mapping:
no alert can be sent until that is corrected. A wrong value in any other setting stops no alert.

### Sign-in alert

When the identity service, or one of its realms, stops serving sign-ins, root's five-minute check
sends an alert, so you need not run `health` to find out. It names the realm's sign-in host and
its projects, says since when, and gives the same fix as the `identity` row. It alerts when two
checks in a row, at least four minutes apart, find the problem (four when the service or a realm is still
starting, a restart of the unit is under way, or a realm's restore is finishing; for that last case the
alert says to let the restore finish if it is still running). For a start-up, the alert says that sign-in
*may* be down: a realm whose data is up to date is served meanwhile. It says the same of a realm whose
data the service can't check just now; if sign-in then does go down, it alerts after two more
checks in a row (four while the unit restarts), so a restart you make meanwhile sends nothing. It repeats at most once a day while the
problem lasts, and sends one "Sign-in works again" notice when it ends; if the problem comes back
before that notice was delivered, it alerts again after two checks. When the service comes back and a
realm is still down, the service's notice waits until that realm has been told, and names only the
realms that serve. A Docker that does not answer counts as the service being down.
A realm that is refused because the service can't read its records counts as down too, even if the
service calls it ready: the alert names the file or directory. See "Records the identity service
can't read" in IDENTITY.md.
Several problems found together make one alert. Nothing is sent while a restore or an image switch
works, or when you turned the identity unit off. Like the other alerts, it counts as sent only when
a channel delivered it. Root keeps its counts in `upgrade-root/identity-signin.json`; if that file
is damaged, the check says so and names `sudo rm` for it.

### Retention settings in boxmunge.yml

Four optional settings bound how long data is kept. Unset, each leaves today's behaviour
unchanged.

| Setting | Meaning | Default |
|---|---|---|
| `logging.max_age` | the age limit for the box's logs | unset |
| `backup_max_age` | the age limit for local snapshots (a project's newest snapshot is always kept) | unset: snapshots are kept by count |
| `backup_remote_max_age` | the age limit for off-site snapshots; needs `backup_remote` | unset: the archive is never expired |
| `backup_remote_lifecycle` | only `external`: the bucket's own lifecycle rule expires the off-site archive; needs `backup_remote` | unset |

An age is a whole number followed by `d` (days) or `w` (weeks): `30d`, `4w`. The minimum is `1d`
and the maximum `3650d`. A bare number (`30`), hours (`12h`), decimals and anything else are
refused. Setting `backup_remote_max_age` together with `backup_remote_lifecycle: external` is
refused, since either boxmunge or the bucket expires the archive, not both. A wrong value is
reported like any other (see [A wrong setting in boxmunge.yml](#a-wrong-setting-in-boxmungeyml)).

```yaml
logging:
  max_age: 30d
backup_remote: offsite:my-bucket/box1   # this box's own path
backup_remote_max_age: 35d      # or: backup_remote_lifecycle: external
backup_max_age: 35d
```

`logging.max_age` is applied as described in [What logging.max_age bounds](#what-loggingmax_age-bounds).
`backup_remote_max_age` is applied by `backup-sync` (see [Off-site expiry](#off-site-expiry)).
`backup_max_age` is applied by the nightly `backup-all`, after its count-based prune, to each
project whose backup did not fail: snapshots of any kind older than the limit are removed with
their `.sig`, except the project's newest, its newest signed one (its `.sig` file is there; not
verified at this step), and any snapshot a rollback or the next deploy is paired with. The limit is
measured back from the project's newest snapshot when that is older than now. The count-based prune
still applies; whichever removes more wins. Nothing is expired for a project with a snapshot dated
ahead of the clock. A wrong `backup_max_age` expires nothing and makes `backup-all` exit 1 once its
backups are done.

While `backup_remote` is set and neither `backup_remote_max_age` nor
`backup_remote_lifecycle: external` is, `health` warns under `offsite-retention`, since the
off-site archive then grows without bound. A warning only; it stops nothing.

`logging.docker_max_size` and `logging.docker_max_file` are accepted but read by nothing: the
Docker daemon's log limits (50m, 5 files) are fixed by the installer.

#### The journal's 64 MB cap

Independent of `logging.max_age`, install and upgrade cap journald at `SystemMaxUse=64M` and `RuntimeMaxUse=32M` (drop-in `/etc/systemd/journald.conf.d/50-boxmunge-size.conf`) to save memory on small boxes. Otherwise the journal is capped at 64 MB, and on the first upgrade journald deletes older archived entries above that, once. The cap is **not applied** while `logging.max_age` is set or any preservation hold is open (the upgrade output says which), nor where you already set `SystemMaxUse` or `RuntimeMaxUse` yourself. With a cap in place, `logging.max_age` cannot keep more than 64 MB of journal; to keep more, set your own `SystemMaxUse`, or remove the drop-in and restart `systemd-journald`.

#### What logging.max_age bounds

With `logging.max_age` set, `sudo boxmunge-server retention-apply` bounds the logs below by age.
The `boxmunge-log-retention` timer runs it daily at 04:30, and every platform upgrade runs it
once, so a changed setting takes effect at once if you run it yourself, otherwise within a day.

Logs are kept in whole files, and boxmunge removes whole files. Each run judges every closed
log file against `max_age` minus one day (the limit):

- **By default, a file goes only once its newest line is past the limit.** Nothing younger than
  the limit is ever deleted. A file that spans the limit is kept, and its older lines linger:
  the run lists it as `kept ...: holds lines older than the limit; removable on <date>, or now
  with --purge-now`. Each run also rotates (renames aside, never deletes) any active log whose
  first line is over a day old, and never removes a file it rotated itself. So in steady state a
  file spans about a day and lines outlive the limit by about a day.
- **When you first enable it**, the logs from before span the limit. They are rotated and kept,
  and their old lines linger until each file's newest line ages out: **up to `max_age` days
  after enabling**. That includes `audit.log`, the journal's active files, and CrowdSec's and
  fail2ban's logs: an `audit.log` holding months of records keeps them all for up to `max_age`
  more days.
- **`--purge-now`** removes them at once: every file holding any line past the limit goes,
  younger lines in it included, for good. It is one-shot (the daily timer and upgrades never
  use it), shows the list, asks `Proceed? [y/N]` (`--yes` answers it, for a run without a
  terminal), and is recorded in the audit log (`logs/audit.jsonl`, action
  `retention.purge_now`: the files previewed, then the files the run planned, removed, found
  already gone, and skipped as new; a purge that fails, however, is recorded as failed). It
  removes only the files its preview listed: one that crossed the limit while the question
  waited is reported as new since the preview and left for another `--purge-now`. With no file to
  remove it says "Nothing to purge" and asks and records nothing. Run `sudo boxmunge-server retention-apply --purge-now --dry-run`
  first: it lists each file it would delete with its first and last entry, its size and how
  many days of it are inside the limit and would be lost.

**Check with `--dry-run` before setting `logging.max_age` on a box.** Set the value in
`boxmunge.yml`, then, before the next timer run or upgrade, run
`sudo boxmunge-server retention-apply --dry-run`. It changes nothing (no write, removal,
rotation, restart or log line) and prints, per source, each file it would write or remove (with
its first and last entry and size), the files it keeps past the limit and when they become
removable, the rotations, and the services it would restart or reload. With the setting unset it
shows the revert. A dry run and a real run build the same plan from the same code, and a run
executes only that plan, so it does what a dry run just before it printed (plus whatever aged
past the limit in between), and prints the same list as it does it. Nothing to do is said as
such. The first run restarts journald and, if it writes the CrowdSec setting, CrowdSec.

With `1d`, the limit is the run itself: each run removes every closed file except the one it
just rotated.

| Source | What changes |
|---|---|
| journald (sshd, sudo, Docker, boxmunge's timers) | drop-in `/etc/systemd/journald.conf.d/boxmunge-retention.conf`: `MaxFileSec=1day`, and `MaxRetentionSec=<max_age>` as journald's own backstop; the size caps are unchanged. Each run rotates the journal when an active file is over a day old and removes archived files as above, by their header's first and last entry (a damaged `*.journal~` file is judged by the time in its name). Another drop-in or `journald.conf` setting `MaxRetentionSec` or `MaxFileSec` is reported, never edited: one read after `boxmunge-retention.conf` overrides the bound and is a problem |
| CrowdSec's database | Debian's `config.yaml` already deletes alerts after 7 days (`db_config.flush`: `max_age: 7d`, `max_items: 5000`), and boxmunge never lengthens that: a `logging.max_age` of 7 days or more changes nothing here (the run notes it). A stricter one is written as `flush: {max_age: <hours>h}` in `/etc/crowdsec/config.yaml.local`, and `max_items` stays. Debian's package writes that file itself (`db_config:` / `use_wal: true`): boxmunge's lines go inside that `db_config`, between marker comments, and unsetting removes only them; your keys and comments stay. A key given twice in the file is refused, as CrowdSec would refuse it. Your own `flush` in `config.yaml.local` is left alone: noted when its `max_age` is as strict or stricter, reported as a problem otherwise. CrowdSec deletes, every minute, alerts older than that, with their decisions, events and metas. A manual ban longer than `max_age` goes with its alert. Deleted rows stay in the database file's free pages until reused |
| CrowdSec's logs (`crowdsec.log`, `crowdsec_api.log`) | renamed to `<name>.<UTC time>` when the first line is over a day old, then `systemctl reload crowdsec` opens new ones; rotated files (CrowdSec's own `crowdsec-<time>.log.gz` too) are removed as above (newest line: when the file was last written). Logging to `stdout` instead is left to the journal |
| fail2ban's log | the same, reopened with `fail2ban-client flushlogs`; logrotate's weekly `fail2ban.log.N` files are removed by the same rule. A log target of `SYSTEMD-JOURNAL` is left to the journal. Its ban database already purges after a day |
| auditd | in `/etc/audit/auditd.conf`, `num_logs` (`max_age` in days plus 2, at most 99) and `max_log_file_action = ROTATE`, each after a comment holding the line it replaced. Debian keeps 5 files of `max_log_file` 8 MB; this can keep up to `num_logs` × `max_log_file` (32 × 8 MB = 256 MB for `30d`, 792 MB at most), which `--dry-run` prints. Lower `max_log_file` yourself if that is too much; auditd rotates (`SIGUSR1`) when its log's first record is over a day old, and `audit.log.N` files are removed as above (newest record: when the file was last written) |
| `boxmunge.log` archives | daily archives are removed as above, judged by their day. An archive dated in the future, or a name like an archive that is not a regular file (a link), is noted and left alone; remove it by hand if it is not wanted. `audit.jsonl` keeps its 12 monthly archives: it records operators' actions, not visitors |

Each configuration file is written only when it changes, and the service is restarted (journald,
CrowdSec) or told to re-read it (auditd) only then. If that restart fails, the file is put back
and the service restarted on its old configuration; the next run tries again. CrowdSec is never
restarted or reloaded on a configuration that fails `crowdsec -c /etc/crowdsec/config.yaml -t`:
checked before anything is done (a configuration broken by something else is reported with the
check's first error line, and left alone) and again with boxmunge's change (refused: the file is
put back). After every restart, reload or signal, the service must still be active a few seconds
later, or the run reports it as failed. The daily timer does not retry a change whose restart
failed until a week after the last failed attempt (each retry would restart the service twice);
the skip names the original error, and a run by hand always retries. A change that could not
even be written (a full disk, say) is retried at the next run. If the file cannot be put back
either, the problem says so and names the file; the next run then retries the service on the
file as it stands (by the same week rule), and CrowdSec is never restarted on a configuration
`crowdsec -t` refuses. A passing `crowdsec -t` writes `test done` lines into the live
`crowdsec.log`; they are harmless. Rotations are
separate and happen most days on a busy box: each run that finds an active log over a day old has
journald rotate, CrowdSec reload (`systemctl reload crowdsec`), fail2ban reopen its log
(`fail2ban-client flushlogs`) or auditd rotate (`SIGUSR1`). A reopen that fails renames the log
back, so nothing is left half-rotated, and a reopened log gets back the owner and mode it had
(fail2ban recreates its log `0600 root:root`; it stays `0640 root:adm`). Every file the plan
removes is accounted for: removed, or `already gone` when journald (vacuuming on its own once its
drop-in is in place) or something else moved or removed it first, or `not attempted` when its
source stopped at a failure. A file with more than one hard link is never removed, whatever its
age (it is noted). boxmunge owns only its marked block of
`config.yaml.local`: your own keys in that file are kept. A hand edit to the VALUE inside the marked block is overwritten at the next run (the dry run prints `would write ... restart crowdsec`); an edit to the structure inside the markers (lines added, removed or moved) is refused. A `db_config.flush` of your own, or any
other `db_config` block there, is refused rather than overwritten, as is a journald drop-in of that
name without boxmunge's first line, and a managed `auditd.conf` line edited by hand. A service
that is not installed (CrowdSec after `init-host --no-crowdsec`, say) is noted, not a failure. A
source that cannot be bounded (its configuration unreadable or someone else's, or anything
unexpected) is reported and the others are still bounded; the run exits 1 and
the `retention-bounds` health check warns until it is fixed. A wrong `logging.max_age` refuses the
whole run.

#### Caddy's and the containers' logs (json-file)

Caddy's access and runtime log and every container's log (projects', staging copies' and the
platform's, stopped containers too) are Docker `json-file` logs: `<id>-json.log`, which dockerd
keeps open and writes, and rotated `<id>-json.log.1`, `.2`, ... in
`<DockerRootDir>/containers/<id>/`. Docker rotates them only by size: there is no command,
signal or option to rotate one by time, and a new `max-size` needs the container recreated. So
the run bounds them line by line, as sources `caddy log` and `container logs`:

- A rotated segment whose newest line is past the limit is removed whole (checked by device and
  inode like every other removal). dockerd skips a missing segment.
- In any other segment, **the active one included, each line past the limit is overwritten in
  place with spaces of the same length** (its newline kept): the file keeps its inode, its size
  and every other byte where it was. This is why it is safe while dockerd writes: dockerd writes
  at its own offset and never re-reads the file, `docker logs` and `--since` skip the blank lines
  (tested on Docker 29 with a live writer and a follower: no lines lost, no errors), and a
  follower such as CrowdSec reads only what is new, so it never sees them. `docker logs --tail N`
  counts blank lines, so it returns fewer than N lines when kept lines sit behind blanked ones
  (under a hold). Truncating or replacing the file is not safe: dockerd would keep writing to
  the old file (lines lost), or leave a hole that makes `docker logs --since` silently return
  nothing. Only lines past the limit are blanked, never a younger one, so the daily run does it
  without `--purge-now`, and `--purge-now` removes nothing more from these logs. A segment is
  read from its start and blanking stops at its first line inside the limit.
- After blanking an active log, the run asks `docker logs` for that log's first kept line; if it
  does not come back, the run reports that `docker logs` may no longer read the log.
- Every line is checked first: a line that is not dockerd's format (a JSON object with `log`,
  `stream` and an RFC 3339 `time`) stops the blanking at it, and is reported. A line without its
  newline yet (dockerd is writing it) is never touched.
- Just before each write the bytes are read again and compared with what was planned; a segment
  that changed, shrank or was replaced meanwhile is left as it is from there and reported (the
  next run plans it again). A run stopped part-way leaves lines half blanked: one, blanked at its
  front, when the process stops (a full disk, a kill); after a power cut before the data reached
  the disk, any of the run's lines, blanked at the front, the back or in part. dockerd's lines
  begin with `{` and end with `}`, so a line beginning or ending with a space is the scrub's own,
  and the next run finishes it (not while a hold keeps some of that log's lines). One blanked only
  in its middle (a long line, over a few KB, whose pages reached the disk out of order) either
  still reads as an entry past the limit (blanked again) or stops the blanking at it for good: the
  run reports it each day (exit 1, `retention-bounds` warns), lines before it are still blanked,
  and the lines after it stay until dockerd deletes that segment when it rotates past `max-file`
  (never, for a container with no `max-size`). boxmunge does not guess at such a line.
  Recreating the container starts a new, empty log and clears it sooner; until then Docker may
  silently stop reading the segment at that line (nothing on stderr), so lines after it can be
  missing from `docker logs` output. Only a power loss or crash mid-write can leave such a line (a
  plain kill never did in rehearsal); the files themselves are intact.
  Nothing is ever copied, so no space is needed, but a run refuses to start blanking a file with less free space than it blanks plus 64 MiB (a
  copy-on-write file system needs new blocks for it).

Not bounded by age, and reported as a `WARNING` each run (in the run's output and record, so
`retention-bounds` warns; the run does not exit 1 for it, since these are a project's own
choices; for Caddy, whose settings are boxmunge's, they are a problem and the run exits 1): a
container on another log driver (`local`; `none` keeps nothing), and a container with `max-file`
1 and a `max-size`, because dockerd then truncates its active log in place when it
rotates, so a line planned for blanking could be a new one by the time it is written: give it
`max-file` 2 or more. Also a warning: a line dated over a day ahead of the box's clock, at which
blanking stops for that segment. Refused and reported as a problem (the run exits 1): a `LogPath`
that is not exactly dockerd's, a segment that is a link, has another hard link, or is not root's.

With `compress` on (a project's choice), rotated segments are gzipped by dockerd and are not
rewritten: a compressed segment goes whole once its newest line is past the limit, and until then
its older lines linger (the run notes it); an uncompressed rotated segment is left to dockerd,
which is compressing it. If the active segment rotates while it is being blanked, or after a run
stopped part-way, dockerd may compress a half-blanked line into the `.gz`; it stays there until
that segment goes whole.

Residuals: blanked lines keep their bytes until dockerd rotates them out, so the size caps
(5 × 50 MB for Caddy; the daemon's or the project's for containers) count them as before. A
`docker logs` (not a follower) that reads a line while it is being blanked, or a half-blanked line
left by a stopped run, meets invalid JSON there: dockerd's decoder starts again and can drop the
lines it had buffered (several KB), or the command fails with an error; run it again. Blanking is
not erasure: the old bytes can survive in a copy-on-write file system's old blocks, an SSD's
remapped blocks, disk or VPS snapshots, and backups of Docker's data root. The run blanks
Caddy's log before it restarts CrowdSec. The scrub relies on how
`json-file` works today (Docker 29); after a Docker engine upgrade, check the first run's
output.

**Holds.** A box hold on `caddy` or `containers` keeps that whole source: nothing in it is removed
or blanked. A project hold on `containers` keeps the log lines of every container of the project
and of its staging copy from age-based scrubbing. A project hold on `caddy` keeps Caddy's lines whose request host is one of the
project's domains (production, and staging while it is up), every line Caddy writes to stderr,
and any line that cannot be tied to another project (no host, or a host no project serves now,
which may be one the held project served before); while a held project's domains cannot be
read (no longer deployed, or its manifest unreadable), every Caddy line is kept. A hold keeps lines
only from the scrub: recreating or removing a container deletes its log (see
[What a hold does not do](#preservation-holds)).

Unsetting `logging.max_age` reverts it at the next run: the drop-in is removed, boxmunge's block
leaves `config.yaml.local` (and the file, if nothing else is in it), `auditd.conf` gets its replaced
lines back, and each service is restarted or told once. With the setting unset and nothing of
boxmunge's left, a run touches nothing at all. A `journald.conf.d/` directory boxmunge made for
its drop-in goes with it when empty; one that was there stays. `upgrade-root/log-bounds.lock`, the
lock that keeps two runs apart, is kept. Log files already rotated are kept; nothing
prunes them any more, so remove them yourself if you no longer want them. Rolling back to a release
older than this one leaves the managed files in place, unmanaged: unset `logging.max_age` and run
`sudo boxmunge-server retention-apply` first if you want them gone.

### Preservation holds

A preservation hold keeps chosen logs from boxmunge's age-based pruning while something is looked
into: a complaint, an incident, a request to keep records. Holds are the operator's alone. Only
root can start, list, renew or end one, as the supervisor user with
`sudo boxmunge-server hold ...`; the deploy shell refuses the `hold` command. The record is
`upgrade-root/holds.json`, root's alone (mode 0600 in a 0700 directory), so the deploy user can
neither read nor change it: a hold's reason or project may concern a project's owner.

```
sudo boxmunge-server hold start <reason...> [--project <name>] [--sources <list>]
sudo boxmunge-server hold list [--json]
sudo boxmunge-server hold renew <id>
sudo boxmunge-server hold end <id> [--yes]
```

The reason is plain text on one line, at most 300 characters; put no personal data in it. A hold
is box-wide unless `--project` names a project (the name is checked like any project name; the
project need not exist any more). `--sources` is a comma-separated list; without it a box hold
keeps every source and a project hold keeps `containers`, `caddy` and `offsite`:

| Source | What it keeps |
|---|---|
| `journal` | the systemd journal |
| `crowdsec` | CrowdSec's database and its own log files; **in part**: CrowdSec still removes its own size-rotated log backups (`crowdsec-<time>.log`) older than its `log_max_age` (28 days by default) |
| `fail2ban` | fail2ban's log file, **in part**: Debian's logrotate keeps 4 weekly files, so lines older than about 5 weeks are still removed during a hold. Copy them aside when you start the hold |
| `audit` | auditd's logs |
| `boxlogs` | `boxmunge.log`'s daily archives |
| `containers` | the containers' json-file logs, **in part**: a project hold keeps the log lines of the project's containers (and its staging copy's) from age-based scrubbing; recreating or removing a container deletes its log (below) |
| `caddy` | Caddy's access and runtime log, **in part** (recreating Caddy's container deletes its log, below); a project hold keeps the lines for the project's domains, all of stderr and any line it cannot tie to another project ([Caddy's and the containers' logs](#caddys-and-the-containers-logs-json-file)) |
| `offsite` | off-site snapshots: `backup-sync`'s off-site expiry deletes none of the held project's (or, for a box hold, any project's); a `backup-sync` already expiring when the hold starts may not see it |

The journal, CrowdSec, fail2ban, auditd and `boxmunge.log` are shared by every project, so a
project hold that names one of them is refused: only a box hold keeps them.

**What a hold does.** While it is open, for each source it keeps:

- The log retention run (the daily timer, `upgrade --apply`, or `retention-apply` by hand)
  removes none of its files and does not rotate or blank it to prune it; `--purge-now` does not remove
  them either. A dry run, a run and the purge preview list each such file as
  `held: <file> (lines from <day> to <day>) kept by hold <id>`; the purge preview adds the
  hold's reason.
- journald: with `logging.max_age` set, boxmunge's drop-in is written without
  `MaxRetentionSec`, so journald deletes nothing by age (`MaxFileSec=1day` stays), and journald
  is restarted.
- CrowdSec's database: CrowdSec cannot pause its flush while keeping the setting, and Debian's
  `config.yaml` deletes alerts after 7 days on its own. So boxmunge's block in
  `config.yaml.local` sets the flush `max_age` to `87600h` (3650 days) over it, and CrowdSec is
  restarted, whether or not `logging.max_age` is set. With no flush `max_age` in `config.yaml`,
  boxmunge's block is left out instead. A `db_config.flush` of your own in
  `config.yaml.local` is not overridden: the run (and `hold start`, which then exits 1) reports
  it as a problem, since CrowdSec then still deletes older alerts.
- auditd: a change to `auditd.conf` that would keep fewer logs (a lower `num_logs`, or `ROTATE`
  where another action was set) is not made while it is held; a change that keeps more is.

`hold start` applies the journald, CrowdSec and auditd changes at once, restarting journald or
CrowdSec when their file changes, under the retention run's lock (it says so while it waits for
a run that holds it), so no run is half-way through meanwhile; it removes and rotates nothing.
If they cannot be applied, or a held source cannot be planned at all, the hold is still recorded
and the command exits 1 and says why. The daily
run tries again (a change whose service failed on it, a week later, as above);
`sudo boxmunge-server retention-apply` tries again at once.

**What a hold does not do.**

- Size and count caps still apply, because a full disk is worse: journald's size limits,
  auditd's `num_logs` × `max_log_file`, CrowdSec's `max_items` and its own size rotation of its
  logs, and `boxmunge.log`'s 90 archives. So the oldest lines can still go. `hold start` prints
  how much of the `boxmunge.log` and auditd caps is used, and warns at 80%; the journal and
  CrowdSec it says are not measured.
- Two services' own rotations still delete by age and are not changed for a hold: Debian's
  logrotate of `fail2ban.log` (4 weekly files: lines older than about 5 weeks go) and CrowdSec's
  pruning of its own `crowdsec-<time>.log` backups by `log_max_age` (28 days by default).
  `hold start` and `hold list` warn about both; copy those files aside if they matter.
- Nothing that recreates or removes a container checks holds, and that deletes the container's
  json-file log with every line in it: a deploy, rollback, staging teardown or `project-delete`
  (`containers`), and a platform upgrade or Caddy image update that recreates `boxmunge-caddy`
  (`caddy`). Copy a held container's log aside first, as root, into a file only root can read:
  `sudo sh -c 'umask 077; docker logs --timestamps <container> > /root/<container>.log 2>&1'`.
  `hold start` and `hold list` say so for a hold on `containers` or `caddy`.
- dockerd's size rotation of the json-file logs (`containers`, `caddy`) goes on: a held log still
  loses its oldest segment when it reaches its cap (5 × 50 MB for Caddy).
- A bucket lifecycle rule (`backup_remote_lifecycle: external`) is the bucket's own: no hold
  stops it.
- Local snapshots are not a hold source: `backup_max_age` and the count-based prune go on
  during a hold. Copy a snapshot aside if it must be kept.
- It does not copy anything anywhere: an export arrives in a later release.
- It never ends by itself.

**Renewing and ending.** `hold renew <id>` restarts the hold's 90-day clock. The `retention-holds`
health check warns while any hold is open; once one has gone 90 days since it was started or last
renewed it says `NOT RENEWED IN 90 DAYS`, and root's health timer sends a Pushover alert (normal
priority) at most once a day per hold, naming the commands. `hold end <id>` shows the hold and
asks `Proceed? [y/N]` (`--yes` answers it): pruning of its sources resumes at the next retention
run (daily, or at once with `sudo boxmunge-server retention-apply`), which also puts back the
journald, CrowdSec and auditd settings `logging.max_age` asks for; files past the limit are then
deleted. Ended holds stay in the record with their end time and operator: `hold list` counts
them and `hold list --json` lists them.

**Audit.** Each start, renewal and end is recorded in `logs/audit.jsonl` (actions
`retention.hold_start`, `retention.hold_renew`, `retention.hold_end`): first as `accepted`, then
`succeeded` or `failed`. An entry holds the hold's id, whether it is box-wide or for a project,
its sources, the operator (sudo's `SUDO_USER` and `SUDO_UID`, never an argument) and
`details_hmac`, an HMAC-SHA-256 of the reason and project name keyed by a random value kept
only in root's record. The reason and project are not in the audit log in clear text because the
deploy user can read that file; root's record holds them, and the HMAC ties the two together
without letting a reader of the audit log test guesses against it. If the audit log cannot be written, the command fails and
the hold is not changed; if only the outcome cannot be recorded after the change was made, the
command says the hold changed and exits 1.

**A record that cannot be read.** If `upgrade-root/holds.json` cannot be read or is not exactly
as boxmunge writes it (a time before 2020, after 2200 or more than a day ahead of the clock, or a
renewal or end before its start or an end before its renewal, included), boxmunge never takes that for "no holds": the retention run refuses as a
whole (it removes, rotates and reconfigures nothing) and exits 1, and a real run logs it;
`retention-holds` warns and root's health timer alerts once a day; `hold list` names the problem,
and `hold start`, `renew` and `end` refuse.
Restore the file from a backup of `upgrade-root/`, or move it aside to start again (the audit log
keeps each hold's history).

### Where the box keeps data about visitors

Several places on the box hold addresses, URLs, user names and times of the people who reach it:
site visitors, SSH scanners and operators. `sudo boxmunge-server retention` (`--json` for scripts)
lists the ones boxmunge can measure, read-only and without contacting the network: who owns the
configuration, the bound now, the target from `logging.max_age` (or `unset: no age limit`), and the
oldest line present, read from the log itself. A source whose oldest line is older than the setting
shows `EXCEEDS max_age by N d`, except where `retention-apply` removes whole files and only once
a file's newest line is past the limit: there the row says `kept: holds lines older than the limit;
removable on <date>, or now with retention-apply --purge-now`, and shows EXCEEDS only when that date
has passed (a run would remove it). The command is for the supervisor account; the deploy shell does
not run it. It also prints the open preservation holds (`holds: none open`, or each hold's id,
scope, sources, start and renewal date; never its reason; see
[Preservation holds](#preservation-holds)).

*boxmunge* below means boxmunge writes the configuration; *Debian* means a package default.

| Source | What it holds | Bound when unset | Owner | Measured by `retention` |
|---|---|---|---|---|
| Caddy access and runtime log | client address, host, URL, method, user agent, basic-auth user name, status, time; TLS handshake errors with the remote address | 5 files of 50 MB, size only | boxmunge | yes |
| Container logs (every container, stopped ones too) | whatever a service prints, often addresses | the daemon default, 5 files of 50 MB; a project may choose another size, or the `local` or `none` driver | boxmunge (default), project | yes; `local` is reported, not read |
| journald | SSH source addresses, user names, what boxmunge's timers print | size caps, no age | Debian | yes |
| CrowdSec database | alerts (source address, country, scenario), decisions, parsed log lines | none: no flush is configured | Debian | yes |
| CrowdSec's own logs | ban decisions | rotation by size and by file age | Debian | not yet |
| fail2ban log and database | banned SSH addresses | weekly rotation, 4 files | Debian | not yet |
| auditd log | SSH client addresses, operator commands | 5 files of 8 MB, size only | boxmunge rules, Debian config | not yet |
| `logs/boxmunge.log` and daily archives | operator actions; an unban records the address | 90 daily archives, by count | boxmunge | yes |
| `logs/audit.jsonl` and monthly archives | operator and agent actions, parameters redacted | 12 monthly archives | boxmunge | not yet |
| Local snapshots, `projects/<p>/backups/` | everything in a project's data | by count per kind (5, 3 or 2), and by age with `backup_max_age` | boxmunge | yes, per kind |
| Off-site snapshots | the same | none unless `backup_remote_max_age` (boxmunge expires) or a bucket lifecycle rule | boxmunge | settings only |
| Stashes, staging copies, `state/restore-scratch` | copies of project data | lifecycle, not age | boxmunge | no |

A source can hold older lines than its bound suggests: a rotated file keeps its lines until the file
is replaced, and a quiet site fills a size-bounded file slowly. `retention` shows the oldest line
actually present rather than the configured limit.

### A wrong setting in boxmunge.yml

Every setting is checked for its type and range (`ssh_port` a whole number from 1 to 65535,
`health.alert_threshold` a whole number of at least 1, `container_updates.enabled` true or false,
and so on). What a wrong one costs depends on who reads the file:

- **Commands you run by hand refuse**, naming each wrong setting: `doctor` (as a failed
  "Config file loads"), `test-alert` and the user-namespace migration's preflight. `help` and the dashboard still open, and show the same lines.
- **Timer jobs refuse only over a setting they read.** `container-update` refuses over
  `container_updates`, `backup-sync` over `backup_remote`, the KEV refresh over `kev`,
  auto-update over `auto_update` and `version_check`, the `platform.info` API action over
  `hostname`; the health monitor uses the default `alert_threshold` (3) while that one is wrong.
  Each webhook is judged on its own: one that is wrong (named by its place in the list, as
  `webhooks[1].events`) is not fired, and the others are. A wrong
  value anywhere else stops none of them: `check-all`, platform upgrades, project starts,
  rollbacks and every alert carry on.
- **You are told once.** The first job to meet the wrong settings logs a warning and sends one
  alert, "boxmunge.yml needs correcting", naming them. It repeats at most once a day while they
  stay, whichever jobs run, and again when the set of wrong settings changes; an alert Pushover
  did not take is tried again hourly. `health` shows them under `host-config` for as long
  as they last, with or without Pushover.

No log line, alert, error or API message quotes a setting's value, since the file holds secrets:
each names the setting, what it must be, and the kind of thing found (`found a string`). Correct
the file as the supervisor user; nothing needs restarting.

### Disk space

`health` (`disk-space`) and `doctor` look at the filesystem holding `/opt/boxmunge`, the one
holding Docker's data and, when `/var/lib/containerd` is a filesystem of its own, that one, each named once when they are the same. Under 5 GB free is a warning, under
1 GB an error. The five-minute health run also sends an alert: one when a disk gets low, and one a
day while it has under 1 GB. Docker's directory is closed to `deploy`, so its row there is
root's, up to five minutes old.

What to do in the deploy shell, most useful first:

1. `unstage <project>` for staging copies you have finished with: their containers and images go.
2. `project-delete <project>` for a project you no longer need, with its build worker and cache.
3. Lower `backup.retention` in the manifest of a project with large local backups; the older
   copies go after its next backup.

Each project's build cache is cut back to 5 GB after every build on its own.

Before 0.12.6 projects were built with Docker's own builder, which kept up to tens of GB of cache
they no longer use. In the week after an upgrade to 0.14.1, the nightly maintenance run clears what
nothing has used for 7 days from it, then never again. It prints and logs what it freed; a night
that fails is logged and tried again the next. The cache of a `docker build` you run by hand is in
the same builder, so anything of yours unused for that long goes too, and your next such build takes
longer.

The base images builds need are pulled by boxmunge, by digest. From 0.14.1 it records each one it
pulls that the box did not have (`state/base-pulls/`), and the nightly maintenance run removes a
recorded one when no build has used it for 7 days, no container uses it, running or stopped, and
no deployed, earlier or staged release, autofix, plugin or platform record names it. Each removal is
printed and logged. An image that was already on the box, or that has a tag, is never removed. To
keep one boxmunge pulled, give it a tag (`docker tag`). A base needed again later is pulled again.

If none of this is enough, the disk is too small for what the box runs: ask your provider for a
larger one.

### Swap

Every install and upgrade makes sure the host has swap (`bootstrap/swap.sh`), so a burst of memory
use pages out instead of having the kernel kill a process. A box that already has swap (the
provider's, zram) is left as it is, as is a container. Otherwise the installer makes `/swapfile`:
half the host's memory, between 1 and 4 GiB, and never more than a tenth of the root filesystem's
free space (with too little free space for 512 MiB it makes none and says so). The file is
root-only (mode 600), listed in `/etc/fstab`, and `vm.swappiness` is 10
(`/etc/sysctl.d/90-boxmunge-swap.conf`, checked after every sysctl file is applied, so one read
later that sets it differently is named), so swap is used only under memory pressure. It is made
only on ext4 or xfs; on another root filesystem (btrfs, zfs) the step is incomplete and names a way
to add swap yourself, after which the next install leaves it alone. `swapon --show` lists it, and
`health` (`swap`) warns while no swap is on.

To leave swap to yourself (another filesystem, little disk, or no swap by choice), set this in
`boxmunge.yml`; the installer and `health` then skip swap. On a fresh install, `--no-swap` on the
`install.sh` command line (passed on to `bootstrap/init-host.sh`) writes it for you; on an
installed box `install.sh` ignores its arguments, so edit the file. `server-setup` has no such
option:

```yaml
swap:
  managed: false
```

With swap on, a project service's `limits.memory` caps its RAM, not its total: Docker lets a
container with a memory limit and no `memswap_limit` use as much swap again. To keep a service out
of swap, set `memswap_limit` to the same value as its memory limit in the project's compose.yml.
CrowdSec and its firewall bouncer have no swap allowance (`MemorySwapMax=0`).

### Memory on small boxes

2 GB of RAM is the minimum box size: the platform with two to four small projects, swap on and
builds one at a time. 1 GB is not supported: the platform alone takes most of it and one build
goes beyond it. 4 GB is comfortable for the dashboard and about a dozen small containers.

With the UI enabled, the gate's API service (`boxmunge-apid-gate`) and each plugin's API service
(`boxmunge-apid@<uid>`) stop after five minutes with no requests and start again on the next one,
so a dashboard nobody is looking at holds no memory for them. The first request after a quiet
spell takes about a second longer. An open dashboard tab or a status screen keeps them running.
While stopped, `systemctl status` shows them as inactive with `TriggeredBy:` their socket; that
is normal, and the socket shows `active (listening)`. The app worker (`boxmunge-apid-worker`)
always runs, since it records the usage history. During an upgrade both stay running on the
release being replaced until the new release has applied, then restart on it.
If one fails to start ten times in a minute, systemd stops starting it and its socket stops
listening, so the dashboard answers that the gate cannot reach apid. Fix the cause the journal
names (`journalctl -u boxmunge-apid-gate`), then, as root, run
`systemctl reset-failed boxmunge-apid-gate.service boxmunge-apid-gate.socket` and
`systemctl start boxmunge-apid-gate.socket` (the same for `boxmunge-apid@<uid>`).

### OS security updates

`auto-updates` looks for evidence that Debian's unattended upgrades are working, not just that the
service is enabled:

- `/var/lib/apt/periodic/update-stamp` is refreshed only after `apt-get update` succeeds. The check
  warns when it is missing or older than 48 hours. A single broken apt source (for example a
  third-party repository with no release for this Debian version) makes every `apt-get update`
  fail, and no security update is fetched while unattended-upgrades still reports itself active.
- `/var/lib/apt/periodic/upgrade-stamp` is refreshed only after `unattended-upgrade` itself exits
  cleanly. The check warns when it is missing or older than 48 hours. `apt-daily-upgrade.service`
  still reports success when `unattended-upgrade` crashes, so this stamp is the evidence that
  updates are being installed. `/var/log/unattended-upgrades/unattended-upgrades.log` shows why
  it failed.
- On a box set up less than 48 hours ago (by the age of `/etc/apt/apt.conf.d/20auto-upgrades`), a
  stamp that does not exist yet is expected and not reported. A missing `20auto-upgrades` is.
- The last runs of `apt-daily.service` and `apt-daily-upgrade.service` must have succeeded. A
  failure is reported with the unit, its result and exit status.
- `unattended-upgrades` must be active.

Boxes bootstrapped by releases before 0.10.2 got a `50unattended-upgrades` whose origins list
crashed `unattended-upgrade` on every run, so they installed no OS security updates. Upgrading
replaces that file, if it is unedited, with the bundled
`bootstrap/50unattended-upgrades-debian`. The next daily run then installs the backlog and, if a
package needs it, reboots in the maintenance window.

These are the OS's own packages. Docker's come from Docker's apt repository, which
unattended-upgrades does not cover: boxmunge patches them itself (next section).

### Docker patching

Docker Engine, its CLI, containerd (which carries runc), the rootless extras and the buildx and
Compose plugins come from Docker's apt repository. boxmunge patches them once a night inside
`host_patching.window` (default `05:00-06:00`, the box's local time; it may cross midnight). The
default falls after the night's backups, maintenance and backup sync, the 04:00 OS reboot and the
auto-update after it, and before Debian's own upgrades from 06:00, clear of the hours a
daylight-saving change skips or repeats. A window that holds the OS reboot time
(`Automatic-Reboot-Time` in `/etc/apt/apt.conf.d/20auto-upgrades`) is refused by the run, alerted,
and warned of by `health`: move it. The `boxmunge-docker-patch.timer` ticks every 15 minutes; the
run acts only in the window, once a night, and waits for the next tick while a backup, the
nightly maintenance, an auto-update, autofix, the KEV watch, the job runner or apt's own upgrade
is running, while an upgrade holds `upgrade.lock` or is in its probation (the daemon restart
would fail the probation's health checks), or while any project's lock is held. A run deferred
by a probation goes ahead on a later tick only if the probation ends while the window is still
open; otherwise that night's run is skipped and the patch runs in the next night's window.
`docker-patch --now` does not wait for a probation.

A run refreshes apt's lists and moves each package to the newest release of its installed major
version. A newer major of any of them (the Engine 28 to 29, containerd.io 1.7 to 2.x, a Compose
plugin major) is alerted once and never installed: read Docker's release notes, then as the
supervisor user, at a quiet time, run the `apt-get install --only-upgrade` command the alert
names. So this patching never brings an Engine older than boxmunge's minimum (28) up to it: that
is the operator's upgrade (see [Upgrading the Platform](#upgrading-the-platform)). A package held
with `apt-mark hold` is your own hold: while any Docker package is held, the run leaves them all
alone, with a reminder at most once a week and a note in `health`; `apt-mark unhold` it to have
them patched.

The packages restart containerd and the Docker daemon, which stops every container for a minute
or so. Before installing, the run refuses (alerted) if a paused, quarantined or monitor-stopped
project has a stopped container with a restart policy other than `no`, which the restart could
start. With a new update to install, it waits (deferred, alerted once a night) while an upgrade
has left a project pending regeneration (`health`'s `overlay-regen`) on an overlay below this
release's rules: that project still runs configs an older release wrote, which its start check
after the restart could refuse. The alert names each project and its redeploy; once they are
redeployed, the next tick in the window patches. Finishing a run cut short never waits, and
`docker-patch --now` goes ahead with a warning, naming afterwards any project its start check
refused. It
holds every project's lock, keeps every configuration file (`/etc/docker/daemon.json`, with
user-namespace remapping, is kept as it is), waits for the daemon, and restarts each project
through the same checked start an upgrade uses: paused, quarantined and monitor-stopped
projects stay down. Then it checks that the Engine meets the minimum, remapping is as it was,
every container with a restart policy that was running is running again, and no held project
came back.

A failure alerts. When the daemon itself fails those checks, or apt fails after changing a
package, the run installs the versions it recorded before and checks again, provided Docker's
repository still offers them and no major version was crossed; the alert says which happened. An
apt failure that changed nothing is reported and nothing is rolled back. When containers fail to
come back, the alert names them and the rollback command, and nothing is rolled back: the daemon
is healthy, and a rollback would restart every container again without fixing a project. A
project its own start check refuses is named, with no rollback suggested: fix it and redeploy.
Each failure alert ends with the next step: when no package was changed, that boxmunge tries
again in the next window (or `docker-patch --now`); when packages were changed, that boxmunge
does not undo it by itself (in window mode the next window patches again only if a newer version
is available or the packages were rolled back) and how to check the projects and the Docker
state. The retry sentences appear only when `host_patching.docker` is not `manual`; when
`host_patching` cannot be used, the alert says so and promises no retry (if the whole
`boxmunge.yml` cannot be read, no push can be sent at all: the failure is only logged).
A run cut short (a reboot) keeps its mark and starting versions through deferrals, and the next
tick in the window finishes it or rolls it back. The record of the runs is root's, in
`upgrade-root/docker-patch.json`; `health` warns when a patch has been pending with no
successful run for 3 nights, naming what keeps deferring it (root's check; the deploy shell's
`health` shows it from root's health record).

`health`'s `docker-patching` row shows the setting, what is pending and the last run, with no
sudo; so does `docker-patch --status` from the deploy shell (root's result, with its age; as
root it shows the same in full). `docker-patch --now` from the deploy shell patches at once,
whatever the setting and the time: it runs root's fixed `boxmunge-docker-patch now` helper,
which starts the run as the system unit `boxmunge-docker-patch-now` (closing the SSH session
does not stop it), waits for it and prints the state. Every container restarts, as in the window.

**Holding Docker for manual patching.** If you really must, set this in `boxmunge.yml` as the
supervisor user:

```yaml
host_patching:
  docker: manual
  accept_unpatched_docker: true
```

`docker: manual` is refused without `accept_unpatched_docker: true` beside it. These packages
are the boundary between every container and the host: until their updates are installed, each
flaw fixed in them stays open on the box. `health` (`docker-patching`) and `doctor` warn while an
update is pending, and `docker-patch --now` installs it. The setting is box-wide and the
operator's alone: no project manifest, deploy-shell command, MCP tool or API action reads or
changes it. A box installed with `--no-auto-updates` (it has no
`/etc/apt/apt.conf.d/20auto-upgrades`) has Docker held: install writes the block, and the 0.12
upgrade writes it, with a comment saying so, into a `boxmunge.yml` that has no `host_patching`
yet.

The `auto-updates` check never runs `apt-get update` itself. To see the cause, as the supervisor user run
`sudo apt-get update`: the failing source is named in its `E:` and `W:` lines. Fix or remove that
source under `/etc/apt/sources.list.d/` and run `sudo apt-get update` again until it succeeds. A
manual `apt-get update` does not refresh the stamp; the next daily run does, or start it now with
`sudo systemctl start apt-daily.service`. For a failed unit, `journalctl -u <unit>` shows why.

Because `health` is not scheduled, the auto-update timer (every 4 hours) runs the same check. When
it finds a problem it logs a warning (`log --component auto-update`) and sends a priority-1 Pushover
alert, "[<hostname>] OS updates are not being installed". Every boxmunge alert title starts
with the box's hostname. The alert repeats at most once a day while
the same problems persist, and straight away when they change. An alert Pushover did not accept is
retried on the next run. Its state is in `/opt/boxmunge/state/os-updates.json`.

## Command Exit Codes

The boxmunge CLI uses these conventions across mutating commands
(`prod-deploy`, `stage`, `promote`, `resume`, `upgrade`):

- `0` — success
- `1` — generic operational failure (image pull, smoke test, Caddy reload, etc.)
- `2` — usage error (unknown flag, missing argument) or critical health (`check`)
- `3` — compose hardening rejection (validate_user_compose found a
  policy-violating key in the project's `compose.yml`; the deploy/stage/
  promote/resume aborted before touching containers)

Every command rejects a flag it does not implement with exit 2, `ERROR:` and its usage on
stderr, and runs nothing. That includes `--dry-run`: only `prod-deploy`, `stage`, `promote`,
`unstage`, `upgrade` and `container-update` support it, and every other command (for example
`project-delete`, `rollback`, `restore`, `pause`, `secrets set`) refuses it instead of acting.
`check-all` accepts only `--read-only`; a typo such as `--raed-only` is an error, not a run of
the mutator. `-h` or `--help` on any command prints its usage, exits 0, and never runs it.

Exit code 3 is reserved for security refusals so an operator can
distinguish a security-policy failure ("fix your compose.yml") from a
generic operational failure ("retry / investigate logs"): hardening
rejections, and a snapshot `restore` or `test-restore` refuses because its
signature does not check out (see "Restore refusals").

## Proving Backup/Restore Works

The self-test deploys a small project built into boxmunge (`boxmunge-selftest`, a web app and a
PostgreSQL database), backs it up, wipes its database, restores it, checks the rows came back,
and removes it again. It proves that this box's backup and restore work. It does not read or
restore your own projects' backups: `test-restore <project>` checks that one of those decrypts.

It runs by itself every week, on Tuesday between 13:30 and 14:30 (server time), at the end of a
user-namespace migration, and whenever you ask:

```
self-test
```

That shows the pipeline works. To show that a project's own off-site backup restores, use
`rehearse <project>` (see [Recovery rehearsal](#recovery-rehearsal)).

A platform upgrade (`upgrade`, or auto-update) does not run it: to check a new release at once, run
it yourself. You can do that during probation, and it does not end it. Only `boxmunge upgrade`
called directly, not through the upgrade shim, runs one of its own. One run goes at a time; a second
says one is already running. Each run ends in one of three ways:

| Result | Meaning | What you get |
|---|---|---|
| passed | the rows came back | `health` shows the date |
| the backup or restore went wrong (`restore_failed`) | the backup or the restore step failed, or rows were missing | `health` warns until a run passes; a weekly run alerts at once |
| the test could not run (`could_not_run`) | something before or around them failed: the backup signer, disk space (1 GB is needed), port 19876, pulling or building the images, starting the project, a disk that filled up during the backup, another self-test still running, the clean-up | a weekly run tries three times, ten minutes apart, then alerts; `health` warns after three in a row |

An alert for the same failure a week later says it is still failing, and the next pass sends one
notice. `self-test --json` has the result as `outcome`; the last one is kept in
`state/self-test.json`.

The weekly run is skipped, with the reason kept for `health`, while an upgrade is running or in
probation, while a user-namespace migration is open, or when a reboot is due within 90 minutes. A
`boxmunge upgrade` or rollback you start does not wait for it: it stops the weekly run, says so, and
goes on, and that week's run counts as skipped. Stopping it usually takes seconds; a run that has
not stopped after 90 seconds is killed, so the wait is about two minutes at most, and the next
health tick or self-test removes what it left. `repair-deps` and the user-namespace commands of
`boxmunge-upgrade` do the same. The auto-update timer waits instead. A week missed because the box
was off is not made up at boot. A run that was killed is cleared up by the next health tick, within
about five minutes. A weekly attempt is stopped after 10 minutes and counts as one that could not
run. A weekly run still going after 80 minutes, or one the box ran out of memory for, is stopped,
and that tick alerts that the self-test could not run, or that backup or restore failed if the run
had already found that (again at each tick until a channel takes it, for 24 hours). A run that had
already passed sends no alert, and neither does one stopped with `systemctl stop` or by a shutdown.

To turn the weekly run off, the supervisor user adds this to `/opt/boxmunge/config/boxmunge.yml`:

```yaml
self_test:
  weekly: false
```

The timer stays on and does nothing. Use the setting rather than `systemctl disable`: an upgrade
turns every boxmunge timer back on, and `health` warns about one that is off. The weekly run's
output is in `journalctl -u boxmunge-self-test`.

## Upgrading the Platform

From 0.14.0 the upgrade floor and bridge are 0.13.2: a 0.12.x box goes through 0.13.x first.
An upgrade from the 0.12.10 bridge to 0.13.0 or later first migrates Docker to user-namespace
remapping, unless the box is already remapped. `upgrade-howto --version X.Y.Z` and
`upgrade-check --version X.Y.Z` show the required preparation, space need and backup state.
Run `upgrade --target X.Y.Z` with a terminal for the no-off-site-backup acknowledgement,
or have the supervisor use `--accept-no-offsite-backup` as described under
[User-namespace remapping](#user-namespace-remapping). A migration refusal stops before
the stash and release swap, removes the standby slot and sends an alert; it does not mark
the release as failed. If new health errors appear after migration, fix them and retry,
or use `userns-rollback`. A later release rollback keeps the box remapped because the
upgrade stash was taken after migration.

An upgrade to 0.12 or later starts from 0.11.12 or later: a release refuses to be installed
over anything older, the upgrade stops at its pre-flight with the box unchanged, and it names
the way through, `sudo /opt/boxmunge/bin/boxmunge-upgrade target 0.11.12`. On 0.11.0 to 0.11.11,
run that, then upgrade (auto-update installs 0.11.12 by itself, as a non-breaking release). On
0.11.11 itself, ask with `upgrade-check --version X.Y.Z` first: `upgrade --target X.Y.Z` is refused
there too, but 0.11.11's own upgrader prints a missing-file error for the prerequisite scripts and
suggests `force-target`, which skips the checks; ignore that. 0.11.12 starts a six-hour probation
in which upgrades wait: a `backup` ends it early, and `upgrade-check` can then run again after ten
minutes. 0.11.12
installs only over 0.11.0 or later, so for a box still on 0.9 or 0.10, follow
[UPGRADING.md](UPGRADING.md), "Upgrading from 0.9 or 0.10", first.

Apply platform updates:

```
upgrade
```

`upgrade` installs the newest release of any class. Every release answers one
question, will it mess up your sites unless you step in, and the auto-update
timer (every 4 hours) decides by that what to install without you:

| Class | Applied automatically? |
|---|---|
| non-breaking (`breakfix` in release data and titles) | Yes, unless `auto_update.breakfix` is `false` in `boxmunge.yml`. Features and fixes alike. |
| breaking (`[breaking]`) | Never. Read its notes, then run `upgrade`. |
| security | Promptly, unless it is also breaking. |

Releases up to 0.13.0 could also be class `feature`, which was never applied
automatically. A breaking release changes an
operator workflow, or could make an existing project, manifest, compose file,
command line or upload method fail; it always bumps the minor version, and
its release notes say what to change. Automatic updates may cross minor
lines, but never a breaking release: a 0.10.3 box takes security release
0.11.2 automatically only if neither 0.11.0, 0.11.1 nor 0.11.2 is breaking.
They never cross a major version.

When a security release exists that auto-update cannot install for that reason,
the box does not fall behind quietly:

- auto-update logs it as a warning on every run (`log --component auto-update`)
  and sends a priority-1 Pushover alert, for example: "Security release 0.11.2
  cannot be installed automatically: 0.11.0 between this box (0.10.3) and it is
  a breaking release. Read the release notes, then run `upgrade`." The alert
  repeats at most once a day while the same release stays blocked, and
  straight away when a newer one is blocked. An alert Pushover did not accept
  is retried on the next run.
- `health` reports `platform-updates` as `WARN`, naming the release and the
  breaking release (or major version) in the way, until it is installed. It
  is a warning, never an error, so it cannot roll back an upgrade on
  probation.

Read the notes of the breaking release, make the changes they describe, then
run `upgrade`. The state behind both lives in
`/opt/boxmunge/state/platform-updates.json`.

The blocked-update alert also says: "Ask your agent to run `upgrade-howto`, then
`upgrade-check --version X`, for what each project needs."

An ordinary release out of reach is not a fault, and is said quietly. Every
release after a breaking one (or in a new major version) is on a newer
release track, which only a manual upgrade reaches:

- auto-update sends one low-priority alert when such a track opens, then a
  reminder at most every 30 days while the box stays behind it. Further ordinary
  releases on that track send nothing; the next breaking release opens a new
  track, with a notice of its own. Once the box's own track has no newer release
  left to install, the alert says: "This box's release track has no newer release
  it can install by itself. The newest track starts with the breaking release
  0.13.0 (newest release: 0.14.0). Automatic updates never cross a breaking
  release, so moving to it is a manual upgrade: ask your agent to run
  `upgrade-howto`". A run that installs an update leaves the notice to the next
  run.
- `health` keeps `platform-updates` `OK` and adds the same sentence to its
  detail until the box is on that track.

A security release on the newer track still gets the daily priority-1 alert
above, whatever ordinary releases follow it.

When the newest release is not on a newer track but auto-update will not install
it (a non-breaking release on a box with `auto_update.breakfix: false`),
auto-update says so once per version, also at low priority: "0.13.8 is available
and needs a manual upgrade: ask your agent to run `upgrade-howto`". `health` adds
that sentence too, with its status unchanged.

An alert that no channel accepted is retried on the next run. The state lives in
`/opt/boxmunge/state/platform-update-track.json` and
`/opt/boxmunge/state/platform-manual-update.json`.

To take security releases only (no automatic non-breaking releases), set this in
`/opt/boxmunge/config/boxmunge.yml`:

```yaml
auto_update:
  breakfix: false
```

The value must be `true` or `false`; anything else is a configuration error
and auto-update stops with an `ERROR:` until it is fixed.

Every automatic update, whatever its class, gets the same protection: the
signature is verified, the release runs a 6-hour probation, and a release
that fails is rolled back and blocklisted on this box. The auto-update log
entry names the class that was applied (`log --component auto-update`).

Releases are discovered through the version-check service at boxmunge.dev.
Its answer also names any release its circuit breaker holds (withdrawn as
broken). A held release is never installed automatically, and auto-update
logs the hold. A plain `upgrade` never installs one either, a held breaking
release included: it takes the newest release that is not held, or refuses,
naming `upgrade --target <version>`, which still installs it deliberately.

If the service cannot be reached at all (DNS, connection or timeout
failure), auto-update falls back to the GitHub releases list, applying the
same rules to the markers in each release's title or notes (`[security]`,
`[breakfix]`, `[breaking]`), and logs a warning. A release whose GitHub
title carries `[held]` is held there exactly as the circuit breaker holds it
(only the maintainer can edit a release title; `[held]` in the notes counts
for nothing). If the service answers but the answer cannot be used (an HTTP
error such as its rate limit's 429, a redirect to somewhere unreachable, or
an unexpected shape), nothing is installed and the check fails with the
reason: the maintainer marks a hold on GitHub by hand after tripping the
breaker, so GitHub's answer could still install a release the service
holds. The next run (every 4 hours) tries again. A security release can therefore wait while the service
answers with errors; that is the price of never installing a release the
maintainer has held. So it is never silent: once the service has gone 48
hours without a usable answer, `health` reports `platform-updates` as
`WARN`, naming the last error (state in
`/opt/boxmunge/state/update-discovery.json`).

A failed upgrade is also reported to the version-check service (see "What
boxmunge sends home" below). Reporting is best-effort: if it cannot be sent
the upgrade log says so and the upgrade outcome is unchanged.
`BOXMUNGE_VERSION_CHECK_URL` points both calls at another service (the test
suites use it to stay offline).
(The version-check service's stats page is for its maintainer only: browsers sign in
with a passkey, and scripts read the JSON counts with an `Authorization: Bearer` header.
No secret ever travels in a URL, so none reaches the proxy's access log.)

Pin to a specific release (for example to roll forward past a bad one):

```
upgrade --target 0.11.2
```

`--target` only moves forward. It refuses a version below the installed one and a
version blocklisted on this box (one that failed an earlier upgrade and was rolled
back). To install such a version deliberately, an operator runs the shim directly
as `supervisor`:

```bash
sudo /opt/boxmunge/bin/boxmunge-upgrade force-target 0.11.1   # override the blocklist and forward-only check
```

`force-target` is not available from the deploy shell or MCP. A failed version is forgotten from the
deploy shell with `upgrade --clear-blocklist 0.11.1`, which allows a retry (the retry is still verified,
probed and rolled back). The target release's own upgrade
floor still applies to `force-target`; upgrade to the bridge it names first.
`force-target` cannot go below the first
release after 0.10.1: older bundles have no hash-pinned `requirements-mcp.txt`, which every
install needs. It refuses them before downloading anything, without blocklisting.

While auto-update skips a security or non-breaking release because this box's blocklist lists it,
nothing installs it, so the skip is never silent: each run logs a warning, an alert goes out
(again at most once a day per version), and the `platform-updates` health check warns. Each
says whether an upgrade on this box blocklisted that version (root keeps its own record of each
version it blocklists, in `upgrade-root/`) or not. Each also says that auto-update moves on by itself
when a newer release is published, and that to retry the version now you run
`upgrade --clear-blocklist <version>`, then `upgrade`, from the deploy shell.

`upgrade` (and `--target`, `--repair-deps`) runs apart from the session that started it: its
output is relayed as it comes, a caller that stops reading its output no longer holds the
upgrade, or the lock it takes, and a dropped ssh session no longer stops an upgrade part-way
(it runs to the end; `log --component upgrade` shows how it went). Ctrl-C still stops it.

How an upgrade is applied and undone:

1. The new release is downloaded, its signature and checksum verified, and it is installed
   into the standby venv, built from scratch with every hash-pinned dependency the release
   ships (MCP included); the upgrade needs 250MB free under `/opt/boxmunge`.
   `upgrade --dry-run` runs against it as a pre-flight. A checksum or dry run that fails drops
   the standby and blocklists the version. A download that fails (the bundle, `SHA256SUMS`, or
   `upgrade-notes.json` on a network error or any HTTP error but a 404) drops the standby and is
   not blocklisted: it is counted, alerted at most once a day, and retried on the next run. A
   bundle that passes its checksum but
   does not extract (a full disk where it is downloaded) drops the standby and sends a local
   alert without blocklisting, so auto-update retries it. If pip cannot install the
   dependencies (a network blip, a full disk), the standby is dropped and a local alert sent.
   The first such failure of a version is not blocklisted or reported, so auto-update retries
   it; a second in a row blocklists it. A successful install and `clear-blocklist` reset the
   count. A signature cosign refuses is treated the same way, since an unreachable Sigstore
   looks like a bad signature: the first refusal of a version drops the standby and sends a
   local alert with cosign's reason, auto-update retries it with a fresh download, and a second
   refusal in a row blocklists and reports it. A verified signature of that version resets its
   count.
2. Platform state is stashed: config, deploy state, and each project's manifest, compose file,
   env files and `boxmunge-scripts/`, with their modes and owners. A git project's
   `manifest.yml` and `compose.yml` links into `repo/` are left out, and a restore never
   touches them (it skips, with a log line, any link an older stash holds). Any other symlink
   among these files stops the upgrade before anything changes, naming each link: replace it
   with the file it points to, or remove it, and retry. A stash that fails, for this or any
   reason, is logged as an error and sends a local alert; the standby venv is dropped and the
   release is not blocklisted, so auto-update retries it once the box is fixed.
3. The venvs swap and `upgrade --apply` first rewrites the latest stash without the symlink
   members an older release wrote, so a rollback's `stash restore` cannot abort on them (a
   failure leaves the stash as it is, sends a high-priority alert and does not stop the
   upgrade). It creates any missing `state/` directory the deploy user writes. It then migrates manifests and regenerates every project's Caddy site
   and compose overlay, project by project under that project's lock, reloads Caddy and
   restarts projects. A restart starts the images the project's last deploy built and
   pulled: it never builds or pulls, so an upgrade cannot put an image on the box that no
   deploy scanned or decided users for. When an upgrade from 0.10 renames a project's built
   images to `boxmunge.invalid/<project>/<service>`, the image each container runs takes the
   new name (logged as `named the images ...`) before the old one is removed, so the
   restart starts that image. A project whose image is missing is not restarted (`start
   refused: the image for <service> (<image>) is missing ... run prod-deploy <project>
   --redeploy`): nothing of it is started or recreated, its running containers are left as
   they are, and `prod-deploy <project> --redeploy` (a git project: `prod-deploy <project>
   --ref <its deployed commit>`) builds and starts it. After an upgrade from 0.10 that is a
   `build:` service that had no container, running or stopped, to take its image from, such
   as a profiled one that only a restore starts, by name.
   Two kinds of project are left exactly as they are (not migrated, regenerated or
   restarted), reported as `LEFT AS IS` or `Skipped (busy)`, alerted, and do not fail the
   upgrade: one with an open install, and one busy with another operation (it keeps its
   previous configs until its next deploy, resume or recover). The upgrade waits up to 60
   seconds in all for busy projects first, printing `<project> is busy (held by ...)`, then
   retries each once more at the end of the apply with a further wait of the same length. One
   still busy is recorded as pending regeneration (root's `upgrade-root/regen-pending.json`),
   named with its redeploy command in a `WARNING` that ends the upgrade's output, and alerted
   at priority 1. Redeploy it once that operation ends: until then `health` warns
   (`overlay-regen`) and the Docker patch waits for it. A bundle project's manifest
   is rewritten at the new schema. A git project's is not: its `manifest.yml` links into
   `repo/`, so it is migrated in memory and you are alerted once to update it in the
   repository (see "Deploying a New Project (Git)"). A failure in any of these
   (a project whose configs cannot be regenerated, a Caddy reload, a project that does not
   restart) fails the upgrade and triggers a rollback.
   A project whose `compose.yml` the new release's compose validator refuses (a file that
   predates a validator fix) does not fail the upgrade. Rolling back would only bring back
   the validator that let the file in. The upgrade gives the project no new overlay or Caddy
   site, and **does not restart or rebuild it**: the upgrade leaves its running containers as
   they were. The upgrade output prints `REFUSED: <project>: <reason>`, the refusal is logged
   as an error (`log --project <project>`), and one priority-1 Pushover alert lists every refused
   project. Fix the compose file and redeploy. This covers the upgrade only. Other root-run
   operations that recreate containers (the daily container-update, for one) do not consult
   the upgrade's refusal.
   Paused, quarantined and health-monitor-stopped projects are not restarted either; each
   stays offline until `resume`, `security resume` or `recover` brings it back. A paused or
   quarantined project keeps its maintenance page, but the upgrade still regenerates its
   compose overlay and records the bind sources it mounts, so `resume`, `security resume`
   and the scan's automatic lift start it on its deployed files without a deploy (its stopped
   containers are not checked here: nothing of it starts, and a paused project's containers
   made before the current mount rules are recreated by `resume`). If its
   overlay cannot be regenerated or recorded (an unreadable users record, say), it does not
   fail the upgrade: it is listed as `REFUSED` and alerted with the others, keeps its previous
   overlay and record, and stays offline. Once the cause is fixed, `resume` or `security
   resume` brings it back, and for a `balanced` project whose finding no longer quarantines,
   every scan retries the automatic lift on its own. A project last deployed by boxmunge
   0.10.1 needs a redeploy (or the next upgrade) instead: its previous overlay names its
   image by the old name, which the upgrade dropped, and its previous record lacks this
   release's mounts, so the scan and the start checks refuse it.
   Then, if the release being replaced predates backup signing (before 0.12.4), the apply
   signs the snapshots already in each project's `backups/` (`[4/6] Adopting the backup
   snapshots taken before signing`), so a restore or the first rollback after the upgrade
   still finds them trusted. This happens once per upgrade from such a release, including a
   re-upgrade after a rollback to one; a box that already signs adopts nothing. Each adopted
   signature says `adopted`, takes the snapshot's time from its name, and covers the bytes on
   disk at the upgrade: **adoption endorses whatever is in `backups/` at that moment**, a
   file put there by hand included. Nothing is adopted later, so a file copied in after the
   upgrade (a copy fetched back from off-site, say) needs `--allow-unsigned` to restore.
   Per project, under its lock: a snapshot that already has a signature file is left alone;
   a link, a file with another hard link, one not owned by deploy, one over
   `backup_signing.max_size`, or a name that is not that project's snapshot or is dated after
   the upgrade (it would be restore's newest pick until then) is not adopted
   (`WARNING: Not adopted: <project>/<file>: <why>`) and then needs `--allow-unsigned`, as
   does a file replaced or written to between being listed and being signed. Names dated after
   the upgrade are left out first (one line says how many); then the newest snapshots go
   first, at most 500 per project (one line names the rest). The timers wait for this step,
   so it starts no file once less than 70 seconds of its two minutes are left (the time two
   ssh-keygen runs may take): files are started only in its first 50 seconds (then it
   says `the time left for adoption (50 of the upgrade's 120 s, after 70 s kept for signing
   the last file) ran out`), and stops a hash when only their minute is left. In the worst case
   it ends a few seconds past two minutes, plus the time to list the `backups/` of the
   projects it did not reach. A project it did not reach, one busy with another operation, or
   one whose signing fails for a reason that is not the file's (the key, `boxmunge.yml`) is
   listed as `Deferred`: its snapshots are recorded with their inode, size and ctime in
   root's `upgrade-root/adopt-pending.json`, and root's `check-all` (the 5-minute health
   timer) carries on, starting files for a minute per run, each hash allowed at most 15 minutes past that. A
   file whose hash runs past its limit three times is reported as not adoptable and dropped.
   The record holds 5000 snapshots at most, shared fairly: each project keeps its newest,
   and a project with fewer than an equal share keeps all of them, its unused places going
   to the others. When more wait than that, one line says so (`WARNING: Not queued: N
   snapshot(s) of M project(s) (<project> <count>, ...) were not queued for adoption because
   the pending list holds at most 5000; the newest of each project are queued`); those stay
   unsigned and need `--allow-unsigned` to restore, and the `backup-signing` health check
   names them until the retry is done.
   It signs a recorded file only if the file it opens still has that inode, size and ctime,
   and neither moves while it is hashed (ctime has the kernel's granularity: see
   TRUST_MODEL.md). Each adoption is logged with the start of its sha256 (`log --component
   backup-adopt`). Adoption never fails the upgrade nor triggers a rollback: a problem is a
   warning. It runs first: the log bounds and the timers wait at most that worst case for it.
   Next, `upgrade --apply` applies `logging.max_age`
   (`[5/6] Applying log retention bounds`, as `retention-apply` does; a source it cannot bound
   is a warning, never a rollback). A failure in either step never skips the other or the
   timers. Last, it restarts boxmunge's enabled
   timers and the job runner's path unit (`[6/6] Starting the boxmunge timers`), so each
   runs this release's code on this release's schedule. Before the swap, the upgrade's
   `install.sh` only installs and enables them: a timer the new release adds never runs on
   the previous release's code, nor holds a project the apply needs. A timer that fails to
   start fails the upgrade and triggers a rollback.
4. A health check runs, then a 6-hour probation. A health error during probation that was not
   there before the upgrade, seen on two health-timer runs in a row, rolls back (see [Verifying Platform Health](#verifying-platform-health)
   for what counts). So does a live environment whose `boxmunge-server` no longer starts, once two
   health-timer runs in a row (5 minutes apart) find it so, expired or not; a crash counts like
   any other failure, and one that only times out needs four runs in a row. A health check that
   cannot run at all has the live environment checked the same way.

If the upgrade is interrupted (crash, power loss) after the venvs swap but before probation
starts, the next health-timer run rolls back to the previous release and sends a "ROLLBACK"
alert. An interruption is not reported as a release failure. The first one of a version does not
blocklist it, so auto-update retries; a second one does. Promotion and `clear-blocklist` reset the
count. Interrupted before the swap, the previous release simply stays live. A rollback that is
itself interrupted is finished by the next health-timer run.

Before a rollback to a release before 0.14.1 swaps back, the release being rolled back from
writes that release's files from the access now in force: plugin access, and the owner's keys
in `~deploy/.ssh/authorized_keys`. What you revoked stays revoked. Project keys are removed and
one alert says how many; issue them again after the next upgrade. sshd stops taking project keys
as soon as the older release is live, even if this step did not finish, and takes the owner's as
before. If the files cannot be
written, an alert says so and plugins have no access on the older release until you grant it
again with `sudo boxmunge-server plugin access add`. `force-target` to such a release does the
same, but refuses before it starts when the files cannot be written. It also installs the older
release's own login shell, which knows no project keys: a connection one of them still has open
then gets the ordinary deploy shell, for every project. The last lines of the downgrade say so and
give the command that closes deploy's connections: `sudo loginctl terminate-user deploy`.

Before a rollback swaps back, the release being rolled back from also tears down every project's
staged release (`boxmunge-server staging-teardown-all --reason platform-rollback`, run by the
shim; an older release does not know `.releases/staged/`) and sends one high-priority alert
per project: "staged release discarded by the platform rollback; re-stage it". A staged release
that an interrupted `promote` still needs is kept, and so is one whose teardown fails or whose
project is busy: the alert says why and names the commands that remove it by hand. If the
teardown itself does not finish (it is stopped after 10 minutes), one high-priority alert names
those commands for every project still holding `.releases/staged/`. It never blocks the
rollback, and the older release ignores what is left.

A rollback swaps the venvs back, restores the stash the upgrade made (never just the newest in
`stashes/`), and re-runs `upgrade --apply` with the previous release, so its overlays and Caddy sites are regenerated and projects restarted on
them. It also puts back the previous release's systemd units: each venv slot keeps a copy of
its release's units (`env-<slot>/boxmunge-systemd`), so the units the newer release added (in
0.12, `boxmunge-maintenance.timer`, `boxmunge-kev-watch.timer`, `boxmunge-audit-rotate.timer`,
`boxmunge-docker-patch.timer` and `boxmunge-autofix.service`)
are disabled and removed, and the ones it retired come back enabled. The next upgrade then runs
the new release's `install.sh` again. Shims before 0.11.11 do not do this, which is why 0.12
installs only over 0.11.12 or later (0.11.11 does, but its readiness check is broken): the shim running that upgrade is one that does. Every
`check-probation` and upgrade also checks that the live units are the live slot's and, if not,
puts the slot's back (within minutes, on the health timer). So it also reverts hand edits
to the `boxmunge-*` unit files in `/etc/systemd/system`: put local changes in drop-ins
(`sudo systemctl edit boxmunge-<unit>`), which it leaves alone. A slot with no copy keeps the
newer units, logged as an error: reinstall the running release to put its own units back. A
copy that lacks `boxmunge-health.timer` is refused as damaged, and the live units are left as
they are (logged as an error). Pause and quarantine markers are not restored from the stash: a project you resumed after
the upgrade stays resumed. Nor are the users records: a service you gave to a new user with
`data chown` after the upgrade keeps running as that user. If either the restore or the re-apply fails, you get a "ROLLBACK
PARTIAL" alert and the shim exits 2; inspect the box as `supervisor`.

Probation ends early, promoting the upgrade, when you deploy, promote, roll back, restore (a
project or, with `identity restore`, a realm), or run `backup` yourself. A project key's
`prod-deploy`, `promote` or `rollback` ends it too; its `backup`
does not. A `prod-deploy` ends it as it starts, before its last checks of the bundle and images, so
one that is refused there has already ended it. A release refused earlier, for needing your review,
and a `--dry-run` do not. Timer-driven work (the nightly `backup-all`, container-update's
pre-update backup, self-test) does not end it, so container-update keeps waiting until
probation is over. If the deploy user cannot read `probation.json`, the command warns and
carries on; the probation then ends when it expires, or when the supervisor user removes the
file.

The previous release does not have to be there for probation to end: at expiry the health
timer promotes the release whether or not the previous venv still works. Only a rollback needs
it. If a new health error (or a live environment that no longer runs) calls for a rollback and the previous venv is missing or broken,
the shim refuses the rollback, logs an error (`log --component upgrade --level error`) and
sends one alert, and the probation stays until it expires. The log entry and the alert each count
as done only once they went out (through either environment's Python); until then every
health-timer run retries whichever did not, and writes `ALERT NOT DELIVERED` to the system
journal (`journalctl -t boxmunge-upgrade`). If
the live environment no longer starts either, nothing can promote or roll back: reinstall the
release on probation into the live environment by running its installer as root (`sudo bash
boxmunge-install.sh`, from that release's GitHub page), and the next health-timer run carries
on with the probation. That repairs its packages, not its interpreter: if the environment's own
Python does not start (`/opt/boxmunge/env-active/bin/python -V` fails, for instance after the
system `python3` it was built from was removed or replaced by a newer version), the installer
cannot help until that interpreter is back: the `home` line of
`/opt/boxmunge/env-active/pyvenv.cfg` names the directory it was in.

No other upgrade starts during probation: the standby venv holds the previous release, the
only rollback target. `upgrade --repair-deps` is not an upgrade and does run: it installs the
live release's missing hash-pinned dependencies into the live venv only (see "Agent Access via
MCP"). `upgrade --target` and `force-target` refuse with the time probation
ends, without blocklisting anything; `upgrade` and auto-update report the deferral, exit 0
and retry later. To override, an operator ends the probation first (accepting the release on
probation) by removing `/opt/boxmunge/upgrade-state/probation.json`. A `probation.json` that
names the live venv as the previous release (left by an older release's rollback) is stale
and is removed with a warning.

The docs served by `agent-help` (`/opt/boxmunge/docs`) are replaced with the installed
release's on every upgrade, and put back to the previous release's on a rollback, so they
always describe the code that is running.

`upgrade --dry-run` renders every project's migrated manifest and configs in memory and
reports what the upgrade would do. That includes each project the new release's compose
validator would refuse, as `<project>: would be refused by this release's compose validator
... : <reason>`. A refusal does not fail the dry run, because it does not fail the upgrade.
The dry run writes nothing and sends no alert. The upgrade shim runs it as a pre-flight check
against the new release before touching anything, so `upgrade --dry-run` run by hand
reports against the installed release.

### Agent-led upgrades

You, or an agent, can prepare a box and its projects for an upgrade from the deploy shell or
MCP (`agent-help upgrade` is the agents' page):

- `upgrade-howto [--version X.Y.Z]` prints what the target release (by default the newest)
  asks of the box and of each project, before and after the upgrade, with a checklist per
  project file. It is composed on the box from the release's `upgrade-notes.json`, which the
  upgrade shim's `guide` verb downloads and verifies against the release's signed
  `SHA256SUMS`, as an upgrade verifies its bundle; notes that name another release are
  refused. Nothing about the box's projects is sent anywhere.
- `upgrade-check [--version X.Y.Z]` runs the target release's own readiness check through
  the shim's `check` verb, as root. The shim downloads and verifies the release, runs its
  prerequisite scripts, and builds it a scratch venv in `/opt/boxmunge/upgrade-check/`
  (400 MB free needed there; removed afterwards). It then runs the release's
  `upgrade-readiness --json` and `upgrade --dry-run` against the live box as the deploy
  user, confined by `systemd-run` so they can write nothing. The result is PASS, BLOCKED
  (with every finding and its fix, per project) or CAN'T VERIFY. The check changes no
  upgrade state: the blocklist, the slots, probation and the stash stay as they are.
- `upgrade-readiness [--json]` (operator only, as `boxmunge-server`) checks the box against
  the installed release's own rules. `upgrade-check` runs the target release's copy.

CAN'T VERIFY means the check could not run or finish, never that the box passed. The
causes: a check already running; one started less than 10 minutes after the last one ended
(the rate limit, whose refusal names the time to retry from); an upgrade, rollback or
probation in progress; a download or venv build that failed; a time limit reached on a busy
box; or a target release without the readiness command. The reason says what to do.

With `version_check.enabled: false` neither command asks boxmunge.dev which release is
newest: both need `--version`. The release's files come from GitHub, as an upgrade's do.

From 0.11.8 on, an upgrade that crosses a breaking release (as the target's signed notes
say, not the version-check service) runs the same prerequisites and readiness check before
it changes anything, and refuses unless they pass. Nothing is changed, the release is not
blocklisted, and the alert names `upgrade-check --version X.Y.Z`. An upgrade that crosses no
breaking release, as every automatic one is, installs without it. The operator's override skips the
check: `sudo /opt/boxmunge/bin/boxmunge-upgrade force-target X.Y.Z`.

From the upgrade to 0.11.9 on, once the new release is installed its readiness check runs
again, and one low-priority alert lists each project's to-do findings: what its next deploy
needs (run `validate <project>` before deploying each). It never fails or rolls back the
upgrade.

### What boxmunge sends home

The box contacts one boxmunge service, the version-check service at boxmunge.dev:

- **Update checks**, every 4 hours from the `boxmunge-auto-update` timer and on a plain
  `upgrade` (`upgrade --target` names its version and does not check): an HTTPS request
  for `/v1/check?v=<installed version>`, with User-Agent `boxmunge/<installed version>`.
  Nothing else: no hostname, machine ID or project names.
- **Failure reports**, when an upgrade fails: the version it tried, the version it came
  from, the step that failed and a short reason (for example
  `system_upgrade_failed: install_sh_exit_100`). The service records the time it
  received the report.

Like any connection, both carry the box's IP address. The service stores the network
prefix it came from (IPv4 /24, IPv6 /48; an IPv6 address that embeds an IPv4 address
counts as that address's /24), never the full address: for a check, with the version
reported and the date; for a failure report, with the report. A prefix is not anonymous:
a /48 is often one household or company. Both are deleted after 90 days, overwritten in
the database file, though encrypted backups of the service's database can hold copies
until the backups expire, and backups from before the service switched to prefixes can
hold full IP addresses (or IPv6 /64s) of failure reporters and admin sign-ins. It also
keeps a daily count of checks per version. During the beta the maintainer uses the
prefixes to see which networks still run an old release.

Two request logs keep the full IP address of every request, for operations and abuse
protection: the access log of the web server in front of the service and the service's
own container log (gunicorn's access log). Both are rotated by size under Docker's log
settings, at most five 50 MB files each. CrowdSec on that server reads the web server's
log and is registered with CrowdSec's central API, so the addresses of requests that
trigger its attack scenarios are shared with CrowdSec's community blocklist. The public
statement is at <https://boxmunge.dev/#privacy>.

The box's other outbound requests go to third parties, never to a boxmunge service:

- public sources: GitHub releases, PyPI (hash-pinned dependencies at install and
  upgrade), CISA's list of exploited vulnerabilities, OS and image registries;
- Let's Encrypt (or another ACME authority), which Caddy contacts to issue and renew
  each site's TLS certificate, naming the site's hostnames;
- CrowdSec's central API: the installer registers the box with it (on boxes installed before
  0.12.4 the Debian CrowdSec package did; check with `cscli capi status`; see
  [CrowdSec and its servers](#crowdsec-and-its-servers)), and a registered box shares with CrowdSec the
  IP addresses of requests that trigger its attack scenarios, and receives its community
  blocklist;
- alert channels the operator set up (Pushover, webhooks).

`server-setup` shows the operator this explanation before it installs, and install writes the
choice into `boxmunge.yml` (`version_check: {enabled: true}`; `server-setup --no-version-check`
writes `false`). A box with no `version_check` key was never asked: `doctor` warns "Version
check choice", and an agent tells the operator what the check sends and asks (see
`agent-help rules`). Nothing changes for such a box: the check stays on.

To send the version-check service nothing at all, set this in
`/opt/boxmunge/config/boxmunge.yml` (as root):

```yaml
version_check:
  enabled: false
```

The box then makes no update checks, neither to the service nor to GitHub instead,
and sends no failure reports. The cost: it discovers no releases, so no security or
non-breaking release is installed automatically. Auto-update still runs (it keeps
checking that OS security updates arrive) and logs that it skipped discovery;
`health` reports `platform-updates` as `WARN` and `doctor` warns under "Update
discovery", both saying that updates are not being discovered. A plain `upgrade`
refuses with the same message. Watch <https://github.com/boxmunge/boxmunge/releases>
and install a release with `upgrade --target X.Y.Z`, which asks nothing; it downloads
the release from GitHub, like every upgrade. The value must be `true` or `false`.
Set it back to `true` to discover releases again.

## Querying Logs

```
log --project myapp --level error --since 24h
log --json
log --project myapp --containers
```

`log` lists the last 50 matching entries from every project: `--project` scopes it to one,
`--tail N` changes the count, and `--all` lists every match (not with `--tail`). `--containers`
needs `--project` (it is refused without one).

---

## CVE Policy

boxmunge enforces a CVE policy on every deployed image: a nightly Trivy
scan, a posture-based quarantine (under the default `balanced`, only for
actively exploited CVEs on CISA's or the EU's KEV list, and then lifted by
the scan once nothing exploited is left), a deploy guard that refuses a
release carrying such a CVE, and an operator-driven suppression workflow
for findings reviewed and judged not exploitable. `agent-help cve` opens
with which posture to pick.

Scan cadence:

- Nightly between 02:30 and 03:00 via `boxmunge-maintenance.timer`, which
  runs the scan and then the container update in one unit, so the scan
  always finishes before the update starts. A failure in one step does not
  skip the other. (Upgrades retire the former separate scan and update
  timers.)
- Every 30 minutes via `boxmunge-kev-watch.timer` (`security kev-watch`):
  it refreshes the known-exploited lists (CISA, ENISA's EU list and, if a
  token is set, VulnCheck) and rescans only the projects whose last scan
  holds a newly listed CVE. A missed tick is not replayed; the next one
  comes within half an hour. The nightly scan and a tick never run at
  once: they share `state/.cve-fleet.lock`, a tick that finds the nightly
  scan running skips itself, and the nightly scan waits for a running
  tick (at most an hour, the watch service's time limit).
- At deploy time, the deploy guard: `stage`, `prod-deploy`, `promote` and
  `rollback` scan the release's images and refuse a release that carries a
  known-exploited CVE (`agent-help cve`, "The deploy guard"). That scan
  records nothing, so run `security scan <project>` after a deploy to see
  the release judged in full at once. The installer (and an upgrade) fetches the KEV catalog
  once when the box has no fresh one, so the first deploy on a fresh box passes the guard.
  With no network it only warns (`could not fetch the KEV catalog now`); the first deploy then
  says how to get one (`security scan`, or `--accept-stale-kev`), and the KEV watch fetches
  it within about 30 minutes
- Ad-hoc:

  ```
  boxmunge security scan              # all projects
  boxmunge security scan myapp        # one project
  # exit 0 clean, 2 quarantined/at-risk/held by the circuit breaker, 1 a project failed or was only
  # partly scanned (also sent as one priority-1 alert per run)
  ```

Inspect state:

```
boxmunge security                    # fleet summary (incl. KEV catalog source and freshness)
boxmunge security myapp              # per-project view, with every autofix patch in full
boxmunge security --json             # machine-readable
```

Autofix (`agent-help cve`, "Autofix") patches fixable OS-package CVEs on the box; opt a project
out with `security.autofix: false`. It runs in two places:

- **Urgent patches** (known-exploited findings, `paranoid`'s gate, `strict`'s passed fix
  deadline) run in `boxmunge-autofix.service`,
  which has no timer. The nightly scan, a KEV watch tick and a root `security scan <project>`
  queue the patch (`state/autofix/queue/<project>.json`) and start the unit without waiting. It
  runs `security autofix-queue` as root with a 6-hour limit, takes each project's own lock and
  never the CVE fleet lock, and leaves a project another operation holds for its next start. A
  deploy-shell `security scan <project>` runs its own project's patch itself. To run the queue
  by hand, the supervisor user runs `systemctl start boxmunge-autofix.service`; `journalctl -u
  boxmunge-autofix` shows the runs.
- **Nightly patches** run inside the maintenance unit's `container-update`, after each
  project's own update, within 3 hours of its start. Container updates being off for a project
  does not stop them. One quiet digest per night (`Nightly autofix: ...`) has one line per
  project: `patched`, `fixed by tonight's update`, `could not patch: <step>: <reason>`,
  `skipped: <why>`, `deferred to the next maintenance window`, `switched to upstream`,
  `re-patched on new upstream`, `could not catch up with upstream`.

A patch queued 2 hours ago that has not started (the unit does not start, or the project stays
busy) is alerted `Urgent autofix could not start` once a day, the `autofix-queue` health check
warns, and the scans no longer hold its quarantine back. A patch that failed is remembered in
`state/autofix/<project>.failed` and not tried again until its image, its fixed versions or its
CVEs change, or, for a failure that may pass next time (the time limit, a mirror or Docker
error), until 20 hours after its last try (so the next night retries it); the nightly digest lists it as `still unpatched since
<date>`, and a retry that fails the same way is not alerted again.

While a patch runs, `state/autofix/<project>.active` marks it (`status` shows `autofixing`).
Just before it swaps images in, it writes `state/autofix/<project>.journal`, and removes it once
the patched images are healthy and recorded, or rolled back. A journal left behind means the run
was killed: the next autofix run undoes it exactly (pins, patch records and built images; only
the built images when the project was deployed since) and alerts `Autofix run interrupted —
rolled back`; the KEV watch starts that run within half an
hour. The patches themselves are recorded in `state/autofix/<project>.json` and the image pins in
`state/image_pins/<project>.json`; a deploy, promote or rollback drops both. `log --component
autofix` has every run, its outcome and the step that failed.

Suppress a CVE that has been reviewed:

```
boxmunge security suppress CVE-2026-1234 \
  --project myapp --until 2026-08-01 \
  --reason "Endpoint not exposed in our config; vuln path unreachable."
```

If a project gets auto-quarantined, the maintenance page goes up and a
priority-1 Pushover alert fires. Investigate, then either wait for an
upstream fix or suppress, then:

```
boxmunge security resume myapp
```

`security resume` re-scans first and refuses to lift if a quarantine-
level finding still applies or if any image could not be scanned.

Audit trails for the CVE machinery live in the structured log:

```
boxmunge log --component cve-scan
boxmunge log --component cve-suppress
```

For the full reference (posture tiers, hardening penalty, suppression
schema, alerts) see `agent-help cve` (CVE_POLICY.md). For a step-by-
step incident playbook see `agent-help cve-incident`.

---

## Delegating a project

You can give an agent, or anyone else, a key for one project. Your own keys (owner keys) cover
the whole box; a project key covers the projects you name.

A project key is scoped for every request the key makes: the restricted shell, MCP and the action
API each check its project on the server. It cannot run a host hook, change the project's governed
policy, or act on another project, even if it names one.

That is a rule about requests. Code that already runs as the deploy account is not limited by it,
and a key with `maintain` can run its own code in its project's containers, because deploying code
is what it is for. [What a project key's scope covers](TRUST_MODEL.md#what-a-project-keys-scope-covers)
has the detail.

### Give someone a key

Deploy the project once yourself first. Its first release sets the project's policy, so a project
key cannot make it.

The simplest way is from your own machine, with the `boxmunge` client. It makes the key pair there
and sends only the public key:

```bash
boxmunge access add myapp --label "myapp agent" --new --expires 90d
```

It prints where the private key is. That file has no passphrase: hand it over by a private channel.
If the other side already has a key pair, use the public key it gives you, here or in the deploy
shell:

```
access add myapp --label "myapp agent" --public-key "ssh-ed25519 AAAA..."
```

- `--observe` makes the key read-only. Without it, the key gets `maintain`.
- `--expires` takes days or hours (`30d`, `12h`) or a date (`2027-03-31`, to the end of that day,
  UTC). Without it, the key lasts until you end it.

The key signs in like yours, as `deploy` on the same port, over SSH, `scp` or MCP. For MCP, add
`"-i", "/path/to/key"` to the `args` shown in [Agent Access via MCP](#agent-access-via-mcp);
`mcp-serve` then offers only the tools that key may use.

### What the key may do

| | `observe` | `maintain` |
|---|---|---|
| Read status, logs, domains, jobs, the backup list, and image and scan results | yes | yes |
| Upload, stage, promote, deploy, and undo the last deploy | no | yes |
| Pause, resume, back up | no | yes |
| Hold, release and approve images; end the project's trust in an image signer; run a scan | no | yes |
| Read and set the project's secrets; replace its sign-in secret | no | yes |
| Move a service's data into a named volume, or change who owns it | no | yes |
| Test and rehearse a backup | no | yes |

`access whoami`, run with the key, says what each of these covers. Some effects are easy to miss:

- `check` runs the project's smoke tests in its containers, for `observe` too.
- A scan can take the project offline, as the nightly one can.
- Undoing a deploy also puts the project's data back to just before it.
- `data adopt` stops the service while it copies the data. `data chown` leaves the service stopped
  until the next deploy.
- `identity rotate-secret --revoke-sessions` signs out everyone who is signed in to the project.

These stay with you: `restore`, `recover`, `diff`, `doctor`, `health`, adding or deleting a project,
upgrades, plugins, trusting an image signer, and the flags that set a check aside, such as
`--allow-security-regression` and `prod-deploy --no-snapshot`.

A key sees jobs and `log` entries only from the time its project was enrolled in the access file. For
a project that was on the box before 0.14.1, that is the time of the upgrade. The backup list and
`logs` (what the containers print) are not cut off this way.

### Releases that need you

Before a project key's `stage`, `promote`, `prod-deploy` or `rollback` runs, boxmunge compares the
release with the one you installed. The key can change code, images, environment and the other
settings that belong to the app. It is refused, with "needs an SSH review", when the release:

- changes any manifest field except `ref`;
- changes a Compose setting outside the app's own, for example ports, volumes, networks or resource
  limits, or adds or removes a service;
- changes `caddy.override.conf`;
- has a `pre_deploy` hook that runs on the host, or replaces a release that has one;
- is the project's first; or
- is a rollback of a git project.

The refusal names the settings that differ, never their values, and changes nothing. Review the
release, then run the same command with an owner key.

- **A release that fails part-way.** It leaves the install open, and the key can start no other
  release until you close it: run `prod-deploy myapp` again to finish it, or
  `prod-deploy myapp --abandon` (see
  [An interrupted or failed install](#an-interrupted-or-failed-install)).
- **A large bundle.** The check unpacks the bundle and holds the project's lock while it does. Until
  it is done, other commands on that project answer "Another operation is in progress".
- **`--redeploy`.** `prod-deploy myapp --redeploy` works for a `maintain` key in the shell and over
  MCP. The same thing as a job (`job run project.deploy` with `redeploy`) is refused.
- **After a platform upgrade.** A project key's deploy, promote or rollback ends the 6-hour
  probation, as yours does; its backup does not (see
  [Upgrading the Platform](#upgrading-the-platform)). If you want the whole six hours, ask whoever
  holds the key to wait.

### Requests and approval

Any key can ask you for more. Nothing changes until you approve it:

```
access request project otherapp --observe
access request key myapp --label "CI" --public-key "ssh-ed25519 AAAA..."
access request plugin my-dashboard --project myapp --level observe
access requests
```

boxmunge sends you a notice, at most one an hour for each key holder, and the dashboard says how
many requests are waiting. Approve or turn down in one of two places:

- **In the browser.** Open `/approvals` on your sign-in host and use a passkey that may approve
  access (see [UI passkeys](#ui-passkeys)).
- **In the terminal**, as the supervisor user. This works without the dashboard. It shows the
  request in full and asks you to type a word:

  ```bash
  sudo boxmunge-server access approve ID
  sudo boxmunge-server access approve ID --deny
  ```

No key can approve a request, yours included, because an agent may be holding it. An owner key can
still use `access add` and `access revoke` directly. If anyone's access changes while you are
looking at a request, the approval is refused: read the request again.

A request lasts 7 days. At most 64 wait on the box, and 16 for one key holder, however many keys they
have. Requests are not part of any backup, and no restore or rollback changes them.

### End a key

```
access whoami
access revoke cr_... --reason "contract ended"
```

With an owner key, `access whoami` lists every key and its id. `cr_` ends one key, `pr_` a holder
with all its keys, and `gr_` a holder's access to one project. Whoever holds the key
sees the reason the next time they use it. If a job they had queued is refused because of the
revocation, the job's error repeats the reason, and a plugin with platform read access can read that too. Put
nothing private in it.

The key is revoked at the next request. An SSH connection that is open stays open but can do nothing
new. A command or job that is already running finishes; a queued job is refused when it starts. The
end date works the same way. `access add ... --reinstate` brings back a key you revoked.

Revoking a key does not undo what it did. If you no longer trust whoever held a `maintain` key,
change the project's secrets too, since the key could read them, and deploy a release you know.

### When the project is deleted

`project-delete` ends all access to the project: that of every project key and of every plugin. A key
that had no other project can then do nothing. A new project with the same name starts with no
access, so give it again.

## Agent Access via MCP

Configure your AI agent (Claude Code, Cursor, etc.) to use boxmunge via MCP. To give it one project
only, use a project key (see [Delegating a project](#delegating-a-project)):

```json
{
  "mcpServers": {
    "boxmunge": {
      "command": "ssh",
      "args": ["-p", "922", "deploy@your-box.example.com", "mcp-serve"]
    }
  }
}
```

The agent discovers the tools automatically: `prod_deploy`, `stage`, `promote`, `unstage`,
`rollback`, `check`, `backup`, `restore`, `validate`, `secrets`, `upgrade`, `self_test`, `health`,
`log`, `status`, `inbox`, `agent_help`, `project_add`, `project_delete`, `project_list`,
`handshake`, `domains`, `domain`, `tls_log`, `certs` (`certs retry`), `supply_chain` (the
view), `supply_chain_pin`, `supply_chain_unpin`, `supply_chain_approve`, `supply_chain_trust`,
`supply_chain_untrust`, `access_whoami`, `access_request` and `access_requests`. The deploy shell's other commands (`prod-deploy --abandon`, `data`,
`pause`, `resume`, `recover`, `security`, `logs`, ...) are not MCP tools, nor are `supply-chain
skip-cooldown`, `accept-drift` and the `--host` forms of `trust` and `untrust`.

`restore` and `rollback` replace a project's running state, so they only run when called with
`confirm: true`. `upgrade` goes through the same root upgrade shim as the shell's `upgrade`
(optionally with `version` for `upgrade --target`). Each result's `messages` carries the
command's stdout and stderr.

The server's `mcp` package is part of every install. `install.sh` and every platform upgrade
(manual or auto-update) install it into the new environment from the release's hash-pinned
`requirements-mcp.txt`, together with the other dependencies, so it survives upgrades. An upgrade
whose bundle lacks that file, or whose MCP install fails, stops at pre-flight with the current
release still live, like any other dependency failure.

A box upgraded to 0.11.0, 0.11.1 or 0.11.2 from 0.10.1 or earlier, or to any 0.11 release from
0.6.x, came up without MCP (the upgrade shim of those older releases did not install
`requirements-mcp.txt`), and stays without it until it is repaired.

If the package is missing, `mcp-serve` exits 1 and `doctor` fails its "MCP package installed"
check, both with the repair: `upgrade --repair-deps` from the deploy shell, or as `supervisor`:

```bash
sudo /opt/boxmunge/bin/boxmunge-upgrade repair-deps
```

It downloads the installed release's bundle, verifies its signature and checksum as an upgrade
does, and installs its hash-pinned dependencies into the live environment; nothing else changes.
Like an upgrade, it needs 250MB free under `/opt/boxmunge`. If pip fails, it says whether the live
environment still runs.
It works during probation (the previous release kept for a rollback is not touched), and refuses
while an interrupted upgrade or rollback is unfinished (the health timer finishes those within
minutes). A box still on 0.11.0 to 0.11.2 has no `repair-deps`: its next upgrade, once probation
ends, builds a fresh environment with MCP; to have it sooner, re-run that release's installer as
root (`sudo bash boxmunge-install.sh`, from its GitHub release), which installs into the live
environment only. Do not `pip install` it by hand: that is unpinned.

Note: `boxmunge` on PyPI is the *client* CLI. The server package is
`boxmunge-server` and is installed from GitHub releases, not PyPI.

### Job admission evidence

New jobs submitted by a non-operator carry immutable admission evidence beside the job record,
`state/jobs/<id>.admission.json`. It is synced before the job can run. A worker that cannot read or
match it fails the job without executing its handler. Inspect the failure with `job show <id>`,
then submit the action again over SSH; do not edit or reconstruct the evidence by hand. Old queued
agent jobs without evidence fail closed after upgrade and need resubmission. Jobs from an owner key
carry no evidence. One that was still queued under an `operator:` id when the box was upgraded to
0.14.1 fails with "Run it again. Nothing was run.": start it again. Job retention also removes old orphan evidence. On downgrade to 0.12,
plugin job records keep their readable format but are refused by the old worker.

## Enable the optional UI

The UI is off by default: no gate, dashboard route or UI listener. Before running
`ui enable`, prepare two DNS names pointing only at this box: the auth host
(`auth.example.com` below) and `ui.<box-hostname>`, using the `hostname` configured
in `boxmunge.yml`. For `hostname: box.example.com`, the starter host is
`ui.box.example.com`, regardless of the auth host's parent domain. Enable checks
both before changing anything and reports all DNS failures together, with the
A/AAAA records to create. A DNS refusal leaves the box unchanged.
To turn it on, run this from the deploy shell (no sudo):

```sh
ssh deploy@box ui enable auth.example.com
```

The deploy shell reaches root's enable through one fixed sudo rule,
`/opt/boxmunge/bin/boxmunge-ui enable *`. Its wrapper accepts exactly `enable`,
one lowercase hostname and optionally `--all-projects`, and refuses every other
argument or flag; enable then validates the host again. The supervisor can still run
`sudo boxmunge-server ui enable auth.example.com`.

The older client route goes through the supervisor account over SSH and sudo:

```sh
boxmunge ui enable auth.example.com --server box.example.com
```

The client defaults to SSH port 922 and account `supervisor`; use `--port` and
`--user` for an existing account with passwordless sudo. The SSH host key must
already be recorded, as it is after `server-setup`.

**The dashboard sees every project.** A first enable (no starter installed
yet) gives the dashboard view (observe) access to every project, including
projects added later, through root's existing `"*"` entry in
`config/access.yml` (origin `ui enable`). View access includes each
project's status, health and app data (the box policy's `app_data` default);
only logs and security findings are sensitive reads that need separate grants.
A later `ui enable` never puts back a `"*"` entry you removed and never replaces
one you set; it prints the command instead. To add the view on purpose, for
example on a box enabled before 0.13.5, run
`ui enable AUTH_HOST --all-projects`.

**24-hour claim window.** A first enable switches sign-in on for 24 hours.
Enable prints the time it switches off, and sends the same as a Pushover alert
when Pushover is configured. One passkey sign-in on any of the box's dashboards
before then claims the box, and it stays on. A status-screen session, an
enrollment or an approval does not count. If nobody signs in, root's
five-minute health tick switches sign-in off for every dashboard plugin on the
box, custom ones included: the gate refuses sign-in, sessions, enrollment,
approvals and status screens and says why, and an audit line
(`ui.claim_expired`), an operational-log warning and a Pushover alert record
it; each health tick retries whichever of these did not get through.
Off is light: the gate and API services, the plugins, settings, passkeys,
layouts, grants and consent all stay. Paired status screens wait (they get a
temporary 503) and carry on after re-enable; they are not unpaired. `ui enable
AUTH_HOST` switches sign-in on again with a new 24-hour window. While the
window is open, and after a switch-off, the `dashboard-claim` health check says
so in plain words. Boxes set up with `ui setup` or a plugin's `--auth-host`
alone (no `ui enable`) have no window and are never switched off, and boxes
whose UI was enabled before 0.13.5 count as claimed. The window record is
`config/ui-state/ui-claim.json` (root's; the gate's API service records the
claim there). Root publishes a copy readable by deploy as `config/ui-claim.json`
at enable and on each health tick, so deploy's health can lag a sign-in by up to
five minutes. `ui teardown` removes both.

**Only running a custom dashboard?** `ui enable` also installs the built-in
dashboard. Instead, install your plugin as root with `--auth-host`
(`sudo boxmunge-server plugin install ... --auth-host auth.example.com`). The
first plugin install creates the sign-in keys and host and installs the gate;
then run `ui enroll` for a passkey. `ui setup --auth-host` alone only creates
the keys and host. See
[How dashboards share the box](../plugins/CUSTOM_DASHBOARDS.md#how-dashboards-share-the-box).

`auth.example.com` is the passkey authentication host. The starter's separate UI
host uses its manifest's existing default (`ui.<box-hostname>`); both need DNS
pointing only at this box (public DNS is not required with Caddy's `local_certs`).
An existing different auth host is
refused; it never rotates keys or changes an enrolled host implicitly. It
reuses UI setup, signed plugin installation and
one-time enrollment. A successful rerun reports what is already configured and
changes nothing; use `ui enroll` for a fresh link.
If an earlier attempt set up the auth host but did not install the starter, fix
DNS and rerun the same enable command; it reuses the keys and setup, installs
the starter and prints enrollment. An installed starter keeps its existing host,
which enable checks in place of the default host.
In 0.13.1, enable installs the starter without an access question. Project
exposure and root flags are separate; inspect them with `plugin access show`.

The auth host and each plugin's UI host belong to the gate. Deploy, stage,
promote and rollback refuse a release whose `hosts` (or their `staging.` names)
include one, and refuse while `ui.json` or `plugins.yml` cannot be read. A
project that already serves one is reported by `health` (`reserved-hosts`) and
by the upgrade check (`project.reserved_host`); remove the host from its
manifest, or move the auth host or plugin, before its next deploy.

Releases install `ghcr.io/boxmunge/dashboard-starter:<version>`, where the version
is the running boxmunge release, including `X.Y.Z-rc.N` candidates. The installer
resolves the tag and verifies its digest was signed by this repository's
`release.yml` run for exactly that release's tag (`refs/tags/v<version>`), so an
older starter retagged as the running version is refused; it runs only that
digest. The publisher pin it records is the one the upgrade shim uses for
release signatures: issuer
`https://token.actions.githubusercontent.com`, repository `boxmunge/boxmunge`, and
subject regexp
`^https://github\.com/boxmunge/boxmunge/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[1-9][0-9]*)?$`.
It accepts any release tag, so the recorded pin stays the same from one release
to the next, and each platform upgrade can update the starter; the version picks
the image.
Development versions have no starter pin: enable refuses without creating keys,
lock files, routes or services and gives the manual `plugin install` route.

**Platform upgrades update the starter.** The upgrade reinstalls a starter with
this publisher pin and image repository at the new release's version (a
candidate's final release included) and prints one line, for example
`Dashboard updated from 0.13.3 to 0.13.4.` It keeps the starter's host and
data, and leaves DNS, the auth host, consent and grants alone; enrolled passkeys
keep working, so no enrollment link is minted. A rollback re-applies the older
release, which puts the starter back to that release's version when that
release is 0.13.4 or later. A rollback from 0.13.4 to 0.13.3 leaves the starter
at 0.13.4: 0.13.3 has no such step, and its plugin heal keeps the 0.13.4 starter
running. A starter with another publisher pin or image, or a development build,
is left as it is, with one INFO line saying why. If the update fails, the
upgrade still completes; the `dashboard-version` health check warns with the
reason and the retry time, and root's five-minute health tick retries it an
hour after each failed attempt, once the upgrade's health checks (probation)
have finished. A failure after the new version was registered has stopped the
old one, so the upgrade puts the previous version back at once; if that fails
too, the dashboard is down and the tick retries it hourly even during
probation. Nothing needs running by hand. `ui enable AUTH_HOST` on a box whose starter matches the
running release changes nothing.

Before changing anything, enable checks the four hosts the install needs (the
egress table in `docs/on-server/SECURITY.md`, "Egress"): on `ghcr.io` it fetches an
anonymous pull token and the release manifest; for
`pkg-containers.githubusercontent.com` (image layers), `rekor.sigstore.dev` and
`tuf-repo-cdn.sigstore.dev` it sends an HTTPS `HEAD /`, which passes when the TLS
certificate verifies and any HTTP status comes back. Each host that fails is named.
A 401, 403 or 404 from `ghcr.io` means the image isn't available (it may be private
or unpublished), rather than a network failure. On any probe failure, no auth host
is changed and nothing is installed.
The release signature binds the image to its `ghcr.io` repository, so a copy in
another registry does not verify: a box with restricted egress needs those hosts.

## UI passkeys

After manual plugin installation, run `ui enroll --label phone --wait` over SSH.
Open the private link it prints and register a passkey. The link works once and
expires after ten minutes. Enable prints this same enrollment link when its
starter installation can complete.
`ui enrollment ID` checks completion. `ui passkeys list --json` lists keys;
`ui passkeys remove ID` revokes a key and its sessions and unused approvals.
To change the passkey host, remove every key first, run
`sudo boxmunge-server ui auth-host set auth.example.com`, and enroll again.
The new host needs valid DNS and HTTPS before browser enrollment can work.

### A passkey that approves access

Every enrolled passkey signs in and approves dashboard actions. Approving a
request for access on the sign-in host's `/approvals` page (see
[Requests and approval](#requests-and-approval)) takes a passkey that you have
chosen for it as the supervisor user. Do this once per box:

```bash
boxmunge ui passkeys list
sudo boxmunge-server ui passkeys approver ID
```

A passkey enrolled with `sudo boxmunge-server ui enroll` may approve access from
the start. Without such a passkey, approve in the terminal with
`sudo boxmunge-server access approve ID`.

### Passkey changes once a project key exists

While a project key is in force on the box, `ui enroll`, `ui enrollment` and
`ui passkeys remove` through the deploy account are refused, with owner keys too.
The refusal prints the command to use, for example
`sudo boxmunge-server ui enroll`. `ui passkeys list` still works. When the last project key is revoked or expires, the deploy shell takes
these commands again.

## Plugin installation

`plugin list --json` shows registration and install state. For consent levels,
origins and root flags use `plugin access show`/`list`. Changes need the
supervisor account. For first setup, use `ui enable` as described above, or
supply `--auth-host auth.example.com` on your manual publisher-pinned install,
then enroll a passkey. Use `sudo boxmunge-server plugin install REPOSITORY
--version X.Y.Z` with `--publisher-issuer URL --publisher-subject '^EXPECTED$'`.
These flags pin the publisher you reviewed. GitHub publishers also need
`--publisher-repository owner/repository`.

The subject is recorded as the plugin's publisher and must stay the same for every
later install of it, so pin the publisher's release workflow at any release tag. The
subject must then end in one of these tag patterns:
`@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[1-9][0-9]*)?$`,
`@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$`,
`@refs/tags/[0-9]+\.[0-9]+\.[0-9]+(-rc\.[1-9][0-9]*)?$` or
`@refs/tags/[0-9]+\.[0-9]+\.[0-9]+$`. Install binds verification to `--version`:
the image must be signed by that workflow at exactly the tag of the version being
installed (the pattern replaced by the literal tag), so an older release retagged as
a newer version is refused, and `--version` must itself be a tag the pattern accepts.
Everything before `@refs/tags/` must be literal, the issuer must be one literal
`https://` URL, and the GitHub Actions issuer also needs `--publisher-repository`.

A subject that is one exact signer (an anchored literal) is verified exactly as given.
A single-tag pin (`...@refs/tags/1\.2\.3$`) verifies only that release: installing
any other version under it is refused up front, naming the remedy (remove the plugin,
deal with its retained `/data`, which stays bound to the old pin, and install again
with a release-tag pattern). A keyless email or branch pin (`...@refs/heads/main$`)
names no tag, so anything that signer ever signed verifies under any `--version`: it
does not stop an older release retagged as a newer one. Prefer a release-tag pattern.
Any other pattern is refused before anything changes, with the accepted forms. See
`docs/plugins/PUBLISHING.md`.
Updates of an installed registry plugin need no sudo: the deploy shell runs
`plugin-update NAME --version X.Y.Z` through the plugin request runner described
under "Source plugin redeploy runner" below. Sudo stays for the first install and
for any trust change (a new publisher, image repository, host or role).
The signed image must contain `/boxmunge/manifest.yml`. Installation reads it without running
the image. The image then runs by digest with its own API socket directory and persistent `/data` volume mounted.

For example, the release's own starter, installed by hand:

```sh
sudo boxmunge-server plugin install ghcr.io/boxmunge/dashboard-starter \
  --version 0.13.0 \
  --publisher-issuer https://token.actions.githubusercontent.com \
  --publisher-subject '^https://github\.com/boxmunge/boxmunge/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[1-9][0-9]*)?$' \
  --publisher-repository boxmunge/boxmunge \
  --auth-host auth.example.com
```

Use your running release's version in `--version` (a candidate's, for example
`0.13.0-rc.1`, as it is). Keep the subject exactly as shown: it is the same pin
`ui enable` stores, so platform upgrades update the starter. Install still
verifies the image against exactly `refs/tags/v<version>`. Omit `--auth-host` when it
is already configured. Then run `ui enroll` over SSH.

The default storage admission limit is 256 MiB; raise it with `--data-limit-mib
N`. The portable local Docker driver has no hard write quota: health warns at
80%, and API requests and starts refuse at the limit. An already running plugin
can still write files; keep host disk headroom. Project backups include `/data`
through the platform helper, encrypted and signed as usual. The UI and auth
hosts must have DNS records pointing to this box. `--host` sets the UI host.
Plugin access in 0.13.1 is independent of the plugin release; use the access
commands below instead of legacy grant overrides.

`sudo boxmunge-server plugin remove NAME` revokes access before removing routes, sockets and
containers. It retains `/data`; add `--purge` to delete that volume explicitly.
Project files and backups remain for inspection in either case; the command lists what it kept
under `config/plugin-runtime/NAME/` (the retired project files and Compose file), which `--purge` does not delete. Retained data is bound to its
original publisher, so changing publisher after removal requires manual inspection and deletion
of that volume (`plugin remove NAME --purge` deletes a volume that fails the identity check, naming it first). An install that fails after its pending registration is
published stays unadmitted and visible in `plugin list`. Earlier validation
failures create no new registration; fix the reported error and rerun install.
Retry installation or removal for a listed failed entry.
`sudo boxmunge-server plugin heal` rebuilds host
wiring from the root-owned registrations after an interrupted install or platform upgrade.

Plugin updates cannot expand project consent. Heal reports each inactive, busy
or failed plugin and continues; it cannot block a platform upgrade. Project
ownership needs the private record created during provision.

Production deploys of projects declaring `admin:` set up app keys automatically,
after recording the service's numeric non-root container UID/GID (UID 1..65535,
GID 0..65535). No supervisor provisioning step is needed. A redeploy repairs a
missing socket directory or changed ownership/mode; a changed service user updates
the socket binding while keeping the same signing key and project identity.
The socket directory is private to the admin socket: a plain repair removes nothing, but a UID change deletes any non-directory entry there that the new UID does not own (and refuses above 1000 entries). Health's `app-admin` row reports a failed boot-time restore of these directories. Projects choosing the same UID share a host UID but never a mounted directory. A deploy can write its own users record and call `ensure`; that only changes which container UID owns that project's own socket directory, which its compose file already controls.
If the helper is missing, re-run the upgrade (install.sh may not have finished) and redeploy. A setup failure stops
the release before switching and prints a repair command. Partial key setups
require inspection and an explicit rotation; deploy never rotates keys.

Use `sudo boxmunge-server ui app-keys provision PROJECT --uid UID --gid GID` for
repair, with container IDs (the platform adds the remap offset). The root commands
`ui app-keys rotate PROJECT`, `ui app-keys remove PROJECT` and `ui app-keys heal`
remain for rare maintenance; heal also restores socket directories at boot.
Removing app keys requires removing `admin:` before redeploying, or deploy will
create them again.

Before forcing a target below 0.13, remove plugins with `sudo boxmunge-server plugin remove NAME`,
remove app keys with `sudo boxmunge-server ui app-keys remove PROJECT`, remove admin declarations
and redeploy those projects, then run `sudo boxmunge-server ui teardown --yes`. Teardown removes
UI keys, passkeys and sessions and stops the UI units; re-enrollment is needed if re-enabled later.
The downgrade guard names these steps until the features are retired.

## Plugin access in 0.13.1

Access mutations are root-only and require typed terminal confirmation; `show`
and `list` inspect consent levels, origins, sensitive flags and the security
flag.

```console
boxmunge-server plugin access show ops-dashboard
boxmunge-server plugin access list
sudo boxmunge-server plugin access add ops-dashboard --project shop --level observe
sudo boxmunge-server plugin access add ops-dashboard --project shop --level operate
sudo boxmunge-server plugin access add ops-dashboard --project shop --level manage
sudo boxmunge-server plugin access remove ops-dashboard --project shop
```

`show` and `list` need no root. `ui setup` creates the empty consent file; rerunning `ui enable AUTH_HOST` from the deploy shell recreates it if it is missing (health names it then). A project's own `plugins: allow:` block in its manifest grants per-project access at deploy with no root; use `add` for box-wide grants.

`add` sets that box entry's level; the three lines show alternatives, rather
than levels you must add individually. Observe permits app reads; operate
includes them and adds app actions; manage includes both and adds permitted
project platform actions. The project may separately deploy a `plugins: {allow:
{ops-dashboard: observe}}` block. Manifest and box entries combine at the higher
level and remain capped by `config/plugin-policy.yml`. Removing box consent
leaves manifest consent effective until the project deploys its removal. `init`
creates empty box consent if absent; it does not repair malformed state or grant
custom access.

Root's all-project shortcut is:

```console
sudo boxmunge-server plugin access add ops-dashboard --project '*' --level manage
```

This names the plugin and covers current and future projects. A project
manifest's plugin wildcard instead accepts observe only; `operate` and `manage`
are refused. Root entries are stored with origins in `config/access.yml`.
Deployment publishes root-held `config/plugin-consent/<project>.json`; rollback
restores the restored release's consent. Editing a live manifest without
redeployment does not change exposure.

Sensitive reads and the separate security flag are independent of consent:

```console
sudo boxmunge-server plugin access sensitive add ops-dashboard --read logs --project shop
sudo boxmunge-server plugin access sensitive add ops-dashboard --read security --project shop
sudo boxmunge-server plugin access sensitive remove ops-dashboard --read logs --project shop
sudo boxmunge-server plugin access security ops-dashboard on
sudo boxmunge-server plugin access security ops-dashboard off
```

The root flags live in `config/access.yml` too. Logs maps to
`project.logs`, security to `security.project`. The security flag covers the
`/v1/security/*` views (sessions, passkeys, sign-ins, audit log, shield),
`security.summary`, `supply_chain.summary`, `supply_chain.project` and ending
other sessions.

A plugin granted these reads can read them whenever a browser signed in to it
with a passkey is using it: the sign-in unlocks them for that session, with no
second passkey per read. That includes the sessions and passkeys views. Sign-out,
ending the session or removing the grant stops it; apid audits every read.
Ending a session, and every other change, still needs a fresh passkey each time.
The flag does not grant passkey enrollment/removal or
replace per-project sensitive flags. `show`/`list` and health expose the flags.
Self sign-out uses the gate without either flag.

Migration from 0.13.0 is once-only and crash-safe, retaining legacy grant fields
in `config/plugins.yml` for downgrade. Named operate becomes manage for existing
projects; all-project operate without named observe exceptions becomes root
`"*"` manage with a prominent origin. Named observe exceptions require expansion
over existing projects to preserve their narrower level. Named/all observe
becomes observe entries on existing projects, rather than adding future-project
app exposure. Migration converts old `security_view` to the root flag only with
unrestricted all-project operate and no named observe exception; otherwise it
prints an opt-in notice because the new flag also permits ending sessions. Logs
and `security.project` are not migrated to sensitive flags: root must opt in per
plugin/project. Manage also refuses former operations such as stage, promote,
unstage, rescan, certs retry and recovery. Migration notices name these narrower
permissions and skipped grants on nonexistent projects.

That migration ran on the way to 0.13.1, and its completion is recorded in
root-owned `state/plugin-access-migrated`. Every upgrade refreshes project
snapshots; individual publication failures warn and continue. New first-install registrations carry only a self-named observe
placeholder for 0.13.0 readers. Plugin/project namespace separation means that
placeholder grants no real project; a new install does not gain legacy
all-project access. Existing registrations retain their legacy fields for
downgrade.

Removal clears root box entries and flags and lists remaining project manifest
references; deploy those projects to remove them. New installs report existing
consent for a reused name. Deleting a project clears its snapshot and ends the
access every plugin has to it; if you use the name again, grant it again. An
absent or damaged access file denies all plugin access; missing project
snapshots instead remove only manifest consent and warn. Repair state as root;
messages name the missing layer. Never widen policy or add manage
just to silence a sensitive-read refusal.

### The access file

From 0.14.1, root keeps plugin access and the owner's SSH keys in
`config/access.yml`. The upgrade moves the entries of `config/plugin-access.yml`
and `config/plugin-root-flags.yml` there with the same meaning, and leaves a copy
of both files in `state/migrations/`. The commands above work as before. Do not
edit the file by hand.

The file holds at most 256 KiB. New projects are enrolled in it up to 80% of
that, roughly 1,600 projects, so that there is always room for keys and grants.
Removing works at any size. Projects, keys or grants may be what fills it; remove
what you no longer need, a project with `project-delete`. A project that was not
enrolled runs as usual, but no project key can be given access to it. The upgrade
keeps to the same 80%, except that a project named by existing plugin access is
always moved with it. It says how many projects it left out and goes on.

If the upgrade says that `config/plugin-access.yml` does not exist while plugins
are installed, put the file back. If it is lost, make it again, owned by
`root:deploy` with mode 0644, with these two lines, then give each plugin its
access again with `plugin access add` and repeat the upgrade:

```yaml
version: 1
entries: {}
```

Every grant and key you remove is also recorded in
`/var/lib/boxmunge/access/access-tombstones.jsonl`, which only ever grows. A
removed grant stays removed when an older `access.yml` is put back. Neither file
is in a stash, a project backup or the off-box backup copy, and no restore
touches them.

A rollback to 0.14.0 writes the two older files again from what is granted at
that moment, so what you removed after the upgrade stays removed. If they cannot
be written, 0.14.0 gives plugins no box-level access, and you grant it again
there with `plugin access add`.

`health` reports a damaged access file or tombstone file, and
one with the wrong owner or mode, and names the command to run. To repair the
tombstone file:

```console
sudo boxmunge-server access verify --repair
```

It shows how many entries are intact, recovered and lost, and everything that
will be active afterwards. Check that list: a removal that was lost cannot be
seen from the file, so remove again what should not be there. It then asks you
to type `repair`, and keeps the damaged file beside the new one.

If a rollback could not write the older files and you then gave access on 0.14.0,
the next upgrade takes what 0.14.0 has and replaces `access.yml`. It says so when
the replaced file held more: access and keys that only it held are not carried
over, so give them again.

#### What the daily file report says about access

AIDE compares the box's files with its database once a day and reports what
changed. A new box builds that database in the background once the installer has
finished, and a daily check that comes due meanwhile waits for it.

An upgrade that changes the rules or adds files rebuilds the database once, unless something
other than boxmunge's own files, unmodified package files, logs, apt's lists and downloads and what a restart clears has
changed since it was made. (apt trusts its lists from one update to the next, so the daily report still
names every change to them.) A refusal is usual on a box that has been running for a while: an update that Debian
installed by itself, such as a new kernel, is enough. The `aide`
row in `health` then says so. Look through the report (`/var/log/aide/aide.log`), and if all
of it is expected, take the box as it is now as the new starting point:

    sudo aideinit -y -f

Issuing or ending a key shows up in the next report as a change to
`access.yml` and to the files sshd reads keys from (`/etc/boxmunge/ssh/deploy.keys`
and the release's `project.keys`), which is expected.
For `access-tombstones.jsonl` and `requests.jsonl` in `/var/lib/boxmunge/access`,
which change in everyday use, it reports a change of owner, mode or links, but not
of content, size or time, nor that the file is new.

#### Which SSH keys deploy accepts

From 0.14.1, sshd reads deploy's keys from files that boxmunge writes from the access file.
It does not read `~deploy/.ssh/authorized_keys` any more. The upgrade enrols the keys in that
file as the owner's. To add a key of yours later, add its line to that file and run
`sudo boxmunge-server access import-keys`. Taking a line out does not end a key that is enrolled;
`sudo boxmunge-server access revoke ID` does, and `health` names the ID.

The upgrade stops, with sshd's settings as they were and your current release still live, when it
cannot carry every key over:

- **A key line has options**, whichever they are: `from=`, `command=`, `restrict`, `no-pty` and so on.
  For `from=`, see the next heading. Without its options the key becomes an ordinary owner key, for
  the whole box. If `command=` or `restrict` kept a key to one task, take the line out instead, and
  give its holder a project key after the upgrade (see [Delegating a project](#delegating-a-project)).
- **A key is damaged or of a type boxmunge does not take.** It takes `ssh-ed25519`, `ssh-rsa`,
  `ecdsa-sha2-nistp256`, `-nistp384` and `-nistp521`, `sk-ssh-ed25519@openssh.com` and
  `sk-ecdsa-sha2-nistp256@openssh.com`. Replace or remove the line.
- **deploy has no SSH key.** Put your public key in `~deploy/.ssh/authorized_keys`.
- **`~deploy/.ssh/authorized_keys` is not a plain file**: it or a directory above it is a symbolic
  link, or it has a second hard link. Put a plain file in its place.
- **sshd also reads another file for deploy**, and that file has any line besides blank ones and
  comments, or is a link. Move the keys you still use to `~deploy/.ssh/authorized_keys`, and remove
  the file. A file that is missing or empty is fine.
- **sshd asks a command for deploy's keys** (`AuthorizedKeysCommand`). Move the keys in the same way,
  and remove the setting for deploy.
- **sshd cannot say what its settings are.** `sudo sshd -t` names the line to correct.
- **A line holds a key that you revoked, or that is a project key.** This can only happen on a box
  that ran 0.14.1 before. Remove the line.

To see where sshd reads deploy's keys, run this before the upgrade, as the supervisor user:

```sh
sudo sshd -T -C user=deploy,host=localhost,addr=127.0.0.1 | grep -E '^authorizedkeys(file|command) '
```

With Debian's own settings it prints these two lines:

```text
authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2
authorizedkeyscommand none
```

`.ssh/authorized_keys2` in deploy's home is then the only other file to look at.

An upgrade that stops here puts the version on the box's blocklist, and auto-update does not try it
again. How you hear of it:

- **An automatic upgrade** sends an alert at once, to the alert channels you configured. It gives the
  reason, for example the line of the key file, and the commands to run once you have corrected it.
  With no channel configured, no alert is sent. The reason is also in
  `sudo journalctl -u boxmunge-auto-update`.
- **An upgrade you run in a terminal** prints the reason there and sends no alert.

Until you act, the `platform-updates` line of `health` warns from the next update check on (within
about 4 hours). It says only that `install.sh` failed. Correct the cause, then run these from the
deploy shell, or from your own machine with `boxmunge remote` in front of each:

```
upgrade --clear-blocklist 0.14.1
upgrade
```

After the upgrade:

- The owner's keys are in `/etc/boxmunge/ssh/deploy.keys`.
- Project keys are in `project.keys` inside the live release's own directory. A release before
  0.14.1 has no such file, so after a rollback to one, only the owner's keys can sign in.

A connection that was open during the upgrade cannot say which key opened it. Close it and
connect again if boxmunge asks for that. A deploy session needs a key, so
`su` or `sudo` to deploy from another account opens none. `sudo -u deploy boxmunge-server …` is
refused for the same reason by the commands that ask who is calling, such as `access`, `job`, `ui`
and `identity`. Connect over SSH as deploy, or run the command as root with
`sudo boxmunge-server …`. The `deploy-keys` line of `health` warns when sshd's
settings, these files or `~deploy/.ssh/authorized_keys` no longer match the access file.
`sudo boxmunge-server access render` writes the files again.

#### Limiting the addresses deploy signs in from

The upgrade refuses a line in deploy's `authorized_keys` that has options, such as
`from="..."`. sshd can keep an address limit instead. It then covers every sign-in
as deploy, with any key, so list every address that any of them needs, CI included.
Do this before you remove the option from the key line.

1. As the supervisor user, make `/etc/ssh/sshd_config.d/10-deploy-address.conf`
   (leave `00-boxmunge.conf` alone, boxmunge rewrites it):

   ```text
   Match User deploy Address *,!203.0.113.0/24
       DenyUsers deploy
   ```

   Replace `203.0.113.0/24`. It is an address range for documentation, and as
   written the rule refuses everyone. Put a `!` before each address or range, with
   commas and no spaces. If you use IPv6, list that too:
   `*,!198.51.100.7,!2001:db8::/32`. These are examples as well.
   A host name pattern, such as `from="*.example.com"`, cannot be written as an
   `Address` rule. Use the addresses instead.
2. Run `sudo sshd -t`. It finds mistakes in the form, but not a wrong address.
3. Test the effect, before the reload:

   ```sh
   sudo sshd -T -C user=deploy,host=x,addr=YOUR.IP | grep -i denyusers
   ```

   For each address that you allow, it must print nothing. For one that you do not
   allow, it must print `denyusers deploy`.
4. Keep the session you have open, and run `sudo systemctl reload ssh`.
5. Sign in as deploy from a second terminal before you close the first. If that
   fails, the supervisor user can still sign in: the rule names only deploy.
   Correct or remove the file, and reload again.

Then remove the option from the key line. If the upgrade has already stopped on it, run
`upgrade --clear-blocklist 0.14.1` and then `upgrade` from the deploy shell.

## Fetch edited plugin layouts over SSH

`plugin-layouts NAME [--id ID]` reads only the named installed plugin's data
volume through the existing helper, mounted read-only after checking its
publisher/source identity. Deploy may fetch source plugins; registry plugins
require `sudo boxmunge-server plugin-layouts NAME` as root. This command adds
no sudoers rule, privileged helper or persistent state.

Stdout is a deterministic tar of `layouts/<id>.json`, or the single file's
unchanged bytes with `--id ID`. Stderr reports sizes, SHA256 hashes and counts.
The layout id must match `[a-z][a-z0-9_-]{0,62}`. The command validates the
complete helper result before writing stdout and never extracts it on the
server. Only regular JSON objects with matching `id` and
`format: "boxmunge.layout/1"` are accepted. Links, hard-link archive members,
devices, subdirectories, temporary files, duplicate members and unexpected
names refuse the whole fetch and name the entry. Limits: 64 files, 256 KiB
per file, 17 MiB helper output, 60 seconds. No saved layouts succeeds with an
empty tar; a missing `--id` fails. The action log records
`plugin.layouts_fetch` with file and byte counts only.

From the local source checkout:

```sh
ssh deploy@box plugin-layouts dash > /tmp/dash-layouts.tar &&
  tar -xf /tmp/dash-layouts.tar -C plugins/dash
ssh deploy@box plugin-layouts dash --id ops > /tmp/ops.json &&
  cp /tmp/ops.json plugins/dash/layouts/ops.json
```

Check the diff and run the repository's layout/schema checks. Commit the
files in the image source's `layouts/`, push the commit (or upload a rebuilt
bundle), then use `plugin-deploy` to redeploy. Revert the overrides in the
editor afterwards to use the new shipped files. See
[Design mode and layout editing](../plugins/CUSTOM_DASHBOARDS.md#design-mode-and-layout-editing)
for the full sequence. Full schema validation belongs to the source repository.

## Source plugin redeploy runner

See [Private plugins from
source](../plugins/PUBLISHING.md#private-plugins-from-source) for the first root
install. A source install over an installed registry plugin of the same name is
refused. Run `plugin remove NAME`, then install from source. Data is not carried
over: retained `/data` is bound to the old publisher and blocks source
installation until explicitly removed after inspection. Use `plugin remove NAME
--purge` only when deleting that data is intended.

The same root runner updates signed registry plugins. After root's first
install, the deploy shell runs `plugin-update NAME --version X.Y.Z`. The request
carries only the plugin name and a strictly validated version; a request that
also names an image, publisher, host or role is refused. Root takes the image
repository and the publisher issuer, subject and repository from the recorded
registration, binds the pin to exactly that version's tag and verifies the
signature there, as install does. A version the pin's tag pattern does not
accept is refused, including a release candidate when the pin has no `-rc`
group. A release whose manifest names another plugin or role is refused; the
UI host, consent, data volume and UID are kept. A version older than the
installed one is refused (use `plugin-rollback`, or root installs an older
release with sudo), and so is the dashboard boxmunge publishes, which follows
`boxmunge upgrade`. Update and rollback do not snapshot `/data`: back it up
before a release that migrates its data. Registry install, update and rollback
scan the image before it starts with the gate below, before anything changes
(the signed image is scanned alone: it has no build bases on this box), and the
previous image is retained, so
`plugin-rollback NAME` works for registry plugins too. Refusals say what to do;
a trust change prints the `sudo boxmunge-server plugin install` command that
accepts it after review. A refused image is removed again unless the
registration still pins it, and the runner removes registry images that are
neither current nor previous after each swap. Nightly fleet scans judge a
registry plugin as they judge source plugins: its registered image by local
ID and every existing container, scanned and alerted, never quarantined (the
alert says to update with `plugin-update`). The `plugin-scan` health row
covers source plugins only.

Root first installs a source plugin with `sudo boxmunge-server plugin install
--source SOURCE`. The deploy shell can then run `plugin-deploy NAME [--ref REF |
--bundle FILE]`, `plugin-rollback NAME`, and `plugin-status NAME`. FILE is a
plain filename in inbox/. A Git redeploy uses the installed URL and path. A
bundle's filename and content hash are labels; root binds the request to the
installed plugin name and first-install nonce. Redeploys preserve the installed
role, host, Git URL/path and identity; they cannot expand consent.
Reinstallation/removal or a changed registration can refuse queued requests.
Requests are consumed once and root re-derives their source identity from
registration. Each redeploy records its selected Git ref, or bundle filename and
SHA256 label, in `release.selector`. Without flags, the next request uses that
recorded selector. An absent or changed recorded bundle requires an explicit
`--bundle FILE` selection. An older source installation without a nonce needs a
source reinstall by root first.

Commands wait up to 15 minutes, report progress and return success only for a
`deployed` result. A wait timeout does not cancel work; check `plugin-status`
before submitting another request. Status reports the last request result, not a
live health probe. After 30 seconds without a runner response they suggest
`systemctl status boxmunge-plugin-runner.path`. The root
`boxmunge-plugin-runner.path` triggers `boxmunge-plugin-runner.service`. It
runs as root with no `User=` line, and may write only the registry login (`/root/.docker`) and the scanner cache (`/root/.cache/trivy`) under the home directory. It
processes one request at a time, builds outside registration locks, checks the
scan gate before changing images and retains the current and previous image.

Install, redeploy, rollback and heal of a new image scan before start and refuse
quarantine-level CVEs or incomplete scans. Heal of an already-admitted image
scans and alerts while keeping it running. Older images without admission
records are admitted-unknown and alert. Fleet scans cover source images,
registry plugin images, existing containers and recorded pinned build bases
with the balanced policy.
The base ledger holds the latest build's bases, not image-bound base history;
fleet scans alert and keep plugins running. Automatic plugin quarantine, its
held 503 and automatic lift are unavailable in 0.13.1. Consent is retained.
`plugin-status` explains these limits. Run `boxmunge security scan`; health's
`plugin-scan` row is OK after a clear, fresh fleet scan, WARN for missing,
stale, incomplete or at-risk results or heal warnings, and ERR if the scanner is
disabled or unwired. Ship fixes with `plugin-deploy`.

A plugin is never quarantined, source or registry, and the dashboard boxmunge
publishes included. A KEV or other quarantine-level finding on a running plugin
image raises an at-risk alert and the plugin keeps running. The alert says what
to do now: `plugin-update NAME --version X.Y.Z` once the publisher ships a fix
(`plugin-deploy NAME` for a source plugin), or `sudo boxmunge-server plugin
remove NAME` to take it down. The pre-start gates still refuse a quarantinable
image: install, `plugin-deploy`, `plugin-update` and rollback do not start one.
A fleet scan clears any project quarantine record or circuit-breaker hold left
under a plugin's name by an earlier release, and logs it once.

An interrupted swap is reconciled before another request. A failed start/health
check restores the previous image if present and its scan permits it. Recovery
of that previously running image may proceed after an incomplete scan, with an
alert; quarantine-level CVEs still refuse it. If recovery cannot start it, the
failed registration stays behind a held 503 and reports the root source-install
command for recovery. This swap-failure hold is separate from automatic CVE
quarantine.

`plugin remove` also removes source image anchors, tags, images, build cache and
pending requests. Images in use are reported and retained. A project image's
plugin label alone never makes it eligible for cleanup. Cleanup removes only
exactly-named, unused images that the runner recorded. The root-only image
ledger records image IDs and content tags after a build; exact Docker
tag/container discovery cross-checks that ledger. A matching name alone confers
no cleanup authority. Images built before the ledger existed are never pruned
automatically; root can remove unused ones with `docker image rm`. If Docker
cannot be reached during removal, root keeps the registration and can retry. The
existing data-volume retention and `--purge` behavior still applies.

The spool is `/opt/boxmunge/spool/plugin-requests/`, under root:root 0755 `spool/`.
Queue and staging are root:deploy 1730; results are root:deploy 0750 with 0640 files.
Processing and rejected entries stay in root-only 0700 directories. Installation moves
any old `state/plugin-requests` entry, or unexpected non-root entry in the new tree,
into a root-owned 0700 `.rejected-<hex>` sibling directory without following links.
It logs the location for root to inspect. The runner quarantines malformed directory
requests without recursively deleting their contents. It expires up to 4096 result,
progress and index entries older than 30 days at each start; status reads only the
plugin's latest-result index. Each drain claims at most 64 entries and leaves the rest
queued for the path unit to retrigger. Malformed names produce one event-log summary
with a count per drain. Keep the last 50 results and at most 50 progress entries per
plugin, and at most 512 result, progress and latest-index files overall; completing a
request deletes its progress file. Count retention can remove an older result before
30 days.

Builds hold neither upgrade nor registration locks. The short swap/restore section
takes `upgrade.lock` nonblocking, then plugins and project locks. If an upgrade holds
it, the prepared request stays claimed with progress `waiting for an upgrade to finish`.
The runner releases its locks and exits successfully after spacing its next path
activation by 35 seconds. After the upgrade, it revalidates the registration and reuses
the prepared image. A claim older than 30 minutes is refused; submit a new request.
Docker patching also treats the plugin runner service as busy.

Reconciliation retries an interrupted swap or cleanup four times in one run, with
20, 40 and 60 second backoffs (about two minutes), then leaves its root record and
exits successfully. The next path activation retries it. This avoids rapid restarts
exhausting the path's start limit while Docker is down. A committed deployment with
a prune error reports `deployed` and `pruning old images failed; will retry`; its
cleanup record remains until pruning succeeds. Published results are final. If
reconciliation corrects an outcome, `plugin-status` identifies the separate follow-up
result and the original request ID. A held 503 and later refusals name the root source
install command that recovers the plugin.

The `plugin-runner` health check reports ERR for a failed path unit, or an
inactive path with queued or claimed requests. It reports WARN for claims and
swap/prepared/cleanup records older than 30 minutes, or when inspection fails.
After checking `journalctl -u boxmunge-plugin-runner.service`, recover with:

```sh
sudo systemctl reset-failed boxmunge-plugin-runner.path boxmunge-plugin-runner.service
sudo systemctl start boxmunge-plugin-runner.path
sudo systemctl start boxmunge-plugin-runner.service
```

Removal takes the runner lock before the upgrade, plugins and project locks, before
reading registrations or changing phase. It waits at most 120 seconds, then refuses
with `the plugin runner is busy with <plugin>; retry in a few minutes`, leaving the
registration untouched. Cancellation reuses that held lock. The runner releases its
lock between requests and during reconciliation backoffs. A failed removal keeps its
removing revision; root's completion receipt permits a retry even after Compose is
down, files have retired or the ownership marker is gone. An unusable spool remains
a retryable removal error, and every cancellation is recorded.

At startup the runner removes only root-owned fetch/snapshot directories with
exact generated names older than one hour, without following links. It takes the
source build lock for that sweep and defers it while another build is active.
The service uses `NoNewPrivileges=yes`, `PrivateTmp=yes`,
`ProtectHome=read-only`, `ProtectKernelTunables=yes`,
`ProtectControlGroups=yes`, `RestrictSUIDSGID=yes` and `LockPersonality=yes`. It
does not use `ProtectSystem=strict`; Docker and source builds still need their
existing filesystem access.
