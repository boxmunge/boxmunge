# VM Integration Tests

Full-stack acceptance test that boots a fresh Debian 13 VM and exercises
the entire boxmunge workflow: server-setup, deploy, promote, backup,
and restore with data integrity verification.

## Prerequisites

- QEMU (`brew install qemu`)
- `mkisofs` (`brew install cdrtools`) — for building cloud-init ISO
- Python 3.x
- The `boxmunge` CLI installed (`pip install -e ./cli`)
- ~1GB disk for the cached Debian cloud image
- Outbound network for `qemu-system-x86_64`. With QEMU user-mode networking
  every guest connection, DNS included, is made by the qemu process on the
  host, so an application firewall (Little Snitch, LuLu) that blocks it leaves
  the guest with "no DNS", or reaching some hosts and not others. Homebrew's
  qemu is ad-hoc signed: an allow rule stops matching after `brew upgrade
  qemu`. Right after boot the tests probe every host the install reaches
  (Debian and Docker packages, GitHub and its release-asset host, Docker Hub
  and its layer store, Alpine's CDN) and stop with this explanation, listing
  each host that failed.

## Host key

The harness generates the VM's ed25519 host key for each run, installs it
through cloud-init, and records it in `~/.ssh/known_hosts` for
`[localhost]:12222` and `[localhost]:19220` before the VM boots. server-setup
finds the key there, so it never runs `ssh-keyscan` (Debian 13's sshd
penalises keyscan's unauthenticated connections under PerSourcePenalties, so
repeated runs get empty scans), and the harness's own SSH checks the key
strictly. The private key is deleted once the cloud-init ISO is built; the
ISO (0600) and the known_hosts entries are removed by teardown. After boot
the test also requires `cloud-init status` to be clean, not degraded.

## Guest clock

On a loaded Mac, the guest kernel's clocksource watchdog can judge the TSC
unstable under hvf and fall back to the emulated HPET. The vCPUs then spin and
the guest stops answering. To prevent this, cloud-init adds `tsc=reliable` to
the kernel command line through a grub drop-in. After the first boot the
harness reboots once and fails unless the guest reports `tsc` as its
clocksource. Real boxes run on KVM and are not affected.

## Usage

```bash
# Full test run (boots VM, runs all phases, tears down on success)
make test-vm

# Or directly:
./tests/vm/vm-test.py

# Boot VM only for manual exploration
./tests/vm/vm-test.py boot

# Kill a VM left from a failed run
./tests/vm/vm-test.py teardown
```

## What it tests

1. **Server setup** — `boxmunge server-setup` against a fresh Debian VM
2. **Deploy v1** — `init` + `stage` + `promote` with HTTP verification
3. **Stateful write** — POST data, verify it's stored
4. **Backup** — server-side backup of the canary project
5. **Deploy v2** — redeploy with new version, overwrite data
6. **Restore** — restore from backup, verify both data and image version rolled back

## Port forwards

| Host port | VM port | Purpose |
|-----------|---------|---------|
| 12222 | 22 | Initial SSH (pre-setup) |
| 19220 | 922 | boxmunge SSH (post-setup) |
| 18080 | 80 | HTTP |
| 18443 | 443 | HTTPS |

## On failure

The VM is left running so you can SSH in and debug:

```bash
ssh -p 12222 test@localhost
ssh -p 19220 supervisor@localhost
```

Run `./tests/vm/vm-test.py teardown` when done.

## CrowdSec stays offline

A rehearsal VM never contacts a crowdsec.net host: many fresh installs from
one workstation IP got it rate-limited by CrowdSec's CDN (HTTP 403, and every
further request prolongs the block). Every driver that boots through
`vm-test.py`'s `build_cloud_init_iso`, `launch_qemu`, `check_guest_egress` and
`kill_qemu` (vm-test, vm-staging, vm-userns and the one-off drivers that import
them) gets this with no switch to set:

- **Central API: off.** cloud-init writes `/etc/crowdsec/online_api_credentials.yaml`
  as a comment, the Debian package's documented opt-out. Its postinst skips
  `cscli capi register`; crowdsec runs with "push and pull to Central API
  disabled".
- **Hub: a local mirror.** cloud-init maps `hub-cdn`, `cdn-hub`, `version`,
  `hub-data` and `api` `.crowdsec.net` to 10.0.2.100 in the guest. QEMU's
  `guestfwd` sends 10.0.2.100:443 to a Python mirror on the host's loopback
  (random free port; started by `build_cloud_init_iso`, stopped by
  `kill_qemu`) that serves the hub snapshot from Debian's `crowdsec` package.
  A per-run throwaway CA (its key deleted at creation) is installed in the
  guest. The mirror answers anything else 403 and logs it to
  `.cache/vm/crowdsec-mirror/mirror.log` (api.crowdsec.net must never appear
  there). After boot, `check_guest_egress` stops the run unless every name
  routes to the mirror and the mirror answers.
- **The cache** is built on first use into `.cache/vm/crowdsec-hub/` from the
  trixie package (host: deb.debian.org only). Digests of items Debian patches
  (the sshd parser) are rewritten in the index so cscli accepts them.

What a rehearsal still exercises: the real `crowdsec` and firewall-bouncer
packages, `cscli hub update`, `collections install` of linux, sshd and caddy,
the Docker and journalctl acquisitions, parsing Caddy and sshd lines into
scenarios, decisions, flush config, reload, and the bouncer's pull from the
local API. What it does not: CAPI registration and login, the community
blocklist and signal sharing, and the real hub's files (Debian's copy is the
package's snapshot, with its own patched sshd parser). Data lists the items
name come from GitHub and Cloudflare, not CrowdSec, and are fetched normally.

Optional, rare: `BOXMUNGE_ALLOW_CROWDSEC_FETCH=1 tests/vm/fetch_crowdsec_hub_cache.py`
replaces the cache with the real hub's files. It is the only script that may
contact CrowdSec: it logs every request, refuses to run within 90 minutes of
the last, asks once per URL and stops at the first HTTP error. Never run it
while the IP may be blocked.

A one-off driver that copies `vm-test.py` instead of importing it must call
`crowdsec_offline.start(cache_dir)` (its return value goes into the
cloud-config), add `crowdsec_offline.nic_option(cache_dir)` to `-nic user,...`,
call `crowdsec_offline.check_guest(ssh_run, port, cache_dir)` after boot and
`crowdsec_offline.stop(cache_dir)` at teardown. The unit tests are
`tests/test_vm_crowdsec_offline.py`.

## Other scenarios

- `tests/vm/vm-staging.py <scenario>` — a 0.10.1 box upgrading to this tree's
  build around a stage (`hotfix-during-stage`, `probation-rollback`).
- `tests/vm/vm-userns.py docker29|docker28` — the user-namespace migration
  rehearsal: a 0.10.1 box (Docker 29 on the containerd store, or Docker 28 on
  overlay2) upgrades, does what `userns-migrate --check` asks, migrates while
  the host measures the downtime through Caddy, survives a kill -9 and a power
  cut in each phase, soaks, rolls back, migrates again and commits. It prints
  the measured figures (image MB, files shifted, downtime, bytes reclaimed)
  and writes them to `.cache/vm/vm-userns/results-<flavour>.json`.

Both take `teardown`, and leave the VM running on failure.

## Project keys, 0.14.1

`vm-access-0141.py` rehearses project keys, access requests, the weekly
self-test, restore rehearsals and the gate's repair on one VM of its own
(`p8vm0141`, host ports 47141-47144, everything under `.cache/vm-0141`).
It needs a local build of each release in `.cache/vm-0141/rel/<version>`
(tarball, wheel, SHA256SUMS), Node and Google Chrome for the virtual passkey.

    vm-access-0141.py boot                      # raw Debian, snapshot "raw"
    vm-access-0141.py prepare s132 s140         # 0.13.2, then 0.14.0
    vm-access-0141.py restore s140
    vm-access-0141.py rows U.1 U.2 U.3 U.4      # up to and including the upgrade
    vm-access-0141.py snapshot s141p            # 0.14.1 in probation
    vm-access-0141.py rows U.5 ... U.13         # the last one closes probation
    vm-access-0141.py snapshot s141
    vm-access-0141.py rows S R Q                # in this order, then snapshot s141q
    vm-access-0141.py list                      # every row and its base
    vm-access-0141.py report                    # results.md

    vm-access-0141.py prepare fresh141a fresh141 plain140 plain132

A row runs on the VM as it is; `list` names the snapshot it starts from (a row
"after A.9" follows that row without a restore). The K, V, W, M and T rows start
from `s141` or `s140`, the F rows from `fresh141`, and the N rows from `raw`. The A
rows start from `plain140` and `plain132`: a direct install of that release with an
AIDE database and none of the test's own units. The rows that upgrade 0.14.1 itself
need a build labelled 0.14.2 whose `install.sh` differs in at least a comment;
with an identical one the upgrade does not run the installer. The V rows go in the
order V.1 V.14 V.17 V.15 V.16 V.2 to V.11: the first three need a database service
without a healthcheck, and the later ones deploy one that has it.

The test's own files are in `/opt/boxmunge/vm-test`, where AIDE does not look: a new
file in `/root` or `/etc` is a change the rebuild of AIDE's database refuses for.
A.11 to A.13 make such changes on purpose. For every AIDE run the whole report is
kept as `aide-check-<row>.txt`, and what the product's own filter does not vouch for
as `aide-outside-<row>.txt`.

Each step's command, exit code and output go to `transcript.md` in
`.cache/vm-0141/evidence`, or in the directory `VM_0141_EVIDENCE` names.
`VM_0141_BASE_IMAGE` names another Debian image than the cached one. The releases are unsigned local builds, so the VM has its own
curl and cosign wrappers, a version service on loopback and an alert receiver.

## First run

The first run downloads the Debian 13 cloud image (~700MB) and caches it
in `.cache/vm/`. Subsequent runs reuse the cached image via copy-on-write
overlays, so only the delta is stored per run.
