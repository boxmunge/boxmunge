# Gate harness: `gate-check` and `host-verify`

Every release gate repeats the same checks: the published assets and their signatures, the upgrade's exit and probation, no rollback, health with no ERR, the worker, the edge network, journald, THP, AIDE, CrowdSec and so on. `scripts/gate/` turns those checks into two commands. Each command prints one table and writes the full evidence to files. A gate agent runs the command, reads the table and only investigates the FAIL rows. Nothing in `scripts/gate/` runs on a real box. It is for rehearsal VMs and the workstation only.

- **`scripts/gate/gate-check`** runs on the rehearsal VM as root, after an upgrade or a fresh install.
- **`scripts/gate/host-verify`** runs on the workstation against a published tag.

Both use only the Python standard library. The box's system `python3` runs `gate-check` outside any venv.

## Output

```
ID               | STAT | EVIDENCE
VERSION          | PASS | config/version 0.13.6-rc.2
HEALTH-ROOT      | PASS | 69 rows, 0 ERR, 6 WARN; WARN: ui-walls, alerts, ...
AIDE-DB          | FAIL | docker 36, containerd 14 entries
CLIENT-IP        | SKIP | acts on the box; pass --probe-client-ip to run it

RESULT: 25 PASS, 1 FAIL, 3 SKIP
Evidence: /root/gate-evidence/0.13.6-rc.2-20261222T101500Z
```

- **PASS** means the check's condition holds.
- **FAIL** means it does not, or the check could not gather what it needs. That second case reads `harness error: ...` and keeps the traceback in the check's evidence file. Both kinds need a look.
- **SKIP** means the check does not apply here, and the line says why: wrong profile, the UI is not enabled, no transcript was given, or an acting check whose flag was not passed.

The exit status is 0 when there is no FAIL, 1 when there is at least one, and 2 for a usage error (such as running `gate-check` without root).

The evidence directory holds one `<ID>.txt` per check that ran. Each file has every command the check ran, its exit code and full output, and the files it read. The directory also has `summary.txt` and `summary.json`. Quote from these files in results files rather than re-running commands.

## Using `gate-check` on a VM

1. **Copy the harness to the VM** as the supervisor user, the same way the leg scripts travel:
   ```
   scp -O -r -P <port> scripts/gate supervisor@localhost:
   ```
2. **Capture the upgrade or install output**, as the legs already do (`tty.exp`, `up.out`). Copy it to the VM, for example `~/gate/up.txt`. The transcript is optional. Without it, the `TX-*` rows SKIP.
3. **Run it as root:**
   ```
   sudo python3 /home/supervisor/gate/gate-check --expect-version 0.13.6-rc.2 \
       --transcript /home/supervisor/gate/up.txt --exit-code 0
   ```
   For a fresh install, add `--profile fresh`. A fresh install has no apply in the log, so pass `--since <install start, UTC>` to time-bound `TRACEBACK`.
4. **Copy the evidence directory back** into the run folder (`run0136/A-gate-check/`, say). Then quote the table in the results file.

Options:

| Option | Meaning |
|---|---|
| `--expect-version X` | The release the box should now run (required). |
| `--profile upgrade\|fresh` | The default is `upgrade`. `fresh` drops the upgrade-log, probation, cosign-line, dashboard-line and rebaseline rows. |
| `--transcript FILE` | A file on the box with the upgrade or install output. It feeds the `TX-*` rows. |
| `--exit-code N` | The upgrade or install command's exit status. It feeds `TX-EXIT`. |
| `--since T` | The UTC start for `TRACEBACK` (`2026-12-22T10:00:00`). The default is the upgrade's apply entry. |
| `--require-probation-ended` | `UPG-PROBATION` fails while probation is still running. |
| `--expect-rebaseline` | The upgrade must have run the AIDE rebaseline (a first upgrade to a release that raises its generation, or a leg built to prove its re-arm): `AIDE-REBASELINE` and `AIDE-DB-KEPT` fail, instead of skipping, when it did not run. |
| `--no-http3` | The box sets `http3: {enabled: false}`, so no 443/udp is expected. |
| `--source-starter` | The gate swapped in a source-built dashboard, so `STARTER-PLATFORM` accepts an image with no ghcr digest. |
| `--probe-client-ip`, `--probe-host H` | Run `CLIENT-IP` (see below). |
| `--only ID ...`, `--skip ID ...` | Run a subset. Unknown IDs are an error. |
| `--evidence-dir D` | The default is `/root/gate-evidence/<version>-<UTC time>`. It must not exist yet. |
| `--list` | List the checks. |

Every check only reads, except where a flag says otherwise. Today there is one acting check, `CLIENT-IP`. It makes a network namespace (`bmgate`) and a veth pair (`bmgateh`/`bmgaten`, 198.18.77.0/30 and fd00:b7::/64), sends one request over IPv4 and one over IPv6 to a site, and then removes them in a `finally`.

## Using `host-verify` on the workstation

```
scripts/gate/host-verify 0.13.6-rc.2 --expect-commit 8f4c4b55
scripts/gate/host-verify 0.13.6 --version-check-from 0.13.5    # finals, after releases.json is deployed
```

It needs `gh`, `git`, `cosign`, `docker buildx` and `curl`. Assets and evidence go to a new directory under `$TMPDIR`. Point `$TMPDIR` at a disk with room. Use `--dir` and `--evidence-dir` to choose the paths.

## Check catalogue

### `gate-check` (on the VM)

| ID | Profiles | Passes when |
|---|---|---|
| `VERSION` | both | `config/version` is `--expect-version`. |
| `INSTALL-MARKED` | both | `upgrade-root/installer.sha256` exists: install.sh marked itself complete (it forgets the mark when a step is noted incomplete). With a `--transcript` that shows the upgrade's "applied and on probation, but these install steps did not complete" warning, an absent mark SKIPs as `expected-incomplete`; `TX-INCOMPLETE` still fails and names the steps. |
| `UPG-APPLY` | upgrade | `logs/boxmunge.log` has `Apply X -> <version>`, and `probation entered` for it after that. |
| `UPG-NO-ROLLBACK` | upgrade | No `rollback initiated`, `rolling back ...` or `interrupted upgrade rolled back` entry for the version since the apply, and `blocklist.json` does not list it. |
| `UPG-PROBATION` | upgrade | `probation.json` names the version (still running), or it is gone and the log records `Probation ended early` or `probation passed`. |
| `TX-EXIT` | both | `--exit-code` is 0. |
| `TX-COMPLETE` | both | The transcript has `Upgrade to <v> complete, probation started` (upgrade) or `boxmunge <v> installed successfully` (fresh). An upgrade whose install steps did not complete prints a warning instead of the first line: the row SKIPs as `expected-incomplete`. |
| `TX-COSIGN` | upgrade | The transcript has the shim's cosign line for SHA256SUMS. |
| `TX-DASHBOARD` | upgrade | `Dashboard updated from X to <v>.`. A `Dashboard update ... failed` line fails. With no dashboard line at all, the row SKIPs. |
| `TX-NO-ROLLBACK` | both | No `ROLLBACK`, `Rollback complete` or `Rollback PARTIAL` line, and no traceback, in the transcript. |
| `TX-INCOMPLETE` | both | No `Install not marked complete`, and no `fix each step below` step list. |
| `TRACEBACK` | both | No Python traceback in the journal or the operational log since the apply (or `--since`). |
| `HEALTH-ROOT` | both | Root's `health --json` has no `error` row. The line lists the WARN rows. |
| `HEALTH-DEPLOY` | both | The same as deploy, with root's record merged. |
| `HEALTH-KEY-ROWS` | both | The rows in `parse.KEY_ROWS` are present and `ok`, plus `upgrade-probation` on upgrades. A missing row fails, so a renamed health check must be renamed there too. |
| `WORKER` | both | `boxmunge-apid-worker.socket` and `boxmunge-app-admin.service` are active. The row SKIPs when the socket is not enabled (UI off). |
| `STARTER-PLATFORM` | both | The dashboard container's image is `linux/<host arch>` and has a `ghcr.io/boxmunge/dashboard-starter@` digest. The row SKIPs with no dashboard container. |
| `EDGE-NET` | both | `boxmunge-edge` has IPv6 enabled, both a v4 and a v6 subnet, and Caddy has an IPv6 address on it. |
| `CADDY-PORTS` | both | Caddy publishes 80/tcp and 443/tcp (and 443/udp unless `--no-http3`) on `0.0.0.0` and `[::]`. |
| `UFW-RULES` | both | UFW is active and allows 443/tcp (and 443/udp) for v4 and v6. |
| `JOURNALD` | both | If the operator set `SystemMaxUse`/`RuntimeMaxUse`, there is no `50-boxmunge-size.conf`. Otherwise that drop-in is present. |
| `THP` | both | THP is not `[always]`. |
| `AIDE-DROPIN` | both | `aide.conf.d/90_boxmunge` exists with the Docker exclusions, `90_boxmunge.conf` is gone, and the name matches aide.conf's `@@x_include` regex. |
| `AIDE-PRIORITY` | both | The `dailyaidecheck.service` drop-in sets `Nice=19` and `IOSchedulingClass=idle`. |
| `AIDE-DB` | both | `aide.db` has no `/var/lib/docker` or `/var/lib/containerd` entries, unless the rebaseline record says `refused` (a refusal keeps the old database, entries and all). Debian's own `aide.db.new` is normal and not reported. The row SKIPs while `boxmunge-aide-rebaseline` is loaded (running, or waiting behind the daily check). |
| `AIDE-REBASELINE` | upgrade | `upgrade-root/aide-rebaseline.json` says `rebuilt`, `current`, `built` (a first database that the install did not finish), or `refused` with examples (a refusal leaves AIDE as it was). With no record, or when the journal shows no start or end of the unit since the apply (the rebaseline did not run in this upgrade; systemd's "Failed to open /run/systemd/transient/..." lines for the collected unit do not count), the row SKIPs; `--expect-rebaseline` makes the latter a FAIL. It FAILs when the unit ran but the record's `at` is before the apply. SKIPs while the unit is loaded. |
| `AIDE-DB-KEPT` | upgrade | When the rebaseline refused in this upgrade, `aide.db` is older than the upgrade's apply (or `--since`). Same did-it-run rule as `AIDE-REBASELINE`. SKIPs otherwise. |
| `AIDE-LEFTOVER` | both | No `aide.db.boxmunge-new` and no `.boxmunge-aide-*.conf` in `/var/lib/aide`. SKIPs while the rebaseline runs. |
| `AIDE-HEALTH-ROW` | both | Root's `aide` health row has no `None` or line break; after a refusal it is OK, says the database was not rebuilt and names the first example. |
| `CROWDSEC` | both | `crowdsec` and `crowdsec-firewall-bouncer` are active and `crowdsecurity/caddy` is enabled. The line shows the apache2 and nginx states. |
| `BUILD-WORKER-MEM` | both | Every capped `boxmunge-build-*` worker has half of MemTotal (64 MB steps, 512 MB floor) as Memory and MemorySwap. Uncapped workers (Memory=0, from before the release) are counted, not failed. |
| `CLIENT-IP` | both, `--probe-client-ip` | Caddy's access log shows the stand-in client's own IPv4 and IPv6 address as `client_ip`, not a Docker gateway. Without a global or site IPv6 address on the box, only IPv4 is probed, and the line says so. |

### `host-verify` (on the workstation)

| ID | Passes when |
|---|---|
| `REL-VIEW` | `gh release view` shows the release is not a draft, the prerelease flag matches the version, and every asset is there (tarball, installer with .sig and .cert, sbom.json, SHA256SUMS with .sig and .cert, upgrade-notes.json, and from 0.14 the two identity service SBOMs). |
| `TAG-COMMIT` | The tag exists on GitHub. With `--expect-commit`, its commit starts with that value. |
| `SHA256SUMS` | SHA256SUMS lists the installer, tarball, upgrade notes and SBOM (from 0.14 also the two identity service SBOMs), and every entry matches the downloaded file. |
| `COSIGN-SUMS` | `cosign verify-blob` on SHA256SUMS passes against `release.yml@refs/tags/v<version>`. |
| `COSIGN-INSTALLER` | The same check on `boxmunge-install.sh`. |
| `STARTER-PLATFORMS` | `ghcr.io/boxmunge/dashboard-starter:<version>` is an index with linux/amd64 and linux/arm64 (attestations are left out). |
| `STARTER-SIG` | `cosign verify` on that tag passes against the release identity. |
| `VERSION-CHECK` | With `--version-check-from X`, boxmunge.dev's `/v1/check?v=X` offers this version. Without it, the row SKIPs. |

## What stays manual

The harness covers the checks that repeat at every gate. Each gate's own items stay with the agent:

- **Browser work.** Views, the editor, screens, themes, the owner login and passkeys.
- **Fault injection and its recovery.** Rollback through probation (`ufw disable`), worker auto-heal, a held UDP port, an OOM build, a forced AIDE rebaseline failure.
- **Owner wording.** Remedy texts, deploy-shell hints, release notes against behaviour.
- **Before-and-after comparisons.** The journal not being vacuumed (sizes before and after), an operator setting surviving byte-for-byte, and the CrowdSec trim's before and after listings.
- **Snapshots, restores, teardown and the version-check answer on rc builds.** The version-check service only offers finals.
- **Per-gate one-offs.** Plugin purge and reinstall, the alert-channel rows after `test-alert`, and so on.

When one of these starts repeating across gates, add it as a check.

## Adding a check

1. **Put the parsing in `gate_harness/parse.py`** (or `host_verify.py` for host checks) as a pure function: text in, plain data out. Raise `HarnessError` when the input does not parse. Never guess.
2. **Write the check** in the module for its area (`checks_upgrade.py`, `checks_health.py`, `checks_host.py`, `checks_probe.py`):
   ```python
   @BOX.check("MY-ID", profiles=("upgrade",))   # flag="probe-x" if it changes anything
   def check_my_thing(ctx: Ctx) -> Result:
       """One line: what passing means."""        # shown by --list and in the evidence file
       cmd = ctx.run(["some", "command"])        # recorded in the evidence file
       text = ctx.read("/etc/some/file")         # None when missing
       ...
       return passed("short evidence") if ok else failed("what is wrong, quoted")
   ```
   Go through `ctx` for every command and file, so the test's fake box can answer them. Use `skipped(...)` only when the check really does not apply, and say why. An acting check also needs its flag in `gate_check.ACTING_FLAGS`, an argparse option, and cleanup in a `finally`.
3. **Add a fixture** to `tests/fixtures/gate/`: a small excerpt of real evidence from a gate run (or the command's raw shape rebuilt from values the evidence quoted). Then add tests: the parser in `tests/test_gate_harness.py`, and the check on a `FakeBox` in `tests/test_gate_harness_checks.py`. `FakeBox` refuses unplanned commands, so the test lists everything the check runs.
4. **Add a row to the catalogue above** and the ID to `test_registries_hold_the_documented_ids`. The test fails for an ID missing from this file.

IDs are stable. Results files and briefs quote them, so retire an ID rather than reuse it.
