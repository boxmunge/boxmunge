# CVE Incident Playbook — for AI agents

You are the agent on a boxmunge box. A CVE alert just landed, or you're doing
a scheduled check. This playbook walks through the full incident: interrogate,
understand, decide, record. The deploy shell is your only interface — every
step here is via `security` subcommands.

For the full policy reference (posture tiers, hardening penalty, decision
matrix, suppression file format), see `agent-help cve`.

---

## Triage

The things that produce a CVE alert. Every title starts with the box's hostname in brackets,
which the per-project titles below show after it:

| Alert title prefix | What it means |
|---|---|
| `[boxmunge:<p>] QUARANTINED — <CVE>` | Project taken offline by policy. Maintenance page is being served. `(+N more)` means several CVEs. `(actively exploited — <lists>)` names the known-exploited lists; `(<severity>, fix not deployed)` is a `strict` fix deadline that passed, or a `paranoid` finding whose fix is not running: deploy the fix (see "Fix-deadline alert"). |
| `[boxmunge:<p>] [STILL RUNNING — quarantine disabled by config]` | Would have quarantined but `dangerously_disable_quarantine: true`. Project is up at known risk. With `ACTIVELY EXPLOITED … (CISA KEV)` it repeats every scan: escalate. |
| `[boxmunge:<p>] ACTIVELY EXPLOITED — <CVE> fix available but not running` | A fixable known-exploited CVE on a project that stays up: full KEV under `relaxed`, or listed by VulnCheck only below `paranoid`. Repeats every scan until the image is rebuilt. Escalate the rebuild. |
| `[boxmunge:<p>] KNOWN EXPLOITED — <CVE> (VulnCheck KEV), still running` | Only VulnCheck lists it as exploited, so below `paranoid` the site stays up. Sent when it is new or changes. Treat it as urgent: hand off a rebuild once a fix exists; after review, a suppression records the decision. |
| `[boxmunge:<p>] Fix deadline <date> — <CVE> in <package>: deploy the fix or the site is quarantined` | `strict`: a scan first found this fix available 5 days ago, and it is still not running. Quarantined on the date unless it is deployed; with `dangerously_disable_quarantine: true` the title ends `or it runs at risk (quarantine disabled by config)` and it keeps running at risk instead. See "Fix-deadline alert". |
| `[boxmunge:<p>] <N> new CVE findings (informational)` | New findings below the quarantine gate. One digest per scan. |
| `[boxmunge:<p>] <CVE> project suppression expires in <N>h` / `[<hostname>] <CVE> host suppression expires in <N>h` | The suppression stops applying within about two days. The body lists, per project, what will happen: quarantined, alert only, or no finding. Re-review now (step 3) and extend, or let it lapse. |
| `[boxmunge:<p>] <CVE> project suppression expired` / `[<hostname>] <CVE> host suppression expired` | A previously-suppressed CVE is an active finding again. The body lists what this scan did on each project: quarantined, held by the circuit breaker, alerting, or no finding. |
| `[<hostname>] CVE scan incomplete` | Some images were not scanned. They are unprotected until a scan succeeds. |
| `[<hostname>] Circuit breaker held <N> quarantines` | Many projects would have quarantined at once for the same CVE(s). They are still running. Escalate: applying (`security scan --apply-held`) or host-suppressing is an operator decision. |
| `[boxmunge:<p>] <N> fixable CVE findings over the posture's gate — rebuild to apply the fix` | Findings over the posture's gate have an upstream fix the image does not run yet (including a fix landing for an `AWAITING_FIX` finding). Not quarantined (unless on KEV). Hand off a rebuild and redeploy. |
| `[boxmunge:<p>] <N> CVE findings with no fix yet — site stays up, nothing to do now` | `balanced` (High and up) or `strict` (Medium and up): network-reachable findings with no fix, not known to be exploited. Nothing to do now; once per finding. The next alert is the fix landing (rebuild; under `strict` that starts a 7-day deadline) or a KEV listing (it quarantines). Only `paranoid` takes the site down for these: that is the operator's call. |
| `[boxmunge:<p>] Quarantine lifted — back online (<CVE>)` | A `balanced` or `strict` project's scan found nothing quarantine-level and nothing on full KEV, and lifted the quarantine on its own; the body says why (gone, or no longer quarantining under the posture rules that changed in 0.11.2 for `balanced` and 0.12.0 for `strict`). `smoke test FAILED` in the title (priority 1): check the project. |
| `[boxmunge:<p>] <N> CVE findings will quarantine from 0.12 (warning only)` | Findings the stricter 0.12 hardening penalty would quarantine. Not quarantined now; once per finding. Hand off the hardening fix it names (see B below). |
| `[<hostname>] CISA KEV feed stale — exploitation defense degraded` / `CISA KEV refresh rejected — previous catalog kept` | The actively-exploited gate is working from an old catalog. The body says why (no catalog accepted, or the catalog is lagging) and lists each KEV source's error. `security` shows which source last answered. Escalate: a source the box cannot reach (e.g. `HTTP 403`) is an egress problem, or a `kev.sources` change in `boxmunge.yml`. |
| `[<hostname>] CISA KEV sources disagree — newer catalog kept` | A source ranked earlier in `kev.sources` served an older catalog missing CVEs the cached one lists, so a later source's catalog was kept instead (no CVE was dropped). Nothing is at risk now. Check that the source it names (often a mirror the operator runs) is syncing. If no later source answers, the run sends `CISA KEV refresh rejected` (priority 1) instead. |
| `[<hostname>] CISA KEV first source overridden by <source>` | Priority 1. The first source in `kev.sources` (or CISA's own feed) has been passed over for a later source on 2 runs since it last served a catalog that was used, or against an old cache, so the later source decides what counts as actively exploited. Escalate: check what the named source serves. A copy of CISA's catalog does not list CVEs CISA does not; if it is not a copy you trust, remove it from `kev.sources`. |
| `[<hostname>] CISA KEV no longer lists <N> CVEs` | CISA withdrew these entries; the body names them. Check it against CISA's KEV page if it is unexpected. A catalog that looks partial or older is not taken: see the next row. |
| `[<hostname>] CISA KEV list not taken yet` | CVEs the box held are missing from CISA's answer, which may be a correction, or a partial or older copy. The catalog in use still counts, but CVEs that only the refused list adds do not until the box takes it. Nothing to do: the body says when the box takes the list by itself. Sent once per reason. If the catalog goes stale instead, the stale alert follows; then check what the source serves. See CVE_POLICY.md, "Refresh checks". |
| `[boxmunge:<p>] Quarantine kept — CISA KEV withdrew <CVE>` | The KEV catalog from one source no longer lists a CVE that is still in the project's images (the quarantine's own CVE, or another). Scans keep the quarantine, and deploys that still ship the CVE are refused, until it is accepted. Escalate: check CISA's KEV page. If the withdrawal is real, the operator runs `security resume <p>`. A release without the CVE lifts it as usual. |
| `[<hostname>] <p>: quarantine lifted by deploying <ref>` | A deploy cleared the quarantine. Priority 1 when it did so by relaxing the security policy, not by a fix: check what it relaxed. |
| `[<hostname>] <p>: deploying past the deploy guard` | Someone deployed a release the deploy guard refused, with `--allow-security-regression`. The body has the reason given and what was overridden. Check that the operator meant it, and that a fix is on its way. |
| `[boxmunge:<p>] <CVEs> found on <p>, patching (site up)` / `(site down while patching)` | Autofix is patching an urgent finding now. Nothing to do yet: the outcome follows once its turn in the queue runs (up to 30 minutes each); `status` shows `autofixing` until then. See section 8. |
| `[boxmunge:<p>] Autofix patched <CVEs>` | The patched images run; a quarantine taken for the patch is lifted. The project now runs images that differ from its release: bring the fix into the repo (section 8). Priority 1 means the smoke test failed or the quarantine could not be lifted: check the project first. |
| `[boxmunge:<p>] Autofix FAILED at the <step> step — <CVEs>` | The patch was rolled back and the posture's own rule now applies (the body says whether the site is down). Rebuild with the fix and deploy (section 1). |
| `[boxmunge:<p>] Autofix run interrupted — rolled back` | A killed autofix run was undone from its journal. Run `security <p>`; escalate any problems the body lists. |
| `[boxmunge:<p>] Urgent autofix could not start` | A queued patch has not started for 2 hours, or the autofix unit cannot be started; the project is quarantined where its posture takes it down. As supervisor, check `journalctl -u boxmunge-autofix` and start `boxmunge-autofix.service`. |
| `[<hostname>] Nightly autofix: ...` | Quiet digest of the nightly patches, one line per project. `patched`, `re-patched on new upstream` and `could not catch up with upstream`: bring the fix into the repo (section 8). `could not patch`: rebuild with the fix. The rest need nothing. |

If you got an alert, run these two commands first — they tell you everything.

```
security                    # Fleet view: who else is affected?
security <project>          # Per-project: headline CVE + every disposition
```

For machine-parseable output add `--json` to either.

What to read in `security <project>`:

- `status` — `NORMAL` / `QUARANTINED` / `AT_RISK_RUNNING`
- The `Findings (N)` list — sorted by effective severity desc. The
  `[QUARANTINE]` and `[STILL_RUNNING_AT_RISK]` rows are what need action.
  `[AWAITING_FIX]` rows (`balanced`) need none: no fix exists and nobody is
  known to be exploiting them.
  `[WARN]` rows will quarantine from 0.12 (the stricter hardening penalty);
  their explanation names the services and the fix.
- The `explanation` per finding — tells you base severity, effective
  severity, posture, why this disposition was reached.
- `Active suppressions:` — what's already been signed off.
- `autofixing:` and `Patched by autofix (N services)` — a patch in progress,
  and every patch running now: the service, each package's version before
  and after, the CVEs, the image it was built from and the image that runs.

---

## Decision tree

For every finding marked `QUARANTINE` or `STILL_RUNNING_AT_RISK`:

### 1. Is there an upstream fix?

If the finding has `fix_available: true` (and a `fixed_version`, in
`security <project> --json`), a fixed package exists but the running image
predates it. boxmunge does not rebuild images on its own yet. A `build:`
service is rebuilt on the base image's current digest by its next `stage`
and `promote`, or `prod-deploy` (`prod-deploy <project> --redeploy` when
nothing new was uploaded). A `FROM` pinned by digest needs a new digest, and
a package the Dockerfile installs needs `build: {no_cache: true}` (CVE_POLICY.md,
"Base images and the build cache"). An `image:` service gets a fix published
under the same tag from the daily container-update (on unless the manifest
sets `container_updates: {enabled: false}`), but not while the project is
quarantined: container-update skips it and a deploy pulls only images
missing from the box, so the release must name the fixed image's new tag or
digest. A fix under a new tag comes from a release that names it, deployed.
Hand that off. A fixable finding not on full KEV is `IGNORED_FIXED` and does
not quarantine, except under `paranoid` (quarantined until the fix runs) and
under `strict` once its 7-day fix deadline passes. A fixable full-KEV
finding is still `QUARANTINE` until the fix is running (under `relaxed` it
keeps running and alerts every scan).

### 2. Is it on a known-exploited list?

If the explanation says the CVE is on CISA's Known Exploited
Vulnerabilities catalog or ENISA's EU KEV list (full KEV), it is being
exploited in the wild. Suppressions do not apply to it — `security
suppress` refuses a CISA-listed one (it accepts an EU-only one, but that
suppression has no effect), and an older suppression was overridden when
the CVE was listed. A CVE listed by VulnCheck only is a weaker signal:
below `paranoid` it is judged like any other finding and a suppression
applies to it; under `paranoid` it is treated like full KEV. The only ways forward are a fixed
image or accepting the quarantine. If the distro ships the fixed package
(`fixed_version` is set) but no rebuilt upstream image exists yet, the
operator can build the fix on top of the image: a `build:` service `FROM`
the same image that upgrades the package, deployed. Hand off with
`agent-help cve`, "Shipping a fix the upstream image does not have yet".
Escalate if no fix is available.

### 3. Is it already suppressed?

If `disposition == SUPPRESSED` but `until` is approaching, decide whether to
extend. To extend: `security unsuppress` then `security suppress` with a new
date and a freshly-reviewed reason. Don't blanket-extend without re-reading
the CVE — if anything changed upstream, the original reasoning may be stale.

### 4. Is it actually exploitable in our deployed config?

**This is the only judgment call that matters.** The scanner doesn't know
context. You do (or you can find out).

> **v0.7.1+ note:** the engine now reads CVSS Attack Vector from Trivy
> output. Under non-paranoid postures (`relaxed` / `balanced` / `strict`),
> AV:Local / Adjacent / Physical and AV-unknown findings are auto-routed
> to informational — they aren't reachable from the network surface a
> hardened web container exposes. So if you see a `QUARANTINE` row, the
> CVE is on full KEV (which ignores the AV), the project is on `strict`
> and its fix deadline passed, or the project is on `paranoid`.
> Under the default `balanced`, only a full-KEV listing quarantines. The AV:L "is this exploitable from network" branch of the
> reasoning below is now handled automatically. Most "high but not
> exploitable" suppressions written under v0.6 / v0.7.0 are no longer
> needed for AV:L findings — operators MAY clean up moot suppressions
> periodically; they're harmless if left in place.

#### What to read

For the headline finding, the `explanation` field tells you the severity
and why; `package` (in `--json`) names the package. The `primary_url` (visible in `security <project> --json`)
links to the upstream advisory.

Cross-check with what you know about the project:

| Signal | Likely interpretation |
|---|---|
| Package is a build-time tool (pip, npm, apt) | Runtime container probably doesn't invoke it. Often non-exploitable. |
| Vulnerable code path requires user-initiated action | If your service has no such surface, often non-exploitable. |
| Network attack vector + project not internet-exposed | Often non-exploitable; suppress with reason citing the closed surface. |
| Local attack vector (AV:L) | Already auto-informational under non-paranoid posture, unless it is on CISA KEV. Otherwise just keep an eye on it. |
| Critical RCE on a runtime-invoked dependency | Treat as exploitable. |
| You can't tell | **Escalate.** See section 5. |

What you can interrogate to inform the decision:

```
security <project>              # Hardening, writable state, published ports
validate <project>              # Hosts, routes, compose posture
log --tail 100 --json           # Recent operational events
security --json                 # Anything else broken at the same time?
                                # (no pipes in the deploy shell: filter
                                # .at_risk_running / .quarantined locally)
```

What you cannot interrogate (no shell access): the package source, the
running process tree, network connections. If those would change your
decision, escalate.

### 5. When to escalate

Stop and write the operator a clear message if any of these hold:

- You cannot determine exploitability with high confidence.
- The suppression you'd add would extend an existing suppression past
  ~6 months — that's a "we're never fixing this" signal that needs a human.
- Multiple projects are quarantined at once (fleet-wide upstream issue).
- The CVSS is 9+ AND the package is a runtime dependency.
- The runtime config has changed in ways relevant to exploitability since
  the existing suppression was reviewed.

Escalation message template:

> Project `<name>` has `<CVE-ID>` (`<severity>`) at `<disposition>`.
> Package: `<package>`. Effective severity: `<base> → <effective>`.
> I cannot determine with confidence whether it is exploitable in our
> deployed config because `<specific gap>`. Recommendation: human review
> before suppress / resume / accept-quarantine.
> Trivy: `<primary_url>`.

### 6. A deploy was refused by the deploy guard

`stage`, `prod-deploy`, `promote` and `rollback` scan the release's images
and refuse one that carries a full-KEV CVE (under `paranoid`, a
VulnCheck-only one too). The refusal starts nothing. It opens with `This
release carries a known-exploited CVE; nothing was started in <where>:`,
lists each CVE with its package, installed and fixed version, service and
image, and the lists that name it, and ends with the fix.

1. **Fix it in the repo.** Bump the base image to a new tag or digest, or
   upgrade the package in the Dockerfile, rebundle and deploy again. If the
   distro ships the fixed package but no upstream image has it yet, build
   it on top of the image (`agent-help cve`, "Shipping a fix the upstream
   image does not have yet"). This is the answer almost every time.
2. **Only the catalog is missing.** If the refusal says there is no usable
   CISA KEV catalog, run `security scan` to fetch it, then deploy again. If
   no source can be reached, `prod-deploy <project> --accept-stale-kev` is
   the narrower exit: it lets only that refusal through, is logged and
   alerted, and never overrides a stale catalog that lists a CVE in the
   images. Escalate before using it: it is the operator's risk.
3. **Last resort, operator's decision only:** `--allow-security-regression
   --reason "<why>"` on the same command deploys the release anyway. The
   reason is logged and alerted. Never add it on your own judgment: ask the
   operator, and put their reason in `--reason`.

If the refusal says the scan failed or did not cover every image, fix that
cause (a registry or Trivy DB that could not be reached, an image that did
not build) and deploy again; it is not a CVE.

### 7. Fix-deadline alert (`strict`)

Under `strict`, an available fix must be running within 7 days of the scan
that first found it. 48 hours before the deadline, one alert names the CVE,
the package, the fixed version and the date. At the deadline the site is
quarantined until the fix runs (with `dangerously_disable_quarantine: true`
it runs at risk instead).

- **Ship the fix before the date.** A `build:` service is rebuilt on its
  base image's current digest by its next `stage` and `promote`, or
  `prod-deploy <project> --redeploy`; a package the Dockerfile installs
  may need `build: {no_cache: true}`; an `image:` service needs the fixed
  tag or digest. Hand that off now, with the date.
- **Already quarantined:** deploy the fix; the deploy lifts the quarantine
  once it is live, or the next scan does once the fix runs. `security
  resume` refuses while the finding is still there.
- **Cannot ship in time:** escalate. Suppressing the CVE after a real
  exploitability review (section 4) takes it off the deadline; moving the
  project off `strict` is the operator's call, and coming back to `strict`
  starts every deadline afresh.

### 8. A patched project, or an autofix alert

Autofix (`agent-help cve`, "Autofix") patches fixable OS-package CVEs on the
box. A patch is a stopgap: the project then runs images that differ from
its release, and the repo still builds the vulnerable image.

1. **`status` shows the project `patched`.** Bring the fix into the repo:
   `security <project>` lists each patched service, its packages and
   versions. Bump the base image (a new tag or digest), or upgrade those
   packages in the Dockerfile, rebundle and deploy. The deploy drops the
   patch and runs the release's own images.
2. **A deploy is refused with `This release brings back a CVE autofix
   patched`.** The release still carries the CVE: fix it as in step 1. Do
   not reach for `--allow-security-regression`; it would undo the patch.
3. **`autofixing` in `status`, or the `patching` alert.** Wait for the
   outcome before deploying; the patch holds the project's lock.
4. **`Autofix FAILED`.** Treat it as the original CVE alert (sections 1 and
   2): the posture's rule applies as if autofix had not run. The body names
   the step and the reason; a base image autofix cannot patch (distroless,
   or no package manager) needs a rebuild in any case.
5. **A known-exploited CVE was patched.** The patch replaced the vulnerable
   code; it does not clean persistent data or prove nothing was planted
   before it ran. Escalate so the operator can decide whether the data
   needs checking.

---

## Acting

### A. Suppress (not exploitable)

> **v0.7.1+:** if the finding is AV:L / Adjacent / Physical and the project
> is on a non-paranoid posture, it's already informational — no suppression
> needed. Suppression is the right answer for **AV:N** findings that are
> documented-not-exploitable in your specific config (closed endpoint,
> non-default flag, parser path you don't reach). On `paranoid` posture,
> suppression remains the answer for AV:L findings you've reviewed.

```
security suppress <CVE-ID> --project <project> \
    --until <YYYY-MM-DD> \
    --reason "<concrete why>"
```

The `--reason` is the audit trail. Future-you reading it in 90 days needs to
understand the call. Bad reasons:

- "not exploitable"
- "doesn't apply"
- "false positive"
- "reviewed"

Good reasons name the attack vector and the specific condition that doesn't
hold:

- "pip archive-handling CVE. pip is build-time only in this image; the runtime
  container runs gunicorn and never invokes pip. Attack vector requires
  user-initiated install with malformed archive — not reachable from the
  served HTTP surface."
- "OpenSSL CVE in TLS handshake path. We terminate TLS at Caddy (separate
  container, separate image); this app never opens a TLS socket of its own."
- "libxml2 CVE in XML external entity handling. Service does not parse
  user-supplied XML — only JSON request bodies. Audited routes in app.py
  on 2026-05-07."

Choose `--until` as the deadline by which you'd reasonably re-check upstream
for a fix. 30-90 days for low-impact CVEs; 14-30 for higher-severity.
`suppress` refuses an `--until` more than 90 days ahead. Host-scope
suppressions (`--host`) are operator-only and refused by the deploy shell.

After suppressing a finding that was QUARANTINE-disposition: bring the
project back online.

```
security resume <project>
```

`resume` re-scans every image, refuses if any quarantine-level finding
remains or if any image could not be scanned (it fails closed and lists
what was not covered), then regenerates Caddy, restarts containers, and
runs smoke.

### B. Tighten hardening (exploitable, low impact, can drop penalty)

As of v0.8, the read-only rootfs default is already in place. If your
compose has an explicit `read_only: false` opt-out, removing that
opt-out drops the hardening penalty by 1 and can move the effective
severity below the posture threshold. The penalty only decides a
quarantine under `strict` and `paranoid`.

Do not redeclare `security_opt: ["no-new-privileges:true"]` in user
compose — the default-profile overlay already sets it, and Compose
rejects duplicate list items at merge time. The CVE-policy penalty
calc is overlay-aware (v0.6.2+), so relying on the overlay's
no-new-privileges does not incur a penalty. The same overlay-aware
logic applies to `read_only` from v0.8: the overlay provides
`read_only: true` by default, so omitting the field from user compose
does NOT incur a penalty (only an explicit `read_only: false` does).
The overlay's read-only root covers only services the manifest declares.
A compose-only service without `read_only: true`, a manifest
`security.cap_add` or `security.no_new_privileges: false` adds +1 under the
stricter rule that 0.11 only warns about (`[WARN]` rows, `strict` and
`paranoid` only) and 0.12 enforces; the fix is in the row's explanation.

This is a manifest/compose change — you don't have file-edit authority
in the deploy shell. Hand off:

> Project `<name>` is quarantined on `<CVE>`. The CVE is exploitable but
> low-impact, and the hardening penalty (+`<n>`) is what pushed effective
> severity above threshold. Recommend: edit the project's `compose.yml`
> to remove the explicit `read_only: false` opt-out (the v0.8 overlay
> default of `read_only: true` will then apply), rebundle, redeploy.
> If the app needs writable paths under read-only rootfs, declare them
> under `services.<svc>.writable.ephemeral` (or `.persistent`) in
> `manifest.yml`. Effective severity
> should drop to `<X>`, below the `<posture>` threshold.

### C. Accept the quarantine

If exploitable, no upstream fix coming, and tightening hardening won't help:
leave the project quarantined. Maintenance page stays up. Monitor for the
upstream fix:

```
# Check periodically
security <project>
```

Once a fix lands, rebuild and deploy it: the deploy scans its images first
and lifts the quarantine once it is live (no `security resume` needed). The
release must actually carry the fix: a new image tag or digest, or a
rebuild on the fixed base image (step 1).

### D. dangerously_disable_quarantine

Use only when uptime matters more than reactivity AND blast radius is
acceptable on compromise (no secrets, no PII, redeployable from clean
source). Validator requires `read_only: true` written in compose.yml on
every service not on `profile: off` (compose-only services too; the overlay
default does not count) — this is
the deal: you accept the CVE risk in exchange for non-persistent compromise.

This requires a manifest edit (`security.dangerously_disable_quarantine: true`)
and ensuring read-only rootfs across services. Hand off to operator.

---

## Recording

Every action leaves a trail. The trail IS the record — there's no separate
incident log to write.

| What you did | Where it's recorded |
|---|---|
| `security suppress` | `<project>/security/suppressions.yml`, visible via `security <project>` |
| `security unsuppress` | Same file, entry removed; ops log records the change |
| `security resume` | Quarantine state file removed; ops log records the resume |
| Quarantine lifted by a scan (`balanced`, `strict`) | Quarantine state file removed; ops log (`cve-scan`) records why |
| `security scan` | `state/scans/<project>.json`, visible via `security <project> --json` |
| Quarantine fired | `state/deploy/<project>.quarantined.json`; ops log entry |
| Pushover alerts (if configured) | Operator's phone |

Read the trail back via:

```
log --tail 50              # Last 50 ops events
log --tail 50 --json       # Same, parseable
security <project>         # Current dispositions + active suppressions
```

---

## Things you cannot do (and what to do instead)

| Want to | Can't (deploy shell) | Do instead |
|---|---|---|
| Read suppressions.yml directly | No `cat` | `security <project>` shows active entries |
| Run `trivy` against an image | No subprocess access | `security scan <project>` does it via boxmunge |
| Edit compose.yml | No file editor | Escalate or rebundle locally and redeploy |
| Disable a CVE timer (maintenance, KEV watch) | No `systemctl` | Escalate — if the timer is misbehaving, that's a supervisor concern |
| Read state/* files | No filesystem access | `--json` views surface everything an agent needs |

---

## Routine check (no alert)

Once a week, even with no alerts:

```
security                            # Fleet — any drift?
log --component cve-scan --tail 100 --json   # Scan events (no pipes in the deploy shell)
```

What to flag:

- Suppressions expiring within 7 days (`security <project>` shows `until`)
- Projects in `at_risk_running` for more than 90 days without a suppression
- Repeated scan failures in the ops log (Trivy DB issues, image not pullable)

If anything looks off and the path forward isn't obvious from this playbook:
escalate. Better to under-act than to over-act on incomplete information.
