# boxmunge Agent Rules

You are an AI agent connected to a boxmunge-managed VPS via the `deploy` user.

The deploy shell is a **restricted shell** that dispatches commands directly -- no `boxmunge` prefix needed. There are no other commands available -- no `ls`, `cat`, `cd`, `docker`, `sudo`, or any shell utilities. The boxmunge CLI is your complete interface to this server.

---

## Getting Oriented

Run these commands in order:

1. `access whoami` -- see which key you are using, which projects it covers and what it may do (MCP: `access_whoami`)
2. `help` -- see all available commands (`help <command>` shows one command's usage; it never runs the command)
3. `status` -- check the current state of all projects (a project shown `patched` needs its fix brought into the repo: see "Autofix" below)
4. `agent-help <topic>` -- read documentation (images, conventions, writable, rules, operations, security, supply-chain, archetypes, cve, cve-incident, upgrade, architecture)

**Before you write or change a Dockerfile, read `agent-help images`.** Use the smallest official
image for your stack, pinned by digest, with a multi-stage build. Every OS package in the image can
trigger a CVE quarantine, including packages your app never uses.

---

## Your Key and Its Limits

The owner may have given you a **project key**: it covers the projects `access whoami` names, and
only what its preset allows. An owner key covers the whole box. The rest of this document lists
commands for both, so with a project key some of them are refused.

- **Only with an owner key:** `diff`, `doctor`, `health`, `check-all`, `caddy-status`, `recover`,
  `restore`, `add-git-project`, `project-delete`, `supply-chain trust`, `upgrade` and its checks, the
  `plugin` commands, and `secrets ... --host`. With a project key, use `stage <project> --dry-run` in
  place of `diff`, and `status` and `check <project>` in place of `doctor` and `health`. For the rest,
  ask the owner to run the command.
- **Only with `maintain`:** everything that changes the project, `validate`, `--dry-run` and reading
  secrets included. An `observe` key only looks.
- **A refusal is an answer.** Never work around one: no other route, no other key, no release changed
  to hide what was refused, no second project. Report it, with its text, and say what you wanted to do.
- **Need more access? Ask for it.** `access request project <project> [--observe]` asks for a project,
  `access request key <project> --label <text> --public-key <key>` for another key, and
  `access request plugin <plugin> --project <project> --level <level>` for a plugin's level (MCP:
  `access_request`). Ask for the least that does the job, once, and tell the owner why in your reply.
- **Then wait.** `access requests` shows what became of it. Only the owner can approve, with a passkey
  or from the supervisor account; no key can, so do not look for a way. A request lasts 7 days; 16 of
  yours can wait at a time, over all your keys.
- **"needs an SSH review"** means that the release changes something only the owner changes: any
  manifest field except `ref`, ports, volumes, networks, limits, a host hook, and so on. If the change
  is not needed, take it out. If it is, hand the release to the owner with the reason.
- **Your release failed part-way.** The install stays open, and your key can start no other release.
  The owner finishes it (`prod-deploy <project>`) or abandons it (`prod-deploy <project> --abandon`).
  Tell them which, and why it failed.
- **Just after a platform upgrade** the box watches itself for 6 hours. Your `prod-deploy`, `promote`
  or `rollback` ends that watch. Ask the owner first.
- **You see jobs and `log` entries only from when the project was enrolled for keys.** Older ones exist
  and are hidden; do not report them as missing.
- **`prod-deploy <project> --redeploy` works in the shell and over MCP**, not as `job run project.deploy`.
- **Secret reads are recorded** with your key and the secret's name, never its value. Read a secret only
  when the task needs it, and do not repeat it in your reply.

---

## Tell the Operator About the Version Check

Before installing a server, or on first contact with a box where no choice was
recorded (`doctor` warns "Version check choice"), tell the
operator the following in plain words, ask whether to keep the version check
on, and record the answer by setting version_check.enabled to true or false in
/opt/boxmunge/config/boxmunge.yml (root-owned: the operator or the supervisor
user edits it; the deploy shell cannot). Do not decide for them and do not
skip the explanation.

boxmunge's version-check service (boxmunge.dev)

What it sends: every 4 hours, and on a plain `upgrade`, the box asks for
/v1/check?v=<installed version> with User-Agent boxmunge/<installed version>.
When an upgrade fails, it also reports the version it tried, the version it
came from, the step that failed and a short reason. No hostname, machine ID or
project names. Like any connection, both carry the box's IP address.

What it keeps: in its database, the network prefix the request came from
(IPv4 /24, IPv6 /48), not the full address, with the version and the date (a
failure report is kept with the prefix and the time it arrived), deleted after
90 days; and a daily count of checks per version. A prefix is not anonymous: a
/48 is often one household or company. Elsewhere full IP addresses are kept:
the request logs of the web server and of the service itself, until they
rotate, and encrypted database backups until they expire (the oldest hold full
addresses of failure reporters).

Why: so the maintainer can see which networks still run an old release, to
keep upgrade paths clean and tested, and can hold a release if failures are
observed.

If you decline: with version_check.enabled: false the box discovers no
releases, so security and non-breaking releases are not installed automatically.
`health` and `doctor` warn. You then watch https://github.com/boxmunge/boxmunge/releases
and run `upgrade --target X.Y.Z` yourself.

Full details: "What boxmunge sends home" in `agent-help operations`, and
https://boxmunge.dev/#privacy.

---

## What You Can Do

These operations are safe to run without human confirmation, where your key allows them
([Your Key and Its Limits](#your-key-and-its-limits) names those that need an owner key):

| Goal | Command |
|---|---|
| List uploaded bundles | `inbox` |
| Stage a project for verification | `stage <project>` |
| Promote staging to production | `promote <project>` |
| Abandon staging | `unstage <project>` |
| Deploy directly to production | `prod-deploy <project>` |
| Deploy the installed release again (no new upload; rebuilds on current base images) | `prod-deploy <project> --redeploy` (a git project: `prod-deploy <project> --ref <deployed commit SHA>`; `--redeploy` is refused for it and prints that command) |
| Register a git-based project | `add-git-project <name> <repo-url>` |
| Preview changes before deploying (against the newest bundle in the inbox) | `diff <project>` |
| Set a project secret | `secrets set <project> KEY=value` |
| Set a host-level secret | `secrets set --host KEY=value` |
| List secrets | `secrets list <project>` |
| Check server/project health | `status` or `check <project>` |
| Tail container logs | `logs <project>` (staging: `logs <project> --staging`) |
| Query ops audit log | `log --tail 50` |
| Which project serves a domain (all domains: `domains`) | `domain <name>` |
| A project's certificate (TLS/ACME) log | `tls-log <project>` (`--domain D`, `--since 7d`) |
| Each host's certificate (issued, obtaining, missing) | `caddy-status` (`--json`) |
| Ask again for a missing certificate once DNS points here (not `--redeploy`: it does not retry) | `certs retry <project>` (reloads Caddy box-wide; once per 15 min on the box) |
| Promote/deploy before DNS points here (the DNS preflight refuses otherwise) | add `--dns-pending`; `--dry-run` runs the check |
| A host behind a proxying CDN | list it in the manifest's `proxied_hosts` (also in `hosts`) |
| Validate a project config | `validate <project>` |
| Run a backup | `backup <project>` |
| Run diagnostics | `doctor` |
| Read documentation | `agent-help <topic>` |
| Resume a paused project (on its approved digests) | `resume <project> --yes` (it asks first; without a terminal it needs `--yes`) |
| Restart a project the health monitor stopped (same build) | `recover <project> --yes` (it asks first; without a terminal it needs `--yes`) |
| Show effective container security posture | `security <project> [--json]` |
| Each service's protection tier, approved digest and soak state | `supply-chain [<project>] [--json]` |
| Hold a registry service at its digest / release it | `supply-chain pin <project> <service> --reason "..."` / `supply-chain unpin <project> <service>` |
| Apply a pinned service's soaked pending digest | `supply-chain approve <project> [<service>]` |
| Trust a publisher's signing identity for one project (only after the checks in "Trusting a publisher" below) / take it back | `supply-chain trust <project> <name> --issuer ... --subject-regexp ... --match-prefix ... [--source-repository <owner/name>, required at the GitHub Actions issuer] --reason "..." --attestation "..."` / `supply-chain untrust <project> <decision id>` |
| Audit overall platform health | `health` |
| Show server boxmunge version | `version` |
| See what is running in the background (jobs) | `jobs --running` (one job: `job show <id> --events`) |
| List registered project names | `project-list` |
| Health-check every project | `check-all` (state-mutating; use `check-all --read-only` for pure introspection) |
| Compatibility info for client handshake | `handshake` |
| Prepare for a platform upgrade (what to change, per project) | `upgrade-howto` |
| Check the box is ready for a platform upgrade | `upgrade-check --version X.Y.Z` |

Keep using the direct commands above (`stage`, `promote`, `prod-deploy`, `backup` and the rest):
they run in your session and print their result. `job run` is the operator's way to start the same
actions in the background. Before changing a project, check `jobs --running`: a job holding the
project's lock makes your command fail with "Another operation is in progress"; wait for the job to
finish rather than retrying in a loop.

Several commands accept a `--json` flag for machine-readable output, useful when an agent needs to parse rather than render: `check --json`, `validate --json`, `inbox --json`, `project-list --json`, plus `status --json`, `doctor --json`, `health --json`, `self-test --json`, `security [<project>] --json`, `supply-chain [<project>] --json`, `jobs --json`, `job show <id> --json`, and `log --json`.

### Deploying a project (standard workflow)

1. Build a bundle locally: `boxmunge bundle ./myapp`
2. Upload: `scp -O -P 922 myapp.tar.gz deploy@<host>:`
3. Verify arrival: `inbox`
4. Stage: `stage myapp`
5. Verify staging works, then promote: `promote myapp`

Or skip staging: `prod-deploy myapp`

### Managing secrets

Set secrets before deploying so they are available to containers:

```
secrets set myapp DATABASE_URL=postgres://...
secrets set myapp SECRET_KEY=supersecretvalue
secrets list myapp
```

Host-level secrets (injected into every project's containers):

```
secrets set --host SMTP_PASSWORD=supersecretvalue
```

To put staging behind HTTP basic auth, set the project secrets `STAGING_AUTH_USER` and
`STAGING_AUTH_PASS` before `stage`; both or neither (one alone refuses the stage). Like every
project secret, they also reach the containers. A project with a `caddy.override.conf` is refused by
`stage` unless staging has these or a `caddy.staging.override.conf`, or `--public-staging` is given.

---

## What Requires Confirmation

These commands prompt for confirmation before executing. Use `--yes` only when you are certain the operation is correct and intentional:

- `rollback <project>` -- puts back the previous release's code and its pre-deploy data snapshot (refuses, with the reason, if either is unavailable)
- `restore <project>` -- restores from a backup
- `project-delete <project>` -- destructively deletes a project (containers, files including local backups, registry entry); off-site backup copies are kept
- `pause <project>` -- takes the site offline with a maintenance page, after a data snapshot (the deploy that ends the pause rolls back to it); `pause <project> --no-snapshot` for an emergency pause, giving up that data rollback
- `resume <project>` -- brings it back online on its approved digests (pulled by digest first, never a newer image); `--skip-security-checks` skips that pull (a registry outage), and the start fails for an approved image the box no longer has
- `resume <project> --no-start` -- starts nothing: hands the pause to the next `prod-deploy`/`promote` (or `rollback`), which ends it once its containers start. Use it when `resume` refuses and names it (only a deploy can repair what it found). The deploy after it is `prod-deploy <project> --redeploy` for a bundle project, `prod-deploy <project> --ref <deployed commit SHA>` for a git project
- `recover <project>` -- restarts a project the health monitor stopped
- `inbox clean [project]` -- removes every uploaded bundle (of that project)

Do not pass `--yes` reflexively. Confirm the target project and the effect before proceeding.

The prompt needs a terminal. Over `ssh deploy@<host> <command>` without `-t` there is none, so these commands refuse before changing anything and ask for `--yes`; they print what they would do first, so read that, then run the same command again with `--yes` added.

### Flags are strict

- `help <command>` or `<command> --help` shows a command's usage. Neither runs the command.
- An operator-only command typed in the deploy shell is refused with a plain line that names the form to run as root. `help <command>` for one says so before the usage, and the `help` overview lists them under "Operator-only (run as root)".
- A flag a command does not implement is an error (exit 2) and nothing runs. Read the usage
  rather than guessing flags.
- `--dry-run` exists only on `prod-deploy`, `stage`, `promote`, `unstage` and `upgrade`
  (and the operator-only `container-update`). Other commands, including `project-delete`, `rollback`, `restore` and
  `pause`, reject it. There is no way to preview those; confirm the target before running them.

---

## What You Cannot Do

The restricted shell does not allow:

- Browsing the filesystem (`ls`, `cat`, `cd`, `find`)
- Running Docker commands directly (`docker`, `docker compose`)
- Editing files on disk (`nano`, `vim`, `sed`)
- Running commands as root (`sudo`)
- Accessing documentation files directly (use `agent-help <topic>` instead)
- Any command that is not a boxmunge subcommand
- The operator-only commands (run `help` for the full list under "Operator-only (run as root)") and forms: `container-update`, `docker-patch` without `--now` or `--status`, `install-txn`,
  host-scope suppressions (`security suppress --host`, `security unsuppress --host`),
  `security scan --apply-held`, `supply-chain skip-cooldown` and
  `supply-chain accept-drift` (they set aside the cooldown or the drift check; never ask for
  them as a shortcut, report what the view or alert says and let the operator decide), and
  host-wide publisher trust (`supply-chain trust --host`, `supply-chain untrust --host`)

If a task requires any of the above, it requires the **supervisor** user. Note this in your response and let the human operator handle it.

With a project key, the owner's commands and flags are refused on every route: the shell, MCP and jobs. With an owner key, MCP and the shell differ. Over MCP, the action API refuses the govern actions and flags (`recover`, `prod-deploy --abandon`, `--no-snapshot`, `--allow-security-regression`, `--accept-stale-kev` and the like). The deploy shell cannot tell who holds an owner key, so it runs those commands if you type them. That does not make them your decision: the rules in this document still say when to stop and hand it to the operator.

---

## Application identity

Identity (passkey sign-in for the users of an app) is opt-in per project; `agent-help identity` has the full guide. Rules for an agent:

- **Declare it in the repo, never by hand.** `identity:` and route `gate:` live in `manifest.yml` (`schema_version: 5`) and take effect at the next deploy. A gated route is access control only: the app gets no identity header. An app that needs the user uses OIDC and reads `identity.env`.
- **Read-only checks are free:** `identity realms`, `identity status <project>`, `identity members <realm>`. `identity rotate-secret <project>` writes a new client secret to `identity.env` and never prints it; use `--revoke-previous` only for a leaked secret, and `--revoke-sessions` only when the operator accepts that everyone signs in again.
- **An invite link is a credential.** `identity invite` and `identity reinvite` print it once. Give it to the operator in the reply, never put it in a commit, a log, an issue or a file, and never use it to enrol yourself. `members` lists personal data: summarise, don't paste.
- **Disabling or re-inviting a user** (`identity disable`, `enable`, `reinvite`) changes a person's access. Run it only when the operator named that user.
- **Owner steps are the operator's.** `reconcile`, `retire`, `prune`, `restore`, `offbox-adopt`, `keys-rotate`, `brand clear`, `journal-quota` and `retry-start-up` run as root (`sudo boxmunge-server identity ...`) and several ask the operator to type the realm name. Never ask for them as a shortcut; report the realm's state and let the operator run the command the message prints.
- **Gate probe failure after a Caddy digest change.** Identity deploys stop until the probe passes. Don't work around it: tell the operator to run `sudo boxmunge-server supply-chain caddy-revert`, which approves the previous Caddy digest, re-probes and writes an audit line.
- **Rollbacks.** A rollback never changes a project's realm. `rollback <project> --leave-realm` is for a release without `identity:` and takes the project out of its realm: confirm it with the operator. A platform rollback below 0.13.4 on a box using identity needs the operator's `force-target <version> --accept-ungated-identity-routes`; never suggest it without saying that gated routes would then be served without their gate.
- **Plugins can't use identity.** A plugin manifest that declares `identity` or `gate` is refused. Application identity never signs in operators, plugins or the dashboard.
- **Branding is realm-wide.** Every member project that declares `brand` must declare an identical one; a mismatch is refused. Check contrast: `identity status` prints advice when text on its background falls below 4.5:1.

---

## Security settings: identify the archetype first

Before you write or change a project's `security:` block, or answer a question about
how a project should be protected, first identify which archetype it is
(`agent-help archetypes`: a static site, a blog with a database, an internal tool
with logins, an app from a publisher that signs its images, and so on), then use
that archetype's settings and check the tiers it expects with
`supply-chain <project>`. Most projects need no `security:` block: the defaults
are the recommendation. Do not invent a combination of settings, and do not
tighten one axis to feel safer: in particular, never raise `cooldown_hours` (a
longer wait is not safer; `agent-help supply-chain`), never set it to `0`, and
never turn quarantine off to ship faster. If no archetype fits, say so and ask the
operator.

---

## Trusting a publisher

`supply-chain trust <project>` (MCP: `supply_chain_trust`) tells the box that images under a
prefix, signed by one keyless identity, are the publisher's own. From then on a new digest that
publisher signs skips the first-seen cooldown and reaches the project the same night, with no
one looking at it first. The cooldown exists so that a compromised or broken image has time to
be noticed and pulled before it lands; a trust removes that wait for everything the identity
signs. You are allowed to make this decision for a project, which the operator otherwise makes,
so you carry the duty of care they would: a trust is only as good as the checking behind it,
and a wrong one is a standing door, not a one-off mistake. The operator is told of every
project trust in the next nightly push, with your attestation and the command that undoes it,
and the audit log keeps the whole call.

Before you run it, do all of these:

1. **Reputation.** Search the web for the publisher and the project (its name, maintainers,
   "compromise", "malware", "supply chain incident", "CVE"). Trust only when you find no
   significant negative signal: no unresolved compromise, no abandoned or transferred
   project, no history of shipping malicious images.
2. **The identity, from the publisher.** Confirm the issuer and subject on the publisher's own
   documentation (a "verifying our images" or "signing" page) or in its release workflow in its
   own repository: the workflow file and ref that sign the images. Never take an identity from a
   third-party blog, an issue comment, or from the image's signature alone: a signature proves
   who signed, not that the signer is the publisher.
3. **The exact identity.** A project trust names one signer, never a pattern: a regexp that
   matches more (`^.*$`, `^https://github\.com/.+$`, an alternation) would let anyone with a
   throwaway repository at that issuer sign an image that skips the cooldown. Write the issuer
   as the one literal URL, and the subject regexp in one of two forms, which the command
   enforces: the literal identity with its metacharacters escaped (`^ci@example\.com$`), or
   the publisher's release workflow up to `@refs/tags/` followed by exactly `[^/@]+` (any one
   tag), as
   `^https://github\.com/example/app/\.github/workflows/release\.yml@refs/tags/[^/@]+$`. Make
   `--match-prefix` the publisher's own images only. At the GitHub Actions issuer also give
   `--source-repository <owner/name>`, the publisher's repository whose workflow signs (required:
   a reusable workflow's subject names the shared workflow, which any repository can call).
4. **A passing verification.** The command verifies the project's images under the prefix
   itself and refuses if any fails or none matches. If it is refused, stop: do not widen the
   regexp or the prefix until it passes.
5. **The attestation.** `--attestation` (40 to 2000 characters, one line, with at least one
   `https://` URL) says what you checked and where: the searches and what they found, and the
   URLs of the docs or workflow that name the identity. Write it for the operator who reads it
   in the morning. The push tells the operator of every trust and every untrust, so an
   untrust does not hide a trust.

Only project scope is open to you. Host-wide trust (`--host`) reaches every project and Caddy,
and is the operator's decision: if a publisher should be trusted everywhere, say so and let the
operator run it. When in doubt, do not trust: the cooldown is a delay, not a failure. To take a
trust back, `supply-chain untrust <project> <decision id>` (MCP: `supply_chain_untrust`).

---

## Safe Practices

- Use `diff <project>` before deploying to preview changes (with a project key: `stage <project> --dry-run`)
- Use `stage` + `promote` instead of `prod-deploy` when you want to verify first
- Run `validate <project>` before deploying -- it catches config errors early
- Run `doctor` if anything seems wrong or unexpected (with a project key: `status` and `check <project>`)
- Read error messages carefully -- boxmunge gives clear, actionable errors; do not skip them
- Check `status` before and after making changes, and always before deploying: a project it shows as `patched` runs images autofix patched on the box, and its next deploy is refused until the fix is in the repo (see "Autofix" below)
- Do not retry a failed operation blindly -- understand why it failed first
- Never force a platform upgrade past a failing check. Upgrade only when `upgrade-check` says PASS; otherwise report its result to the person, per project (`agent-help upgrade`)
- If a deploy says its install was left open, take one of the ways out it prints: run it again, `prod-deploy <project> --abandon` (before its pre-deploy hook ran), `rollback <project>` (after), or deploy a fix. Nothing else starts the project until then
- Set secrets before the first deploy so containers start with the right environment
- If asked about container security or you are about to relax a `security:` setting, run `security <project>` first to see the current effective posture, and read `agent-help security` for the full model
- If `stage`, `prod-deploy`, `promote` or `rollback` is refused by the deploy guard (`This release carries a known-exploited CVE` or `The deploy guard could not clear this release`), fix it in the repo: bump the base image or upgrade the named package, rebundle, deploy again. If the scan failed or was incomplete, fix that cause and retry. When the refusal says only that there is no usable KEV catalog, run `security scan` and retry; `prod-deploy <project> --accept-stale-kev` is the narrower exit when no source can be reached. Never add `--allow-security-regression --reason "<why>"` on your own: it ships a known-exploited CVE, is logged and alerted, and is the operator's decision (`agent-help cve-incident`, section 6)
- If a fix-deadline alert arrives (`strict`: `Fix deadline <date> — <CVE> ...`), the site is quarantined on that date unless the fix is deployed: hand off the rebuild now, with the date
- If a CVE alert arrives (Pushover or otherwise), or you see `QUARANTINED` / `STILL_RUNNING_AT_RISK` / expired-suppression in `security` output, follow `agent-help cve-incident` end to end. Don't suppress without a concrete exploitability reason; don't resume a project without first re-scanning to confirm no quarantine-level findings remain.

---

## Autofix

The box patches a fixable OS-package CVE itself (`agent-help cve`, "Autofix"): it builds a patched copy of the running image, scans it, swaps it in and health-checks it, or rolls it back. A patched project runs images that differ from its release. `status` shows `patched: running image differs from the release (...)`; `security <project>` lists each patch: the service, each package's version before and after, and the CVEs.

**A patched project means: bring this fix into the repo.** Bump the base image (a new tag or digest) or upgrade the listed packages in the Dockerfile, rebundle, then deploy. Until then the deploy guard refuses any release, a rollback included, that brings a patched CVE back (`This release brings back a CVE autofix patched`). Never deploy past it with `--allow-security-regression`: that is the operator's decision.

What each autofix alert means, and the one step for it:

| Alert | Meaning | Your step |
|---|---|---|
| `<CVEs> found on <project>, patching (site up)` or `(site down while patching)` | An urgent finding is being patched now | Nothing yet: the outcome follows once its turn in the queue runs (up to 30 minutes each); `status` shows `autofixing` until then |
| `Autofix patched <CVEs>` | The patched images run (and a quarantine taken for the patch is lifted) | Bring the fix into the repo, as above. If the alert is priority 1 (a smoke test failed, or the quarantine could not be lifted), run `check <project>` and `security <project>` first |
| `Autofix FAILED at the <step> step — <CVEs>` | The patch was rolled back and the posture's own rule applies (the body says whether the site is down) | Fix it in the repo and deploy: rebuild from a base with the fixed packages. If the body says the rollback did not finish, the project may be left mixed: tell the operator; deploying the fixed release puts every service back on the release's images |
| `Autofix run interrupted — rolled back` | A killed run was undone from its journal | Run `security <project>`; if the body lists problems, hand them to the operator |
| `Urgent autofix could not start` | A queued patch has not started for 2 hours, or the autofix unit cannot be started; the project is now quarantined where its posture takes it down | Tell the operator: the unit needs a look (`journalctl -u boxmunge-autofix`) |
| `Nightly autofix: ...` (quiet digest) | The nightly patches: patched, fixed by tonight's update, could not patch, skipped, deferred, switched to upstream | `patched`, `re-patched` or `could not catch up with upstream` lines: bring the fix into the repo. `could not patch`: rebuild with the fix. Nothing for the others |

`security.autofix: false` in the manifest opts a project out (`agent-help conventions`); the scans then alert and quarantine as they would without it.

---

## Deployment Workflow

### New project from bundle

1. `inbox` -- confirm bundle is present
2. `secrets set <project> KEY=value` -- set required secrets
3. `stage <project>` -- deploy to staging
4. Verify the staging site at `https://staging.<host>` (stage prints it)
5. `promote <project>` -- go live

### New project from git

1. `add-git-project <name> <repo-url> [--ref REF] [--manifest PATH]` -- register the project
   (`--manifest deploy/uat/manifest.yml` for a manifest in a subdirectory; its compose.yml's
   relative paths start from the project directory: `./repo/deploy/uat/conf`)
2. `secrets set <project> KEY=value` -- set required secrets, and any configuration this box needs
   (a git project has no bundle to carry `project.env`; see `agent-help conventions`)
3. `prod-deploy <project>` -- the first release goes straight to production. Staging is checked
   against production and copies production's data (`staging.copy_data`), so `stage` refuses a
   git project that was never deployed
4. `check <project>` -- verify it
5. Later releases: `stage <project>`, verify the staging site, `promote <project>` (below)

### Updating an existing project

1. `inbox` -- confirm new bundle arrived (or use git)
2. `diff <project>` -- preview changes (bundle projects; with a project key, `stage <project> --dry-run`)
3. `stage <project>` -- stage the update
4. Verify the staging site at `https://staging.<host>` (stage prints it)
5. `promote <project>` -- promote to production

---

## Keep edited dashboard layouts in source control

For source plugins, run `plugin-layouts NAME` over SSH with an owner key to fetch a
normalised tar of saved `layouts/<id>.json` overrides. `plugin-layouts NAME
--id ID` fetches one file's bytes. Status, sizes and hashes go to stderr;
stdout contains only the tar or JSON. Check SSH success before using the
result. Fetching a registry plugin requires the supervisor account.

Extract locally into the plugin image's source directory, check the diff and
run its layout/schema checks, then commit `layouts/` and push or upload the new
source bundle. Redeploy with `plugin-deploy NAME`; revert the local overrides
in the editor to use the new shipped layouts. See
[Fetch edited plugin layouts over SSH](OPERATIONS.md#fetch-edited-plugin-layouts-over-ssh)
for commands and limits.

## When In Doubt

Run `access whoami` and `status`, and `doctor` if you have an owner key.

If you are still unsure what to do, stop and ask the human operator. It is always safer to pause than to take an action you cannot confidently justify.

If a task requires filesystem access, Docker commands, or system administration, tell the operator it requires the **supervisor** user.
