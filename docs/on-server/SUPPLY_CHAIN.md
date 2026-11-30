# Supply chain: digests, cooldown, tiers

TL;DR for agents:

- Every registry image runs by a digest the box approved. Your deploys
  (`prod-deploy`, `stage`, `promote`) are never held: they run what the
  release names and approve it.
- Unattended changes (the nightly update, base rebuilds) wait out
  `security.cooldown_hours` (default 24) from when this box first saw the
  digest. Never raise it to be "safer": about a day is the sweet spot, a
  longer wait is not safer, and above 72 is refused (SECURITY.md#cooldown).
- For a new project's security settings, first find its archetype:
  `agent-help archetypes` (PROJECT_ARCHETYPES.md; one line each below).
- `skip-cooldown`, `accept-drift` and host-wide trust are the operator's.
  Report what the view or alert says; never look for a way round.

## The settings

In the manifest's `security:` block, project level:

- `cooldown_hours`: 0-72, default the host's (24 unless `boxmunge.yml` says
  otherwise). A project may only lengthen the host's cooldown: a value below it
  is refused at deploy, naming both. Shortening it, or `0` (off: `cooldown`-tier
  services become `untrusted`; `verified` and `pinned` ones keep their tier), is
  the operator's, in `boxmunge.yml`.
- `update_stance`: `auto` (default) or `manual`. `manual` holds every registry
  service and build base: a registry service's soaked digest waits for
  `supply-chain approve`, a base's for a redeploy.

The other axes (hardening profile, CVE posture, autofix, quarantine opt-out,
runtimes, writable paths) are in SECURITY.md, "The axes".

## Archetypes, in one line each

Static site you build, blog with a database, uptime-first public site, your
own app from source, background worker, unsigned third-party app: no
`security:` block. Logins or personal data: `posture: strict` +
`update_stance: manual`. Payments or secrets: the same, plus digests written in
compose.yml. Publisher that signs its images: a project `supply-chain trust`.

## Tiers (derived, never set)

Tried in this order; the first that applies wins:

1. `built`: a `build:` service or an autofix-patched image; each base shows
   its own tier.
2. `untrusted`: digest drift, not yet identified, or the operator skipped
   the cooldown or accepted a drift.
3. `pinned`: compose.yml names the digest, a pin or the manual stance holds
   it, or container updates are off for it.
4. `verified`: the approved digest's publisher signature verified.
5. `untrusted`: `cooldown_hours: 0`.
6. `cooldown`: a new digest waits out the cooldown, then the nightly applies it.

Docker Official Images (`postgres`, `nginx`, `python`, `caddy`) show `cooldown`:
Docker publishes no signing identity for them. That is expected.

## Decisions

`supply-chain [<project>] [--json]` shows each service's tier, approved digest
and soak state (`soaking`, `soaked`, `pending`, or `moved_on`: the tag moved on
before a digest finished its cooldown, so nothing applies).

| Command | Who | What |
|---|---|---|
| `supply-chain pin <p> <svc> --reason ...` | you | hold a service at its digest (tier `pinned`) |
| `supply-chain unpin <p> <svc>` | you | back under the cooldown |
| `supply-chain approve <p> [<svc>]` | you | apply a held registry service's soaked (or verified) pending digest |
| `supply-chain trust <p> ...` | you, with duties | trust one publisher identity for one project (`verified`) |
| `supply-chain untrust <p> <id>` | you | take a project trust back |
| `supply-chain skip-cooldown`, `accept-drift`, `trust --host` | operator only | set a control aside, or trust for the whole box |

`approve` never skips the cooldown: a digest still soaking is not pending.
Before any `trust`, follow AGENT_RULES.md, "Trusting a publisher" (`agent-help
rules`): reputation checks, the exact identity from the publisher's own docs,
and an attestation with URLs. When in doubt, do not trust: the cooldown is a
delay, not a failure.

## When a CVE fix is waiting

The quarantine never waits for the cooldown, and the cooldown is never skipped
automatically for a fix. Autofix patches OS packages without waiting. A
fixed upstream image waits out the cooldown; a quarantined project gets no
unattended change, so its fix waits for the operator's `skip-cooldown` (the
alert names it). To fix it yourself, deploy a release with the fix: a deploy is
never held. See `agent-help cve`.
