# boxmunge Project Archetypes

Ten common kinds of project, each with the security settings that suit it and the
protection tier each service should show once deployed. Find the closest one, copy
its settings, then check the result with `boxmunge security <project>` and
`boxmunge supply-chain <project>`.

The settings are the axes in SECURITY.md ("The axes"). The tiers are explained in
SECURITY.md ("Protection tiers"): `verified`, `pinned`, `cooldown`, `built`,
`untrusted`. Most projects need no `security:` block at all: the defaults
(`profile: default`, `posture: balanced`, `autofix: true`, `cooldown_hours: 24`,
`update_stance: auto`) are the recommended settings, not a starting point to
tighten.

Each manifest below shows only what differs from a plain project. The rest
(`id`, `project`, `source`, `hosts`, each service's `port`, `routes` and `smoke`)
is as in PROJECT_CONVENTIONS.md. A `security:` block needs `schema_version: 2` or
later, and `writable:` needs 3.

## Before you choose

- **Do not raise `cooldown_hours` for a sensitive project.** Once the community
  has had about a day to spot a bad image, a longer wait mostly keeps a
  published vulnerability running longer (SECURITY.md, "Cooldown"). To
  review changes by hand, use `update_stance: manual`.
- **Do not ask for `cooldown_hours: 0`** to get updates sooner. A project
  cannot set it below the host's (a deploy refuses it); only the operator can,
  for the whole box in `boxmunge.yml`, and every service it covers becomes
  `untrusted`. To take one update early, the operator runs
  `supply-chain skip-cooldown`; to take a release now, deploy it (a deploy is
  never held).
- **Do not reach for `dangerously_disable_quarantine` for uptime.** Under the
  default `balanced`, a site is taken down only for an actively exploited (KEV)
  CVE; everything else alerts.
- **`profile: strict` and `paranoid` are reserved**, refused today. The
  strongest settings available are `posture: strict` or `paranoid` with
  `update_stance: manual`.
- A Docker Official Image (`postgres`, `nginx`, `python`, `caddy`, ...) shows
  `cooldown`, never `verified`: Docker publishes no signing identity for them
  (SECURITY.md, "Verified"). That is the expected tier, not a fault.

## At a glance

| # | Archetype | `security:` | Expected tiers |
|---|---|---|---|
| 1 | Static site you build | none | `built` (base `cooldown`) |
| 2 | Blog or CMS with a database | none | `cooldown`, `cooldown` |
| 3 | Public site where uptime matters most | none | `cooldown` or `built` |
| 4 | Internal tool handling logins or personal data | `posture: strict`, `update_stance: manual` | `pinned` (bases `pinned`) |
| 5 | Third-party app from a publisher that signs its images | none, plus a `supply-chain trust` | `verified` |
| 6 | Third-party app from an unsigned image | none | `cooldown` |
| 7 | Payments or secrets handling | `posture: strict`, `update_stance: manual`, digests in compose.yml | `pinned` |
| 8 | Your own app built from source | none | `built` (bases by their own tier) |
| 9 | Background worker with no public surface | none | as 1, 2 or 6 |
| 10 | Honeypot or deliberately vulnerable service | that service `profile: "off"` with a reason | `cooldown` or `built` |

A service shows `untrusted` until its first deploy records its digest, and later
only for a reason the view names (digest drift, an operator skip or accepted
drift, the cooldown turned off). A floating tag (`:latest`, no tag) is flagged
beside the tier; prefer a version tag.

## 1. Static site you build

A brochure site or documentation: HTML served by nginx or Caddy from a
Dockerfile in the project, no database, no logins.

```yaml
services:
  web:
    writable:
      ephemeral: [/var/cache/nginx, /var/run]
```

```dockerfile
FROM nginx:1.27-alpine
COPY site/ /usr/share/nginx/html/
```

Tiers: `web` is `built`; its base `nginx:1.27-alpine` is `cooldown`. When nginx
publishes a new digest under that tag, the nightly rebuilds the installed release
on it once it has soaked (OPERATIONS.md, "When a base image moves"). Nothing to
set.

## 2. Blog or CMS with a database

A packaged app from Docker Official Images, for example `ghost:5-alpine` with
`postgres:16-alpine`.

```yaml
services:
  ghost:
    writable:
      persistent:
        - name: content
          mount: /var/lib/ghost/content
  db:
    internal: true
    writable:
      external: true      # its data lives in a compose.yml volume
```

Tiers: `ghost` and `db` are both `cooldown`. Declaring `db` gives it a read-only
root filesystem (SECURITY.md, "Services that are not in the manifest"). The
defaults are right: a new digest of either image lands 24 to 48 hours after it
is published, and a KEV CVE in either takes the site down until it is fixed.

## 3. Public site where uptime matters most

A public aggregator or status page whose owner would rather stay up with a known
flaw than go down. This used to call for `dangerously_disable_quarantine`. Under
the default `balanced` it mostly needs nothing: only an actively exploited (KEV)
CVE quarantines, and everything else alerts.

```yaml
# usually nothing; only if even a KEV quarantine is unacceptable:
security:
  posture: relaxed        # a fixable KEV finding alerts every scan instead
```

`dangerously_disable_quarantine: true` is the last step: no quarantine at all,
and every service not on `profile: off` must write `read_only: true` in
compose.yml (CVE_POLICY.md, "dangerously-disable-quarantine"). Tiers are
unchanged: `cooldown` for registry images, `built` for builds. Leave the cooldown
at its default.

## 4. Internal tool handling logins or personal data

An admin panel, an HR or CRM tool: a breach costs more than downtime, and the
owner wants to see each image change before it lands.

```yaml
security:
  posture: strict
  update_stance: manual
```

```yaml
# compose.yml: strict refuses a service that does not write this itself
services:
  app:
    read_only: true
  db:
    read_only: true
    tmpfs: [/tmp, /var/run/postgresql]
```

Tiers: every registry service is `pinned` ("manual update stance"); a build
service is `built` with its bases `pinned`. The nightly still records new
digests and lists each soaked one as pending in its push. `supply-chain approve
<project>` applies a registry service's (an agent may run it); a pending base is
taken by a redeploy (`prod-deploy <project> --redeploy`), since approve takes
registry services only. A digest still in its cooldown is never pending. `strict` alerts from Medium and quarantines an
available fix left undeployed for 7 days (CVE_POLICY.md, "Strict's fix
deadline"). Autofix still patches OS packages under `manual`.

## 5. Third-party app from a publisher that signs its images

A self-hosted app whose publisher signs its images with a keyless (Sigstore)
identity, for example from its GitHub Actions release workflow on `ghcr.io`.

No manifest change. After the first deploy, trust the publisher for this
project, once the checks in AGENT_RULES.md ("Trusting a publisher") are done:

```
supply-chain trust myapp Example --issuer https://token.actions.githubusercontent.com \
    --subject-regexp '^https://github\.com/example/app/\.github/workflows/release\.yml@refs/tags/[^/@]+$' \
    --match-prefix ghcr.io/example/ --source-repository example/app \
    --reason "the app's own images" \
    --attestation "what was checked, and where (URLs)"
```

Tiers: `cooldown` until the trust; `verified` once it is made (it verifies the
approved digests first, and is refused if any fails). From then on a new digest
the publisher signs is applied the same night. A publisher that signs nothing
is archetype 6.

## 6. Third-party app from an unsigned image

A niche app on Docker Hub under a personal or organisation namespace
(`someone/app:1.4`), with no signatures.

No manifest change. Tier: `cooldown`. This is the case the cooldown is for: a
compromised push is likely to be found by its other users before the box takes
it. To move only when you deploy, write the digest in compose.yml
(`image: someone/app:1.4@sha256:...`): the tier is then `pinned` ("the compose
file names the digest"), and fixes arrive only with your next release.

## 7. Payments or secrets handling

A service that handles card data, signs tokens or rotates secrets: the most
friction is acceptable.

```yaml
security:
  posture: strict          # or paranoid: down for any Medium-or-worse finding
  update_stance: manual
```

```yaml
# compose.yml
services:
  vault:
    image: example/vault:1.17@sha256:<64 hex>   # moves only with a release
    read_only: true
```

Tiers: a service whose compose.yml writes its digest is `pinned` ("the compose
file names the digest"); every other registry service is `pinned` ("manual update
stance"). Keep `cooldown_hours` at its default: `manual` already reviews every
change, and a longer cooldown only delays the soaked fixes you approve.
`profile: strict` does not exist yet; keep `profile: default`.

## 8. Your own app built from source

Your own Dockerfile, for example a Python or Node app.

```dockerfile
FROM python:3.13-slim AS build
...
FROM gcr.io/distroless/python3-debian12
COPY --from=build /app /app
```

No manifest change beyond its `writable:` paths. Tiers: the service is `built`,
and each registry base has its own tier: `python:3.13-slim` is `cooldown`; the
Distroless base is `cooldown` after a deploy and `verified` once the nightly
applies a newer digest that Distroless signed (a deploy approves what it builds
on without checking signatures). A `FROM x@sha256:...` base is `pinned` and never
moves until you change it. A moved base rebuilds the installed release once it
has soaked. IMAGES.md says which base to choose.

## 9. Background worker with no public surface

A queue consumer or scheduled job: no port, no routes.

```yaml
services:
  worker:
    internal: true
    writable:
      ephemeral: [/app/cache]
```

Tiers follow its image: `built` for your own build (as 8), `cooldown` for a
registry image (as 2 or 6). The defaults are right; an internal service is not
reachable from outside, but its image updates the same way.

## 10. Honeypot or deliberately vulnerable service

A service meant to be attacked or to demonstrate a flaw.

```yaml
services:
  honeypot:
    security:
      profile: "off"
      reason: "intentional honeypot, see issue #42"
```

Tiers: as its image (`cooldown` or `built`). `profile: "off"` turns off the
container hardening for that service only, and every deploy warns about it; the
supply chain still applies, so the image it runs is still the one the box
approved. If a KEV quarantine would defeat its purpose, add
`security: {dangerously_disable_quarantine: true}` at the project level (every
other service must then write `read_only: true` in compose.yml), and keep it on a
box with nothing else of value.
