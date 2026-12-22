# Deliver a plugin

## Private plugins from source

Keep a private dashboard in your own repository. Root installs it once; the
existing deploy user fetches private Git source with its own SSH key and
`known_hosts`, as for Git projects. Do not put passwords or tokens in the URL.
Private unsigned registry images and private registry credentials are not a
supported install route. The public signed registry route below remains useful
for shared plugins; its public package and keyless signing identity disclose
release metadata.

The selected plugin tree is the Git `--path` subtree, or the bundle's single
top-level directory. It contains `manifest.yml`, `Dockerfile` and all application
files needed by the build. For example:

```text
dashboard/
  manifest.yml
  Dockerfile
  server.py
  static/
```

A minimal `manifest.yml` (the server must listen on port 8000):

```yml
schema_version: 4
project: ops-dashboard
plugin:
  name: ops-dashboard
  api: ">=1.0,<2.0"
  role: ui
  routes: {host: ops}
  version: 1.0.0
  source: {dockerfile: Dockerfile}
build: {network: default}
```

`plugin.source.dockerfile` defaults to `Dockerfile`; `plugin.version` defaults
to `0.0.0+` followed by the first 12 characters of the commit or bundle SHA256.
Schema 4 has no `grant` field. Access belongs to the exposing project and root,
as described in the [access model](../PLUGIN_API.md#project-consent-and-box-policy-in-0131).

An example Dockerfile for this tree is:

```dockerfile
FROM python:3.14-slim
WORKDIR /app
COPY manifest.yml /boxmunge/manifest.yml
COPY server.py /app/server.py
COPY static /app/static
CMD ["python", "/app/server.py"]
```

A base may instead be explicitly digest-pinned (`FROM image:tag@sha256:…`, with
a full digest). The platform records and pins registry bases through its ledger;
you do not maintain a second base manifest. `FROM scratch` and references to
previous build stages are not registry bases. A scratch image must supply a
working executable itself. Build dependencies must be available inside this tree.

**Plugin installs scan every recorded build base, build stages included, not just
the final image.** A base whose files reach the final image gates: the final
stage's `FROM` chain, and every image or stage it copies from (`COPY --from`,
`ADD --from`) or mounts in a `RUN` (`RUN --mount=...,from=`). A quarantine-level
finding there, such as a known-exploited CVE in the `ssh` or `git` packages of a
full `golang:<v>-bookworm` image, refuses the install and names the base
(`ref@digest`) it sits in. A base only other build stages use is not in the
running image: its findings alert, naming the base and package, and do not block.
Project deploys work the same way from 0.13.7: their build-only bases are scanned
and alert. Prefer a lean builder such as `golang:<v>-alpine`, which has no ssh
client or git. Check a base before you build on it:

```sh
trivy image golang:1.27-alpine@sha256:<digest>
```

`build.network` is author-selected `default` (the default) or `none`. The default
allows dependency downloads during build; `none` disables build-step networking.
Base-image resolution/fetching is separate. Runtime plugins have no outbound
network access in either case. The source Dockerfile must be a regular file
inside the selected tree, reached without symlinks. The copied tree refuses
symlinks, hardlinks and special files, exceeds neither 512 MiB nor 20,000 entries,
and has a maximum directory depth of 64. A `compose.yml` anywhere in the selected
tree and a top-level `admin:` in its manifest are refused. Unrelated project
files outside a selected Git subtree do not disqualify it. `COPY ../shared`
cannot reach sibling code: vendor shared modules/assets into this tree or prepare
a self-contained bundle. Bundling the whole project with forbidden declarations
is not a shortcut.

Install over supervisor SSH after the box's user-namespace migration and upgrade
health probation. Before building, install prints the source, resolved revision,
plugin name, role and host and asks for terminal confirmation. `--yes` confirms
unattended source installation; a refusal builds nothing. With the gate configured:

```console
sudo boxmunge-server plugin install --source git@example.com:owner/private-app.git --ref main --path dashboard --host ops.example.com
```

On first UI setup, add `--auth-host auth.example.com`, then use `ui enroll` to
enroll a passkey. Omit `--auth-host` once configured. Install checks DNS for both
the auth and plugin host before changing state. Caddy `local_certs` skips public
DNS preflight; clients must trust that local CA. Certificate issuance happens
asynchronously after configuration: install success does not promise an issued
certificate. Correct DNS/reachability and inspect Caddy's certificate logs if
HTTPS is not ready; retain the configured host identity while fixing it.

For a bundle, archive one top-level directory and upload it to the normal inbox:

```console
tar -czf ops-dashboard.tar.gz dashboard
sudo boxmunge-server plugin install --source ops-dashboard.tar.gz --host ops.example.com
```

Relative bundle names resolve beneath `/opt/boxmunge/inbox`; an absolute bundle
path must be readable by the deploy user. `--ref` and `--path` accept Git sources
only. Git hooks, submodules and file transport are disabled. Root copies the
fetched tree to a bounded root-held build tree before BuildKit reads it.

Builds use the rootless worker and a per-plugin `boxmunge-build-<name>` builder.
Only one plugin build runs at a time; each build has a 30-minute timeout and
successive builds of the same plugin must be at least 60 seconds apart. The
worker prunes its cache toward a 5000 MB maximum with 1000 MB reserved; failed
pruning warns and is retried after the next build. This is not a hard disk
quota. The runtime is pinned to a local `sha256:…` image ID with pull disabled,
tagged `boxmunge-plugin/<name>:<suffix>` and retained against ordinary pruning.
Root registration has `release.kind: source`, `source`, `path`, `ref`,
`commit_or_sha256`, `image_id`, `version`, `previous` and `role`; absent kind
means registry. Registration also records `nonce` and `manifest_host`; redeploys
record `selector`. Its template overrides image `USER` and removes image
`VOLUME` declarations: source cannot add mounts, capabilities or network access.
Persistent UI files belong in `/data`.

The merged redeploy runner supports these commands as the deploy user:

```console
boxmunge plugin-deploy ops-dashboard --ref main
boxmunge plugin-status ops-dashboard
boxmunge plugin-rollback ops-dashboard
```

For a bundle-installed plugin, upload a replacement inbox archive and use
`boxmunge plugin-deploy ops-dashboard --bundle ops-dashboard.tar.gz`. With no
selector flag, the runner reuses the registered selector. `plugin-status` reports
the last request result, rather than live HTTP health. A CLI wait timeout does
not cancel the request: inspect its result before submitting again. The runner
refuses registry plugins and changes to source URL, path, name, role or host;
those need root. Requests bind to the installed identity, including its
first-install nonce. If a recorded bundle is absent or its hash changed, select
it explicitly with `--bundle FILE`; a silent selector reuse is refused.
Swaps are journalled; recovery reconciles an interrupted
swap before new work. A failed start/health check attempts the previous image.

Install, redeploy, rollback and heal of a new image scan before start and refuse
quarantine-level CVEs or incomplete scans. Heal of an already-admitted image
scans and alerts while keeping it running; older images without admission
records are admitted-unknown and alert. Fleet scans cover source images,
existing containers and recorded pinned build bases under the balanced policy.
The base ledger holds only the latest build's bases, not image-bound base
history. They alert and keep plugins running. Automatic plugin quarantine, its
held 503 and automatic lift are unavailable in 0.13.1. Consent is retained.
Interrupted swap recovery can restore the previously running image after an
incomplete scan with an alert; a quarantine-level CVE still prevents recovery.
`plugin-status` describes these limits; run `boxmunge security scan` and check
health's `plugin-scan` row. See [runner
operations](../on-server/OPERATIONS.md#source-plugin-redeploy-runner) for
recovery and cleanup. Images built before the image ledger existed are never
pruned automatically; remove unused ones explicitly with `docker image rm` when
reclaiming disk space.

A source install over a registry plugin of the same name is refused. Remove it
with `sudo boxmunge-server plugin remove NAME`, then install from source. Data
is not carried over: retained registry `/data` is bound to its publisher and
blocks the new source install. Inspect it, then explicitly remove the retained
volume as directed by the refusal, or choose `plugin remove NAME --purge` when
deleting that data is intended. Source-to-registry also requires removal and a
fresh install; there is no in-place conversion.

## Public signed registry images

A local image tag is a build check. Installation needs a canonical registry
repository, an explicit release version, a digest and a publisher identity.
The image must contain a [complete release manifest](BUILD_A_DASHBOARD.md#install-a-signed-image)
at `/boxmunge/manifest.yml`, as a regular file of at most 64 KiB. Unknown release
fields, hooks and ordinary project settings are refused; use only the plugin
release fields in the linked example.

This example assumes a GitHub source repository `owner/dashboard`, a public
GHCR package `ghcr.io/owner/dashboard`, and the starter's repository layout.
Substitute your lowercase owner/repository throughout. Make the package public
so the server can pull it. Protect release tags and inspect the source and
workflow before publishing. The example publishes only three-part release
tags such as `1.2.3` (the guard in its run step refuses any other tag), and it
does not publish a floating tag. Operators pin this workflow, for any such
tag, as the publisher; each release then changes only the version they install.

Save this example as `.github/workflows/publish-plugin.yml` in your plugin
repository. The checkout and installer actions are pinned to commits. It uses
cosign 2.4.1 for compatibility with the platform's image verifier, and a
`docker-container` Buildx builder, whose `containerimage.digest` is the digest of
the pushed image manifest that cosign signs.

```yaml
name: Publish plugin
on:
  push:
    tags: ['*.*.*']
permissions:
  contents: read
jobs:
  publish:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      packages: write
      id-token: write
    env:
      IMAGE: ghcr.io/owner/dashboard
      REGISTRY_USER: ${{ github.actor }}
      REGISTRY_TOKEN: ${{ secrets.GITHUB_TOKEN }}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: sigstore/cosign-installer@7e8b541eb2e61bf99390e1afd4be13a184e9ebc5 # v3.10.1
        with:
          cosign-release: v2.4.1
      - name: Build, push and sign the exact digest
        shell: bash
        run: |
          set -euo pipefail
          [[ "$GITHUB_REF_NAME" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
          printf '%s' "$REGISTRY_TOKEN" | docker login ghcr.io \
            --username "$REGISTRY_USER" --password-stdin
          # The default docker driver may report another digest; this one
          # reports the pushed manifest's. Pin its BuildKit by digest.
          docker buildx create --name plugin-publish --driver docker-container \
            --driver-opt image=moby/buildkit@sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c --use
          docker buildx build --push \
            --file plugins/dashboard-starter/Dockerfile \
            --tag "$IMAGE:$GITHUB_REF_NAME" \
            --metadata-file "$RUNNER_TEMP/plugin-image.json" .
          DIGEST="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["containerimage.digest"])' "$RUNNER_TEMP/plugin-image.json")"
          [[ "$DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]]
          cosign sign --yes "$IMAGE@$DIGEST"
          printf 'Published %s:%s at %s\n' "$IMAGE" "$GITHUB_REF_NAME" "$DIGEST"
```

The signer uses GitHub's OIDC identity; no long-lived signing key is supplied.
The metadata digest is the image just pushed, so signing never resolves a
possibly changed tag. Retain that printed digest with the release. Try the
workflow on a first release tag and inspect the signed digest before asking
operators to install it: registry access and keyless signing only happen in a
real release run.

The operator records one publisher pin for this workflow and keeps it for every
release. For the tag `1.2.3`, the operator inspects these values:

| Pin | Value |
|---|---|
| Image repository, without a tag | `ghcr.io/owner/dashboard` |
| Version | `1.2.3` |
| OIDC issuer | `https://token.actions.githubusercontent.com` |
| Certificate subject of this release | `https://github.com/owner/dashboard/.github/workflows/publish-plugin.yml@refs/tags/1.2.3` |
| Subject pin recorded at install (any release tag of this workflow) | `^https://github\.com/owner/dashboard/\.github/workflows/publish-plugin\.yml@refs/tags/[0-9]+\.[0-9]+\.[0-9]+$` |
| Source repository | `owner/dashboard` |

Check that the signature names the expected digest and that its subject is
this workflow at a release tag. The subject pin is anchored, escapes every
literal dot, and accepts only this repository's `publish-plugin.yml` run for a
`refs/tags/X.Y.Z` tag. Install over supervisor SSH:

```sh
sudo boxmunge-server plugin install ghcr.io/owner/dashboard --version 1.2.3 \
  --publisher-issuer https://token.actions.githubusercontent.com \
  --publisher-subject '^https://github\.com/owner/dashboard/\.github/workflows/publish-plugin\.yml@refs/tags/[0-9]+\.[0-9]+\.[0-9]+$' \
  --publisher-repository owner/dashboard \
  --auth-host auth.example.com --host ui.example.com
```

Replace the source/image identities and hostnames before running this command.
Give `--auth-host` only on the box's first UI setup; once the auth host is
configured, install refuses it, so leave it out. The DNS records for both hosts
must point to the box; use an existing project in place of `shop`.

Install scans the signed image before it starts and refuses quarantine-level
CVEs or an incomplete scan, before anything changes.

Sudo is for that first install, which sets up trust. Updates are routine and
need no sudo: inspect the new release, then from the deploy shell run

```sh
boxmunge plugin-update dashboard --version 1.2.4
```

The request names only the plugin and the version. The root runner takes the
image repository and the publisher pin (issuer, subject and repository) from the
installed registration, never from the request. It verifies the signature
against this pin at the new version only: it replaces the tag pattern with the
exact tag (`1.2.4` for `--version 1.2.4`), so the image must have been signed by
this workflow at that tag, and the version must be a tag the pattern accepts.
It refuses a release whose manifest names another plugin or another role, scans
the image before it starts with the same gate as source plugins, and keeps the
previous image, so `plugin-rollback dashboard` restores it. `plugin-status
dashboard` shows the last result.
Update and rollback do not snapshot the plugin's `/data`: back it up before a
release that migrates its data. `plugin-update` only moves forward; for an older
release use `plugin-rollback`, or root installs it with sudo. The dashboard
boxmunge publishes follows the platform release and updates with `boxmunge upgrade`.

A new publisher, image repository, host or role is a trust change, not an
update. `plugin-update` refuses it and prints the root command that accepts it
after review, such as the install command above with only `--version` changed
(and without `--auth-host`). Root can always update that way too.

A release-tag pin must end in one of these tag patterns:

| Pin ends in | Accepts versions |
|---|---|
| `@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[1-9][0-9]*)?$` | `X.Y.Z` and `X.Y.Z-rc.N`, tagged `vX.Y.Z...` |
| `@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$` | `X.Y.Z`, tagged `vX.Y.Z` |
| `@refs/tags/[0-9]+\.[0-9]+\.[0-9]+(-rc\.[1-9][0-9]*)?$` | `X.Y.Z` and `X.Y.Z-rc.N`, tagged as the version |
| `@refs/tags/[0-9]+\.[0-9]+\.[0-9]+$` | `X.Y.Z`, tagged as the version |

A pin without the `-rc` group refuses release-candidate versions. Everything
before `@refs/tags/` must be literal (the `https://` workflow identity with its
dots escaped), the issuer must be one literal `https://` URL, and with the
GitHub Actions issuer `--publisher-repository owner/name` is required. Any
other pattern is refused before anything changes, naming the accepted forms.

Keep the publisher pins exactly as first recorded. Install refuses a
reinstall whose publisher differs from the installed one, and the plugin's
`/data` volume belongs to that publisher: removing the plugin to change its pin
leaves the retained data behind.

A pin for one tag (`...@refs/tags/1\.2\.3$`) is an exact pin: it is checked as
written, so it verifies only that release, and a later release cannot be
installed under it without removing the plugin, which leaves its `/data` behind.
Use the release-tag pattern from the first install. Other exact pins, such as a
keyless email or a branch (`...@refs/heads/main$`), are also checked as written,
but they name no tag: any image that signer ever signed verifies under any
version, so they give no protection against an older release retagged as a
newer one.

If you also publish release candidates such as `1.3.0-rc.1`, allow them in both
places: the workflow guard
`^[0-9]+\.[0-9]+\.[0-9]+(-rc\.[1-9][0-9]*)?$` and the subject pin, which then ends
`@refs/tags/[0-9]+\.[0-9]+\.[0-9]+(-rc\.[1-9][0-9]*)?$` (boxmunge's own release
pin has the same shape). Decide this before the first install, since the pin
cannot change later.

Installation verifies the resolved release digest before pulling. The release-tag
pattern is the intended pin: it names exactly one workflow file in one
repository. Install verifies each image against the workflow at exactly the tag
of `--version`, so a genuine older release that someone retags as a newer version
is refused; protecting release tags still decides which commits can be released.
A publisher mismatch is a reason to inspect the signer and pins; never
broaden the pin further (another workflow, branch refs, `.*`) to make an
unexpected signer pass.

The box needs HTTPS egress to `ghcr.io` and `pkg-containers.githubusercontent.com`
for the image, and to `rekor.sigstore.dev` and `tuf-repo-cdn.sigstore.dev` for the
signature check (see the egress table in
[SECURITY.md](../on-server/SECURITY.md)). See
[plugin installation](../on-server/OPERATIONS.md#plugin-installation)
for access settings, updates and recovery.
