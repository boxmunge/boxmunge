# Publish a signed plugin image

A local image tag is a build check. Installation needs a canonical registry
repository, an explicit release version, a digest and a publisher identity.
The image must contain a [complete release manifest](BUILD_A_DASHBOARD.md#install-a-reviewed-image)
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
  --auth-host auth.example.com --host ui.example.com \
  --operate shop --observe all
```

Replace the source/image identities and hostnames before running this command.
Give `--auth-host` only on the box's first UI setup; once the auth host is
configured, install refuses it, so leave it out. The DNS records for both hosts
must point to the box; use an existing project in place of `shop`.

To update, inspect the new release, then run the same command with only
`--version` changed (and without `--auth-host`):

```sh
sudo boxmunge-server plugin install ghcr.io/owner/dashboard --version 1.2.4 \
  --publisher-issuer https://token.actions.githubusercontent.com \
  --publisher-subject '^https://github\.com/owner/dashboard/\.github/workflows/publish-plugin\.yml@refs/tags/[0-9]+\.[0-9]+\.[0-9]+$' \
  --publisher-repository owner/dashboard
```

Plugin install checks the signature against this pin for the installed
`--version` only: it replaces the tag pattern with the exact tag (`1.2.4` for
`--version 1.2.4`), so the image must have been signed by this workflow at that
tag, and `--version` must be a tag the pattern accepts.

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
for grant confirmation, updates and recovery.
