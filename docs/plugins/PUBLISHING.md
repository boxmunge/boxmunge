# Publish a signed plugin image

A local image tag is a build check. Installation needs a canonical registry
repository, an explicit release version, a digest and a publisher identity.
The image must contain a [complete release manifest](BUILD_A_DASHBOARD.md#install-a-reviewed-image)
at `/boxmunge/manifest.yml`.

This example assumes a GitHub source repository `owner/dashboard`, a public
GHCR package `ghcr.io/owner/dashboard`, and the starter's repository layout.
Substitute your lowercase owner/repository throughout. Make the package public
so the server can pull it. Protect release tags and inspect the source and
workflow before publishing. The example publishes only three-part release
tags such as `1.2.3`; it does not publish a floating tag.

Save this example as `.github/workflows/publish-plugin.yml` in your plugin
repository. The checkout and installer actions are pinned to commits. It uses
cosign 2.4.1 for compatibility with the platform's image verifier.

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
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - uses: sigstore/cosign-installer@7e8b541eb2e61bf99390e1afd4be13a184e9ebc5
        with:
          cosign-release: v2.4.1
      - name: Build, push and sign the exact digest
        shell: bash
        run: |
          set -euo pipefail
          [[ "$GITHUB_REF_NAME" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
          printf '%s' "$REGISTRY_TOKEN" | docker login ghcr.io \
            --username "$REGISTRY_USER" --password-stdin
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
possibly changed tag. Retain that printed digest with the release. The shell
steps are checked locally with command substitutes for digest/tag wiring;
actual registry access, keyless signing and installation require a release
environment and a box.

For the tag `1.2.3`, the operator inspects these exact values:

| Pin | Value |
|---|---|
| Image repository, without a tag | `ghcr.io/owner/dashboard` |
| Version | `1.2.3` |
| OIDC issuer | `https://token.actions.githubusercontent.com` |
| Certificate subject | `https://github.com/owner/dashboard/.github/workflows/publish-plugin.yml@refs/tags/1.2.3` |
| Source repository | `owner/dashboard` |

Check that the signature names the expected digest and these identities.
Use an anchored subject expression with literal dots escaped, then install
over supervisor SSH:

```sh
sudo boxmunge-server plugin install ghcr.io/owner/dashboard --version 1.2.3 \
  --publisher-issuer https://token.actions.githubusercontent.com \
  --publisher-subject '^https://github\.com/owner/dashboard/\.github/workflows/publish-plugin\.yml@refs/tags/1\.2\.3$' \
  --publisher-repository owner/dashboard \
  --auth-host auth.example.com --host ui.example.com \
  --operate shop --observe all
```

Replace the source/image identities and hostnames before running this command.
The DNS records for both hosts must point to the box; use an existing project
in place of `shop`. For a subsequent tag, inspect the new release and update
both the version and the exact subject pin. Installation verifies the resolved
release digest before pulling. A publisher mismatch is a reason to inspect
the signer and pins; never broaden the subject to make an unexpected signer
pass. See [plugin installation](../on-server/OPERATIONS.md#plugin-installation)
for grant confirmation, updates and recovery.
