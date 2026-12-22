#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build the identity service (tungstenn-ng) image for amd64 and arm64 from the
# commit src/boxmunge/identity/image_source.json pins. The release's publish
# job runs it, and so can a maintainer for a rehearsal VM.
#
# Usage:
#   build-idp-image.sh <tungstenn-ng checkout> verify
#       Only check the checkout (below); build nothing.
#   build-idp-image.sh <tungstenn-ng checkout> push <repository> <metadata.json>
#       Push the image index to <repository> by digest only (no tag).
#   build-idp-image.sh <tungstenn-ng checkout> oci <out.tar> <metadata.json>
#       Write the image index as an OCI archive (needs a docker-container
#       builder: docker buildx create --driver docker-container --use).
#
# The index digest is containerimage.digest in <metadata.json>. A rehearsal
# pin made from an oci build must carry "local_build": true and is never
# committed (src/boxmunge/identity/image_pin.py).
#
# The checkout must be clean, at the pinned commit, and its pinned tag must
# name that commit: a moved tag stops the build.
set -euo pipefail

usage() { echo "usage: $0 <tungstenn-ng checkout> {verify|push <repository> <metadata.json>|oci <out.tar> <metadata.json>}" >&2; exit 2; }
(( $# == 2 || $# == 4 )) || usage
src="$1" mode="$2" target="${3:-}" metadata="${4:-}"
[[ ( "$mode" == verify && $# == 2 ) || ( "$mode" =~ ^(push|oci)$ && $# == 4 ) ]] || usage
here="$(cd "$(dirname "$0")" && pwd)"

source_line="$(python3 "$here/idp-release.py" source)"
IFS=$'\t' read -r repo tag commit <<< "$source_line"
[[ -n "$commit" ]] || { echo "ERROR: no pinned tungstenn-ng commit" >&2; exit 1; }
[[ -d "$src/.git" ]] || { echo "ERROR: $src is not a git checkout of $repo" >&2; exit 1; }
head="$(git -C "$src" rev-parse --verify 'HEAD^{commit}')"
tagged="$(git -C "$src" rev-parse --verify --quiet "refs/tags/$tag^{commit}" || true)"
if [[ "$tagged" != "$commit" ]]; then
    echo "ERROR: tag $tag of $repo names ${tagged:-nothing} here, not the pinned $commit." \
         "The tag moved or is missing; pin the new commit in image_source.json on purpose." >&2
    exit 1
fi
if [[ "$head" != "$commit" ]]; then
    echo "ERROR: $src is at $head, not the pinned $commit ($tag). Check out $tag first." >&2
    exit 1
fi
if [[ -n "$(git -C "$src" status --porcelain --untracked-files=normal)" ]]; then
    echo "ERROR: $src has uncommitted changes; build only the pinned commit as committed." >&2
    exit 1
fi
version="$(python3 "$here/idp-release.py" version --cargo "$src/Cargo.toml")"
if [[ "$mode" == verify ]]; then
    echo "$src is tungstenn-ng $version at $tag ($commit), clean."
    exit 0
fi

case "$mode" in
    push) output="type=image,name=$target,push-by-digest=true,name-canonical=true,push=true" ;;
    oci) output="type=oci,dest=$target" ;;
esac

echo "Building tungstenn-ng $version ($tag, $commit) for linux/amd64 and linux/arm64."
docker buildx build \
    --platform linux/amd64,linux/arm64 \
    --build-arg "TNG_VERSION=$version" \
    --label "org.opencontainers.image.revision=$commit" \
    --output "$output" \
    --metadata-file "$metadata" \
    "$src"
