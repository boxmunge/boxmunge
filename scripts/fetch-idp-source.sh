#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Clone the identity service source (niobiumm, a public repository) anonymously
# over HTTPS at the tag src/boxmunge/identity/image_source.json pins, then
# check it (build-idp-image.sh verify): the tag must name the pinned commit.
# The clone keeps no remote. Anyone can run this to reproduce a release build.
#
# Usage: fetch-idp-source.sh <dest>
set -euo pipefail

(( $# == 1 )) || { echo "usage: $0 <dest>" >&2; exit 2; }
dest="$1"
here="$(cd "$(dirname "$0")" && pwd)"
source_line="$(python3 "$here/idp-release.py" source)"
IFS=$'\t' read -r repo tag _ <<< "$source_line"

# Anonymous: no credential helper, no prompt. A missing tag fails the clone.
GIT_TERMINAL_PROMPT=0 git -c credential.helper= -c advice.detachedHead=false \
    clone --quiet --depth 1 --branch "$tag" "https://github.com/$repo.git" "$dest" \
    || { echo "ERROR: could not clone tag $tag of https://github.com/$repo anonymously." >&2; exit 1; }
git -C "$dest" remote remove origin
# The tag must still name the pinned commit, and the tree be clean.
bash "$here/build-idp-image.sh" "$dest" verify
