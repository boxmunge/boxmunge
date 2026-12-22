#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Clone the identity service source (tungstenn-ng, a private repository) at
# the tag src/boxmunge/identity/image_source.json pins, with the read-only
# deploy key in $DEPLOY_KEY, then check it (build-idp-image.sh verify).
# The key file exists only while the clone runs; the clone keeps no remote.
#
# Usage: DEPLOY_KEY=... fetch-idp-source.sh <dest>
set -euo pipefail

(( $# == 1 )) || { echo "usage: $0 <dest>" >&2; exit 2; }
dest="$1"
here="$(cd "$(dirname "$0")" && pwd)"
if [[ -z "${DEPLOY_KEY:-}" ]]; then
    echo "::error::the release environment has no TUNGSTENN_NG_DEPLOY_KEY secret: add tungstenn-ng's" \
         "read-only deploy key (private half) to it, then re-run."
    exit 1
fi
source_line="$(python3 "$here/idp-release.py" source)"
IFS=$'\t' read -r repo tag _ <<< "$source_line"

ssh_dir="$(mktemp -d)"
trap 'rm -rf "$ssh_dir"' EXIT
( umask 077; printf '%s\n' "$DEPLOY_KEY" > "$ssh_dir/key" )
# GitHub's published ed25519 host key (api.github.com/meta, ssh_keys).
echo 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl' \
    > "$ssh_dir/known_hosts"
GIT_SSH_COMMAND="ssh -i $ssh_dir/key -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$ssh_dir/known_hosts" \
    git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$tag" "git@github.com:$repo.git" "$dest"
rm -rf "$ssh_dir"
git -C "$dest" remote remove origin
# The tag must still name the pinned commit, and the tree be clean.
bash "$here/build-idp-image.sh" "$dest" verify
