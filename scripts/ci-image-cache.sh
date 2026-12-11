#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Complete a restored registry once; Docker jobs consume only verified storage.
# A cold run (nothing restored, so no digests.json) populates everything.
set -euo pipefail
mode=${1:?missing or refresh}
case "$mode" in missing|refresh) ;; *) exit 2 ;; esac
mirror="$(dirname "$0")/ci-image-mirror.sh"
bash "$mirror" install
if [ "$mode" = missing ] && [ -f "$CI_IMAGE_MIRROR/digests.json" ]; then
    # Probe offline first: a proxy would revalidate cached tags on Docker Hub.
    bash "$mirror" serve mirror
    python3 "$(dirname "$0")/ci-images.py" retain http://127.0.0.1:47301 "$CI_IMAGE_MIRROR/digests.json"
    bash "$mirror" stop
fi
bash "$mirror" serve proxy
if [ "$mode" = missing ] && [ -f "$CI_IMAGE_MIRROR/digests.json" ]; then
    python3 "$(dirname "$0")/ci-images.py" populate-missing http://127.0.0.1:47301 "$CI_IMAGE_MIRROR/digests.json"
else
    bash "$mirror" populate
fi
bash "$mirror" stop
bash "$mirror" serve mirror
bash "$mirror" verify
bash "$mirror" stop
du -sh "$CI_IMAGE_MIRROR/storage"
if [ "$mode" = missing ]; then
    # Tar preserves registry paths and permissions across artifact transport.
    tar -cf "$RUNNER_TEMP/ci-image-mirror.tar" -C "$CI_IMAGE_MIRROR" storage digests.json
fi
