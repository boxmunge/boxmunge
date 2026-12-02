#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/engine-version.sh — exit 1, naming the fix, unless the Docker
# Engine (the daemon) is at least MIN_ENGINE_VERSION. Run by install.sh: on an
# upgrade before anything is changed, on a fresh install right after the
# bootstrap has installed Docker.
#
# boxmunge ranks each routed service's networks with gw_priority so that its
# own project's networks answer its name lookups before the shared proxy
# network. Engine 28.0.0 is the first to honour it; an older one ignores it
# without a word. Keep in step with MIN_ENGINE_VERSION in
# src/boxmunge/engine_version.py, which applies the same rule as
# compose-version.sh: trim ASCII whitespace, then the whole output must be one
# version with an optional packaging suffix; anything else is reported as
# unreadable, never guessed at.
set -euo pipefail

MIN_ENGINE_VERSION="28.0.0"
UPGRADE_COMMAND="apt-get install --only-upgrade docker-ce docker-ce-cli containerd.io"
ws=$' \t\r\n\v\f'
if ! raw="$(docker version --format '{{.Server.Version}}' 2>/dev/null)"; then
    echo "ERROR: 'docker version' could not read the Docker Engine's version (is the" \
         "Docker daemon running?). boxmunge needs Docker Engine ${MIN_ENGINE_VERSION} or" \
         "newer from Docker's apt repository." >&2
    exit 1
fi
found="${raw#"${raw%%[!"${ws}"]*}"}"
found="${found%"${found##*[!"${ws}"]}"}"
re='^v?([0-9]+)\.([0-9]+)\.([0-9]+)([-+][^'"${ws}"']*)?$'
if [[ ! "${found}" =~ ${re} ]]; then
    echo "ERROR: could not read the Docker Engine version from" \
         "'docker version', which printed: $(printf '%q' "${raw}")" >&2
    exit 1
fi
have=( "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" )
IFS=. read -r -a want <<< "${MIN_ENGINE_VERSION}"
for i in 0 1 2; do
    (( 10#${have[i]} > 10#${want[i]} )) && exit 0
    if (( 10#${have[i]} < 10#${want[i]} )); then
        echo "ERROR: Docker Engine ${found} is older than ${MIN_ENGINE_VERSION}," \
             "which boxmunge needs to keep each project's service names to itself." \
             "Upgrade it: ${UPGRADE_COMMAND}" \
             "(this restarts the Docker daemon, and every container with it)" >&2
        exit 1
    fi
done
