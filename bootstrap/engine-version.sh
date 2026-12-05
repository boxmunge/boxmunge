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
# without a word. Keep in step with src/boxmunge/engine_version.py (the
# minimum, the commands and the advice, word for word), which applies the
# same rule as compose-version.sh: trim ASCII whitespace, then the whole
# output must be one version with an optional packaging suffix; anything
# else is reported as unreadable, never guessed at.
set -euo pipefail

MIN_ENGINE_VERSION="28.0.0"
UPGRADE_COMMAND="apt-get install --only-upgrade docker-ce docker-ce-cli containerd.io"
# Docker's repository and its packages, as bootstrap/init-host.sh sets them
# up, for a Docker that came from elsewhere (Debian's docker.io), which
# UPGRADE_COMMAND would skip ("docker-ce is not installed").
REPO_INSTALL_COMMAND="$(cat <<'EOF'
sh -c '. /etc/os-release && install -m 0755 -d /etc/apt/keyrings && curl -fsSL --proto =https --proto-redir =https "https://download.docker.com/linux/$ID/gpg" | gpg --dearmor -o /etc/apt/keyrings/docker.gpg && echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/$ID $VERSION_CODENAME stable" > /etc/apt/sources.list.d/docker.list && apt-get update && apt-get install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin'
EOF
)"
CAVEAT="Docker's repository installs its current release, which may be a newer major than this box runs (29.x, say, with containerd moving from 1.7 to 2.x): read Docker's release notes first. Run it as root at a quiet time: it restarts the Docker daemon and every container with it. Until the Engine is upgraded, this box installs no boxmunge release, security releases included; boxmunge does not upgrade the Engine itself, and its nightly Docker patching stays within the installed major version."

# advice: how to reach the minimum, for where this Docker came from.
advice() {
    local repo status
    repo="This Docker did not come from Docker's apt repository (docker-ce is not installed), so apt cannot upgrade it: add the repository and install Docker from it: ${REPO_INSTALL_COMMAND}. apt replaces Debian's docker.io, containerd and runc packages with Docker's."
    if ! status="$(LC_ALL=C dpkg-query -W -f='${db:Status-Status}' docker-ce 2>/dev/null)"; then
        if command -v dpkg-query >/dev/null; then
            echo "${repo} ${CAVEAT}"
        else
            echo "Whether Docker came from Docker's apt repository could not be told (dpkg-query did not run). If it did, upgrade it: ${UPGRADE_COMMAND}. If not: ${repo} ${CAVEAT}"
        fi
    elif [[ "${status}" == installed ]]; then
        echo "Upgrade it from Docker's apt repository: ${UPGRADE_COMMAND}. ${CAVEAT}"
    else
        echo "${repo} ${CAVEAT}"
    fi
}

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
        echo "ERROR: Docker Engine ${found} is older than ${MIN_ENGINE_VERSION}, which" \
             "boxmunge needs to keep each project's service names to itself. $(advice)" >&2
        exit 1
    fi
done
