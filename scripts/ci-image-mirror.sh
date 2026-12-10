#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# CI's local Docker Hub mirror (scripts/ci-images.py says why): a registry
# process on the runner, serving the storage the Actions cache restored.
#
#   install                 download the pinned registry binary (hash-checked;
#                           every job, it is not cached)
#   serve proxy|mirror      start it: `proxy` fetches from Docker Hub (with
#                           DOCKERHUB_USERNAME/DOCKERHUB_TOKEN when both are
#                           set) on 127.0.0.1 only; `mirror` serves only what
#                           its storage holds, read-only, on every address so
#                           the userns-dind job's daemons reach it through the
#                           host gateway
#   stop                    stop it
#   use                     make the runner's dockerd pull docker.io images
#                           through it (daemon.json, restart), and check
#   populate | verify | canary | misses
#                           scripts/ci-images.py's, on this registry, its
#                           digest record and its access log; misses also
#                           fails if the registry is no longer running
#
# The cache holds $CI_IMAGE_MIRROR/storage and the digest record
# $CI_IMAGE_MIRROR/digests.json. The binary, config, pid and access log live
# in $RUNNER_TEMP.
set -euo pipefail

: "${CI_IMAGE_MIRROR:?the cache directory, set by the workflow}"
: "${RUNNER_TEMP:?ci-image-mirror.sh runs as a GitHub Actions step}"
PORT=47301
VERSION=3.1.2
SHA256=40df2224d410f72ae425c3371873b078bbdbda3b8b612be9571f0e6751f3acc8
BIN="${RUNNER_TEMP}/ci-image-mirror/registry"
LOG="${RUNNER_TEMP}/ci-image-mirror.log"
PIDFILE="${RUNNER_TEMP}/ci-image-mirror.pid"
RECORD="${CI_IMAGE_MIRROR}/digests.json"
IMAGES="$(dirname "$0")/ci-images.py"

install_registry() {
    local tarball="${RUNNER_TEMP}/registry.tar.gz"
    curl -fsSL --retry 3 -o "${tarball}" \
        "https://github.com/distribution/distribution/releases/download/v${VERSION}/registry_${VERSION}_linux_amd64.tar.gz"
    echo "${SHA256}  ${tarball}" | sha256sum -c -
    mkdir -p "$(dirname "${BIN}")"
    tar -xzf "${tarball}" -C "$(dirname "${BIN}")" registry
}

serve() {
    local mode=$1 config="${RUNNER_TEMP}/ci-image-mirror.yml" addr read_only
    case "${mode}" in
        proxy) addr=127.0.0.1 read_only=false ;;
        # Serves exactly what was cached: no push or retag in a Docker job.
        mirror) addr=0.0.0.0 read_only=true ;;
        *) echo "serve: proxy or mirror, not ${mode}" >&2; exit 2 ;;
    esac
    mkdir -p "${CI_IMAGE_MIRROR}/storage"
    cat > "${config}" <<EOF
version: 0.1
log:
  level: warn
storage:
  filesystem:
    rootdirectory: ${CI_IMAGE_MIRROR}/storage
  maintenance:
    readonly:
      enabled: ${read_only}
http:
  addr: ${addr}:${PORT}
EOF
    if [ "${mode}" = proxy ]; then
        printf 'proxy:\n  remoteurl: https://registry-1.docker.io\n' >> "${config}"
        if [ -n "${DOCKERHUB_USERNAME:-}" ] && [ -n "${DOCKERHUB_TOKEN:-}" ]; then
            export REGISTRY_PROXY_USERNAME="${DOCKERHUB_USERNAME}"
            export REGISTRY_PROXY_PASSWORD="${DOCKERHUB_TOKEN}"
        else
            echo "No Docker Hub credentials: the proxy pulls anonymously."
        fi
    fi
    test -x "${BIN}" || { echo "no registry binary at ${BIN}: run install first" >&2; exit 1; }
    "${BIN}" serve "${config}" >> "${LOG}" 2>&1 &
    echo $! > "${PIDFILE}"
    for _ in $(seq 1 50); do
        curl -fs -o /dev/null "http://127.0.0.1:${PORT}/v2/" && return 0
        sleep 0.2
    done
    echo "the CI image mirror did not come up:" >&2
    tail -50 "${LOG}" >&2
    exit 1
}

running() {
    local pid
    [ -f "${PIDFILE}" ] || {
        echo "::error::the CI image mirror was never started in this job (no ${PIDFILE})" >&2
        exit 1
    }
    pid=$(cat "${PIDFILE}")
    kill -0 "${pid}" 2>/dev/null || {
        echo "::error::the CI image mirror (pid ${pid}) is no longer running:" \
            "any pull since went to Docker Hub" >&2
        tail -50 "${LOG}" >&2
        exit 1
    }
}

stop() {
    local pid
    pid=$(cat "${PIDFILE}")
    kill "${pid}"
    while kill -0 "${pid}" 2>/dev/null; do sleep 0.2; done
    rm -f "${PIDFILE}"
}

use() {
    local url="http://127.0.0.1:${PORT}"
    sudo python3 -c 'import json, os, sys
p, url, host = "/etc/docker/daemon.json", sys.argv[1], sys.argv[2]
d = json.load(open(p)) if os.path.exists(p) else {}
d["registry-mirrors"] = [url]
d["insecure-registries"] = sorted(set(d.get("insecure-registries", [])) | {host})
json.dump(d, open(p, "w"), indent=2)' "${url}" "127.0.0.1:${PORT}"
    sudo systemctl restart docker
    local mirrors
    mirrors=$(docker info --format '{{json .RegistryConfig.Mirrors}}')
    case "${mirrors}" in
        *"${url}"*) echo "dockerd pulls docker.io images through ${url}" ;;
        *) echo "dockerd does not list the CI image mirror (${mirrors})" >&2; exit 1 ;;
    esac
}

case "${1:-}" in
    install) install_registry ;;
    serve) serve "${2:-}" ;;
    stop) stop ;;
    use) use ;;
    populate|verify) python3 "${IMAGES}" "$1" "http://127.0.0.1:${PORT}" "${RECORD}" ;;
    canary) running; python3 "${IMAGES}" canary "${LOG}" "${RECORD}" ;;
    misses) running; python3 "${IMAGES}" misses "${LOG}" ;;
    *) echo "usage: $0 install | serve proxy|mirror | stop | use | populate | verify |" \
            "canary | misses" >&2
       exit 2 ;;
esac
