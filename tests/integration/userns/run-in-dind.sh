#!/bin/sh
# Entry point of the userns-dind CI job, inside a privileged docker:<v>-dind
# container (`docker run --rm`, so the daemon's store, an anonymous volume,
# goes with it). The tests stop, reconfigure and restart dockerd themselves
# (there is no systemd here), so this script starts the prior-store daemon,
# installs the runner and hands over to pytest. pytest imports boxmunge from
# src/ (pyproject's pythonpath), so nothing is installed from the checkout.
# Arguments, when given, replace the test paths and may add pytest options
# (a local run of one file; CI's `tests/integration/userns --shard K/N`).
set -eu
# Alpine packages are not version-pinned, as the integration job's apt
# packages are not: Alpine offers no practical hash pinning.
# tar: GNU tar, as on a Debian box (the migration archives orphan volumes with
# its pax, xattr and ACL options, which busybox tar lacks).
apk add -q python3 py3-pip bash age attr acl e2fsprogs-extra libcap-setcap shadow shadow-subids tar >/dev/null
cp -a /src /work
cd /work
python3 -m venv /venv
/venv/bin/pip install -q --disable-pip-version-check --require-hashes \
    -r requirements.txt -r tests/integration/userns/requirements-dind.txt
mkdir -p /etc/docker
case "${BOXMUNGE_DIND_PRIOR_STORE:?set by the CI matrix}" in
    containerd) echo '{}' > /etc/docker/daemon.json
        # The system containerd Docker's packages run as a service of its own,
        # for test_commit_system_containerd (dockerd here embeds one). Kept off
        # PATH, so dockerd keeps its embedded one for the other modules.
        case "$(uname -m)" in
            x86_64) arch=amd64 sum=02ad3a7e80d7d2c018c7134d5eca7e301283db6895f100b957fb52ad8e5a30fd ;;
            aarch64) arch=arm64 sum=d3aba9347650505df79858bb9cbf1be52080fd8145f72dd9308d4936f487fb74 ;;
            *) echo "no pinned containerd for $(uname -m)" >&2; exit 2 ;;
        esac
        tarball=/tmp/containerd-static.tar.gz
        wget -qO "$tarball" "https://github.com/containerd/containerd/releases/download/v2.4.1/containerd-static-2.4.1-linux-$arch.tar.gz"
        echo "$sum  $tarball" | sha256sum -c -s
        mkdir -p /opt/containerd-system
        tar -xzf "$tarball" -C /opt/containerd-system bin/containerd
        export BOXMUNGE_DIND_SYSTEM_CONTAINERD=/opt/containerd-system/bin/containerd ;;
    overlay2) echo '{"storage-driver": "overlay2", "features": {"containerd-snapshotter": false}}' > /etc/docker/daemon.json ;;
    *) echo "unknown prior store $BOXMUNGE_DIND_PRIOR_STORE" >&2; exit 2 ;;
esac
# Operator keys the migration must keep, and the way past Docker Hub's pull
# limit: CI's image mirror on the runner (BOXMUNGE_DIND_REGISTRY_MIRROR,
# scripts/ci-image-mirror.sh), plain HTTP. In daemon.json.prior too, so every
# daemon a test restarts pulls through it, after each remap as well.
if [ -n "${BOXMUNGE_DIND_REGISTRY_MIRROR:-}" ]; then
    python3 -c 'import json, sys, urllib.parse; p = "/etc/docker/daemon.json"; d = json.load(open(p))
d["registry-mirrors"] = [sys.argv[1]]
d["insecure-registries"] = [urllib.parse.urlsplit(sys.argv[1]).netloc]
json.dump(d, open(p, "w"))' "$BOXMUNGE_DIND_REGISTRY_MIRROR"
fi
cp /etc/docker/daemon.json /etc/docker/daemon.json.prior
dind dockerd >> /var/log/dockerd.log 2>&1 &
i=0
until docker info >/dev/null 2>&1; do
    i=$((i + 1)); [ "$i" -lt 60 ] || { tail -50 /var/log/dockerd.log; exit 1; }; sleep 1
done
# The mirror must be in use, reachable, and actually serving this daemon's
# pulls (scripts/ci-images.py canary, on the runner's log and digest record
# that ci.yml mounts at /run/ci-image-mirror): a daemon that skipped it would
# pull from Docker Hub without a word. tests/integration/userns/dockerd.py
# checks the daemon.json part again after every restart.
if [ -n "${BOXMUNGE_DIND_REGISTRY_MIRROR:-}" ]; then
    docker info --format '{{json .RegistryConfig.Mirrors}}' | grep -qF "$BOXMUNGE_DIND_REGISTRY_MIRROR" || {
        echo "dockerd does not list the CI image mirror $BOXMUNGE_DIND_REGISTRY_MIRROR" >&2; exit 1; }
    wget -qO /dev/null "$BOXMUNGE_DIND_REGISTRY_MIRROR/v2/" || {
        echo "the CI image mirror $BOXMUNGE_DIND_REGISTRY_MIRROR is unreachable from dind" >&2; exit 1; }
    python3 scripts/ci-images.py canary /run/ci-image-mirror/log /run/ci-image-mirror/digests.json
fi
export BOXMUNGE_REQUIRE_INTEGRATION=1 BOXMUNGE_USERNS_DIND=1
[ "$#" -gt 0 ] || set -- tests/integration/userns
status=0
/venv/bin/python -m pytest "$@" -m userns_dind -q -p no:cacheprovider || status=$?
# Docker image-store tests that do not remap or restart the daemon run after the
# sharded userns tests in their own pytest run, so they neither change how those
# tests are split nor leave images behind for them. A shard that holds none of
# them selects nothing (exit 5), which is fine.
extra=0
/venv/bin/python -m pytest "$@" -m dind_store -q -p no:cacheprovider || extra=$?
if [ "$extra" -ne 0 ] && [ "$extra" -ne 5 ] && [ "$status" -eq 0 ]; then status=$extra; fi
if [ "$status" -ne 0 ]; then
    echo "--- last lines of /var/log/dockerd.log ---" >&2
    tail -80 /var/log/dockerd.log >&2
fi
exit "$status"
