#!/bin/bash
# CI only: point the runner's Docker daemon at Google's public Docker Hub
# cache, so many concurrent runs do not exhaust Docker Hub's anonymous pull
# rate limit ("toomanyrequests"). Temporary, until CI logs in to Docker Hub.
# Merges into any existing daemon.json, restarts dockerd, then fails unless
# the daemon reports the mirror. The userns-dind jobs' own daemons are set by
# tests/integration/userns/run-in-dind.sh.
set -euo pipefail
mirror=https://mirror.gcr.io
conf=/etc/docker/daemon.json
sudo mkdir -p /etc/docker
[ -s "$conf" ] || echo '{}' | sudo tee "$conf" >/dev/null
sudo python3 -c 'import json, sys; p = sys.argv[1]; d = json.load(open(p))
d["registry-mirrors"] = [sys.argv[2]]; json.dump(d, open(p, "w"), indent=2)' "$conf" "$mirror"
sudo systemctl restart docker
docker info --format '{{json .RegistryConfig.Mirrors}}' | grep -q "mirror.gcr.io" \
    || { echo "dockerd does not report $mirror as a registry mirror" >&2; exit 1; }
echo "dockerd uses registry mirror $mirror"
