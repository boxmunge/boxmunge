#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Record each slot's first-party gate sources before replacing the live copy.
# Runtime keys are never included in a release record or replaced here.
set -euo pipefail
bundle="${1:?Usage: gate-sources.sh <bundle>}"
root="${BOXMUNGE_ROOT:?BOXMUNGE_ROOT is required}"

record_gate() {
    local src="$1" dest="$2" stage
    [[ -f "$src/compose.yml" && -f "$src/Dockerfile" ]] || return 1
    [[ ! -e "$dest" ]] || return 0
    stage="$(mktemp -d "${dest}.XXXXXX")"
    mkdir "$stage/static"
    cp "$src/"*.py "$src/Dockerfile" "$src/Dockerfile.dockerignore" "$src/compose.yml" "$stage/"
    cp "$src/static/"* "$stage/static/"
    chmod 0755 "$stage" "$stage/static"
    chmod 0644 "$stage/"*.* "$stage/Dockerfile" "$stage/static/"*
    mv "$stage" "$dest"
}

live="$(readlink "$root/env-active")"
case "${live##*/}" in
    env-a) active="$root/env-a"; standby="$root/env-b" ;;
    env-b) active="$root/env-b"; standby="$root/env-a" ;;
    *) echo 'ERROR: gate sources need env-active to name env-a or env-b.' >&2; exit 1 ;;
esac
if [[ "${FROM_UPGRADE_SHIM:-0}" == 1 ]]; then
    # Older installed 0.13 releases have no record yet. Seed it from their
    # still-live sources BEFORE installing this bundle's newer gate.
    if [[ -f "$root/gate/compose.yml" ]]; then record_gate "$root/gate" "$active/boxmunge-gate"; fi
    record_gate "$bundle/gate" "$standby/boxmunge-gate"
else
    rm -rf "$active/boxmunge-gate"
    record_gate "$bundle/gate" "$active/boxmunge-gate"
fi
[[ "${2:-}" != --record-only ]] || exit 0
install -d -o root -g root -m 755 "$root/gate" "$root/gate/static"
# Drop source files retired by this release, while preserving runtime/.
rm -f "$root/gate/"*.py "$root/gate/static/"*
install -o root -g root -m 644 "$bundle/gate/"*.py "$bundle/gate/Dockerfile" \
    "$bundle/gate/Dockerfile.dockerignore" "$bundle/gate/compose.yml" "$root/gate/"
install -o root -g root -m 644 "$bundle/gate/static/"* "$root/gate/static/"
