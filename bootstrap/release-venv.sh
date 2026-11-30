# shellcheck shell=bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/release-venv.sh: release_venv <boxmunge_root> <from_upgrade_shim>
# prints the venv that holds the release being installed, for the install
# steps that run this release's own code as root (audit-seal.sh, install.sh's
# Caddy seed).
#
# Run by hand, install.sh has installed this release into env-active. Run by
# the upgrade shim (FROM_UPGRADE_SHIM=1), env-active is still the previous
# release, which may lack the command: this release is in the shim's standby
# slot, the one env-active does not name. env-active is root's, in root's
# directory. A link to anything but env-a or env-b fails, naming it.
release_venv() {
    local root="$1" from_shim="$2" live
    if [[ "${from_shim}" != 1 ]]; then
        echo "${root}/env-active"
        return 0
    fi
    live="$(readlink "${root}/env-active")" || live=""
    case "${live##*/}" in
        env-a) echo "${root}/env-b" ;;
        env-b) echo "${root}/env-a" ;;
        *) echo "ERROR: ${root}/env-active points at '${live}', not env-a or env-b," \
                "so the slot holding this release is unknown." >&2
           return 1 ;;
    esac
}
