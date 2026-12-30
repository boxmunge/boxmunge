# shellcheck shell=bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/identity-in-use.sh: does this box run the identity service?
# install.sh and systemd-units.sh both ask, before the release's units are
# copied into place.
#
# Normally that is whether its unit is enabled. A box rolled back to a release
# without the service and now upgrading again has no unit file, so systemctl
# says "not-found"; the enablement link is still there (the shim's
# retire_unshipped_units leaves it, and disabling the unit on purpose removes
# it), and the service comes back with the copied unit.
IDENTITY_UNIT=boxmunge-idp.service

# identity_left_enabled: the enablement link without its unit file.
identity_left_enabled() {
    local dir="${BOXMUNGE_SYSTEMD_DIR:-/etc/systemd/system}"
    [[ ! -e "${dir}/${IDENTITY_UNIT}" && -L "${dir}/multi-user.target.wants/${IDENTITY_UNIT}" ]]
}

identity_service_in_use() {
    systemctl is-enabled --quiet "${IDENTITY_UNIT}" 2>/dev/null || identity_left_enabled
}
