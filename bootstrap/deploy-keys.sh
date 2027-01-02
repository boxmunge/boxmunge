#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/deploy-keys.sh: write the key files sshd reads for deploy, from the
# access store, before install-ssh.sh points sshd at them. Run by install.sh with
# BOXMUNGE_ROOT and FROM_UPGRADE_SHIM on every install and upgrade.
#
# The code is the release being installed: under the upgrade shim that is the standby
# slot's. It enrols the keys in deploy's authorized_keys until the box has moved to
# the access store, and only renders after that. A failure stops install.sh while
# sshd still has its previous configuration.
set -euo pipefail
: "${BOXMUNGE_ROOT:?}"
# shellcheck source=bootstrap/release-venv.sh
source "$(dirname "${BASH_SOURCE[0]}")/release-venv.sh"
venv="$(release_venv "${BOXMUNGE_ROOT}" "${FROM_UPGRADE_SHIM:-0}")"
"${venv}/bin/python" -I -m boxmunge.access.keys_install "${BOXMUNGE_ROOT}"
