#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/unattended.sh — security updates and the nightly reboot window.
# Sourced by init-host.sh unless --no-auto-updates.
: "${REBOOT_WINDOW:?}"

install -m 0644 "$(dirname "${BASH_SOURCE[0]}")/50unattended-upgrades-debian" \
    /etc/apt/apt.conf.d/50unattended-upgrades

cat > /etc/apt/apt.conf.d/20auto-upgrades <<EOF
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "${REBOOT_WINDOW}";
EOF

systemctl enable unattended-upgrades
systemctl restart unattended-upgrades
