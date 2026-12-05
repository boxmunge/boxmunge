#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/fail2ban.sh — fail2ban's sshd jail reads the systemd journal, and runs.
# Run by install.sh on every install and upgrade; idempotent.
#
# A Debian box without rsyslog has no /var/log/auth.log. Debian 12's fail2ban
# points the sshd jail at that file, so the jail never starts and fail2ban
# blocks nothing. Debian 13's package reads the journal already. The drop-in
# below makes every box read the journal (jail.d/*.local is read after
# jail.local, so these keys win; ban times, the port and whether the jail is
# enabled stay in jail.local, which init-host.sh writes), then the jail is
# checked to be running. fail2ban is restarted only when something changed
# or the jail is not running. Anything short of that exits non-zero.
set -euo pipefail

DROPIN=/etc/fail2ban/jail.d/boxmunge-sshd.local
# sshd runs as ssh.service on Debian and Ubuntu; since OpenSSH 9.8 the
# per-connection process that logs failed logins is sshd-session.
JOURNALMATCH="_SYSTEMD_UNIT=ssh.service + _COMM=sshd + _COMM=sshd-session"
VERIFY_SECONDS=30

fail() { echo "ERROR: $*" >&2; exit 1; }

# Whether the sshd jail runs and reads the journal; leaves fail2ban's answer in status.
jail_on_journal() {
    status="$(fail2ban-client status sshd 2>&1)" \
        && grep -q "Journal matches:.*_SYSTEMD_UNIT=ssh.service" <<<"${status}"
}

command -v fail2ban-client >/dev/null \
    || fail "fail2ban is not installed: run 'sudo apt-get install fail2ban', then the installer again"

# fail2ban reads the journal through python3-systemd: a dependency of Debian
# 13's package, not of Debian 12's.
changed=""
if ! dpkg-query -W -f='${db:Status-Status}' python3-systemd 2>/dev/null | grep -q '^installed$'; then
    echo "  Installing python3-systemd (fail2ban reads the journal through it)"
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends python3-systemd
    changed=yes
fi

install -d -m 755 "$(dirname "${DROPIN}")"
cat > "${DROPIN}.tmp" <<EOF
# Managed by boxmunge (bootstrap/fail2ban.sh); rewritten on upgrade.
[sshd]
backend = systemd
journalmatch = ${JOURNALMATCH}
EOF
chmod 644 "${DROPIN}.tmp"
if cmp -s "${DROPIN}.tmp" "${DROPIN}"; then
    rm -f "${DROPIN}.tmp"
else
    mv -f "${DROPIN}.tmp" "${DROPIN}"
    changed=yes
fi

# The drop-in does not enable the jail: an operator who turned it off keeps
# it off, and is told so.
dump="$(fail2ban-client -d 2>&1)" \
    || fail "fail2ban's configuration does not load; 'sudo fail2ban-client -d' says why:
${dump}"
if ! grep -q "^\['add', 'sshd'," <<<"${dump}"; then
    echo "  fail2ban's sshd jail is turned off in its configuration; left as it is"
    exit 0
fi

systemctl enable --quiet fail2ban
status=""
if [[ -n "${changed}" ]] || ! jail_on_journal; then
    systemctl restart fail2ban
fi

# The server answers once it has read its config; the jail is listed only if
# it started, and reads the journal only with backend systemd.
deadline=$((SECONDS + VERIFY_SECONDS))
until jail_on_journal; do
    if (( SECONDS >= deadline )); then
        fail "fail2ban's sshd jail is not running on the systemd journal ${VERIFY_SECONDS}s
       after a restart, so nothing bans repeated SSH login failures. fail2ban-client said:
${status}
       'sudo journalctl -u fail2ban' shows why; fix it and run the installer again."
    fi
    sleep 1
done
echo "  fail2ban's sshd jail is running on the systemd journal"
