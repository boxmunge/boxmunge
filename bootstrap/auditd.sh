#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/auditd.sh — Auditd rules for security-relevant events.
# Called by init-host.sh, after it creates the /opt/boxmunge tree: auditctl
# refuses a watch on a path that does not exist, and one refused rule fails
# audit-rules.service and so auditd (which requires it). Not intended to be
# run standalone.
set -euo pipefail

AUDIT_RULES=/etc/audit/rules.d/boxmunge.rules

banner() {
    echo ""
    echo "========================================================"
    echo "  $*"
    echo "========================================================"
}

banner "Hardening: Auditd (kernel audit logging)"

apt-get install -y -qq auditd

cat > "${AUDIT_RULES}" <<'EOF'
# Privilege escalation
-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=-1 -k privilege_escalation

# Sensitive file modifications
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers

# SSH key changes. NOTE: -F filters (e.g. name=) are NOT valid on watch
# (-w) rules — auditctl rejects them with "-F unknown field", which fails
# augenrules --load, fails audit-rules.service, and (since auditd Requires
# it) prevents auditd from starting at all. Watch the directories instead.
-w /home/ -p wa -k ssh_keys
-w /root/.ssh/ -p wa -k ssh_keys

# boxmunge control plane changes
-w /opt/boxmunge/bin/ -p wa -k boxmunge_bin
-w /opt/boxmunge/config/ -p wa -k boxmunge_config
EOF

# Root's .ssh is the only watched path a fresh host may lack.
[[ -d /root/.ssh ]] || install -d -m 700 -o root -g root /root/.ssh
missing=()
while read -r _ watched _; do
    [[ -e "${watched}" ]] || missing+=("${watched}")
done < <(grep '^-w ' "${AUDIT_RULES}")
if (( ${#missing[@]} )); then
    echo "ERROR: ${AUDIT_RULES} watches paths that do not exist: ${missing[*]}" >&2
    echo "       auditctl would refuse them and auditd would not start." >&2
    exit 1
fi

# Debian 13 loads the rules in audit-rules.service, which auditd requires;
# earlier releases load them from auditd.service itself. audit-rules is
# Debian's oneshot without RemainAfterExit, so `systemctl status audit-rules`
# reads "inactive (dead)" after a successful load; that is normal (only
# "failed" is a problem, and the auditd health check keys on that). We leave
# the distro unit alone: RemainAfterExit would stop auditd's Requires= from
# re-running the rules when it restarts.
audit_units=(auditd)
if systemctl cat audit-rules.service >/dev/null 2>&1; then
    audit_units=(audit-rules auditd)
fi

# Why auditd is not running with the rules, from the units and the kernel.
auditd_failed() {
    local unit
    for unit in "${audit_units[@]}"; do
        echo "--- systemctl status ${unit}" >&2
        systemctl --no-pager --lines=15 status "${unit}" >&2 || true
    done
    local kernel
    if ! kernel="$(auditctl -s 2>&1)"; then
        echo "WARNING: the kernel's audit subsystem is not usable here (auditctl -s: ${kernel})." >&2
        echo "         This host runs without auditd; the 'auditd' health check reports it." >&2
        return 0
    fi
    echo "ERROR: auditd is not running with boxmunge's audit rules." >&2
    echo "       The kernel's audit subsystem answers (auditctl -s), so the cause is above." >&2
    echo "       Fix it, then: systemctl restart ${audit_units[*]}" >&2
    exit 1
}

# The package started auditd with its own rules. augenrules loads the merged
# rules into the kernel now, so a running auditd needs nothing more; one not
# running is started. (The old `systemctl restart auditd` re-ran the
# audit-rules oneshot through Requires=, before /opt/boxmunge/bin existed.)
systemctl enable auditd
if ! load_output="$(augenrules --load 2>&1)"; then
    echo "--- augenrules --load" >&2
    echo "${load_output}" >&2
    auditd_failed
elif ! systemctl is-active --quiet auditd && ! systemctl start "${audit_units[@]}"; then
    auditd_failed
elif ! loaded="$(auditctl -l 2>&1)" || [[ "${loaded}" != *boxmunge_config* ]]; then
    echo "--- auditctl -l (boxmunge's rules are not loaded)" >&2
    echo "${loaded}" >&2
    auditd_failed
else
    echo "Auditd installed with boxmunge rules."
fi
