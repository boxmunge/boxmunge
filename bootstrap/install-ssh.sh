#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/install-ssh.sh — deploy's SSH entry points and sshd's settings.
# Sourced by install.sh on every install and upgrade, with BOXMUNGE_ROOT and
# SCRIPT_DIR set, after the venv and before the upgrade shim.
: "${BOXMUNGE_ROOT:?}" "${SCRIPT_DIR:?}"

# deploy's login shell runs before any check, with whatever environment the
# SSH client got through: sh reads no startup file for a script (bash would
# run $BASH_ENV) and python -I ignores PYTHON* variables. The shell then
# drops the rest (shell.restrict_environment).
#
# sshd forces every deploy session through it (ForceCommand in
# 00-boxmunge.conf), running `boxmunge-shell -c /opt/boxmunge/bin/boxmunge-shell`
# with the client's command, if any, in SSH_ORIGINAL_COMMAND. The wrapper
# hands the Python shell the form it has always had (-c <command>, or no
# argument for an interactive session), so the slot that is live while an
# upgrade installs the drop-in, or after a rollback, needs no change. It is
# written before sshd-hardening.sh installs the drop-in.
#
# A slot without project.keys holds a release from before project keys: the one
# being upgraded, or the one a rollback went back to. sshd then accepts the
# owner's keys only, but a connection opened earlier with another key can still
# ask for sessions. So the wrapper admits a session to such a release only if the
# key that opened it (SSH_USER_AUTH) is in the owner's file, or if sshd is not set
# to say which key it was, which is before the drop-in first goes in. A
# session without SSH_CONNECTION did not come through sshd and is not asked: sudo
# clears that variable, a plain su from an SSH session keeps it.
cat > "${BOXMUNGE_ROOT}/bin/boxmunge-shell" <<'WRAPPER'
#!/bin/sh
if [ "$#" -eq 2 ] && [ "$1" = "-c" ] && [ "$2" = /opt/boxmunge/bin/boxmunge-shell ]; then
    if [ -n "${SSH_ORIGINAL_COMMAND+set}" ]; then
        set -- -c "$SSH_ORIGINAL_COMMAND"
    else
        set --
    fi
fi
owner_key() {
    [ -n "${SSH_USER_AUTH-}" ] && [ -f "$SSH_USER_AUTH" ] || return 1
    read -r method kind key rest < "$SSH_USER_AUTH" || [ -n "$method" ] || return 1
    [ "$method" = publickey ] && [ -n "$key" ] && [ -z "$rest" ] || return 1
    while read -r options type body id || [ -n "$options" ]; do
        case "$options" in "#"*) continue ;; esac
        [ "$type" = "$kind" ] && [ "$body" = "$key" ] && return 0
    done < /etc/boxmunge/ssh/deploy.keys
    return 1
}
says_which_key() {
    while read -r word rest || [ -n "$word" ]; do
        [ "$word" = ExposeAuthInfo ] && return 0
    done < /etc/ssh/sshd_config.d/00-boxmunge.conf
    return 1
}
if [ -n "${SSH_CONNECTION-}" ] && [ ! -e /opt/boxmunge/env-active/project.keys ] && ! owner_key; then
    if [ -n "${SSH_USER_AUTH-}" ]; then
        echo "ERROR: the boxmunge release that is live now accepts the owner's keys only, and this connection was" \
             "opened with another key." >&2
        exit 1
    elif says_which_key; then
        echo "ERROR: this connection does not say which key opened it, as one from before the last upgrade cannot." \
             "Close it (ssh -O exit HOST for a shared one) and connect again. If you came here from another account" \
             "with su, connect over SSH with a deploy key, or run the command as root: sudo boxmunge-server COMMAND." \
             "If neither helps, /tmp may be full: free some space from" \
             "the supervisor account." >&2
        exit 1
    fi
fi
exec /opt/boxmunge/env-active/bin/python -I /opt/boxmunge/env-active/bin/boxmunge-shell "$@"
WRAPPER
chmod 755 "${BOXMUNGE_ROOT}/bin/boxmunge-shell"

# boxmunge-sftp is a real script in scripts/ so the upgrade shim's
# self-update loop can refresh it from a release bundle (audit C-NEW-6).
# Copy from the bundle, not an inline heredoc.
cp "${SCRIPT_DIR}/scripts/boxmunge-sftp" "${BOXMUNGE_ROOT}/bin/boxmunge-sftp"
chmod 755 "${BOXMUNGE_ROOT}/bin/boxmunge-sftp"

# ---------------------------------------------------------------------------
# Wire sshd's SFTP subsystem to boxmunge-sftp.
#
# The wrapper refuses SFTP for deploy (sftp-server cannot be confined to the
# inbox without chrooting every deploy session, and unconfined it exposes
# everything deploy can read and write) and execs the real sftp-server for
# everyone else. deploy uploads with legacy scp (`scp -O`), which the
# restricted shell receives through `scp -t`. Idempotent; runs on every
# install/upgrade so the wiring cannot drift. This line is not deploy's
# boundary: a drop-in's Subsystem wins over the main file's, so the drop-in
# forces every deploy session through the shell (ForceCommand, below).
# ---------------------------------------------------------------------------
SSHD_CONFIG="/etc/ssh/sshd_config"
SFTP_SUBSYSTEM_LINE="Subsystem sftp ${BOXMUNGE_ROOT}/bin/boxmunge-sftp"
if grep -qxF "${SFTP_SUBSYSTEM_LINE}" "${SSHD_CONFIG}"; then
    echo "  sshd Subsystem already wired to boxmunge-sftp"
else
    if grep -qE '^Subsystem[[:space:]]+sftp[[:space:]]' "${SSHD_CONFIG}"; then
        sed -i "s|^Subsystem[[:space:]]\\+sftp[[:space:]].*|${SFTP_SUBSYSTEM_LINE}|" "${SSHD_CONFIG}"
    else
        printf '\n%s\n' "${SFTP_SUBSYSTEM_LINE}" >> "${SSHD_CONFIG}"
    fi
    /usr/sbin/sshd -t
    systemctl reload ssh 2>/dev/null || systemctl reload sshd
    echo "  sshd Subsystem rewired to boxmunge-sftp + reload sent"
fi

# Key-only logins and no forwarding, as a drop-in that wins over cloud-init's
# (the script says why). It fails the install if sshd would not enforce it.
# The upgrade shim re-runs install.sh whenever install.sh, bootstrap/ or the
# drop-in changes (the installer fingerprint), so every box gets the release's.
bash "${SCRIPT_DIR}/bootstrap/sshd-hardening.sh"
