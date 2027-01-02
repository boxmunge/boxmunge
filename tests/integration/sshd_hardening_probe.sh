#!/usr/bin/env bash
# tests/integration/sshd_hardening_probe.sh — run as root in a throwaway Debian 13
# container by test_sshd_hardening.py, with bootstrap/ at /bootstrap
# src/ at /src and tests/ at /work/tests.
#
# Builds a box the way init-host.sh does (deploy with the real restricted
# shell as its login shell and in the docker group, supervisor with bash,
# sshd.sh) on a cloud image whose 50-cloud-init.conf turns passwords on, then
# tries every SSH channel that could bypass the shell, as deploy, under three
# sshd configurations. Prints one line per attempt:
#   RESULT <phase> <user> <channel> <allowed|refused>
# plus the effective sshd settings for deploy and supervisor in each phase.
# shellcheck disable=SC2016  # stub bodies and BASH_ENV are literal on purpose
set -uo pipefail

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq openssh-server openssh-client python3 python3-yaml >/dev/null || exit 1
set -e

printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/systemctl
chmod +x /usr/local/bin/systemctl
# The shell hands allowed commands to boxmunge-server. The stand-in is bash,
# like the real wrapper, so a BASH_ENV that reached it would run.
printf '#!/usr/bin/env bash\necho "boxmunge-server ran: $* BASH_ENV=${BASH_ENV-unset}"\n' \
    > /usr/local/bin/boxmunge-server
chmod +x /usr/local/bin/boxmunge-server
ssh-keygen -A >/dev/null
mkdir -p /run/sshd /opt/boxmunge/bin /opt/boxmunge/env-active/bin /root/.ssh

# The venv as install.sh leaves it, with the package from /src: its python
# and the boxmunge-shell entry point. The login shell is install-ssh.sh's own
# wrapper (WRAPPER_NOW); WRAPPER_BEFORE is the one earlier releases wrote.
ln -s /usr/bin/python3 /opt/boxmunge/env-active/bin/python
cat > /opt/boxmunge/env-active/bin/boxmunge-shell <<'ENTRY'
#!/opt/boxmunge/env-active/bin/python
import sys
sys.path.insert(0, "/src")
from boxmunge.shell import main
sys.exit(main())
ENTRY
chmod 755 /opt/boxmunge/env-active/bin/boxmunge-shell
WRAPPER_NOW="$(sed -n "/^cat > \"\${BOXMUNGE_ROOT}\/bin\/boxmunge-shell\" <<'WRAPPER'$/,/^WRAPPER$/p" \
    /bootstrap/install-ssh.sh | sed '1d;$d')"
[[ "${WRAPPER_NOW}" == "#!/bin/sh"* ]] || { echo "WRAPPER_NOT_FOUND"; exit 1; }
WRAPPER_BEFORE='#!/usr/bin/env bash
exec /opt/boxmunge/env-active/bin/boxmunge-shell "$@"'
wrapper() { printf '%s\n' "$1" > /opt/boxmunge/bin/boxmunge-shell; chmod 755 /opt/boxmunge/bin/boxmunge-shell; }
wrapper "${WRAPPER_NOW}"
groupadd -f docker
useradd -m -s /opt/boxmunge/bin/boxmunge-shell deploy
useradd -m -s /bin/bash supervisor
usermod -aG docker deploy
install -d -o deploy -g deploy /opt/boxmunge/inbox /opt/boxmunge/inbox/.tmp
ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519
for user in deploy supervisor; do
    home="$(getent passwd "${user}" | cut -d: -f6)"
    install -d -m 700 -o "${user}" -g "${user}" "${home}/.ssh"
    install -m 600 -o "${user}" -g "${user}" /root/.ssh/id_ed25519.pub "${home}/.ssh/authorized_keys"
done

# deploy's keys as deploy-keys.sh renders them. The home copy above is what sshd
# reads in the phases without the drop-in.
mkdir -p /etc/boxmunge/ssh
echo "restrict,pty $(cut -d' ' -f1,2 /root/.ssh/id_ed25519.pub) cr_owner" > /etc/boxmunge/ssh/deploy.keys

# Whose those keys are: the owner's, and one that a project's agent holds for shop.
ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/project
access_file() {   # access_file [revoked]
    PYTHONPATH=/src:/work python3 - "$@" <<'PY'
import sys
from boxmunge.access.ids import parse_public_key
from boxmunge.paths import BoxPaths
from tests.access_helpers import AGENT_KEY, OWNER_KEY, make_document, put_access
document = make_document()
for credential, file in ((OWNER_KEY, "id_ed25519"), (AGENT_KEY, "project")):
    with open(f"/root/.ssh/{file}.pub") as line:
        key = parse_public_key(*line.read().split()[:2])
    document["credentials"][credential] |= {"fingerprint": key.fingerprint, "public_key": key.line}
paths = BoxPaths()
paths.config.mkdir(parents=True, exist_ok=True)
put_access(paths, document, *([{"kind": "credential", "id": AGENT_KEY}] if sys.argv[1:] else []))
PY
}
access_file || { echo "NO_ACCESS_FILE"; exit 1; }

export SSH_PORT=922 DEPLOY_USER=deploy
# shellcheck source=/dev/null  # mounted into the container
. /bootstrap/sshd.sh
DROPIN=/etc/ssh/sshd_config.d/00-boxmunge.conf
echo "PasswordAuthentication yes" > /etc/ssh/sshd_config.d/50-cloud-init.conf

# What a forward would reach: a stand-in for /var/run/docker.sock
# (root:docker 0660) and a local TCP service. Both answer PONG.
python3 - <<'PY' &
import grp, os, socket, threading
def serve(s):
    s.listen()
    while True:
        c, _ = s.accept(); c.sendall(b"PONG\n"); c.close()
u = socket.socket(socket.AF_UNIX); u.bind("/run/docker.sock")
os.chown("/run/docker.sock", 0, grp.getgrnam("docker").gr_gid); os.chmod("/run/docker.sock", 0o660)
t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); t.bind(("127.0.0.1", 7777))
threading.Thread(target=serve, args=(t,), daemon=True).start()
serve(u)
PY
set +e

SSH=(ssh -p 922 -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
     -o LogLevel=ERROR -o ExitOnForwardFailure=yes)

# Prints PONG if something answers at the address (unix path or tcp port).
pong() {
    python3 - "$1" <<'PY' 2>/dev/null
import socket, sys, time
target = sys.argv[1]
for _ in range(30):
    try:
        if target.startswith("/"):
            s = socket.socket(socket.AF_UNIX); s.connect(target)
        else:
            s = socket.create_connection(("127.0.0.1", int(target)), timeout=2)
        s.settimeout(2)
        data = s.recv(16)
        if data:
            print(data.decode().strip()); sys.exit(0)
    except OSError:
        pass
    time.sleep(0.2)
PY
}

report() { echo "RESULT ${PHASE} $1 $2 $3"; }

# forward <user> <channel> <ssh forward option> <address to probe>
forward() {
    local user="$1" channel="$2" opt="$3" addr="$4" pid verdict=refused
    rm -f /tmp/fwd.sock /tmp/rfwd.sock
    "${SSH[@]}" -N "${opt}" "${user}@127.0.0.1" 2>/dev/null & pid=$!
    [[ "$(pong "${addr}")" == PONG ]] && verdict=allowed
    kill "${pid}" 2>/dev/null; wait "${pid}" 2>/dev/null
    report "${user}" "${channel}" "${verdict}"
}

probe_deploy() {
    forward deploy docker-sock-L "-L/tmp/fwd.sock:/run/docker.sock" /tmp/fwd.sock
    forward deploy tcp-L "-L7701:127.0.0.1:7777" 7701
    forward deploy tcp-R "-R7702:127.0.0.1:7777" 7702
    forward deploy streamlocal-R "-R/tmp/rfwd.sock:127.0.0.1:7777" /tmp/rfwd.sock
    local out verdict=refused
    out="$(timeout 10 "${SSH[@]}" -W 127.0.0.1:7777 deploy@127.0.0.1 </dev/null 2>/dev/null)"
    [[ "${out}" == PONG ]] && verdict=allowed
    report deploy stdio-W "${verdict}"
    # A forwarded agent appears as a deploy-owned socket while the session runs.
    eval "$(ssh-agent -s)" >/dev/null; ssh-add -q /root/.ssh/id_ed25519
    sleep 3 | "${SSH[@]}" -A deploy@127.0.0.1 >/dev/null 2>&1 & pid=$!
    verdict=refused
    for _ in $(seq 60); do   # a session without a key's name ends at once
        sleep 0.03
        [[ -n "$(find /tmp -path '/tmp/ssh-*' -name 'agent.*' -user deploy 2>/dev/null)" ]] \
            && { verdict=allowed; break; }
    done
    wait "${pid}"; ssh-agent -k >/dev/null
    report deploy agent "${verdict}"
    settings deploy
    settings supervisor
}

# Settings that show logins, forwarding and the Match block's scope (port and
# maxauthtries come from the main file, which sshd reads after the drop-ins).
settings() {
    echo "SETTINGS ${PHASE} $1 $(sshd -T -C "user=$1,host=localhost,addr=127.0.0.1" \
        | grep -E '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin|disableforwarding|allowtcpforwarding|allowstreamlocalforwarding|allowagentforwarding|x11forwarding|permittunnel|gatewayports|permituserrc|permittty|permituserenvironment|acceptenv|port|maxauthtries|exposeauthinfo|authorizedkeysfile|authorizedkeyscommand) ' \
        | sort | tr '\n' ',')"
}

restart_sshd() {
    [[ -f /run/sshd.pid ]] && kill "$(cat /run/sshd.pid)" && sleep 0.5
    sshd -t || { echo "SSHD_INVALID ${PHASE}"; exit 1; }
    /usr/sbin/sshd
    for _ in $(seq 50); do
        "${SSH[@]}" supervisor@127.0.0.1 true 2>/dev/null && return 0
        sleep 0.1
    done
    echo "SSHD_DOWN ${PHASE}"; exit 1
}

# 1. A box bootstrapped before the drop-in: Debian's main-file defaults for
#    forwarding, and cloud-init's drop-in turning passwords back on.
PHASE=fleet-before; rm -f "${DROPIN}"; restart_sshd; probe_deploy
forward supervisor tcp-L "-L7703:127.0.0.1:7777" 7703
# 2. That box once install.sh has run the hardening.
PHASE=fleet-after; bash /bootstrap/sshd-hardening.sh >/dev/null || exit 1
restart_sshd; probe_deploy
forward supervisor tcp-L "-L7703:127.0.0.1:7777" 7703
# 3. An operator opens TCP forwarding for supervisor in its own Match block:
#    the next install accepts it, and deploy stays closed.
PHASE=relaxed-after
printf 'Match User supervisor\n    AllowTcpForwarding yes\n' > /etc/ssh/sshd_config.d/10-ops.conf
bash /bootstrap/sshd-hardening.sh >/dev/null || exit 1
restart_sshd; probe_deploy
forward supervisor tcp-L "-L7703:127.0.0.1:7777" 7703

# A client variable that runs code: bash expands BASH_ENV before it runs a
# script, so this needs no file on the box. Prints whether it ran and what
# boxmunge-server saw.
inject() {
    rm -f /tmp/pwned
    local out
    out="$(BASH_ENV='$(touch /tmp/pwned)' "${SSH[@]}" -o SendEnv=BASH_ENV deploy@127.0.0.1 status 2>&1)"
    local verdict=refused
    [[ -e /tmp/pwned ]] && verdict=allowed
    report deploy bash-env "${verdict}"
    echo "SERVER ${PHASE} ${out}"
}
# 4. Before: the wrapper earlier releases wrote, and an operator's drop-in
#    accepting BASH_ENV from clients.
PHASE=env-before; rm -f "${DROPIN}"; wrapper "${WRAPPER_BEFORE}"
printf 'AcceptEnv BASH_ENV\n' > /etc/ssh/sshd_config.d/20-env.conf
restart_sshd; inject
# 5. The drop-in pins deploy's AcceptEnv, so sshd no longer passes it.
PHASE=env-after-sshd; bash /bootstrap/sshd-hardening.sh >/dev/null || exit 1
restart_sshd; inject
# 6. A Match block added after install widens it again (AcceptEnv adds up):
#    the wrapper and the shell still keep it from running anything.
PHASE=env-after-wrapper; wrapper "${WRAPPER_NOW}"
printf 'Match User deploy\n    AcceptEnv BASH_ENV\n' > /etc/ssh/sshd_config.d/30-widen.conf
restart_sshd; inject
rm /etc/ssh/sshd_config.d/20-env.conf /etc/ssh/sshd_config.d/30-widen.conf; restart_sshd

# The session itself still works: allowlisted commands and scp uploads.
echo "COMMAND $("${SSH[@]}" deploy@127.0.0.1 status --json 2>&1)"
echo "TTY $(echo exit | "${SSH[@]}" -tt deploy@127.0.0.1 2>&1 | tr -d '\r' | grep -c 'boxmunge>')"
echo "REFUSED $("${SSH[@]}" deploy@127.0.0.1 cat /etc/passwd 2>&1)"
mkdir -p /tmp/bundle/demo && echo 'project: demo' > /tmp/bundle/demo/manifest.yml
tar -czf /tmp/demo.tar.gz -C /tmp/bundle demo
echo "SCP $(scp -O -P 922 -o BatchMode=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR /tmp/demo.tar.gz deploy@127.0.0.1: 2>&1)"
echo "INBOX $(ls /opt/boxmunge/inbox)"

# An sftp Subsystem set by a drop-in (internal-sftp, as hardened images set
# it) wins over the main file's. Without the drop-in's ForceCommand it serves
# deploy inside sshd, past the shell; with it, every deploy session is the
# shell, which refuses SFTP.
sftp_probe() {
    local verdict=refused
    echo 'ls /' | sftp -b - -P 922 -o BatchMode=yes -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR deploy@127.0.0.1 2>/dev/null \
        | grep -q '/etc' && verdict=allowed
    report deploy sftp "${verdict}"
    echo "SFTPCONF ${PHASE} $(sshd -T -C user=deploy,host=localhost,addr=127.0.0.1 \
        | grep -E '^(forcecommand|subsystem) ' | sort | tr '\n' ',')"
}
printf 'Subsystem sftp internal-sftp\n' > /etc/ssh/sshd_config.d/50-sftp.conf
PHASE=sftp-before; rm -f "${DROPIN}"; restart_sshd; sftp_probe
PHASE=sftp-after; bash /bootstrap/sshd-hardening.sh >/dev/null || exit 1
restart_sshd; sftp_probe
rm /etc/ssh/sshd_config.d/50-sftp.conf

# Project keys, in the live release's slot. env-a is a release from before them,
# and a rollback is only the switch of env-active: nothing else runs.
PHASE=keys; restart_sshd
mv /opt/boxmunge/env-active /opt/boxmunge/env-b
cp -a /opt/boxmunge/env-b /opt/boxmunge/env-a
ln -s env-b /opt/boxmunge/env-active
switch() { ln -sfn "$1" /opt/boxmunge/env-active; }
project_file() {
    echo "restrict,pty$1 $(cut -d' ' -f1,2 /root/.ssh/project.pub) cr_project" > /opt/boxmunge/env-b/project.keys
}
# The stand-in names the key the session resolves to, from sshd's own file.
cat > /usr/local/bin/boxmunge-server <<'SERVER'
#!/usr/bin/python3
import os, sys
sys.path.insert(0, "/src")
from boxmunge.access.session import _session_key
print("KEY", _session_key(os.environ).fingerprint)
SERVER
as_key() {   # as_key <channel> <private key> [ssh option...]
    local channel="$1" key="$2" out; shift 2
    out="$(env -u SSH_AUTH_SOCK "${SSH[@]}" -o IdentitiesOnly=yes -i "${key}" "$@" deploy@127.0.0.1 "${asks:-check shop}" 2>&1)"
    if [[ "${out}" == "KEY $(ssh-keygen -lf "${key}.pub" | cut -d' ' -f2)" ]]; then
        report deploy "${channel}" allowed
    else
        report deploy "${channel}" refused
    fi
    echo "SAID ${channel} ${out//$'\n'/ }"
}
OWNER=/root/.ssh/id_ed25519 PROJECT=/root/.ssh/project
project_file ',expiry-time="20000101000000Z"'; as_key project-expired "${PROJECT}"
project_file ',expiry-time="20990101000000Z"'; as_key project-live "${PROJECT}"
as_key owner-live "${OWNER}"
# The client names the owner's key itself, on a box whose sshd takes the variable:
# the access commands still get the file sshd wrote.
echo "publickey $(cut -d' ' -f1,2 "${OWNER}.pub")" > /tmp/named; chown deploy /tmp/named
printf 'Match User deploy\n    AcceptEnv SSH_USER_AUTH\n' > /etc/ssh/sshd_config.d/30-widen.conf; restart_sshd
asks="access whoami" as_key project-names-owner "${PROJECT}" -o SetEnv=SSH_USER_AUTH=/tmp/named
rm /etc/ssh/sshd_config.d/30-widen.conf; restart_sshd
for who in OWNER PROJECT; do
    "${SSH[@]}" -o IdentitiesOnly=yes -i "${!who}" -M -S "/tmp/${who}.sock" -fN deploy@127.0.0.1 >/dev/null 2>&1 </dev/null
done
as_key project-shared-live "${PROJECT}" -S /tmp/PROJECT.sock
switch env-a
as_key project-new-after-rollback "${PROJECT}"
as_key project-shared-after-rollback "${PROJECT}" -S /tmp/PROJECT.sock
as_key owner-new-after-rollback "${OWNER}"
as_key owner-shared-after-rollback "${OWNER}" -S /tmp/OWNER.sock
switch env-b
as_key project-new-after-return "${PROJECT}"
# Revoked, but still in the file sshd reads.
access_file revoked || { echo "NO_ACCESS_FILE"; exit 1; }
as_key project-revoked "${PROJECT}"
as_key owner-after-revocation "${OWNER}"
exit 0
