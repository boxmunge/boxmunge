#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# boxmunge init-host.sh
# Run as root on a fresh Debian 13 VPS to bootstrap a boxmunge-managed host.
#
# Usage:
#   sudo bash init-host.sh \
#     --hostname box01.example.com \
#     --ssh-key "ssh-ed25519 AAAA..."
#
# Optional flags:
#   --ssh-port <port>   Override default SSH port (default: 922, or $SSH_PORT env var)

set -euo pipefail

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------
BOXMUNGE_ROOT="/opt/boxmunge"
SSH_PORT="${SSH_PORT:-922}"
DEPLOY_USER="deploy"
REBOOT_WINDOW="${REBOOT_WINDOW:-04:00}"

HOSTNAME_ARG=""
SSH_KEY=""
EMAIL_WARNED=false

INSTALL_AIDE=true
INSTALL_CROWDSEC=true
INSTALL_AUTO_UPDATES=true
SELF_SIGNED_TLS=false
VERSION_CHECK=true
MANAGE_SWAP=true
TRUST_IP=""

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
while [[ $# -gt 0 ]]; do
    case "$1" in
        --hostname)  HOSTNAME_ARG="$2"; shift 2 ;;
        # Deprecated: older CLIs and one-liners still pass it; the value is ignored.
        --email)
            if [[ "${EMAIL_WARNED}" == false ]]; then
                echo "WARNING: --email is deprecated and its value was ignored: boxmunge no longer needs an email address." >&2
                EMAIL_WARNED=true
            fi
            shift 2 ;;
        --ssh-key)   SSH_KEY="$2";      shift 2 ;;
        --ssh-port)  SSH_PORT="$2";     shift 2 ;;
        --trust-ip)  TRUST_IP="$2";     shift 2 ;;
        --no-aide)        INSTALL_AIDE=false;        shift ;;
        --no-crowdsec)    INSTALL_CROWDSEC=false;    shift ;;
        --no-auto-updates) INSTALL_AUTO_UPDATES=false; shift ;;
        --no-version-check) VERSION_CHECK=false;        shift ;;
        --no-swap)        MANAGE_SWAP=false;         shift ;;
        --self-signed-tls)    SELF_SIGNED_TLS=true;           shift ;;
        *)
            echo "Unknown argument: $1" >&2
            echo "Usage: sudo bash init-host.sh --hostname HOST --ssh-key KEY [--ssh-port PORT]" >&2
            exit 1
            ;;
    esac
done

# ---------------------------------------------------------------------------
# Distro detection
# ---------------------------------------------------------------------------
if [[ ! -f /etc/os-release ]]; then
    echo "ERROR: /etc/os-release not found. Only Debian is supported." >&2
    exit 1
fi
# shellcheck source=/dev/null
. /etc/os-release

# Debian only: project builds run on a rootless BuildKit worker, which needs the
# unprivileged user namespaces Debian 13 allows and Ubuntu 23.10+ refuses.
if [[ "${ID}" != "debian" ]]; then
    echo "ERROR: Unsupported distro '${ID}'. Only Debian is supported; Debian 13 is the tested release." >&2
    exit 1
fi
echo "Detected distro: ${PRETTY_NAME}"

# ---------------------------------------------------------------------------
# Pre-flight checks
# ---------------------------------------------------------------------------
if [[ "$(id -u)" -ne 0 ]]; then
    echo "ERROR: This script must be run as root (sudo bash init-host.sh ...)." >&2
    exit 1
fi

if [[ -f "${BOXMUNGE_ROOT}/config/boxmunge.yml" ]]; then
    echo "ERROR: boxmunge is already installed (${BOXMUNGE_ROOT}/config/boxmunge.yml exists)." >&2
    echo "       Remove it or reinstall manually if you want to re-run this script." >&2
    exit 1
fi

if [[ -z "${HOSTNAME_ARG}" ]]; then
    echo "ERROR: --hostname is required." >&2
    exit 1
fi

if [[ -z "${SSH_KEY}" ]]; then
    echo "ERROR: --ssh-key is required." >&2
    exit 1
fi
if grep -vE '^[[:space:]]*(#|$)' <<<"${SSH_KEY}" \
    | grep -qvE '^(ssh-(ed25519|rsa)|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) '; then
    echo "ERROR: --ssh-key takes plain public keys, one per line: '<type> <key> [comment]', as in a .pub file," \
         "without options in front." >&2
    exit 1
fi

source "$(dirname "$0")/trust-ip.sh"
if [[ -n "${TRUST_IP}" ]] && ! trust_ip_valid "${TRUST_IP}"; then
    echo "ERROR: --trust-ip takes one IPv4 or IPv6 address you connect from, not a range: '${TRUST_IP}'." >&2
    exit 1
fi

# User-namespace remapping refuses a host that is not fresh before anything
# changes; sets USERNS_OFFSET.
source "$(dirname "$0")/userns.sh"
userns_preflight

# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------
banner() {
    echo ""
    echo "========================================================"
    echo "  $*"
    echo "========================================================"
}

# ---------------------------------------------------------------------------
# Step 1: System updates
# ---------------------------------------------------------------------------
echo "##BOXMUNGE:STEP:1:15:Updating system packages"
banner "Step 1/14: System updates"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get upgrade -y -qq

# ---------------------------------------------------------------------------
# Step 2: Install required packages
# ---------------------------------------------------------------------------
echo "##BOXMUNGE:STEP:2:15:Installing required packages"
banner "Step 2/14: Installing required packages"
apt-get install -y -qq \
    ca-certificates \
    curl \
    gnupg \
    lsb-release \
    ufw \
    fail2ban \
    python3-systemd \
    unattended-upgrades \
    python3 \
    python3-pip \
    python3-venv \
    python3-yaml \
    sudo \
    git \
    age \
    rclone \
    jq
bash "$(dirname "$0")/python-floor.sh"

# ---------------------------------------------------------------------------
# Step 3: Install Docker (official repo)
# ---------------------------------------------------------------------------
echo "##BOXMUNGE:STEP:3:15:Installing Docker"
# User-namespace remapping, configured before Docker's first start (userns.sh).
userns_before_docker
banner "Step 3/14: Installing Docker"
# Docker Engine 28.0.0 and Compose 2.35.0 are boxmunge's minimums: Docker's
# stable repository carries newer ones, and install.sh checks both after this
# bootstrap (bootstrap/engine-version.sh, compose-version.sh), which also
# refuses a Docker installed before boxmunge that is older.
if command -v docker &>/dev/null; then
    echo "Docker already installed — skipping."
else
    # Add Docker's official GPG key
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL --proto =https --proto-redir =https "https://download.docker.com/linux/${ID}/gpg" \
        | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
    chmod a+r /etc/apt/keyrings/docker.gpg

    # Set up the repository
    echo \
        "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] \
https://download.docker.com/linux/${ID} ${VERSION_CODENAME} stable" \
        > /etc/apt/sources.list.d/docker.list

    apt-get update -qq
    apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

    systemctl enable docker
    systemctl start docker
fi

# ---------------------------------------------------------------------------
# Step 4: Create deploy user (BEFORE SSH hardening to avoid lockout)
# ---------------------------------------------------------------------------
echo "##BOXMUNGE:STEP:4:15:Creating users and SSH keys"
banner "Step 4/14: Creating deploy user (restricted boxmunge shell)..."
if id "${DEPLOY_USER}" &>/dev/null; then
    echo "User '${DEPLOY_USER}' already exists — skipping useradd."
    current_shell=$(getent passwd "${DEPLOY_USER}" | cut -d: -f7)
    if [ "$current_shell" = "/bin/bash" ]; then
        chsh -s /opt/boxmunge/bin/boxmunge-shell "${DEPLOY_USER}"
        echo "Changed deploy shell from bash to boxmunge-shell"
    fi
else
    # No subordinate ids (Debian gives each new user 65536): only boxmunge-remap needs them.
    useradd -m -K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0 -s /opt/boxmunge/bin/boxmunge-shell "${DEPLOY_USER}"
fi
usermod -aG docker "${DEPLOY_USER}"

banner "Step 4b/14: Creating supervisor user (full shell access)..."
if id supervisor &>/dev/null; then
    echo "User 'supervisor' already exists — skipping useradd."
else
    useradd -m -K SUB_UID_COUNT=0 -K SUB_GID_COUNT=0 -s /bin/bash supervisor
fi
usermod -aG docker,deploy supervisor

# SSH keys for both users
for user in "${DEPLOY_USER}" supervisor; do
    user_home=$(getent passwd "$user" | cut -d: -f6)
    ssh_dir="$user_home/.ssh"
    mkdir -p "$ssh_dir"
    echo "$SSH_KEY" > "$ssh_dir/authorized_keys"
    chmod 700 "$ssh_dir"
    chmod 600 "$ssh_dir/authorized_keys"
    chown -R "$user:$user" "$ssh_dir"
done
# sshd reads deploy's keys from here. install.sh renders this file from the access
# store; until then it holds the owner's key. One that is rendered already stays.
if [[ ! -e /var/lib/boxmunge/access/migrated ]]; then
    install -d -m 0755 -o root -g root /etc/boxmunge /etc/boxmunge/ssh
    grep -vE '^[[:space:]]*(#|$)' <<<"${SSH_KEY}" | sed 's/^/restrict,pty /' > /etc/boxmunge/ssh/deploy.keys
    chmod 644 /etc/boxmunge/ssh/deploy.keys
fi

# Only supervisor gets sudo
banner "Step 4c/14: Configuring sudo access for supervisor..."
cat > /etc/sudoers.d/boxmunge << 'SUDOEOF'
supervisor ALL=(ALL) NOPASSWD: ALL
SUDOEOF
chmod 440 /etc/sudoers.d/boxmunge

# Remove deploy from sudo if present (v1 migration)
if groups "${DEPLOY_USER}" 2>/dev/null | grep -q sudo; then
    gpasswd -d "${DEPLOY_USER}" sudo 2>/dev/null || true
    echo "Removed ${DEPLOY_USER} from sudo group"
fi

echo "Deploy user '${DEPLOY_USER}' ready with restricted shell and SSH key installed."
echo "Supervisor user 'supervisor' ready with full shell and SSH key installed."

# ---------------------------------------------------------------------------
# Step 5: Configure SSH (deploy user must exist first — lockout prevention)
# ---------------------------------------------------------------------------
echo "##BOXMUNGE:STEP:5:15:Configuring SSH"
banner "Step 5/14: Configuring SSH (port ${SSH_PORT})"
source "$(dirname "$0")/sshd.sh"

# ---------------------------------------------------------------------------
# Step 6: Configure firewall (ufw)
# ---------------------------------------------------------------------------
echo "##BOXMUNGE:STEP:6:15:Configuring firewall"
banner "Step 6/14: Configuring firewall (ufw)"
ufw --force reset
ufw default deny incoming
ufw default allow outgoing
ufw allow "${SSH_PORT}/tcp" comment "SSH"
ufw allow 80/tcp  comment "HTTP"
ufw allow 443/tcp comment "HTTPS"
ufw --force enable

# ---------------------------------------------------------------------------
# Step 7: Configure fail2ban
# ---------------------------------------------------------------------------
echo "##BOXMUNGE:STEP:7:15:Configuring fail2ban"
banner "Step 7/14: Configuring fail2ban"
cat > /etc/fail2ban/jail.local <<EOF
[DEFAULT]
bantime  = 1800
findtime = 600
maxretry = 10

[sshd]
enabled = true
port    = ${SSH_PORT}
EOF
# The jail's journal backend, its start and its check: install.sh runs
# bootstrap/fail2ban.sh on every install and upgrade.

# ---------------------------------------------------------------------------
# Step 7b: CrowdSec, AIDE, AppArmor (auditd follows the directory layout)
# ---------------------------------------------------------------------------
echo "##BOXMUNGE:STEP:8:15:Installing security tools"
if [[ "${INSTALL_CROWDSEC}" == "true" ]]; then
    source "$(dirname "$0")/crowdsec.sh"
else
    echo "Skipping CrowdSec (--no-crowdsec)"
fi

if [[ "${INSTALL_AIDE}" == "true" ]]; then
    source "$(dirname "$0")/aide.sh"
else
    echo "Skipping AIDE (--no-aide)"
fi

source "$(dirname "$0")/apparmor.sh"

# ---------------------------------------------------------------------------
# Step 8: Configure unattended-upgrades
# ---------------------------------------------------------------------------
echo "##BOXMUNGE:STEP:9:15:Configuring automatic updates"
if [[ "${INSTALL_AUTO_UPDATES}" == "true" ]]; then
    banner "Step 8/14: Configuring unattended-upgrades"
    source "$(dirname "$0")/unattended.sh"
else
    echo "Skipping unattended-upgrades (--no-auto-updates)"
fi

# ---------------------------------------------------------------------------
# Step 9: Create directory layout
# ---------------------------------------------------------------------------
echo "##BOXMUNGE:STEP:10:15:Creating directory layout"
banner "Step 9/14: Creating /opt/boxmunge directory tree"
install -d -m 755 -o root -g root \
    "${BOXMUNGE_ROOT}" \
    "${BOXMUNGE_ROOT}/bin"

install -d -m 750 -o root -g "${DEPLOY_USER}" \
    "${BOXMUNGE_ROOT}/config" \
    "${BOXMUNGE_ROOT}/caddy"

# caddy/sites needs:
#   - group write so deploy can write generated site configs
#   - other execute so the caddy container (which may run as a non-root
#     user with no group membership) can traverse the dir to read the
#     individual *.conf files (which are themselves 0o644)
#   - the sticky bit, so deploy replaces or removes only files it owns.
#     Root writes project site files as deploy's (fileutil.atomic_write_*).
install -d -m 1775 -o root -g "${DEPLOY_USER}" \
    "${BOXMUNGE_ROOT}/caddy/sites"

# The UI's sites (the sign-in and plugin dashboard hosts) are root's alone:
# deploy can neither change nor remove them (boxmunge.ui_sites). Caddy, remapped,
# reads them as an "other" user through its own read-only bind mount.
install -d -m 755 -o root -g root "${BOXMUNGE_ROOT}/caddy/ui-sites"

# The Caddy site journal (boxmunge.caddy_journal) is written by deploy-run
# deploys, which cannot create it inside the root-owned caddy/.
install -d -m 700 -o "${DEPLOY_USER}" -g "${DEPLOY_USER}" \
    "${BOXMUNGE_ROOT}/caddy/.site-journal"

# Created here, before Caddy first starts: dockerd would create a missing bind
# source owned by the remapped root.
install -d -m 755 -o root -g "${DEPLOY_USER}" "${BOXMUNGE_ROOT}/caddy/maintenance"

install -d -m 755 -o root -g root \
    "${BOXMUNGE_ROOT}/templates" \
    "${BOXMUNGE_ROOT}/templates/project"

install -d -m 755 -o "${DEPLOY_USER}" -g "${DEPLOY_USER}" \
    "${BOXMUNGE_ROOT}/projects" \
    "${BOXMUNGE_ROOT}/state" \
    "${BOXMUNGE_ROOT}/state/health" \
    "${BOXMUNGE_ROOT}/state/deploy" \
    "${BOXMUNGE_ROOT}/logs"

# Written by the deploy shell and by root's timers. Created here, deploy's, so
# whichever writes first never decides the owner (a root-made state/scans broke
# `security scan` in the deploy shell). Keep in step with boxmunge.deploy_dirs.
install -d -m 755 -o "${DEPLOY_USER}" -g "${DEPLOY_USER}" \
    "${BOXMUNGE_ROOT}/state/scans" \
    "${BOXMUNGE_ROOT}/state/kev" \
    "${BOXMUNGE_ROOT}/state/start-refused" \
    "${BOXMUNGE_ROOT}/state/project-alerts" \
    "${BOXMUNGE_ROOT}/state/secrets-locks" \
    "${BOXMUNGE_ROOT}/state/backup" \
    "${BOXMUNGE_ROOT}/state/container-updates"

install -d -m 755 -o "${DEPLOY_USER}" -g "${DEPLOY_USER}" "${BOXMUNGE_ROOT}/inbox"
install -d -m 755 -o "${DEPLOY_USER}" -g "${DEPLOY_USER}" "${BOXMUNGE_ROOT}/inbox/.tmp"
install -d -m 755 -o "${DEPLOY_USER}" -g "${DEPLOY_USER}" "${BOXMUNGE_ROOT}/inbox/.consumed"

# auditd.sh runs here, after the directory layout: its rules watch
# /opt/boxmunge/bin and /opt/boxmunge/config, and a watch on a missing path
# stops auditd from starting.
source "$(dirname "$0")/auditd.sh"

# ---------------------------------------------------------------------------
# Step 10: Start Docker remapped
# ---------------------------------------------------------------------------
echo "##BOXMUNGE:STEP:11:15:Starting Docker remapped"
banner "Step 10/14: Starting Docker remapped (daemon.json from userns.sh)"
systemctl restart docker
userns_verify "${USERNS_OFFSET}"

# ---------------------------------------------------------------------------
# Step 11: Create Docker network and backup key; write boxmunge.yml
# ---------------------------------------------------------------------------
echo "##BOXMUNGE:STEP:12:15:Configuring Docker network and credentials"
banner "Step 11/14: Docker network, backup key, boxmunge.yml"

# Docker network
if docker network inspect boxmunge-proxy &>/dev/null 2>&1; then
    echo "Docker network 'boxmunge-proxy' already exists — skipping."
else
    docker network create boxmunge-proxy
fi

# Caddy's own network, where its published ports land (dual-stack where the
# host has IPv6), and HTTP/3's 443/udp in UFW. Before Caddy's first start.
# Exit 3 (another service holds UDP 443): free it before installing; once
# installed, `http3: {enabled: false}` in boxmunge.yml is the other way out.
EDGE_RC=0
BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" bash "$(dirname "$0")/caddy-edge.sh" || EDGE_RC=$?
if [[ "${EDGE_RC}" -eq 3 ]]; then
    echo "ERROR: free UDP port 443 for Caddy's HTTP/3 (see above), then run the install again." >&2
    exit 1
elif [[ "${EDGE_RC}" -ne 0 ]]; then
    exit "${EDGE_RC}"
fi

# Backup encryption key (age identity)
age-keygen -o "${BOXMUNGE_ROOT}/config/backup.key" 2>/dev/null
# shellcheck disable=SC2034  # read by summary.sh
BACKUP_PUBKEY="$(age-keygen -y "${BOXMUNGE_ROOT}/config/backup.key")"
chmod 640 "${BOXMUNGE_ROOT}/config/backup.key"
chown root:"${DEPLOY_USER}" "${BOXMUNGE_ROOT}/config/backup.key"

# Write boxmunge.yml from template values
DOCKER_PATCHING=window
ACCEPT_UNPATCHED_DOCKER=false
if [[ "${INSTALL_AUTO_UPDATES}" != "true" ]]; then
    DOCKER_PATCHING=manual
    ACCEPT_UNPATCHED_DOCKER=true
fi
cat > "${BOXMUNGE_ROOT}/config/boxmunge.yml" <<EOF
# boxmunge host configuration. Edited by hand, as root.

hostname: ${HOSTNAME_ARG}
ssh_port: ${SSH_PORT}

pushover:
  user_key: ""
  app_token: ""

backup_remote: ""

# alert_threshold: failed checks in a row before a project alerts. The
# other health, reboot and logging values are recorded at install, and
# changing them changes nothing: the health timer runs every 5 minutes
# (boxmunge-health.timer), unattended-upgrades reboots in the window set in
# /etc/apt/apt.conf.d/20auto-upgrades, and Docker rotates container logs as
# /etc/docker/daemon.json says.
health:
  check_interval_minutes: 5
  alert_threshold: 3

reboot:
  auto_reboot: true
  reboot_window: "${REBOOT_WINDOW}"

logging:
  docker_max_size: "50m"
  docker_max_file: 5

# Docker Engine, containerd/runc and the Docker CLI plugins: patched nightly
# in the window (boxmunge docker-patch), unless held for manual patching
# (--no-auto-updates holds them). docker: manual stands only beside
# accept_unpatched_docker: true; OPERATIONS.md, "Docker patching".
host_patching:
  docker: ${DOCKER_PATCHING}
  window: "05:00-06:00"
  accept_unpatched_docker: ${ACCEPT_UNPATCHED_DOCKER}

# The choice about the version-check service at boxmunge.dev, recorded at
# install: what it sends and what declining costs is in OPERATIONS.md
# ("What boxmunge sends home"). enabled: false stops update checks and
# failure reports, and security releases are then NOT installed automatically.
version_check:
  enabled: ${VERSION_CHECK}

# Whether the installer makes /swapfile when the box has no swap
# (bootstrap/swap.sh); false leaves swap to you.
swap:
  managed: ${MANAGE_SWAP}
EOF
echo "  Version checks: ${VERSION_CHECK} (recorded in boxmunge.yml; install.sh --no-version-check turns them off)"
echo "  Swap managed: ${MANAGE_SWAP} (recorded in boxmunge.yml as swap.managed; install.sh --no-swap turns it off)"
trust_ip_record "${TRUST_IP}" "${BOXMUNGE_ROOT}/config/boxmunge.yml"
userns_record "${USERNS_OFFSET}"
chmod 640 "${BOXMUNGE_ROOT}/config/boxmunge.yml"
chown root:"${DEPLOY_USER}" "${BOXMUNGE_ROOT}/config/boxmunge.yml"
userns_journal_committed "${USERNS_OFFSET}"

# ---------------------------------------------------------------------------
# Step 12: Install boxmunge CLI
# ---------------------------------------------------------------------------
echo "##BOXMUNGE:STEP:13:15:Preparing PATH and login shell"
banner "Step 12/14: Adding boxmunge to PATH"

cat > /etc/profile.d/boxmunge.sh <<EOF
# boxmunge CLI — added by init-host.sh
export PATH="\${PATH}:${BOXMUNGE_ROOT}/bin"
EOF
chmod 644 /etc/profile.d/boxmunge.sh

# Register boxmunge-shell as a valid login shell
if ! grep -q boxmunge-shell /etc/shells; then
    echo "/opt/boxmunge/bin/boxmunge-shell" >> /etc/shells
fi

# ---------------------------------------------------------------------------
# Step 13: Write Caddyfile, compose.yml, start Caddy
# ---------------------------------------------------------------------------
echo "##BOXMUNGE:STEP:14:15:Deploying Caddy reverse proxy"
banner "Step 13/14: Deploying Caddy reverse proxy"

if [ "$SELF_SIGNED_TLS" = "true" ]; then
cat > "${BOXMUNGE_ROOT}/caddy/Caddyfile" <<EOF
{
    local_certs
}

import /etc/caddy/ui-sites/*.conf
import /etc/caddy/sites/*.conf
EOF
else
cat > "${BOXMUNGE_ROOT}/caddy/Caddyfile" <<EOF
{
    cert_issuer acme
}

import /etc/caddy/ui-sites/*.conf
import /etc/caddy/sites/*.conf
EOF
fi
# Remapped Caddy reads it as an "other" user; caddy/ (0750) still hides it from the host's.
chmod 644 "${BOXMUNGE_ROOT}/caddy/Caddyfile"
chown root:"${DEPLOY_USER}" "${BOXMUNGE_ROOT}/caddy/Caddyfile"

# The bundle's caddy/compose.yml, which install.sh keeps current on upgrades, and
# the release floor as its override until install.sh's seed writes the approved one.
install -m 640 -o root -g "${DEPLOY_USER}" "$(dirname "$0")/../caddy/compose.yml" \
    "${BOXMUNGE_ROOT}/caddy/compose.yml"
install -m 640 -o root -g "${DEPLOY_USER}" "$(dirname "$0")/../caddy/floor/compose.yml" \
    "${BOXMUNGE_ROOT}/caddy/compose.override.yml"

# Start Caddy
docker compose -f "${BOXMUNGE_ROOT}/caddy/compose.yml" -f "${BOXMUNGE_ROOT}/caddy/compose.override.yml" up -d
# shellcheck disable=SC2034  # read by summary.sh
CADDY_STATUS="$(docker inspect --format='{{.State.Status}}' boxmunge-caddy 2>/dev/null || echo 'unknown')"

# ---------------------------------------------------------------------------
# Step 14/14: OS hardening
# ---------------------------------------------------------------------------
echo "##BOXMUNGE:STEP:15:15:OS hardening"
banner "Step 14/14: OS hardening"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
bash "${SCRIPT_DIR}/harden.sh"

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
source "$(dirname "$0")/summary.sh"
