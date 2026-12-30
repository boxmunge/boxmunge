#!/usr/bin/env bash
# boxmunge install.sh
# Installs boxmunge on a Debian 13 VPS.
#
# Fresh install (runs full system bootstrap first):
#   sudo bash install.sh --hostname HOST --ssh-key KEY [--ssh-port PORT]
#
# Upgrade (SSH in as deploy user, elevate with sudo):
#   sudo bash install.sh
#
# From the upgrade shim (system pieces only: the shim builds the standby venv
# and records the version itself):
#   bash install.sh --upgrade-shim

set -euo pipefail
umask 022  # what a stock box gives already; slots and bin/ stay 0755/0644 whatever the caller's
BOXMUNGE_ROOT="/opt/boxmunge"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# During an upgrade env-active is still the PREVIOUS release's venv, the one a
# rollback returns to, so a run by the shim leaves it alone.
FROM_UPGRADE_SHIM=0
if [[ "${1:-}" == "--upgrade-shim" ]]; then
    FROM_UPGRADE_SHIM=1
    shift
fi

# shellcheck source=bootstrap/cosign.sh
source "${SCRIPT_DIR}/bootstrap/cosign.sh"

# ---------------------------------------------------------------------------
# Pre-flight
# ---------------------------------------------------------------------------
if [[ "$(id -u)" -ne 0 ]]; then
    echo "ERROR: This script must be run as root." >&2
    exit 1
fi

# cosign (bootstrap/cosign.sh) and age and rclone (system/Dockerfile) are
# pinned for amd64 and arm64 only; on any other CPU the install would fail
# halfway or leave backups unable to run.
HOST_ARCH="$(dpkg --print-architecture)"
if ! cosign_sha256 "${HOST_ARCH}" >/dev/null; then
    echo "ERROR: boxmunge supports amd64 (x86_64) and arm64 (aarch64) hosts;" \
         "this one is ${HOST_ARCH}. Install it on a Debian 13 VPS with one of those CPUs." >&2
    exit 1
fi

# The upgrade shim a release ships is built self-contained (scripts/build-shim.py
# via `make bundle`). The unbuilt source shim needs scripts/boxmunge-upgrade.d/
# beside it and would refuse every command once installed into bin/.
if grep -q '^# >>> boxmunge-upgrade.d:' "${SCRIPT_DIR}/scripts/boxmunge-upgrade"; then
    echo "ERROR: ${SCRIPT_DIR}/scripts/boxmunge-upgrade is the unbuilt source shim." >&2
    echo "       Install from a release bundle (boxmunge-install.sh, or \`make bundle\`), not a source checkout." >&2
    exit 1
fi
# The read-only checks below (upgrade-floor, python-floor, compose-version,
# engine-version) are also listed in bootstrap/prerequisites, which a readiness check runs from
# this release's bundle before any upgrade to it.
BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" bash "${SCRIPT_DIR}/bootstrap/upgrade-floor.sh"
command -v python3 >/dev/null && bash "${SCRIPT_DIR}/bootstrap/python-floor.sh"

# An existing box is checked before anything is changed: Docker Compose 2.35.0
# or newer (bootstrap/compose-version.sh) and Docker Engine 28.0.0 or newer
# (bootstrap/engine-version.sh); a fresh install checks after the bootstrap.
if [[ -f "${BOXMUNGE_ROOT}/config/boxmunge.yml" ]]; then
    bash "${SCRIPT_DIR}/bootstrap/compose-version.sh"
    bash "${SCRIPT_DIR}/bootstrap/engine-version.sh"
fi

# ---------------------------------------------------------------------------
# Dead CrowdSec apt source.
#
# Earlier bootstraps added CrowdSec's packagecloud repository, which has no
# Debian 13 (trixie) release: its apt source makes every `apt-get update` on
# the host fail, including the ones this installer runs. CrowdSec comes from
# Debian's own archive, so on trixie the source and its key are removed.
# Runs before anything below calls apt-get.
# ---------------------------------------------------------------------------
remove_dead_crowdsec_repo() {
    local list=/etc/apt/sources.list.d/crowdsec_crowdsec.list
    [[ -f "${list}" ]] || return 0
    grep -q '^VERSION_CODENAME=trixie$' /etc/os-release || return 0
    echo "  Removing CrowdSec's packagecloud apt source (it has no trixie release)"
    rm -f "${list}" /etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg
}
remove_dead_crowdsec_repo

# cosign/Trivy run before init-host.sh installs gnupg, which cloud images lack.
ensure_install_prereqs() {
    local missing=(); command -v curl >/dev/null 2>&1 || missing+=(curl)
    command -v gpg >/dev/null 2>&1 || missing+=(gnupg)
    dpkg-query -W -f='${db:Status-Status}' ca-certificates 2>/dev/null | grep -q "^installed$" || missing+=(ca-certificates)
    [[ ${#missing[@]} -eq 0 ]] && return 0
    echo "  Installing prerequisites for cosign/Trivy: ${missing[*]}"
    apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing[@]}"
}
ensure_install_prereqs

# ---------------------------------------------------------------------------
# Trivy install — required for CVE scanning (boxmunge security scan).
# Failure is fatal — without Trivy, the daily CVE scan timer cannot run.
#
# Trivy is installed from Aqua Security's official Debian repo. The signing
# key is fetched once and dearmored to /usr/share/keyrings/trivy.gpg. The
# repo URL points at "generic main" which serves all Debian/Ubuntu releases.
#
# Idempotency:
#   The presence-on-PATH check is paired with a dpkg-query check on the
#   package state. If the binary exists but dpkg's recorded status is not
#   "installed" (e.g. partial install, manual binary drop into /usr/local,
#   or `apt remove` leaving config residue), the install path is re-entered
#   and apt-get install is run with --reinstall to recover.
# ---------------------------------------------------------------------------
install_trivy() {
    if command -v trivy >/dev/null 2>&1 \
       && dpkg-query -W -f='${db:Status-Status}' trivy 2>/dev/null \
            | grep -q "^installed$"; then
        local installed_version
        installed_version="$(trivy --version 2>/dev/null | head -1 \
            | awk '{print $2}' || echo unknown)"
        echo "  Trivy already installed (version=${installed_version}); skipping reinstall"
        return 0
    fi

    echo "  Installing Trivy (CVE scanner)..."

    # Fetch and dearmor the signing key into the trusted keyrings dir.
    if [[ ! -f /usr/share/keyrings/trivy.gpg ]]; then
        curl -sSLf --proto =https --proto-redir =https --connect-timeout 30 --max-time 120 https://aquasecurity.github.io/trivy-repo/deb/public.key \
            | gpg --dearmor -o /usr/share/keyrings/trivy.gpg
    fi

    # Add the repo definition (idempotent — overwrites if present).
    echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" \
        > /etc/apt/sources.list.d/trivy.list

    apt-get update -qq
    # --reinstall handles the dpkg-leftover case where a prior `apt remove`
    # left metadata behind: a plain `install` would no-op if dpkg considers
    # the package already present in some state.
    DEBIAN_FRONTEND=noninteractive apt-get install -y --reinstall trivy

    local installed_version
    installed_version="$(trivy --version 2>/dev/null | head -1 \
        | awk '{print $2}' || echo unknown)"
    echo "  Trivy installed (version=${installed_version})"
}

echo ""
echo "========================================================"
echo "  Ensuring cosign is installed (release signature verification)"
echo "========================================================"
# Fatal on failure: the upgrade shim would refuse every future release.
install_cosign "${HOST_ARCH}"

echo ""
echo "========================================================"
echo "  Ensuring Trivy is installed (CVE vulnerability scanner)"
echo "========================================================"
install_trivy

# ---------------------------------------------------------------------------
# System bootstrap (fresh install only)
# ---------------------------------------------------------------------------
if [[ ! -f "${BOXMUNGE_ROOT}/config/boxmunge.yml" ]]; then
    if [[ $# -eq 0 ]]; then
        echo "ERROR: Fresh install detected — system bootstrap arguments required." >&2
        echo "Usage: sudo bash install.sh --hostname HOST --ssh-key KEY [--ssh-port PORT]" >&2
        exit 1
    fi
    bash "${SCRIPT_DIR}/bootstrap/init-host.sh" "$@"
    bash "${SCRIPT_DIR}/bootstrap/compose-version.sh"
    bash "${SCRIPT_DIR}/bootstrap/engine-version.sh"
else
    echo "Existing installation detected — upgrading boxmunge package only."
fi

# Trivy's DB, fetched now (best-effort) so a first deploy or scan does not wait for it.
bash "${SCRIPT_DIR}/bootstrap/trivy-db.sh"

# ---------------------------------------------------------------------------
# Install boxmunge Python package into isolated venv
# ---------------------------------------------------------------------------
echo ""
echo "========================================================"
echo "  Installing boxmunge package"
echo "========================================================"

# For fresh installs, set up env-a as the active slot. upgrade-state/ may be
# there already, and deploy-writable: its files are made without following
# whatever is at their names (see the script); the block below hands the
# directory back to deploy.
if [[ ! -L "${BOXMUNGE_ROOT}/env-active" ]]; then
    BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" bash "${SCRIPT_DIR}/bootstrap/upgrade-state-init.sh"
    python3 -m venv "${BOXMUNGE_ROOT}/env-a"
    ln -sfn "${BOXMUNGE_ROOT}/env-a" "${BOXMUNGE_ROOT}/env-active"
fi

# Ensure upgrade-state perms allow deploy access (idempotent). Not chown -R:
# that left probation.json unreadable to deploy (see the script).
if [[ -d "${BOXMUNGE_ROOT}/upgrade-state" ]]; then
    chown root:deploy "${BOXMUNGE_ROOT}/upgrade-state"
    chmod 770 "${BOXMUNGE_ROOT}/upgrade-state"
    BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" bash "${SCRIPT_DIR}/bootstrap/upgrade-state-perms.sh"
fi

# The Caddy site journal (boxmunge.caddy_journal) is written by deploy-run deploys,
# but caddy/ is root:deploy 750, so deploy cannot create it. Idempotent.
install -d -m 700 -o deploy -g deploy "${BOXMUNGE_ROOT}/caddy/.site-journal"

# The UI's Caddy sites (the sign-in and plugin dashboard hosts) are root's
# alone, unlike caddy/sites: deploy can neither change nor remove them
# (boxmunge.ui_sites). Made before refresh_caddy recreates Caddy with its bind
# mount: dockerd would make a missing source owned by the remapped root.
# install -d also puts back an existing one's owner and mode. Idempotent.
install -d -m 755 -o root -g root "${BOXMUNGE_ROOT}/caddy/ui-sites"

# identity (0.14), on every box: caddy/idp/ (Caddy's mount of the identity
# service's proxy token, empty until the first identity deploy), identity/ and
# the admin socket directory the plugin API units mask (with its tmpfiles.d
# entry). Before refresh_caddy recreates Caddy with that mount, and before
# systemd-units.sh starts the plugin API units.
BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" bash "${SCRIPT_DIR}/bootstrap/identity-dirs.sh"

# The maintenance dir pause/resume's static 503 page is served from (mounted into Caddy). Idempotent.
mkdir -p "${BOXMUNGE_ROOT}/caddy/maintenance"
chown root:deploy "${BOXMUNGE_ROOT}/caddy/maintenance"
chmod 755 "${BOXMUNGE_ROOT}/caddy/maintenance"
if [[ -f "${SCRIPT_DIR}/caddy/maintenance/index.html" ]]; then
    cp "${SCRIPT_DIR}/caddy/maintenance/index.html" \
        "${BOXMUNGE_ROOT}/caddy/maintenance/index.html"
    chmod 644 "${BOXMUNGE_ROOT}/caddy/maintenance/index.html"
fi

# Steps that are recorded rather than fatal when they fail: the rest of the
# install carries on, and fail_if_incomplete stops a fresh install or an
# operator's re-run at the end, naming each. Run by the upgrade shim they only
# warn: the shim blocklists a release on any install.sh failure, which for a
# transient download or pull error would hold the release's fixes off the
# box while the previous container keeps running (`health` and `doctor` say
# so). Either way the installer fingerprint is left unrecorded, so the next
# upgrade runs install.sh, and these steps, again.
INCOMPLETE=""
# note_incomplete <message words...>
note_incomplete() {
    INCOMPLETE="${INCOMPLETE}  - $*"$'\n'
    echo "WARNING: $*" >&2
}

# caddy/sites stays deploy's to write, with the sticky bit: deploy replaces or
# removes only files it owns. Root writes every project site file as deploy's
# (fileutil.atomic_write_*); one an older release left root's is handed to deploy
# first, so its next deploy can still replace it, and one that cannot be is
# named. The UI's file, if a pre-release 0.13 build left it there, stays root's
# until boxmunge moves it to caddy/ui-sites.
if [[ -d "${BOXMUNGE_ROOT}/caddy/sites" && ! -L "${BOXMUNGE_ROOT}/caddy/sites" ]]; then
    if ! find -P "${BOXMUNGE_ROOT}/caddy/sites" -maxdepth 1 -type f -name '*.conf' \
            ! -name boxmunge-ui.conf -user root -exec chown -h deploy:deploy {} +; then
        note_incomplete "a root-owned site file in ${BOXMUNGE_ROOT}/caddy/sites was not handed to" \
            "deploy (see above), so that project's next deploy cannot replace it. As supervisor:" \
            "sudo chown deploy:deploy ${BOXMUNGE_ROOT}/caddy/sites/<project>.conf"
    fi
fi
install -d -m 1775 -o root -g deploy "${BOXMUNGE_ROOT}/caddy/sites"

# rclone config for off-site backup-sync. Mounted read-only into the
# boxmunge-system container at /config/rclone (a directory mount, so editing
# rclone.conf in place is seen without recreating the container). An empty
# file is a valid rclone config; the operator adds remotes to it.
mkdir -p "${BOXMUNGE_ROOT}/config/rclone"
chown root:deploy "${BOXMUNGE_ROOT}/config/rclone"
chmod 750 "${BOXMUNGE_ROOT}/config/rclone"
if [[ ! -f "${BOXMUNGE_ROOT}/config/rclone/rclone.conf" ]]; then
    install -m 640 -o root -g deploy /dev/null "${BOXMUNGE_ROOT}/config/rclone/rclone.conf"
fi

# Build + (re)start the boxmunge-system container: isolation for age and
# rclone, also the data helper's image. There is no host fallback: without it
# backups, restores, backup-sync and data operations fail, so a failure is
# noted (note_incomplete) and names its fix.
SYSTEM_REBUILD="sudo docker compose -f ${BOXMUNGE_ROOT}/system/compose.yml up -d --build"
refresh_system_container() {
    local rc=0
    BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" bash "${SCRIPT_DIR}/bootstrap/system-container.sh" || rc=$?
    case "${rc}" in
        0) ;;
        3) note_incomplete "the boxmunge-system container did not start (see above); its image is" \
               "current. Backups, restores and data operations need it. Start it as supervisor once" \
               "the cause is fixed: sudo docker compose -f ${BOXMUNGE_ROOT}/system/compose.yml up -d" ;;
        *) note_incomplete "the boxmunge-system image did not build (see above); the previous" \
               "container, if any, keeps running. Backups, restores and data operations need it." \
               "Rebuild it as supervisor once the cause is fixed: ${SYSTEM_REBUILD}" ;;
    esac
}
refresh_system_container

# Ensure stashes dir exists and is writable by deploy (group). Stash files
# are created by deploy during upgrade flows; the dir itself is root-owned
# so deploy cannot rename/delete the dir, only files inside.
mkdir -p "${BOXMUNGE_ROOT}/stashes"
chown root:deploy "${BOXMUNGE_ROOT}/stashes"
chmod 770 "${BOXMUNGE_ROOT}/stashes"

# Dependencies only from the bundle's hash-pinned requirements, MCP included
# (bootstrap/venv-deps.sh); the package with no further resolution, built by the
# hash-pinned backend in the venv; the venv's own pip as is (upgrading it is one
# more unpinned download). The upgrade shim has built its standby venv the same
# way already, from the same files.
if [[ "${FROM_UPGRADE_SHIM}" -eq 0 ]]; then
    BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" bash "${SCRIPT_DIR}/bootstrap/venv-deps.sh"
    "${BOXMUNGE_ROOT}/env-active/bin/pip" install --quiet --no-cache-dir --no-deps --no-build-isolation "${SCRIPT_DIR}"
fi

# pip install as root leaves root-owned build artifacts in the source directory.
# Clean them up so the deploy user can rm the extraction dir on future upgrades.
rm -rf "${SCRIPT_DIR}/build" "${SCRIPT_DIR}/src/"*.egg-info

# Refresh system Caddy compose so existing installs pick up new mounts
# (e.g., the v0.4 maintenance bind-mount). Compose recreates Caddy only when
# its definition changed; asking every time also finishes a recreate that an
# earlier run copied the file for but did not get to.
# Caddy runs the digest this box approved, from caddy/compose.override.yml
# (supply_chain.caddy_digest). The seed writes it, with this release's code
# (bootstrap/release-venv.sh), so it runs once the package is installed:
# with nothing approved yet it approves the release floor
# (caddy/floor/compose.yml); an upgraded box keeps the digest it runs. A
# seed that fails (an unreadable ledger, say) fails the install, since Caddy
# would start on whatever its tag names now. A failed `up` (a transient
# pull of the approved digest, say) is noted.
# shellcheck source=bootstrap/release-venv.sh
source "${SCRIPT_DIR}/bootstrap/release-venv.sh"

# upgrade-root/upgrade.lock, root's 0600, before anything else can make it
# (the upgrade shim refuses one that is not root's). A lock a 0.13
# pre-release handed to deploy is given back to root while nobody holds it,
# with a line in the operational log (boxmunge.root_lock_heal).
LOCK_VENV="$(release_venv "${BOXMUNGE_ROOT}" "${FROM_UPGRADE_SHIM}")"
# The shim builds the standby venv before it calls this; without one, this was run by hand.
if [[ "${FROM_UPGRADE_SHIM}" -eq 1 && ! -x "${LOCK_VENV}/bin/python" ]]; then
    echo "ERROR: --upgrade-shim is the upgrade shim's own call; run sudo bash install.sh instead" >&2
    exit 1
fi
"${LOCK_VENV}/bin/python" -P -m boxmunge.root_lock_heal "${BOXMUNGE_ROOT}"
CADDY_PREVIOUS="${BOXMUNGE_ROOT}/caddy/compose.yml.previous"
CADDY_UP="docker compose -f ${BOXMUNGE_ROOT}/caddy/compose.yml -f ${BOXMUNGE_ROOT}/caddy/compose.override.yml up -d"
refresh_caddy() {
    local venv
    [[ -f "${SCRIPT_DIR}/caddy/compose.yml" ]] || return 0
    # Noted by ensure_caddy_edge: Caddy keeps running as it is.
    [[ "${CADDY_UDP_BUSY:-0}" -eq 0 ]] || return 0
    # The definition Caddy runs now, put back if the new one does not start.
    rm -f "${CADDY_PREVIOUS}"
    if [[ -f "${BOXMUNGE_ROOT}/caddy/compose.yml" ]]; then
        cp -p "${BOXMUNGE_ROOT}/caddy/compose.yml" "${CADDY_PREVIOUS}"
    fi
    cp "${SCRIPT_DIR}/caddy/compose.yml" "${BOXMUNGE_ROOT}/caddy/compose.yml"
    chown root:deploy "${BOXMUNGE_ROOT}/caddy/compose.yml"
    chmod 640 "${BOXMUNGE_ROOT}/caddy/compose.yml"
    if ! venv="$(release_venv "${BOXMUNGE_ROOT}" "${FROM_UPGRADE_SHIM}")" \
        || ! "${venv}/bin/boxmunge-server" _supply-chain-caddy-seed "${SCRIPT_DIR}/caddy/floor/compose.yml"; then
        echo "ERROR: Caddy was not seeded; it keeps running its current image (see above)" >&2
        exit 1
    fi
    # The bundle's compose.yml knows none of the UI's ingress networks: put
    # them back, or the recreated Caddy cannot reach the gate and the
    # dashboard answers 502. Even with no Caddy running yet, the file is right.
    if ! "${venv}/bin/boxmunge-server" _caddy-ingress-restore; then
        if [[ -f "${CADDY_PREVIOUS}" ]]; then
            cp -p "${CADDY_PREVIOUS}" "${BOXMUNGE_ROOT}/caddy/compose.yml"
            note_incomplete "Caddy was not recreated: the dashboard's networks could not be put back in" \
                "caddy/compose.yml (see the ERROR above), so the previous definition is kept." \
                "Fix the cause and run install.sh again"
        else
            note_incomplete "Caddy was not recreated: the dashboard's networks could not be put back in" \
                "caddy/compose.yml (see the ERROR above), which now holds the release's own" \
                "definition (no previous one existed to keep). Fix the cause and run install.sh again"
        fi
        return 0
    fi
    docker inspect boxmunge-caddy >/dev/null 2>&1 || return 0
    # A recreate loads every site file: not while one names a host the
    # platform reserves (boxmunge caddy_site_guard).
    if ! "${venv}/bin/boxmunge-server" _caddy-sites-check; then
        note_incomplete "Caddy was not recreated from the new caddy/compose.yml: a site file names" \
            "a reserved host (see the ERROR above). Remove it, then run install.sh again"
        return 0
    fi
    ${CADDY_UP} && return 0
    # A recreate that failed may have removed the old container already:
    # start Caddy again on the definition it ran before.
    if [[ -f "${CADDY_PREVIOUS}" ]] && cp -p "${CADDY_PREVIOUS}" "${BOXMUNGE_ROOT}/caddy/compose.yml" \
        && ${CADDY_UP}; then
        note_incomplete "Caddy was not started from the new caddy/compose.yml (see above); it" \
            "runs its previous definition again (put back from ${CADDY_PREVIOUS})." \
            "Fix the cause and run install.sh again"
        return 0
    fi
    note_incomplete "Caddy was not started from the new caddy/compose.yml (see above); the" \
        "previous container, if any, keeps running. Fix the cause and run install.sh again"
}

# Grandfather (supply_chain.grandfather): each running registry service's digest
# (Caddy's and every project's) is recorded as approved, where its ledger lacks
# one, with this release's code, before the Caddy seed: an upgraded box keeps
# the Caddy digest it runs. Nothing is pulled, stopped or restarted. By hand it
# then renders the overlay of each project it changed; under the upgrade shim it
# does not (--no-render): `upgrade --apply`, after the swap, regenerates every
# overlay. A failure is noted, never fatal (tonight's container-update
# identifies what was not recorded); exit 3 (Caddy's digest unconfirmed) and
# exit 4 (a project busy) are noted too.
GRANDFATHER="boxmunge-server _supply-chain-grandfather"
grandfather_digests() {
    local venv render="" rc=0
    if [[ "${FROM_UPGRADE_SHIM}" -eq 1 ]]; then render="--no-render"; fi
    # shellcheck disable=SC2086  # render is one flag or nothing
    venv="$(release_venv "${BOXMUNGE_ROOT}" "${FROM_UPGRADE_SHIM}")" \
        && "${venv}/bin/boxmunge-server" _supply-chain-grandfather ${render} || rc=$?
    case "${rc}" in
        0) ;;
        3) note_incomplete "Docker Hub did not confirm the digest Caddy runs (see the WARNING" \
               "above), so Caddy starts on the release floor digest instead; the nightly" \
               "container-update moves it on from there as for any approved digest." ;;
        4) note_incomplete "a busy project's running images are not yet recorded as your approved" \
               "baseline (see the WARNING above); it keeps running, and the next run retries." ;;
        *) note_incomplete "boxmunge could not record all running images as your approved baseline" \
               "(see above); every container keeps running, and tonight's update records them." \
               "To record them now, once the cause is fixed: sudo ${GRANDFATHER}" ;;
    esac
}
# Caddy's own network (bootstrap/caddy-edge.sh), which the new caddy/compose.yml
# joins: before refresh_caddy recreates Caddy on it. If it cannot be made, the
# recreate below fails and refresh_caddy puts the previous compose.yml back.
# Exit 3: another service holds UDP 443, so the recreate would fail: Caddy is
# left running on its current definition (CADDY_UDP_BUSY, refresh_caddy).
CADDY_UDP_BUSY=0
ensure_caddy_edge() {
    local rc=0
    BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" bash "${SCRIPT_DIR}/bootstrap/caddy-edge.sh" || rc=$?
    case "${rc}" in
        0) ;;
        3) CADDY_UDP_BUSY=1
           note_incomplete "Caddy was not moved to its new definition: another service holds" \
               "UDP port 443 (see the ERROR above). Move it, or set 'http3: {enabled: false}'" \
               "in boxmunge.yml, then run install.sh again" ;;
        *) note_incomplete "Caddy's edge network or its HTTP/3 firewall rule was not set up (see the" \
               "ERROR above); fix the cause and run install.sh again" ;;
    esac
}
ensure_caddy_edge
grandfather_digests
refresh_caddy

# identity (0.14), only on a box running the identity service (its first
# deploy enabled boxmunge-idp.service; elsewhere nothing here runs or pulls).
# This release's pinned image is pulled by digest and checked (its contract
# label, and its release signature) before the swap: an image the box can't
# have or trust stops the install here, and the service keeps the image it
# runs. Then the gate probe runs on the Caddy just started; identity deploys
# wait until it passes (boxmunge.identity.gate_probe). On a box coming back
# from a release without the service, sign-in is still down here and the probe
# could only fail: its daily timer or the next identity deploy runs it.
# shellcheck source=bootstrap/identity-in-use.sh
source "${SCRIPT_DIR}/bootstrap/identity-in-use.sh"
identity_install() {
    local venv
    identity_service_in_use || return 0
    venv="$(release_venv "${BOXMUNGE_ROOT}" "${FROM_UPGRADE_SHIM}")"
    if ! "${venv}/bin/python" -I -m boxmunge.identity.service prepare; then
        echo "ERROR: this release's identity service image could not be pulled or checked (see above);" \
             "the identity service keeps running its current image" >&2
        exit 1
    fi
    if identity_left_enabled; then return 0; fi
    if ! env -u SUDO_USER -u SUDO_UID "${venv}/bin/python" -I -m boxmunge.commands.identity_ensure probe; then
        note_incomplete "the identity gate probe did not pass on the Caddy that runs (see above), so identity" \
            "deploys stay stopped until it does. Fix what it names, then run:" \
            "sudo ${BOXMUNGE_ROOT}/bin/boxmunge-identity probe"
    fi
}
identity_install

# Let's Encrypt as Caddy's only certificate issuer (no ZeroSSL fallback): see
# the script. A Caddyfile it cannot rewrite is noted with the line to add.
# After refresh_caddy on purpose: a recreate starts Caddy on the Caddyfile as
# it was, and the issuer change then arrives by reload, so a host holding a
# ZeroSSL certificate keeps serving it (it is listed, alerted 14 days before
# expiry and shown in caddy-status) rather than losing it mid-upgrade when its
# DNS or CAA do not yet allow Let's Encrypt.
# Both steps check the site files before Caddy loads them (sites_check).
CADDY_SITES_CHECK="$(release_venv "${BOXMUNGE_ROOT}" "${FROM_UPGRADE_SHIM}")/bin/boxmunge-server _caddy-sites-check"
refresh_caddy_issuer() {
    local rc=0
    BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" CADDY_SITES_CHECK="${CADDY_SITES_CHECK}" \
        bash "${SCRIPT_DIR}/bootstrap/caddy-issuer.sh" || rc=$?
    case "${rc}" in
        0) ;;
        3) note_incomplete "${BOXMUNGE_ROOT}/caddy/Caddyfile was not changed (see above): add" \
               "'cert_issuer acme' to its global options block and reload Caddy" ;;
        *) note_incomplete "Caddy's issuer setting was not applied (see above); fix the cause" \
               "and run install.sh again" ;;
    esac
}
refresh_caddy_issuer
BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" CADDY_SITES_CHECK="${CADDY_SITES_CHECK}" \
    bash "${SCRIPT_DIR}/bootstrap/caddy-acme-contact.sh" || note_incomplete "Caddy's email setting (see the ERROR above)"

# Caddy's trusted proxies and CrowdSec's allowlist follow boxmunge.yml's `cdn`
# block (a CDN's ranges and visitor header; none unless set) and carry the
# header read timeout every box gets. Before CrowdSec's
# own step below, which restarts it on what is written. Never fatal: a box
# without the block changes nothing.
apply_cdn_trust() {
    local venv rc=0
    venv="$(release_venv "${BOXMUNGE_ROOT}" "${FROM_UPGRADE_SHIM}")" \
        && "${venv}/bin/boxmunge-server" _caddy-trust-apply || rc=$?
    case "${rc}" in
        0) ;;
        3) note_incomplete "the Caddyfile's header timeout and the cdn block of" \
               "boxmunge.yml were not applied: its global options block could not" \
               "be edited (see above)" ;;
        *) note_incomplete "the Caddyfile's header timeout and the cdn block of" \
               "boxmunge.yml were not applied (see above); fix the cause and run:" \
               "sudo boxmunge-server _caddy-trust-apply" ;;
    esac
}
apply_cdn_trust

# Caddy's per-host traffic metrics (traffic.get), on a unix socket in Caddy's
# /config volume only (every release mounts it, so a downgrade still starts).
# After refresh_caddy. Any failure (a Caddy too old for `metrics`, one without
# /config) keeps the old Caddyfile; never fatal.
apply_caddy_metrics() {
    local venv rc=0
    venv="$(release_venv "${BOXMUNGE_ROOT}" "${FROM_UPGRADE_SHIM}")" \
        && "${venv}/bin/boxmunge-server" _caddy-metrics-apply || rc=$?
    case "${rc}" in
        0) ;;
        *) note_incomplete "Caddy's traffic metrics were not turned on (see above); the" \
               "dashboard shows no web traffic until they are. Fix the cause and run:" \
               "sudo boxmunge-server _caddy-metrics-apply" ;;
    esac
}
apply_caddy_metrics

# Prime the KEV catalog (no-op if cached) so the first deploy is not refused; a failed fetch only warns.
"$(release_venv "${BOXMUNGE_ROOT}" "${FROM_UPGRADE_SHIM}")/bin/boxmunge-server" _kev-prime \
    || echo "WARNING: _kev-prime failed (see above); the first deploy will say how to get the KEV catalog" >&2

# Host defences, made and checked on every install and upgrade, so a box
# bootstrapped by any earlier release gets them too: swap, and fail2ban's sshd
# jail on the systemd journal. Each exits non-zero unless it is in effect.
BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" bash "${SCRIPT_DIR}/bootstrap/swap.sh" \
    || note_incomplete "the host has no swap (see above); fix the cause and run install.sh again"
bash "${SCRIPT_DIR}/bootstrap/thp.sh" \
    || note_incomplete "transparent huge pages were not set to madvise (see above)"
BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" FROM_UPGRADE_SHIM="${FROM_UPGRADE_SHIM}" bash "${SCRIPT_DIR}/bootstrap/journald-caps.sh" \
    || note_incomplete "journald's size caps were not applied (see above)"
bash "${SCRIPT_DIR}/bootstrap/aide-priority.sh" \
    || note_incomplete "the AIDE daily check's priority drop-in was not applied (see above)"
bash "${SCRIPT_DIR}/bootstrap/fail2ban.sh" \
    || note_incomplete "fail2ban's sshd jail is not running (see above); fix the cause and run" \
        "install.sh again"

# CrowdSec reads Caddy's stdout through Docker; verified after the restart.
# Then CrowdSec's operator allowlist and gentler generic 401/403 tuning (the
# `crowdsec` block of boxmunge.yml): after the acquisition step, which installs
# the crowdsecurity/caddy hub files the tuning replaces, and which starts
# CrowdSec if it is stopped. The apply reloads CrowdSec itself, only if
# something changed. Never fatal.
apply_crowdsec_policy() {
    local venv rc=0
    venv="$(release_venv "${BOXMUNGE_ROOT}" "${FROM_UPGRADE_SHIM}")" \
        && "${venv}/bin/boxmunge-server" _crowdsec-apply || rc=$?
    if [[ "${rc}" != 0 ]]; then
        note_incomplete "the crowdsec block of boxmunge.yml and the 401/403 tuning were not" \
            "applied (see above and follow the advice given there; a CrowdSec that failed to reload needs" \
            "root to restart it, and journalctl -u crowdsec says why)"
    fi
}
# Last, the firewall bouncer: registered and pulling, then its bans dropped on input and forward.
if command -v cscli >/dev/null 2>&1; then
    acquis_rc=0; BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" FROM_UPGRADE_SHIM="${FROM_UPGRADE_SHIM}" bash "${SCRIPT_DIR}/bootstrap/crowdsec-acquis.sh" || acquis_rc=$?
    # 3: Caddy's log is read and parsed; only sshd's failed logins are not.
    if [[ "${acquis_rc}" == 0 || "${acquis_rc}" == 3 ]]; then
        apply_crowdsec_policy
    else
        note_incomplete "CrowdSec is not reading Caddy's access log (see above);" \
            "fix the cause and run install.sh again"
    fi
    if [[ "${acquis_rc}" == 3 ]]; then
        note_incomplete "CrowdSec does not see sshd's failed logins, so its SSH scenarios ban" \
            "nobody (see above); fix the cause and run install.sh again"
    fi
    BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" FROM_UPGRADE_SHIM="${FROM_UPGRADE_SHIM}" bash "${SCRIPT_DIR}/bootstrap/crowdsec-trim.sh" \
        || note_incomplete "CrowdSec's unused apache2 and nginx rules were not removed (see above)"
    if bash "${SCRIPT_DIR}/bootstrap/crowdsec-bouncer.sh"; then
        bash "${SCRIPT_DIR}/bootstrap/crowdsec-firewall.sh" \
            || note_incomplete "CrowdSec's bans are not dropped on both the input and forward" \
                "hooks (see above); fix the cause and run install.sh again"
    else
        note_incomplete "CrowdSec's firewall bouncer is not registered and pulling (see above)," \
            "so its bans were not checked either; fix the cause and run install.sh again"
    fi
else
    echo "  CrowdSec is not installed (--no-crowdsec): nothing watches Caddy's access log, and the generic 401/403 tuning is not applied"
fi
# The addresses in the crowdsec block, for fail2ban too, with or without CrowdSec.
"$(release_venv "${BOXMUNGE_ROOT}" "${FROM_UPGRADE_SHIM}")/bin/boxmunge-server" trust-ip apply \
    || note_incomplete "the trusted addresses in boxmunge.yml are not in effect (see above); once fixed," \
        "run: sudo boxmunge-server trust-ip apply"

# ---------------------------------------------------------------------------
# CLI wrappers (use env-active, not a fixed venv path)
# ---------------------------------------------------------------------------
cat > "${BOXMUNGE_ROOT}/bin/boxmunge" <<'WRAPPER'
#!/usr/bin/env bash
# The pip-installed entry point is named boxmunge-server (per pyproject.toml
# project.scripts). The user-facing command is boxmunge — this wrapper
# bridges the two.
exec /opt/boxmunge/env-active/bin/boxmunge-server "$@"
WRAPPER
chmod 755 "${BOXMUNGE_ROOT}/bin/boxmunge"

cat > "${BOXMUNGE_ROOT}/bin/boxmunge-server" <<'WRAPPER'
#!/usr/bin/env bash
exec /opt/boxmunge/env-active/bin/boxmunge-server "$@"
WRAPPER
chmod 755 "${BOXMUNGE_ROOT}/bin/boxmunge-server"

cat > "${BOXMUNGE_ROOT}/bin/boxmunge-apid" <<'WRAPPER'
#!/usr/bin/env bash
exec /opt/boxmunge/env-active/bin/boxmunge-apid "$@"
WRAPPER
chmod 755 "${BOXMUNGE_ROOT}/bin/boxmunge-apid"

# The setup helper (boxmunge-setupd.socket): root, closed operations, apid worker only.
cat > "${BOXMUNGE_ROOT}/bin/boxmunge-setupd" <<'WRAPPER'
#!/usr/bin/env bash
exec /opt/boxmunge/env-active/bin/boxmunge-setupd "$@"
WRAPPER
chmod 755 "${BOXMUNGE_ROOT}/bin/boxmunge-setupd"

# deploy's keys, before sshd is told to read them there: a failure stops here, with
# sshd's configuration unchanged.
BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" FROM_UPGRADE_SHIM="${FROM_UPGRADE_SHIM}" bash "${SCRIPT_DIR}/bootstrap/deploy-keys.sh"

# deploy's login shell and SFTP wrapper, sshd's SFTP Subsystem, and boxmunge's
# sshd drop-in (key-only logins, no forwarding for deploy).
# shellcheck source=bootstrap/install-ssh.sh
source "${SCRIPT_DIR}/bootstrap/install-ssh.sh"

# The backup signer's root wrapper, and the signing key on a box without one;
# the system account every project's build worker runs as.
BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" FROM_UPGRADE_SHIM="${FROM_UPGRADE_SHIM}" bash "${SCRIPT_DIR}/bootstrap/backup-signer.sh" \
    || note_incomplete "the backup signer is not ready (see above); backups fail until install.sh runs again"
BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" bash "${SCRIPT_DIR}/bootstrap/consent-snapshot.sh" \
    || note_incomplete "the consent snapshot helper is not ready (see above); plugin consent needs publication after install.sh runs again"
BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" bash "${SCRIPT_DIR}/bootstrap/app-keys.sh" \
    || note_incomplete "the app key helper is not ready (see above); admin deploys fail until install.sh runs again"
BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" bash "${SCRIPT_DIR}/bootstrap/access-helper.sh" \
    || note_incomplete "the access helper is not ready (see above); access request, add and revoke fail until install.sh runs again"
BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" bash "${SCRIPT_DIR}/bootstrap/identity-ensure.sh" \
    || note_incomplete "the identity helper is not ready (see above); identity deploys fail until install.sh runs again"
BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" bash "${SCRIPT_DIR}/bootstrap/ui-enable.sh" \
    || note_incomplete "the ui enable helper is not ready (see above); deploy's ui enable fails until install.sh runs again"
BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" bash "${SCRIPT_DIR}/bootstrap/docker-patch.sh" \
    || note_incomplete "the Docker patch helper is not ready (see above); deploy's docker-patch --now fails until install.sh runs again"
BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" FROM_UPGRADE_SHIM="${FROM_UPGRADE_SHIM}" bash "${SCRIPT_DIR}/bootstrap/build-worker-user.sh" \
    || note_incomplete "the build workers' account is not ready (see above); project builds fail until install.sh runs again"

# ---------------------------------------------------------------------------
# Install the boxmunge-upgrade shim (orchestrates auto-updates): built
# self-contained (scripts/build-shim.py), renamed into place, never copied over
# the running shim (bootstrap/install-shim.sh).
# ---------------------------------------------------------------------------
BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" bash "${SCRIPT_DIR}/bootstrap/install-shim.sh"

# Symlink into /usr/local/bin so boxmunge works in non-interactive SSH sessions
ln -sf "${BOXMUNGE_ROOT}/bin/boxmunge" /usr/local/bin/boxmunge
ln -sf "${BOXMUNGE_ROOT}/bin/boxmunge-server" /usr/local/bin/boxmunge-server

# ---------------------------------------------------------------------------
# On-server documentation
# ---------------------------------------------------------------------------
# The shim replaces docs/ as a whole (atomic symlink swap), so docs removed
# from the release disappear. Every upgrade does the same from the release
# it installs, and a rollback restores the previous release's docs.
"${BOXMUNGE_ROOT}/bin/boxmunge-upgrade" install-docs "${SCRIPT_DIR}/on-server"

# ---------------------------------------------------------------------------
# Canary project template (used by `boxmunge self-test`):
# self_test_cmd._canary_project_path() looks at /opt/boxmunge/canary first.
# If we don't ship it, self-test errors with "Canary project not found"
# on every real install.
# ---------------------------------------------------------------------------
if [[ -d "${SCRIPT_DIR}/canary" ]]; then
    rm -rf "${BOXMUNGE_ROOT}/canary"
    cp -r "${SCRIPT_DIR}/canary" "${BOXMUNGE_ROOT}/canary"
    chown -R root:root "${BOXMUNGE_ROOT}/canary"
fi

# The gate is inert until plugin installation provisions keys and enables its units.
# Copy source files only; runtime secrets retain their remapped gate ownership.
if [[ -d "${SCRIPT_DIR}/gate" ]]; then
    BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" FROM_UPGRADE_SHIM="${FROM_UPGRADE_SHIM}" \
        bash "${SCRIPT_DIR}/bootstrap/gate-sources.sh" "${SCRIPT_DIR}"
fi

# ---------------------------------------------------------------------------
# The action audit log, sealed append-only by this release's own code (under
# the upgrade shim, its standby slot): see bootstrap/audit-seal.sh.
# ---------------------------------------------------------------------------
BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" FROM_UPGRADE_SHIM="${FROM_UPGRADE_SHIM}" \
    bash "${SCRIPT_DIR}/bootstrap/audit-seal.sh"

BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" FROM_UPGRADE_SHIM="${FROM_UPGRADE_SHIM}" \
    bash "${SCRIPT_DIR}/bootstrap/plugin-access.sh"
# ---------------------------------------------------------------------------
# The job queue (state/jobs/, state/jobs/queue/) and the jobs gate, deploy's,
# before the units: boxmunge-jobs.path watches the queue. See the script.
# ---------------------------------------------------------------------------
echo ""
echo "========================================================"
echo "  Making the job queue"
echo "========================================================"
BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" bash "${SCRIPT_DIR}/bootstrap/jobs-dirs.sh"
BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" FROM_UPGRADE_SHIM="${FROM_UPGRADE_SHIM}" \
    bash "${SCRIPT_DIR}/bootstrap/plugin-requests.sh"

# ---------------------------------------------------------------------------
# Systemd units
# ---------------------------------------------------------------------------
echo ""
echo "========================================================"
install -d -o root -g root -m 700 "${BOXMUNGE_ROOT}/config/ui-state"

echo "  Installing systemd units"
echo "========================================================"
(export BOXMUNGE_ROOT; BOXMUNGE_SLOT_UNITS="${BOXMUNGE_ROOT}/env-active/boxmunge-systemd" \
    FROM_UPGRADE_SHIM="${FROM_UPGRADE_SHIM}" bash "${SCRIPT_DIR}/bootstrap/systemd-units.sh" "${SCRIPT_DIR}")

# Sudoers: the root entries deploy may run (the shim's verbs and the backup
# signer). The rule text lives in the shim (install-sudoers), which checks it
# with visudo before replacing /etc/sudoers.d/boxmunge-deploy; every upgrade
# rewrites it too, so an older, wider rule is tightened.
"${BOXMUNGE_ROOT}/bin/boxmunge-upgrade" install-sudoers

# ---------------------------------------------------------------------------
# Record installed version (read by boxmunge auto-update to decide if a
# new release is available). Package is named boxmunge-server in pyproject.
# Run by the upgrade shim, this is before its swap: env-active is still the
# previous release, so the version being installed is the bundle's, and the
# shim's apply records it.
# ---------------------------------------------------------------------------
# Both sources give PEP 440 (0.12.0rc1); config/version and the shim want
# semver (0.12.0-rc.1), which the bundle's release_version.py maps. A version
# it cannot map stops the install, saying why: without config/version every
# later upgrade-shim call refuses.
INSTALLED_VERSION="$(if [[ "${FROM_UPGRADE_SHIM}" -eq 1 ]]; then
        python3 -P "${SCRIPT_DIR}/src/boxmunge/release_version.py" pyproject "${SCRIPT_DIR}/pyproject.toml"
    else
        python3 -P "${SCRIPT_DIR}/src/boxmunge/release_version.py" semver \
            "$("${BOXMUNGE_ROOT}/env-active/bin/pip" show boxmunge-server 2>/dev/null | { grep '^Version:' || true; } | cut -d' ' -f2)"
    fi)" || { echo "ERROR: cannot tell which boxmunge release is installed (see above); config/version is not written. Reinstall from a release's boxmunge-install.sh" >&2; exit 1; }

if [[ "${FROM_UPGRADE_SHIM}" -eq 0 ]]; then
    echo "${INSTALLED_VERSION}" > "${BOXMUNGE_ROOT}/config/version"
fi

# Last of the steps that change the host: it starts the AIDE database (re)build in
# the background, and a file written behind the rebuild's disk walk would be listed
# as added every day. An install that stops before this point starts no rebuild.
BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" \
    BOXMUNGE_SERVER="$(release_venv "${BOXMUNGE_ROOT}" "${FROM_UPGRADE_SHIM}")/bin/boxmunge-server" \
    bash "${SCRIPT_DIR}/bootstrap/aide-dropin.sh" \
    || note_incomplete "boxmunge's AIDE rules were not written, or their database rebuild did not start (see above)"

# A step noted incomplete (note_incomplete): everything else is in place, so a
# fresh install or an operator's re-run stops here with what to run. Under the
# upgrade shim it only warned. Either way the installer fingerprint goes first,
# so the next upgrade re-runs install.sh to retry it.
fail_if_incomplete() {
    [[ -n "${INCOMPLETE}" ]] || return 0
    BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" bash "${SCRIPT_DIR}/bootstrap/installer-fingerprint.sh" forget
    echo "  Install not marked complete: the next upgrade will run install.sh again" \
         "to retry the steps listed above"
    if [[ "${FROM_UPGRADE_SHIM}" -eq 1 ]]; then
        # The shim reads this to end its run saying what is incomplete.
        [[ -z "${BOXMUNGE_INCOMPLETE_FILE:-}" ]] || printf '%s' "${INCOMPLETE}" > "${BOXMUNGE_INCOMPLETE_FILE}"
        return 0
    fi
    echo "" >&2
    echo "ERROR: boxmunge is installed, but these steps did not complete (see the WARNINGs above):" >&2
    printf '%s' "${INCOMPLETE}" >&2
    echo "Fix each as it says, then check with: boxmunge doctor" >&2
    exit 1
}
fail_if_incomplete

# Record the installer fingerprint last, so a partial install (which exits
# earlier under `set -e`) leaves the prior one in place and the shim re-runs
# install.sh on the next upgrade (see bootstrap/installer-fingerprint.sh).
if [[ -z "${INCOMPLETE}" ]]; then
    BOXMUNGE_ROOT="${BOXMUNGE_ROOT}" bash "${SCRIPT_DIR}/bootstrap/installer-fingerprint.sh" record "${SCRIPT_DIR}"
fi

echo ""
echo "========================================================"
if [[ -n "${INCOMPLETE}" ]]; then
    echo "  boxmunge ${INSTALLED_VERSION} is installed and running; fix each step below, then run: boxmunge doctor"
    printf '%s' "${INCOMPLETE}"
else
    echo "  boxmunge ${INSTALLED_VERSION} installed successfully"
fi
echo "========================================================"
