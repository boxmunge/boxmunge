#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/swap.sh — the host has swap.
# Run by install.sh on every install and upgrade; idempotent.
#
# Without swap a burst of memory use has the kernel kill a process (CrowdSec,
# dockerd, a site) at once. A box that already has swap (the provider's, zram)
# is left as it is, as is a container (the host's swap applies) and a box
# whose boxmunge.yml says `swap: {managed: false}` (a fresh install's
# `install.sh --no-swap` writes it, through init-host.sh).
# Otherwise boxmunge makes /swapfile: half the host's memory, 1 to 4 GiB, and
# never more than a tenth of the root filesystem's free space; root-only, in
# fstab, with vm.swappiness 10 so it is used only under pressure. Then swap
# must be on. Anything short of that exits non-zero.
set -euo pipefail

CONFIG="${BOXMUNGE_ROOT:-/opt/boxmunge}/config/boxmunge.yml"
SWAPFILE=/swapfile
FSTAB=/etc/fstab
SYSCTL=/etc/sysctl.d/90-boxmunge-swap.conf
SWAPPINESS=10
MIN_MIB=512

fail() { echo "ERROR: $*" >&2; exit 1; }

# swap_size_mib <meminfo file> <free KiB on the root filesystem>: the swap
# file's size in MiB.
swap_size_mib() {
    local kib mib cap
    kib="$(awk '$1 == "MemTotal:" && $3 == "kB" { print $2 }' "$1")"
    [[ "${kib}" =~ ^[0-9]+$ ]] || fail "cannot read MemTotal from $1: the swap file is sized from it"
    [[ "$2" =~ ^[0-9]+$ ]] || fail "cannot read the root filesystem's free space ('$2')"
    mib=$((kib / 2 / 1024))
    if (( mib < 1024 )); then mib=1024; fi
    if (( mib > 4096 )); then mib=4096; fi
    cap=$(($2 / 10 / 1024))
    if (( mib > cap )); then mib=${cap}; fi
    (( mib >= MIN_MIB )) || fail "only $(($2 / 1024)) MiB free on /: a swap file takes at most a
       tenth of that, and at least ${MIN_MIB} MiB. Free disk space, add swap another way, or
       set 'swap: {managed: false}' in ${CONFIG}; then run the installer again."
    echo "${mib}"
}

# Whether boxmunge.yml turns swap management off (swap: {managed: false}).
# The file is validated by boxmunge; one that does not load fails here too.
swap_unmanaged() {
    local managed
    managed="$(python3 -c '
import sys, yaml
with open(sys.argv[1]) as f:
    config = yaml.safe_load(f) or {}
swap = config.get("swap", {"managed": True})
if not isinstance(swap, dict) or not isinstance(swap.get("managed", True), bool):
    sys.exit("swap in boxmunge.yml must be {managed: true} or {managed: false}")
print(swap.get("managed", True))
' "${CONFIG}")" || fail "cannot read the swap setting from ${CONFIG}"
    [[ "${managed}" == False ]]
}

in_container() {
    [[ -e /.dockerenv || -e /run/.containerenv ]] \
        || systemd-detect-virt --container --quiet 2>/dev/null
}

make_swapfile() {
    local fstype free size tmp="${SWAPFILE}.boxmunge-new"
    [[ ! -e "${SWAPFILE}" ]] || fail "${SWAPFILE} exists but is not in use as swap: turn it on
       ('sudo swapon ${SWAPFILE}') or remove it, then run the installer again."
    # fallocate's blocks are valid swap on ext4 and xfs; elsewhere (btrfs
    # needs a no-copy-on-write file) the file is not made at all.
    fstype="$(findmnt -n -o FSTYPE -T /)"
    [[ "${fstype}" == ext4 || "${fstype}" == xfs ]] || fail "the root filesystem is ${fstype}:
       boxmunge makes a swap file only on ext4 or xfs. Add swap another way (zram-tools,
       or 'btrfs filesystem mkswapfile' on btrfs), or set 'swap: {managed: false}' in
       ${CONFIG}; then run the installer again."
    free="$(df --output=avail -k / | tail -n 1 | tr -d ' ')"
    size="$(swap_size_mib /proc/meminfo "${free}")"
    echo "  Making ${SWAPFILE} (${size} MiB)"
    rm -f "${tmp}"
    install -m 600 -o root -g root /dev/null "${tmp}"
    fallocate -l "${size}MiB" "${tmp}" || { rm -f "${tmp}"; fail "fallocate ${tmp} failed"; }
    mkswap "${tmp}" >/dev/null || { rm -f "${tmp}"; fail "mkswap ${tmp} failed"; }
    mv -f "${tmp}" "${SWAPFILE}"
    swapon "${SWAPFILE}"
}

# The swap file's fstab line, once, after a newline the file may lack.
add_to_fstab() {
    grep -qE "^[[:space:]]*${SWAPFILE}[[:space:]]" "${FSTAB}" && return 0
    if [[ -s "${FSTAB}" && -n "$(tail -c 1 "${FSTAB}")" ]]; then
        printf '\n' >> "${FSTAB}"
    fi
    printf '%s none swap sw 0 0\n' "${SWAPFILE}" >> "${FSTAB}"
}

if in_container; then
    echo "  Swap: not managed in a container (the host's swap applies)"
    exit 0
fi
if swap_unmanaged; then
    echo "  Swap: not managed (swap: {managed: false} in ${CONFIG})"
    exit 0
fi
active="$(swapon --show=NAME --noheadings)"
if [[ -n "${active}" ]] && ! grep -qxF "${SWAPFILE}" <<<"${active}"; then
    echo "  Swap: already on ($(paste -sd ' ' <<<"${active}")); left as it is"
    exit 0
fi
if [[ -z "${active}" ]]; then
    make_swapfile
fi

add_to_fstab
install -d -m 755 "$(dirname "${SYSCTL}")"
printf '# Managed by boxmunge (bootstrap/swap.sh); rewritten on upgrade.\nvm.swappiness = %s\n' \
    "${SWAPPINESS}" > "${SYSCTL}"
chmod 644 "${SYSCTL}"
# Every sysctl file, as at boot: one read later than ours wins there too.
# A key another file sets that this kernel lacks makes the run fail; that is
# not swap's concern, and the value that is checked below.
sysctl -q --system >/dev/null 2>&1 \
    || echo "  (sysctl --system reported a setting it could not apply; vm.swappiness is checked next)"

swapon --show=NAME --noheadings | grep -qxF "${SWAPFILE}" \
    || fail "${SWAPFILE} is not active swap after swapon; 'sudo swapon --show' and 'dmesg' say why"
swappiness="$(sysctl -n vm.swappiness)"
[[ "${swappiness}" == "${SWAPPINESS}" ]] \
    || fail "vm.swappiness is ${swappiness}, not ${SWAPPINESS}: a sysctl file read after ${SYSCTL}
       (or /etc/sysctl.conf) sets it; 'sudo sysctl --system' lists the order"
echo "  Swap: ${SWAPFILE} is on, vm.swappiness ${SWAPPINESS}"
