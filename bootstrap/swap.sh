#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/swap.sh — the host has swap.
# Run by install.sh on every install and upgrade; idempotent.
#
# Without swap a burst of memory use has the kernel kill a process (CrowdSec,
# dockerd, a site) at once. A box that already has swap (the provider's, zram)
# is left as it is, as is a container (the host's swap applies). Otherwise
# boxmunge makes /swapfile: half the host's memory, 1 to 4 GiB, and never more
# than a tenth of the root filesystem's free space; root-only, in fstab, with
# vm.swappiness 10 so it is used only under pressure. Then swap must be on.
# Anything short of that exits non-zero.
set -euo pipefail

SWAPFILE=/swapfile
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
       tenth of that, and at least ${MIN_MIB} MiB. Free disk space or add swap another way,
       then run the installer again."
    echo "${mib}"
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
       or 'btrfs filesystem mkswapfile' on btrfs), then run the installer again."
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

if in_container; then
    echo "  Swap: not managed in a container (the host's swap applies)"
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

grep -qE "^[[:space:]]*${SWAPFILE}[[:space:]]" /etc/fstab \
    || printf '%s none swap sw 0 0\n' "${SWAPFILE}" >> /etc/fstab
printf '# Managed by boxmunge (bootstrap/swap.sh); rewritten on upgrade.\nvm.swappiness = %s\n' \
    "${SWAPPINESS}" > "${SYSCTL}"
chmod 644 "${SYSCTL}"
sysctl -q -p "${SYSCTL}"

swapon --show=NAME --noheadings | grep -qxF "${SWAPFILE}" \
    || fail "${SWAPFILE} is not active swap after swapon; 'sudo swapon --show' and 'dmesg' say why"
[[ "$(cat /proc/sys/vm/swappiness)" == "${SWAPPINESS}" ]] \
    || fail "vm.swappiness is $(cat /proc/sys/vm/swappiness), not ${SWAPPINESS}: another sysctl setting overrides ${SYSCTL}"
echo "  Swap: ${SWAPFILE} is on, vm.swappiness ${SWAPPINESS}"
