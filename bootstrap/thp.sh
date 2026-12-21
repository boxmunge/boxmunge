#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/thp.sh — transparent huge pages on madvise, not always.
# Run by install.sh on every install and upgrade; idempotent.
#
# With `always` the kernel backs sparse Go and Python heaps with 2 MiB pages
# (hundreds of MiB on a small box). `madvise` gives huge pages only to
# programs that ask. A tmpfiles.d entry sets it at every boot; the same value
# is written now. A host without the file (a container, a kernel built
# without THP) is skipped with a line, never failed. Only `always` is changed.
set -euo pipefail

THP="${BOXMUNGE_THP_FILE:-/sys/kernel/mm/transparent_hugepage/enabled}"
TMPFILES="${BOXMUNGE_THP_TMPFILES:-/etc/tmpfiles.d/boxmunge-thp.conf}"

if [[ ! -w "${THP}" ]]; then
    echo "  THP: ${THP} is not writable here (container or kernel without THP); left as it is"
    exit 0
fi

# Only the kernel's default, `always`, is changed. An operator's `never` (what
# Redis and MongoDB advise) or `madvise`, or a kernel command-line choice, stays.
if ! grep -q '\[always\]' "${THP}"; then
    echo "  THP: already $(grep -o '\[[a-z]*\]' "${THP}" | tr -d '[]'); left as it is"
    exit 0
fi

install -d -m 755 "$(dirname "${TMPFILES}")"
printf '# Managed by boxmunge (bootstrap/thp.sh); rewritten on upgrade.\nw /sys/kernel/mm/transparent_hugepage/enabled - - - - madvise\n' > "${TMPFILES}"
chmod 644 "${TMPFILES}"
echo madvise > "${THP}"
echo "  THP: madvise ($(cat "${THP}"))"
