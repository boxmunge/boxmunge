#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/caddy-acme-contact.sh — Caddy's Let's Encrypt account without a
# contact address. Run by install.sh on every install and upgrade, right after
# caddy-issuer.sh; idempotent.
#
# Install used to write an email address into the Caddyfile's global options
# as the ACME account contact. Let's Encrypt no longer needs one, so:
#   1. an `email <address>` line directly in the global options block (the
#      first { ... }) is removed, in place: the container bind-mounts the file
#      itself, which a rename would detach. If Caddy runs, the result is
#      validated, and the old file put back if Caddy refuses it (exit 1).
#   2. Caddy's stored ACME accounts other than `default` are removed, inside
#      the container: /data/caddy/acme/<ca>/users/<name>. With no email set,
#      Caddy reuses the most recently written account in storage, its email
#      included, and keeps that email in memory across reloads; with none
#      stored it registers a new account with no contact, under users/default.
#      Nothing else is touched: certificates and their keys
#      (/data/caddy/certificates/) stay, and keep being served.
#   3. Caddy is restarted once, only if either step changed something while it
#      runs (a reload would keep the remembered email). caddy/.contact-restart-
#      pending is made before either change and removed once Caddy restarted,
#      so a restart that failed is tried again, loudly, by every later run.
# While the Caddyfile or a site file (caddy/sites/*.conf, caddy/ui-sites/*.conf)
# still sets an ACME email
# (`email`, `tls <address>`), Caddy would register that account again after
# every removal: the accounts are left, Caddy is not restarted, and a warning
# names the file. While Caddy holds a ZeroSSL certificate, the email line may
# go but the accounts and the restart wait: a restart would replace those
# certificates at once, before the operator checked DNS and CAA; a warning
# lists the hosts and the steps in order, and no restart is marked pending.
# With Caddy stopped only the file changes; the next install run checks the
# stored accounts. Until the Caddyfile names a certificate
# issuer, nothing is done: caddy-issuer.sh finds install's old Caddyfile by its
# email line, so a run of it that failed still finds it next time.
#
# Exit 0 done or nothing to do; 1 the Caddyfile was not changed, or a docker
# call hung; 3 the stored accounts were not removed; 4 Caddy was not
# restarted. Each failure says on stderr what finishes the job.
#
# The edit, validate, removal and restart run under state/.caddy.lock, the
# lock every Caddy reload and site write takes. The lock wrapper and `capped`
# are caddy-issuer.sh's, which explains them.
set -euo pipefail

ROOT="${BOXMUNGE_ROOT:-/opt/boxmunge}"
if [[ "${CADDY_CONTACT_LOCKED:-}" != "1" ]]; then
    exec python3 - "${ROOT}/state/.caddy.lock" "$0" "$@" <<'PY'
import fcntl, grp, os, stat, sys
path, script, args = sys.argv[1], sys.argv[2], sys.argv[3:]
try:
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o660)
except OSError as e:
    sys.exit(f"ERROR: cannot open the Caddy config lock {path}: {e}")
if not stat.S_ISREG(os.fstat(fd).st_mode):
    sys.exit(f"ERROR: the Caddy config lock {path} is not a regular file")
if os.geteuid() == 0:
    try:
        os.fchown(fd, -1, grp.getgrnam("deploy").gr_gid)
        os.fchmod(fd, 0o660)
    except KeyError:
        pass   # no deploy group: not a boxmunge box (the tests)
fcntl.flock(fd, fcntl.LOCK_EX)
os.set_inheritable(fd, True)
os.environ["CADDY_CONTACT_LOCKED"] = "1"
os.environ["CADDY_CONTACT_LOCK_FD"] = str(fd)
os.execvp("bash", ["bash", script, *args])
PY
fi

CADDYFILE="${ROOT}/caddy/Caddyfile"
CADDY_CONTAINER=boxmunge-caddy
DOCKER_TIMEOUT="${CADDY_CONTACT_DOCKER_TIMEOUT:-60}"
TIMED_OUT=124
RESTART="sudo docker restart ${CADDY_CONTAINER}"

# capped <command...>: run it, killed after DOCKER_TIMEOUT seconds (exit 124).
capped() {
    local flag pid watcher rc=0
    flag="$(mktemp)"
    "$@" &
    pid=$!
    # Stopped, the watcher ends its sleep too: that one still has the caller's
    # descriptors, and the upgrade's own lock is among them.
    ( eval "exec ${CADDY_CONTACT_LOCK_FD}>&-"
      before="$!"      # no sleep to end while this is still the newest child
      trap '[[ "$!" == "${before}" ]] || { kill "$!"; wait "$!"; }; exit 0' TERM
      sleep "${DOCKER_TIMEOUT}" &
      wait "$!" && kill -0 "${pid}" 2>/dev/null \
          && echo x > "${flag}" && kill -TERM "${pid}" 2>/dev/null ) \
        >/dev/null 2>&1 &
    watcher=$!
    wait "${pid}" || rc=$?
    kill "${watcher}" 2>/dev/null || true
    wait "${watcher}" 2>/dev/null || true
    if [[ -s "${flag}" ]]; then
        rc=${TIMED_OUT}
    fi
    rm -f "${flag}"
    return "${rc}"
}

timed_out() {
    echo "ERROR: \`$*\` did not finish within ${DOCKER_TIMEOUT}s; Caddy may be wedged." \
         "Check it as supervisor (sudo docker logs ${CADDY_CONTAINER}) and run install.sh again" >&2
    exit 1
}

# sites_check: refuse (exit 1) while a site file in caddy/sites names a host
# the platform reserves (boxmunge caddy_site_guard): Caddy sorts such a site
# ahead of the UI's own. CADDY_SITES_CHECK is the command, which install.sh
# sets (boxmunge-server _caddy-sites-check).
sites_check() {
    if [[ -z "${CADDY_SITES_CHECK:-}" ]]; then
        echo "ERROR: CADDY_SITES_CHECK is not set, so the site files cannot be checked before" \
             "Caddy loads them; install.sh runs this script with it" >&2
        exit 1
    fi
    # shellcheck disable=SC2086  # a command and its arguments
    if ! ${CADDY_SITES_CHECK}; then
        echo "ERROR: Caddy was not reloaded or restarted, and the Caddyfile was left as it" \
             "was (see above). Fix the site file and run install.sh again" >&2
        exit 1
    fi
}

caddy_running() {
    local state rc=0
    state="$(capped docker inspect --format '{{.State.Running}}' "${CADDY_CONTAINER}" 2>/dev/null)" \
        || rc=$?
    [[ "${rc}" -ne "${TIMED_OUT}" ]] || timed_out docker inspect "${CADDY_CONTAINER}"
    [[ "${state}" == "true" ]]
}

# without_global_email <file>: the file without the `email` lines directly in
# its global options block, the first { ... } (only blank and comment lines
# may come before it). Nested blocks and the rest of the file are kept as is.
# Succeeds only when it removed a line: awk ends every line with a newline, so
# comparing the output would count a missing final newline as a change.
without_global_email() {
    awk '
        state == 0 && /^[[:space:]]*(#.*)?$/ { print; next }
        state == 0 && /^[[:space:]]*[{][[:space:]]*$/ { state = 1; depth = 0; print; next }
        state == 0 { state = 2 }
        state == 1 {
            if (depth == 0 && /^[[:space:]]*email[[:space:]]+[^[:space:]#]+[[:space:]]*(#.*)?$/) {
                removed = 1; next
            }
            if (/^[[:space:]]*[}][[:space:]]*$/) { if (depth == 0) state = 2; else depth-- }
            else if (/[{][[:space:]]*$/) depth++
        }
        { print }
        END { exit !removed }
    ' "$1"
}

# email_set_elsewhere: print the first of the Caddyfile, caddy/ui-sites/*.conf
# (the UI's, boxmunge.ui_sites) and caddy/sites/*.conf
# that still sets an ACME email address (an `email` directive, `tls <address>`,
# a one-line block among them) once the global line is gone; fail if none does.
# Caddy would register an account for that address again after every removal.
email_set_elsewhere() {
    local file
    for file in "${CADDYFILE}" "${ROOT}"/caddy/ui-sites/*.conf "${ROOT}"/caddy/sites/*.conf; do
        [[ -f "${file}" && ! -L "${file}" ]] || continue
        if sed -e 's/^#.*$//' -e 's/[[:space:]]#.*$//' "${file}" | grep -Eq \
                '(^|[{])[[:space:]]*(email[[:space:]]+[^[:space:]}]|tls[[:space:]]+[^[:space:]}]*@)'; then
            echo "${file}"
            return 0
        fi
    done
    return 1
}

# The restart an earlier run needed but did not get (Caddy keeps the old
# email in memory until it restarts). caddy/ is root's, so deploy cannot
# plant it; made without following a link all the same.
PENDING="${ROOT}/caddy/.contact-restart-pending"
mark_pending() {
    python3 - "${PENDING}" <<'PY'
import os, sys
try:
    os.close(os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600))
except OSError as e:
    sys.exit(f"ERROR: cannot create {sys.argv[1]}: {e.strerror}. Remove it as root "
             "and run install.sh again")
PY
}

# zerossl_held: whether Caddy holds any ZeroSSL certificate (the check
# caddy-issuer.sh's list_zerossl makes); ZEROSSL_HOSTS, the hosts holding one.
# The warning lists them itself: the issuer step lists them only on some boxes.
ZEROSSL_HOSTS=""
zerossl_held() {
    local rc=0
    ZEROSSL_HOSTS="$(capped docker exec "${CADDY_CONTAINER}" ls \
        /data/caddy/certificates/acme.zerossl.com-v2-dv90 2>/dev/null)" || rc=$?
    [[ "${rc}" -ne "${TIMED_OUT}" ]] || timed_out docker exec "${CADDY_CONTAINER}" ls
    [[ -n "${ZEROSSL_HOSTS}" ]]
}

# accounts_failed <why>: the stored accounts are still there (exit 3).
accounts_failed() {
    local fix="run install.sh again once the cause is fixed"
    # Generic, so the old address the paths hold is not printed.
    # shellcheck disable=SC2016  # for the container's shell
    local remove='for d in /data/caddy/acme/*/users/*; do [ "${d##*/}" = default ] || rm -rf -- "$d"; done'
    if [[ "${#STALE[@]}" -gt 0 ]]; then
        fix="as supervisor: sudo docker exec ${CADDY_CONTAINER} sh -c '${remove}' && ${RESTART}"
    fi
    echo "ERROR: Caddy's stored ACME accounts were not removed: $1. To finish," \
         "${fix}" >&2
    exit 3
}

# find_stale: STALE=(every stored account directory but default).
STALE=()
find_stale() {
    local out rc=0 dir ca name
    STALE=()
    # shellcheck disable=SC2016  # expanded by the container's shell
    out="$(capped docker exec "${CADDY_CONTAINER}" sh -c \
        'for d in /data/caddy/acme/*/users/*; do if [ -d "$d" ] && [ ! -L "$d" ]; then echo "$d"; fi; done')" \
        || rc=$?
    [[ "${rc}" -ne "${TIMED_OUT}" ]] || accounts_failed "listing them did not finish within ${DOCKER_TIMEOUT}s"
    [[ "${rc}" -eq 0 ]] || accounts_failed "Caddy's storage could not be listed (see above)"
    while IFS= read -r dir; do
        [[ -n "${dir}" ]] || continue
        ca="${dir#/data/caddy/acme/}"
        ca="${ca%%/*}"
        name="${dir##*/}"
        if ! [[ "${dir}" =~ ^/data/caddy/acme/[^/]+/users/[^/]+$ ]] \
                || [[ "${ca}" == . || "${ca}" == .. || "${name}" == . || "${name}" == .. ]]; then
            STALE=()
            accounts_failed "Caddy's storage listed an unexpected path, so nothing was removed: ${dir}"
        fi
        [[ "${name}" == default ]] || STALE+=("${dir}")
    done <<< "${out}"
}

if [[ -L "${CADDYFILE}" || ! -f "${CADDYFILE}" ]]; then
    echo "ERROR: ${CADDYFILE} is missing or not a regular file" >&2
    exit 1
fi
if ! grep -Eq '^[[:space:]]*(cert_issuer|acme_ca|local_certs)([[:space:]]|$)' "${CADDYFILE}"; then
    echo "  Caddyfile: no certificate issuer is set yet, so its email setting is left for now"
    exit 0
fi
previous="$(mktemp)"
updated="$(mktemp)"
trap 'rm -f "${previous}" "${updated}"' EXIT
cat "${CADDYFILE}" > "${previous}"
changed=false
rc=0
without_global_email "${previous}" > "${updated}" || rc=$?
case "${rc}" in
    0) changed=true ;;
    1) ;;
    *) echo "ERROR: ${CADDYFILE} could not be read (awk exited ${rc})" >&2; exit 1 ;;
esac
# Asked before the file changes, so a hung docker leaves it as it was.
running=false
if caddy_running; then
    running=true
    sites_check   # before the Caddyfile changes, a reload or a restart
fi
pending=false
if [[ -e "${PENDING}" || -L "${PENDING}" ]]; then
    pending=true
fi
zerossl=false
if [[ "${running}" == true ]] && zerossl_held; then
    zerossl=true
fi

if [[ "${running}" == false ]]; then
    if [[ "${changed}" == true ]]; then
        cat "${updated}" > "${CADDYFILE}"
        echo "  Caddyfile: the email address was removed from its global options"
        echo "  Caddy is not running; it loads the new Caddyfile when it starts"
    fi
    rm -f "${PENDING}"   # no running Caddy remembers the old email
    echo "  Caddy is not running, so its stored ACME accounts are checked by the next install run"
    exit 0
fi
if [[ "${changed}" == true ]]; then
    [[ "${zerossl}" == true ]] || mark_pending
    cat "${updated}" > "${CADDYFILE}"
    rc=0
    capped docker exec "${CADDY_CONTAINER}" caddy validate --config /etc/caddy/Caddyfile \
        >/dev/null || rc=$?
    if [[ "${rc}" -ne 0 ]]; then
        cat "${previous}" > "${CADDYFILE}"
        [[ "${pending}" == true ]] || rm -f "${PENDING}"
        [[ "${rc}" -ne "${TIMED_OUT}" ]] || timed_out docker exec "${CADDY_CONTAINER}" caddy validate
        echo "ERROR: Caddy refused the configuration (see above: the cause may be a site file" \
             "in caddy/sites/ or caddy/ui-sites/); the previous Caddyfile was put back." \
             "Fix what Caddy names and run install.sh again" >&2
        exit 1
    fi
    echo "  Caddyfile: the email address was removed from its global options"
fi

if where="$(email_set_elsewhere)"; then
    echo "WARNING: ${where} still sets an email address for Let's Encrypt, so Caddy would" \
         "register its account again: Caddy's stored accounts were left as they are and Caddy" \
         "was not restarted. Remove the address there and run install.sh again" >&2
    exit 0
fi
if [[ "${zerossl}" == true ]]; then
    {
        echo "WARNING: Caddy still holds ZeroSSL certificates for the hosts below, so its" \
             "stored ACME accounts were left and Caddy was not restarted: a restart replaces" \
             "those certificates with Let's Encrypt ones at once. In this order: 1. check" \
             "each host's DNS and CAA allow Let's Encrypt (promote <project> --dry-run);" \
             "2. restart Caddy as supervisor: ${RESTART}. Caddy keeps the old ZeroSSL" \
             "certificate files until they expire and its storage clean-up removes them;" \
             "the first install run after that removes the old accounts"
        printf '%s\n' "${ZEROSSL_HOSTS}" | sed 's/^/    /'
    } >&2
    exit 0
fi
find_stale
if [[ "${#STALE[@]}" -gt 0 ]]; then
    mark_pending
    rc=0
    capped docker exec "${CADDY_CONTAINER}" rm -rf -- "${STALE[@]}" || rc=$?
    [[ "${rc}" -ne "${TIMED_OUT}" ]] || accounts_failed "removing them did not finish within ${DOCKER_TIMEOUT}s"
    [[ "${rc}" -eq 0 ]] || accounts_failed "Caddy refused to remove them (see above)"
    echo "  Caddy: removed ${#STALE[@]} stored ACME account(s); it registers a new Let's Encrypt" \
         "one, with no contact address, when it next needs one. Certificates are kept"
elif [[ "${changed}" == false && "${pending}" == false ]]; then
    exit 0
elif [[ "${changed}" == false ]]; then
    echo "  Caddy: restarting, as an earlier run removed its old settings but could not restart it"
fi

rc=0
capped docker restart "${CADDY_CONTAINER}" >/dev/null || rc=$?
if [[ "${rc}" -ne 0 ]]; then
    what="it exited ${rc} (see above)"
    [[ "${rc}" -ne "${TIMED_OUT}" ]] || what="it did not finish within ${DOCKER_TIMEOUT}s"
    echo "ERROR: Caddy was not restarted: ${what}. Until it is, it keeps using its old" \
         "Let's Encrypt account; every install run tries again. Restart it as supervisor:" \
         "${RESTART}" >&2
    exit 4
fi
rm -f "${PENDING}"
echo "  Caddy restarted on the new settings"

# An account written by an order that ran between the removal and the restart
# would carry the old email on.
find_stale
[[ "${#STALE[@]}" -eq 0 ]] \
    || accounts_failed "Caddy stored an account with the old address again before it restarted"
