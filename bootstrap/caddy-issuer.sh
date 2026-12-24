#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/caddy-issuer.sh — Let's Encrypt as Caddy's only certificate issuer.
# Run by install.sh on every install and upgrade; idempotent.
#
# With a global `email` and no issuer named, as in the Caddyfile older installs
# wrote, Caddy adds ZeroSSL behind Let's Encrypt. A ZeroSSL order can sleep for as long as ZeroSSL's Retry-After says,
# holding the name's issue lock (mholt/acmez#60, unfixed in Caddy 2.11), so a
# site whose DNS was switched just after a promote can wait for hours although
# Let's Encrypt would now succeed. `cert_issuer acme` keeps Let's Encrypt alone.
#
# Install now writes `cert_issuer acme` itself (bootstrap/init-host.sh). The
# Caddyfile older installs wrote, `{ email <address> }`, gets the line after its
# `email`, written in place: the container bind-mounts the file itself, which a
# rename would detach (bootstrap/caddy-acme-contact.sh, run next, then removes
# the email). If Caddy runs, the new file is validated (and put back
# if Caddy refuses it) and loaded. Certificates Caddy holds stay served from
# memory; a name holding a ZeroSSL certificate gets a Let's Encrypt one at the
# next Caddy start.
#
# A Caddyfile that already names an issuer (cert_issuer, acme_ca, local_certs)
# is left as it is. One of any other shape is left as it is too and reported,
# exit 3: add the line to its global options block by hand.
#
# The edit, validate and reload run under state/.caddy.lock, the lock every
# Caddy reload and site write takes (docker.caddy_config_lock), so a deploy
# cannot slip a site file in between. state/ is deploy's, so the lock file is
# opened without following a link and must be a regular file.
#
# Certificates Caddy holds from ZeroSSL are listed afterwards: certmagic renews
# only from its configured issuers' storage, so with Let's Encrypt the only
# one, such a certificate is never renewed and is replaced by a Let's Encrypt
# one only when Caddy next starts. caddy-status and the certificates health row
# flag them too.
set -euo pipefail

ROOT="${BOXMUNGE_ROOT:-/opt/boxmunge}"
if [[ "${CADDY_ISSUER_LOCKED:-}" != "1" ]]; then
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
os.environ["CADDY_ISSUER_LOCKED"] = "1"
os.environ["CADDY_ISSUER_LOCK_FD"] = str(fd)
os.execvp("bash", ["bash", script, *args])
PY
fi

CADDYFILE="${ROOT}/caddy/Caddyfile"
CADDY_CONTAINER=boxmunge-caddy
DIRECTIVE="cert_issuer acme"
LINE="    ${DIRECTIVE}"
# Each docker call is capped: the Caddy lock is held, and every deploy's
# reload waits for it.
DOCKER_TIMEOUT="${CADDY_ISSUER_DOCKER_TIMEOUT:-60}"
TIMED_OUT=124

# capped <command...>: run it, killed after DOCKER_TIMEOUT seconds (exit 124).
capped() {
    local flag pid watcher rc=0
    flag="$(mktemp)"
    "$@" &
    pid=$!
    # The verdict is written before the TERM: once the command dies, the main
    # shell stops the watcher, which on a busy machine may not have run again.
    # Its output goes nowhere, so a command substitution never waits on it,
    # and it closes the lock's descriptor, so its sleep never holds the lock.
    # Stopped, it ends its sleep too: that one still has the caller's descriptors,
    # and the upgrade's own lock is among them.
    ( eval "exec ${CADDY_ISSUER_LOCK_FD}>&-"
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
         "Check it as supervisor (sudo docker logs boxmunge-caddy) and run install.sh again" >&2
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

# The hosts still on ZeroSSL certificates, while Caddy has any: listed on
# every run, not only the one that changes the Caddyfile.
list_zerossl() {
    local hosts rc=0
    hosts="$(capped docker exec "${CADDY_CONTAINER}" ls \
        /data/caddy/certificates/acme.zerossl.com-v2-dv90 2>/dev/null)" || rc=$?
    [[ "${rc}" -ne "${TIMED_OUT}" ]] || timed_out docker exec "${CADDY_CONTAINER}" ls
    [[ -n "${hosts}" ]] || return 0
    echo "  These hosts hold a ZeroSSL certificate, which Caddy will no longer renew. Each"
    echo "  gets a Let's Encrypt certificate at the next Caddy start, so before the expiry"
    echo "  caddy-status shows, check its DNS and CAA allow Let's Encrypt"
    echo "  (promote <project> --dry-run), then restart Caddy as supervisor:"
    echo "  sudo docker restart ${CADDY_CONTAINER}"
    printf '%s\n' "${hosts}" | sed 's/^/    /'
}

if [[ -L "${CADDYFILE}" || ! -f "${CADDYFILE}" ]]; then
    echo "ERROR: ${CADDYFILE} is missing or not a regular file" >&2
    exit 1
fi
if grep -Eq '^[[:space:]]*(cert_issuer|acme_ca|local_certs)([[:space:]]|$)' "${CADDYFILE}"; then
    echo "  Caddyfile: the certificate issuer is already set; unchanged"
    if grep -Eq '^[[:space:]]*cert_issuer[[:space:]]+acme[[:space:]]*$' "${CADDYFILE}" \
            && [[ "$(grep -Ec '^[[:space:]]*cert_issuer' "${CADDYFILE}")" -eq 1 ]] \
            && caddy_running; then
        list_zerossl
    fi
    exit 0
fi
current="$(cat "${CADDYFILE}")"
# The UI's import (boxmunge.ui_sites) may come first: a 0.13 box gains it
# when the UI's sites are first written, whichever of the two ran first.
shape=$'^\\{\n[[:space:]]+email[[:space:]]+[^[:space:]]+\n\\}\n\n(import /etc/caddy/ui-sites/\\*\\.conf\n)?import /etc/caddy/sites/\\*\\.conf$'
if ! [[ "${current}" =~ ${shape} ]]; then
    echo "ERROR: ${CADDYFILE} is not the shape install writes, so it was left as it is." \
         "Add '${DIRECTIVE}' to its global options block (the first { ... }), then" \
         "reload Caddy: docker exec ${CADDY_CONTAINER} caddy reload --config /etc/caddy/Caddyfile" >&2
    exit 3
fi
updated="$(printf '%s\n' "${current}" | awk -v line="${LINE}" \
    '{ print } /^[[:space:]]+email[[:space:]]/ { print line }')"
# Asked before the write: a wedged inspect exits here and must not leave an
# unvalidated Caddyfile behind.
running=false
if caddy_running; then
    running=true
    sites_check
fi
printf '%s\n' "${updated}" > "${CADDYFILE}"
echo "  Caddyfile: Let's Encrypt is now the only certificate issuer (cert_issuer acme)"

if [[ "${running}" != true ]]; then
    echo "  Caddy is not running; it loads the new Caddyfile when it starts"
    exit 0
fi
rc=0
capped docker exec "${CADDY_CONTAINER}" caddy validate --config /etc/caddy/Caddyfile \
    >/dev/null || rc=$?
if [[ "${rc}" -ne 0 ]]; then
    printf '%s\n' "${current}" > "${CADDYFILE}"
    [[ "${rc}" -ne "${TIMED_OUT}" ]] || timed_out docker exec "${CADDY_CONTAINER}" caddy validate
    echo "ERROR: Caddy refused the configuration (see above: the cause may be a site file" \
         "in caddy/sites/ or caddy/ui-sites/ rather than cert_issuer); the previous Caddyfile was put back." \
         "Fix what Caddy names and run install.sh again" >&2
    exit 1
fi
rc=0
capped docker exec "${CADDY_CONTAINER}" caddy reload --config /etc/caddy/Caddyfile || rc=$?
[[ "${rc}" -ne "${TIMED_OUT}" ]] || timed_out docker exec "${CADDY_CONTAINER}" caddy reload
if [[ "${rc}" -ne 0 ]]; then
    echo "ERROR: the new Caddyfile is valid but Caddy did not reload it (see above);" \
         "it loads at the next Caddy start, or reload it as supervisor:" \
         "sudo docker exec ${CADDY_CONTAINER} caddy reload --config /etc/caddy/Caddyfile" >&2
    exit 4
fi
echo "  Caddy reloaded with the new Caddyfile"
list_zerossl
