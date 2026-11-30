#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/caddy-issuer.sh — Let's Encrypt as Caddy's only certificate issuer.
# Run by install.sh on every install and upgrade; idempotent.
#
# With a global `email` and no issuer named, Caddy adds ZeroSSL behind Let's
# Encrypt. A ZeroSSL order can sleep for as long as ZeroSSL's Retry-After says,
# holding the name's issue lock (mholt/acmez#60, unfixed in Caddy 2.11), so a
# site whose DNS was switched just after a promote can wait for hours although
# Let's Encrypt would now succeed. `cert_issuer acme` keeps Let's Encrypt alone.
#
# The Caddyfile install wrote (bootstrap/init-host.sh) gets the line after its
# `email`, written in place: the container bind-mounts the file itself, which a
# rename would detach. If Caddy runs, the new file is validated (and put back
# if Caddy refuses it) and loaded. Certificates Caddy holds stay served from
# memory; a name holding a ZeroSSL certificate gets a Let's Encrypt one at the
# next Caddy start.
#
# A Caddyfile that already names an issuer (cert_issuer, acme_ca, local_certs)
# is left as it is. One of any other shape is left as it is too and reported,
# exit 3: add the line to its global options block by hand.
set -euo pipefail

CADDYFILE="${BOXMUNGE_ROOT:-/opt/boxmunge}/caddy/Caddyfile"
CADDY_CONTAINER=boxmunge-caddy
DIRECTIVE="cert_issuer acme"
LINE="    ${DIRECTIVE}"

if [[ -L "${CADDYFILE}" || ! -f "${CADDYFILE}" ]]; then
    echo "ERROR: ${CADDYFILE} is missing or not a regular file" >&2
    exit 1
fi
if grep -Eq '^[[:space:]]*(cert_issuer|acme_ca|local_certs)([[:space:]]|$)' "${CADDYFILE}"; then
    echo "  Caddyfile: the certificate issuer is already set; unchanged"
    exit 0
fi
current="$(cat "${CADDYFILE}")"
shape=$'^\\{\n[[:space:]]+email[[:space:]]+[^[:space:]]+\n\\}\n\nimport /etc/caddy/sites/\\*\\.conf$'
if ! [[ "${current}" =~ ${shape} ]]; then
    echo "ERROR: ${CADDYFILE} is not the shape install writes, so it was left as it is." \
         "Add '${DIRECTIVE}' to its global options block (the first { ... }), then" \
         "reload Caddy: docker exec ${CADDY_CONTAINER} caddy reload --config /etc/caddy/Caddyfile" >&2
    exit 3
fi
updated="$(printf '%s\n' "${current}" | awk -v line="${LINE}" \
    '{ print } /^[[:space:]]+email[[:space:]]/ { print line }')"
printf '%s\n' "${updated}" > "${CADDYFILE}"
echo "  Caddyfile: Let's Encrypt is now the only certificate issuer (cert_issuer acme)"

if [[ "$(docker inspect --format '{{.State.Running}}' "${CADDY_CONTAINER}" 2>/dev/null || true)" != "true" ]]; then
    echo "  Caddy is not running; it loads the new Caddyfile when it starts"
    exit 0
fi
if ! docker exec "${CADDY_CONTAINER}" caddy validate --config /etc/caddy/Caddyfile >/dev/null; then
    printf '%s\n' "${current}" > "${CADDYFILE}"
    echo "ERROR: Caddy refused the Caddyfile with cert_issuer acme; the previous one was" \
         "put back (see above)" >&2
    exit 1
fi
if ! docker exec "${CADDY_CONTAINER}" caddy reload --config /etc/caddy/Caddyfile; then
    echo "ERROR: the new Caddyfile is valid but Caddy did not reload it (see above);" \
         "it loads at the next Caddy start, or reload it as supervisor:" \
         "sudo docker exec ${CADDY_CONTAINER} caddy reload --config /etc/caddy/Caddyfile" >&2
    exit 4
fi
echo "  Caddy reloaded with the new Caddyfile"
