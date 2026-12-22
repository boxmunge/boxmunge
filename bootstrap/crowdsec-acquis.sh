#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# bootstrap/crowdsec-acquis.sh — the CrowdSec acquisition and parsers boxmunge manages.
# Run by install.sh on every install and upgrade, once Caddy is up; idempotent.
#
# Checks boxmunge-caddy is the system Caddy, writes the Caddy acquisition and
# parser, the sshd-session parser and the crowdsec unit's limits (sized from the
# host's memory, and its restarts rate-limited), runs the hub step (the only
# one that calls CrowdSec's servers: boxmunge.crowdsec_online_run), restarts
# CrowdSec and checks that it tails boxmunge-caddy and sshd's journal, and
# parses a Caddy access line and an sshd-session failed login into their
# scenarios. Anything short of that exits non-zero: a CrowdSec that silently
# reads nothing is worse than a failed install. Exit 3 when only the sshd side
# fails, so install.sh still applies the Caddy-side policy. CrowdSec's servers
# refusing (rate limiting) or being unreachable fails nothing: the hub step
# says what is pending and when it is tried again, and a Caddy line that does
# not reach the HTTP scenarios because crowdsecurity/caddy is among what is
# pending is reported as degraded, not failed.
#
# Why the Docker API and not a file: Caddy runs remapped and owns any directory
# it logs into, so it decides what such a file is (a FIFO, /dev/zero, a link to
# a root-only file), and root CrowdSec would open and follow it. Through the
# Docker API CrowdSec receives lines dockerd framed (16 KiB at most each) and
# opens nothing Caddy controls. Not journald: under an HTTP flood its rate limit
# would drop exactly the lines CrowdSec needs, and the access log would push
# sshd and kernel history out of the journal.
set -euo pipefail
# shellcheck source=bootstrap/release-venv.sh
source "$(dirname "$0")/release-venv.sh"

CADDY_CONTAINER=boxmunge-caddy
BOXMUNGE_ROOT="${BOXMUNGE_ROOT:-/opt/boxmunge}"
CADDY_DIR="${BOXMUNGE_ROOT}/caddy"
CADDY_UP="docker compose -f ${CADDY_DIR}/compose.yml -f ${CADDY_DIR}/compose.override.yml up -d"
ACQUIS=/etc/crowdsec/acquis.d/boxmunge-caddy.yaml
PARSER=/etc/crowdsec/parsers/s01-parse/boxmunge-caddy-logs.yaml
SSHD_PARSER=/etc/crowdsec/parsers/s01-boxmunge/sshd-session.yaml
DROPIN=/etc/systemd/system/crowdsec.service.d/boxmunge-limits.conf
# Where cscli installs crowdsecurity/caddy (crowdsec_online_run reads the same).
CADDY_COLLECTION=/etc/crowdsec/collections/caddy.yaml
CROWDSEC_LOG=/var/log/crowdsec.log
VERIFY_SECONDS=60

# A Caddy access line as boxmunge's site config logs it, from a TEST-NET address
# (not whitelisted) with a scanner's User-Agent, which a scenario must see.
SAMPLE='{"level":"info","ts":1792200000.5,"logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"192.0.2.10","remote_port":"40000","client_ip":"192.0.2.10","proto":"HTTP/1.1","method":"GET","host":"example.com","uri":"/"},"bytes_read":0,"user_id":"","duration":0.0001,"size":2,"status":200,"user_agent":"Nikto/2.5.0"}'
# A failed SSH login as OpenSSH 10 logs it (as sshd-session) and crowdsec.sh's
# journalctl acquisition reads it, from a TEST-NET address.
SSHD_SAMPLE='Dec 05 17:00:00 boxmunge sshd-session[4242]: Failed password for invalid user admin from 192.0.2.10 port 40000 ssh2'
# What CrowdSec logs when it starts that acquisition (an extended regex).
SSHD_JOURNAL='Running journalctl command: .*_SYSTEMD_UNIT=ssh\.service\]'

fail() { echo "ERROR: $*" >&2; exit 1; }

write_acquisition() {
    install -d -m 755 "$(dirname "${ACQUIS}")"
    # stdout only: Caddy's own runtime log (stderr) is not an access log.
    cat > "${ACQUIS}.tmp" <<YAML
# Managed by boxmunge (bootstrap/crowdsec-acquis.sh); rewritten on upgrade.
source: docker
container_name:
  - ${CADDY_CONTAINER}
follow_stdout: true
follow_stderr: false
labels:
  type: boxmunge-caddy
YAML
    chmod 644 "${ACQUIS}.tmp"
    mv -f "${ACQUIS}.tmp" "${ACQUIS}"
}

# The hub's crowdsecurity/caddy-logs only parses a line that logs the request
# headers, which boxmunge's Caddy does not (a client sets them, at any length:
# see caddy.py). This parser reads the bounded fields Caddy does log, the
# User-Agent among them, into what the hub's HTTP enricher and scenarios use.
# The source is Caddy's client_ip: the connection's address, or, for a CDN that
# boxmunge.yml's `cdn` block names (_caddy-trust-apply), the visitor's.
# Its type is boxmunge's own, so the hub parser never sees these lines.
write_parser() {
    install -d -m 755 "$(dirname "${PARSER}")"
    cat > "${PARSER}.tmp" <<'YAML'
# Managed by boxmunge (bootstrap/crowdsec-acquis.sh); rewritten on upgrade.
filter: "evt.Parsed.program == 'boxmunge-caddy'"
onsuccess: next_stage
name: boxmunge/caddy-logs
description: "Parse boxmunge's Caddy access log (bounded fields, no headers)"
statics:
  - meta: log_type
    value: http_access-log
  - meta: service
    value: http
  - meta: source_ip
    expression: JsonExtract(evt.Line.Raw, "request.client_ip")
  - meta: http_status
    expression: JsonExtract(evt.Line.Raw, "status")
  - meta: http_path
    expression: JsonExtract(evt.Line.Raw, "request.uri")
  - target: evt.Parsed.request
    expression: JsonExtract(evt.Line.Raw, "request.uri")
  - parsed: verb
    expression: JsonExtract(evt.Line.Raw, "request.method")
  - meta: http_verb
    expression: JsonExtract(evt.Line.Raw, "request.method")
  - parsed: http_user_agent
    expression: JsonExtract(evt.Line.Raw, "user_agent")
  - meta: http_user_agent
    expression: JsonExtract(evt.Line.Raw, "user_agent")
  - meta: target_fqdn
    expression: JsonExtract(evt.Line.Raw, "request.host")
YAML
    chmod 644 "${PARSER}.tmp"
    mv -f "${PARSER}.tmp" "${PARSER}"
}

# Since OpenSSH 9.8 the process that logs failed logins is sshd-session, not
# sshd. Debian 13's hub parser (crowdsecurity/sshd-logs 2.0, the newest in its
# hub index) reads only program 'sshd', so without this CrowdSec's SSH scenarios
# see no failed login. A stage of its own, between syslog parsing (s00-raw) and
# s01-parse, renames the program for crowdsecurity/sshd-logs: stages run in name
# order, the nodes within a stage in no set order. Every event passes through
# it (an event no node of a stage takes is dropped), unchanged unless it came
# from sshd-session.
write_sshd_parser() {
    install -d -m 755 "$(dirname "${SSHD_PARSER}")"
    cat > "${SSHD_PARSER}.tmp" <<'YAML'
# Managed by boxmunge (bootstrap/crowdsec-acquis.sh); rewritten on upgrade.
filter: "true"
onsuccess: next_stage
name: boxmunge/sshd-session
description: "Hand OpenSSH's sshd-session lines to the sshd parser"
statics:
  - parsed: program
    expression: "evt.Parsed.program == 'sshd-session' ? 'sshd' : evt.Parsed.program"
YAML
    chmod 644 "${SSHD_PARSER}.tmp"
    mv -f "${SSHD_PARSER}.tmp" "${SSHD_PARSER}"
}

# The docker source follows a container by name. One of that name from any
# compose project but the platform's own `caddy` (caddy/compose.yml, a
# reserved project name) would feed CrowdSec lines of its choosing. Compose
# sets the project label itself; a service's labels cannot override it.
require_system_caddy() {
    local project
    project="$(docker inspect --format \
        '{{index .Config.Labels "com.docker.compose.project"}}' "${CADDY_CONTAINER}")" \
        || fail "there is no ${CADDY_CONTAINER} container; start it with
       ${CADDY_UP}"
    [[ "${project}" == caddy ]] \
        || fail "${CADDY_CONTAINER} belongs to compose project '${project}', not the
       platform's caddy (${CADDY_DIR}/compose.yml). Remove it and run:
       ${CADDY_UP}"
}

# The steps that need CrowdSec's servers: the hub index, the collections
# boxmunge relies on (the HTTP enricher and scenarios come with
# crowdsecurity/caddy) when missing, and, on a box crowdsec.sh installed, the
# central API registration. Run by this release's code (release_venv: under
# the upgrade shim, its standby slot), which makes one attempt and, when
# CrowdSec's servers refuse, records when the next is allowed and calls
# nothing before then. It prints what is pending. Never fails this script:
# CrowdSec keeps running on the rules already on the box.
hub_steps() {
    local venv rc=0 unfinished="${BOXMUNGE_ROOT}/upgrade-root/crowdsec-online.unfinished"
    rm -f "${unfinished}"
    venv="$(release_venv "${BOXMUNGE_ROOT}" "${FROM_UPGRADE_SHIM:-0}")" \
        && "${venv}/bin/python" -I -m boxmunge.crowdsec_online_run "${BOXMUNGE_ROOT}" || rc=$?
    case "${rc}" in
        0|3) ;;  # 3: degraded; the notice above says what and until when
        *) echo "WARNING: CrowdSec's hub step did not run to the end (exit ${rc}, see above);" \
               "CrowdSec keeps running on the rules already on the box." >&2
           # installer-fingerprint.sh then leaves the fingerprint unrecorded,
           # so the next upgrade runs this step again.
           if [[ -d "${BOXMUNGE_ROOT}/upgrade-root" && ! -L "${BOXMUNGE_ROOT}/upgrade-root" ]]; then
               : > "${unfinished}"
           fi ;;
    esac
}

# MemoryMax bounds what a flood of lines can make CrowdSec hold: 15% of the
# host's memory, at least 256 MiB and at most 1 GiB. GOMEMLIMIT (80% of it)
# makes Go collect before reaching it; Restart brings it back if it is killed,
# so hitting the bound never switches detection off for good. MemorySwapMax=0:
# on a host with swap (bootstrap/swap.sh) the bound would otherwise only cap
# what CrowdSec keeps in RAM, not what it holds.
# Each start of a registered CrowdSec calls its central API (it pulls the
# community blocklist at once; Debian's postinst waits for that pull), and
# CrowdSec rate-limits a client that calls too often, so a crash loop must not
# restart it every few seconds, yet must never stop restarting it either (a
# log flood that keeps hitting MemoryMax would otherwise switch detection off
# for good). systemd's growing delay does both: the first automatic restart
# after 10s, each later one longer, reaching RestartMaxDelaySec=1h after
# RestartSteps=10 (about 10s, 18s, 32s, 58s, 1.7m, 3.1m, 5.6m, 10m, 18m, 32m, then
# 1h), so a sustained loop settles at one start an hour and never gives up.
# RestartSteps and RestartMaxDelaySec need systemd 254+ (Debian 13 has 257);
# an older systemd only warns about them, and the restart is a flat 10s with
# no limit.
# StartLimitIntervalSec=0 turns systemd's start limit off: it would otherwise
# stop the unit for good after 5 starts in 10s. The delay's count is systemd's
# NRestarts, which a start by hand (an install, an upgrade, the retention run)
# resets.
# crowdsec_memory_max_mib <meminfo file>: the bound in MiB.
crowdsec_memory_max_mib() {
    local kib mib
    kib="$(awk '$1 == "MemTotal:" && $3 == "kB" { print $2 }' "$1")"
    [[ "${kib}" =~ ^[0-9]+$ ]] \
        || fail "cannot read MemTotal from $1: CrowdSec's memory bound is sized from it"
    mib=$((kib * 15 / 100 / 1024))
    if (( mib < 256 )); then mib=256; fi
    if (( mib > 1024 )); then mib=1024; fi
    echo "${mib}"
}

write_limits() {
    local max
    max="$(crowdsec_memory_max_mib /proc/meminfo)"
    install -d -m 755 "$(dirname "${DROPIN}")"
    cat > "${DROPIN}.tmp" <<UNIT
# Managed by boxmunge (bootstrap/crowdsec-acquis.sh); rewritten on upgrade.
[Unit]
StartLimitIntervalSec=0

[Service]
MemoryMax=${max}M
MemorySwapMax=0
TasksMax=256
Environment=GOMEMLIMIT=$((max * 80 / 100))MiB
Restart=on-failure
RestartSec=10s
RestartSteps=10
RestartMaxDelaySec=1h
UNIT
    chmod 644 "${DROPIN}.tmp"
    mv -f "${DROPIN}.tmp" "${DROPIN}"
    systemctl daemon-reload
}

# Whether CrowdSec logged a line matching extended regex $2 after byte offset $1
# of its log. Process substitution, not a pipe: grep -q exiting early would
# SIGPIPE tail and, under pipefail, read as no match. Until CrowdSec first
# starts the log may not exist; the caller's timeout reports that.
logged_since() {
    grep -qE "$2" < <(tail -c "+$(($1 + 1))" "${CROWDSEC_LOG}" 2>/dev/null)
}

# explain_takes <type> <line> <parser or scenario>...: prints cscli explain's
# verdict on the line and fails unless it parsed and each one named took it.
# cscli explain leaves bucket-dump.yaml, bucketpour-dump.yaml and parser-dump.yaml
# in its temp directory (gate A8: /tmp), so it runs in a private one (TMPDIR and
# working directory) that is removed whatever the outcome.
explain_takes() {
    local type="$1" line="$2" out item scratch rc=0
    shift 2
    scratch="$(mktemp -d "${TMPDIR:-/tmp}/boxmunge-cscli-explain.XXXXXX")" \
        || { echo "cscli explain: no private temp dir"; return 1; }
    out="$(cd "${scratch}" && TMPDIR="${scratch}" cscli explain --log "${line}" --type "${type}" --color no 2>&1)" \
        || rc=$?
    rm -rf "${scratch}"
    if (( rc != 0 )); then
        echo "cscli explain failed: ${out}"
        return 1
    fi
    echo "${out}"
    grep -qF "parser success" <<<"${out}" || return 1
    for item in "$@"; do
        grep -qF "🟢 ${item}" <<<"${out}" || return 1
    done
}

restart_and_verify() {
    local size
    OFFSET="$(stat -c %s "${CROWDSEC_LOG}" 2>/dev/null || echo 0)"
    systemctl restart crowdsec
    local deadline=$((SECONDS + VERIFY_SECONDS))
    until logged_since "${OFFSET}" "start tail for container ${CADDY_CONTAINER}\""; do
        if (( SECONDS >= deadline )); then
            fail "CrowdSec is not reading ${CADDY_CONTAINER}'s access log: ${CROWDSEC_LOG}
       shows no 'start tail for container ${CADDY_CONTAINER}' within ${VERIFY_SECONDS}s
       of the restart. Is ${CADDY_CONTAINER} running (docker ps)? Check
       ${CROWDSEC_LOG} for the docker datasource's errors."
        fi
        sleep 1
        # CrowdSec rotated its log: the new file holds only lines since then.
        size="$(stat -c %s "${CROWDSEC_LOG}" 2>/dev/null || echo 0)"
        (( size >= OFFSET )) || OFFSET=0
    done
    local out
    if out="$(explain_takes boxmunge-caddy "${SAMPLE}" \
            boxmunge/caddy-logs crowdsecurity/http-bad-user-agent)"; then
        echo "  CrowdSec tails ${CADDY_CONTAINER} and parses its access log"
    elif [[ ! -e "${CADDY_COLLECTION}" && ! -L "${CADDY_COLLECTION}" ]]; then
        echo "DEGRADED: CrowdSec tails ${CADDY_CONTAINER}, but a Caddy access line does not
       reach its HTTP scenarios: crowdsecurity/caddy, which they need, is not installed
       yet (the hub step above says why and when it is tried again). Until it is, this
       protection is degraded: Caddy's access lines may reach none of CrowdSec's HTTP
       scenarios. cscli explain said:
${out}"
    else
        fail "CrowdSec does not parse Caddy's access log into its HTTP scenarios
       (${PARSER}, crowdsecurity/caddy). cscli explain said:
${out}"
    fi
}

# After restart_and_verify: whether CrowdSec reads sshd's journal (it starts
# that source with the docker one) and parses an sshd-session failed login into
# its SSH scenarios. Prints why not and returns 1.
verify_sshd() {
    local deadline=$((SECONDS + 10)) out
    until logged_since "${OFFSET}" "${SSHD_JOURNAL}"; do
        if (( SECONDS >= deadline )); then
            echo "ERROR: CrowdSec is not reading sshd's journal: ${CROWDSEC_LOG} shows no
       'Running journalctl command' for _SYSTEMD_UNIT=ssh.service since the restart.
       /etc/crowdsec/acquis.yaml needs a journalctl source with that filter
       (bootstrap/crowdsec.sh writes one); check ${CROWDSEC_LOG} for the journalctl
       datasource's errors." >&2
            return 1
        fi
        sleep 1
    done
    if ! out="$(explain_takes syslog "${SSHD_SAMPLE}" \
            boxmunge/sshd-session crowdsecurity/sshd-logs crowdsecurity/ssh-bf)"; then
        echo "ERROR: CrowdSec does not parse sshd-session's failed logins into its SSH
       scenarios (${SSHD_PARSER}, crowdsecurity/sshd). cscli explain said:
${out}" >&2
        return 1
    fi
    echo "  CrowdSec reads sshd's journal and parses its failed logins"
}

require_system_caddy
write_acquisition
write_parser
write_sshd_parser
hub_steps
write_limits
restart_and_verify
# Exit 3: Caddy is read (install.sh still applies the crowdsec block), sshd is not.
verify_sshd || exit 3
