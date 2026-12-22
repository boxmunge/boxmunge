#!/usr/bin/env bash
# tests/shim/test_rollback_apid_hold.sh — a probation rollback keeps the UI's
# API services on the departing release until the previous release's re-apply
# has restarted them (units.sh hold_apid_services), as an upgrade does, and
# ends the hold when it exits: check-probation has no download scratch, so
# the hold sets the EXIT trap itself.
# pass() always returns 0, so "cond && pass || fail" is a safe if/else here.
# shellcheck disable=SC2015,SC2016  # SC2016: mock bodies are literal bash
set -euo pipefail
# shellcheck source=tests/shim/lib.sh
source "$(dirname "$0")/lib.sh"

rollback() {  # a critical probation health check on slot a rolls back to b
    new_root a
    mock_server a 'if [[ "$1" == "health" ]]; then exec health-report 2; fi; exit 0'
    mock_server b 'if [[ "$*" == "upgrade --apply" && -e "$BOXMUNGE_APID_HOLD" ]]; then echo "re-apply: held" >> "$BOXMUNGE_ROOT/calls"; fi; exit 0'
    rm "$BOXMUNGE_ROOT/env-b/bin/python"
    printf '#!/usr/bin/env bash\nexit 0\n' > "$BOXMUNGE_ROOT/env-b/bin/python"
    chmod +x "$BOXMUNGE_ROOT/env-b/bin/python"
    write_probation "1.2.3" "b" "$SOON"
    failed_once
    : > "$BOXMUNGE_ROOT/calls"
    run_shim check-probation
}

export SHIM_API_SOCKETS=$'boxmunge-apid-gate.socket loaded active listening gate\nboxmunge-apid@1114096.socket loaded active listening plugin\n'
rollback
expect 1 "Rollback complete" "a critical probation health check rolls back"
calls="$(cat "$BOXMUNGE_ROOT/calls")"
[[ "$calls" == *"systemctl start boxmunge-apid-gate.service"*"systemctl start boxmunge-apid@1114096.service"*"re-apply: held"* ]] \
    && pass "the API services are started and held through the re-apply" || fail "calls: $calls"
[[ ! -e "$BOXMUNGE_APID_HOLD" ]] && pass "the rollback ends the hold when it exits" || fail "the hold survived the rollback"
drop_root

unset SHIM_API_SOCKETS
rollback
expect 1 "Rollback complete" "a rollback without the UI"
calls="$(cat "$BOXMUNGE_ROOT/calls")"
[[ "$calls" != *"systemctl start"* && "$calls" != *"re-apply: held"* ]] \
    && pass "without the UI nothing is started or held" || fail "calls: $calls"
drop_root

finish
