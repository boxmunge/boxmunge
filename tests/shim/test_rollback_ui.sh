#!/usr/bin/env bash
# F23: UI retirement precedes the slot swap and even a failed old --apply.
# shellcheck disable=SC2015,SC2016
set -euo pipefail
# shellcheck source=tests/shim/lib.sh
source "$(dirname "$0")/lib.sh"

ui_run_shim() { run_shim "$@"; OUT="${OUT//$'\n'/; }"; }

ui_systemctl_bin="$(mktemp -d)"
cat > "$ui_systemctl_bin/systemctl" <<EOF
#!/usr/bin/env bash
if [[ "\$*" == 'stop boxmunge-gate.service' ]]; then rm -f "\$BOXMUNGE_ROOT/gate-network"; fi
if [[ "\$*" == 'start --no-block boxmunge-health.service' ]]; then exit 0; fi
exec "$SYSTEMD_RUN_STUB/systemctl" "\$@"
EOF
chmod +x "$ui_systemctl_bin/systemctl"
export PATH="$ui_systemctl_bin:$PATH"

setup_ui() {
    new_root "${1:-a}"
    mkdir -p "$BOXMUNGE_ROOT/caddy" "$BOXMUNGE_ROOT/env-b/boxmunge-systemd"
    echo 'boxmunge-gate-ingress' > "$BOXMUNGE_ROOT/caddy/compose.yml"
    touch "$BOXMUNGE_ROOT/plugins-running" "$BOXMUNGE_ROOT/gate-network"
    for unit in boxmunge-health.timer boxmunge-health.service; do
        echo old > "$BOXMUNGE_ROOT/env-b/boxmunge-systemd/$unit"
        echo new > "$BOXMUNGE_SYSTEMD_DIR/$unit"
    done
    echo gate > "$BOXMUNGE_SYSTEMD_DIR/boxmunge-gate.service"
    mock_server a 'if [[ "$1" == health ]]; then exec health-report 2; fi; exit 0'
    mock_server b 'if [[ "$1" == --version ]]; then echo "boxmunge ${OLD_VERSION:-0.12.8+abc1234}"; exit 0; fi
if [[ "$*" == "upgrade --apply" ]]; then
    echo old-apply >> "$BOXMUNGE_ROOT/calls"
    [[ ! -e "$BOXMUNGE_ROOT/plugins-running" ]] || exit 99
    ! grep -q gate-ingress "$BOXMUNGE_ROOT/caddy/compose.yml" || exit 98
    exit "${APPLY_RC:-0}"
fi
exit 0'
    # Stub old Python bookkeeping as the other rollback script tests do;
    # BoxPaths() in a real release points to /opt/boxmunge, not this fixture.
    cat > "$BOXMUNGE_ROOT/env-b/bin/python" <<'EOF'
#!/usr/bin/env bash
[[ -z "${BM_STASH:-}" ]] || echo "b stash restore ${BM_STASH##*/}" >> "$BOXMUNGE_ROOT/calls"
exit 0
EOF
    chmod +x "$BOXMUNGE_ROOT/env-b/bin/python"
    # Observe which slot runs cleanup, whether the swap already happened,
    # and the cleanup command passed to the departing Python. Unit tests run
    # the real renderer and Docker cleanup; this test exercises shim ordering.
    cp "$BOXMUNGE_ROOT/env-a/bin/python" "$BOXMUNGE_ROOT/env-a/bin/python-original"
    cat > "$BOXMUNGE_ROOT/env-a/bin/python" <<'EOF'
#!/usr/bin/env bash
if [[ "$*" == *'from boxmunge.ui_rollback import retire; retire(BoxPaths())'* ]]; then
    echo "ui-cleanup $(cat "$BOXMUNGE_ROOT/upgrade-state/active-slot")" >> "$BOXMUNGE_ROOT/calls"
    [[ "${CLEANUP_RC:-0}" == 0 ]] || exit "$CLEANUP_RC"
    echo 'networks: [boxmunge-proxy]' > "$BOXMUNGE_ROOT/caddy/compose.yml"
    rm -f "$BOXMUNGE_ROOT/plugins-running"
    exit 0
fi
exec "$BOXMUNGE_ROOT/env-a/bin/python-original" "$@"
EOF
    chmod +x "$BOXMUNGE_ROOT/env-a/bin/python"
    write_probation 0.13.0 b "$SOON"
    failed_once
}

for apply in 0 1; do
    setup_ui
    APPLY_RC="$apply" ui_run_shim check-probation
    if [[ "$apply" == 0 ]]; then expect 1 'Rollback complete' 'clean UI rollback completes'
    else expect 2 'Rollback PARTIAL' 'Caddy-failure rollback may remain PARTIAL'; fi
    calls="$(cat "$BOXMUNGE_ROOT/calls")"
    [[ "$calls" == *'ui-cleanup a'*'b stash restore'*'old-apply'* ]] \
        && pass 'UI retirement runs on the departing slot before stash restore and old apply' \
        || fail "wrong cleanup order: $calls $OUT"
    [[ ! -e "$BOXMUNGE_ROOT/plugins-running" ]] && pass 'plugins are removed even for PARTIAL' || fail 'plugins remain'

    # Run the actual published 0.12.8 shim's next health tick. In PARTIAL
    # it heals the units and stops the gate. A systemctl stop models the
    # gate's ExecStop compose down deleting its now-unheld ingress network.
    # Force a heal for the clean case too, to cover repeated old unit repair.
    echo gate > "$BOXMUNGE_SYSTEMD_DIR/boxmunge-gate.service"
    legacy="$REPO_DIR/tests/integration/old_shims/boxmunge-upgrade-v0.12.8"
    saved_shim="$SHIM"
    SHIM="$legacy" ui_run_shim check-probation
    SHIM="$saved_shim"
    expect 0 'Restored the systemd units' 'the next historical 0.12.8 health tick heals units'
    [[ ! -e "$BOXMUNGE_ROOT/gate-network" ]] \
        && ! grep -q gate-ingress "$BOXMUNGE_ROOT/caddy/compose.yml" \
        && [[ ! -e "$BOXMUNGE_ROOT/plugins-running" ]] \
        && pass 'old gate teardown leaves the Caddy model usable and plugins absent' \
        || fail "old tick undid cleanup: $OUT"
    drop_root
done

for active in a b; do
    setup_ui "$active"
    printf '0.13.0\nhealth_probation\n0\n' > "$BOXMUNGE_ROOT/env-b/rollback-inflight"
    ui_run_shim check-probation
    expect 1 'Rollback complete' "rollback resumed on slot $active completes"
    [[ "$(cat "$BOXMUNGE_ROOT/calls")" == *"ui-cleanup $active"*'old-apply'* ]] \
        && pass 'resumption uses the departing Python before old apply' || fail "missing resumed cleanup: $OUT"
    drop_root
done

setup_ui
CLEANUP_RC=1 ui_run_shim check-probation
expect 1 'UI cleanup before rollback failed' 'failed cleanup is explicit and retryable'
[[ "$(cat "$BOXMUNGE_ROOT/upgrade-state/active-slot")" == a \
    && -e "$BOXMUNGE_ROOT/env-b/rollback-inflight" && -e "$BOXMUNGE_ROOT/env-a/bin/python" ]] \
    && pass 'failed cleanup keeps the slots and marker for retry' || fail 'failed cleanup swapped or discarded recovery state'
ui_run_shim check-probation
expect 1 'Rollback complete' 'next health tick retries cleanup successfully'
drop_root

setup_ui
OLD_VERSION=0.13.0-rc.1 ui_run_shim check-probation
[[ "$(cat "$BOXMUNGE_ROOT/calls")" != *ui-cleanup* && -e "$BOXMUNGE_ROOT/plugins-running" ]] \
    && pass 'a rollback to a UI-aware release preserves UI containers' || fail "UI-aware rollback retired plugins: $OUT"
drop_root
rm -rf "$ui_systemctl_bin"
finish
