#!/usr/bin/env bash
# shellcheck shell=bash
set -euo pipefail
source "$(dirname "$0")/lib.sh"

new_root a
mkdir -p "$BOXMUNGE_ROOT/config"
printf 'plugins:\n  dashboard: {}\nversion: 1\n' > "$BOXMUNGE_ROOT/config/plugins.yml"
run_shim force-target 0.12.5
expect 1 "plugin remove NAME" "downgrade requires plugin removal"
[[ "$OUT" == *"ui teardown --yes"* ]] && pass "cleanup names the UI teardown" || fail "no teardown remedy"
drop_root

new_root a
mkdir -p "$BOXMUNGE_ROOT/config/app-keys"
touch "$BOXMUNGE_ROOT/config/app-keys/myapp.key"
run_shim force-target 0.12.5
expect 1 "app-keys remove PROJECT" "downgrade requires app key removal"
drop_root

new_root a
mkdir -p "$BOXMUNGE_ROOT/config"
printf 'plugins: {}\nversion: 1\n' > "$BOXMUNGE_ROOT/config/plugins.yml"
PATH="$FAILVISUDO:$PATH" run_shim force-target 0.12.5
expect 1 "failed visudo" "empty registrations and inactive units permit normal downgrade checks"
drop_root

new_root a
mkdir -p "$BOXMUNGE_SYSTEMD_DIR" "$BOXMUNGE_ROOT/target-units"
printf '[Unit]\nDescription=timer\n' > "$BOXMUNGE_ROOT/target-units/boxmunge-health.timer"
printf '[Unit]\nDescription=old\n' > "$BOXMUNGE_SYSTEMD_DIR/boxmunge-apid@.socket"
printf '[Unit]\nDescription=old\n' > "$BOXMUNGE_SYSTEMD_DIR/boxmunge-apid@.service"
with_shim_functions retire_unshipped_units "$BOXMUNGE_ROOT/target-units" old
[[ ! -e "$BOXMUNGE_SYSTEMD_DIR/boxmunge-apid@.socket" && ! -e "$BOXMUNGE_SYSTEMD_DIR/boxmunge-apid@.service" ]] \
    && pass "older target retires plugin unit templates" || fail "templates remain"
drop_root

for state in active enabled; do
    new_root a
    mkdir -p "$BOXMUNGE_ROOT/unit-bin"
    export BM_REAL_SYSTEMCTL="$SYSTEMD_RUN_STUB/systemctl" BM_UNIT_STATE="$state"
    cat > "$BOXMUNGE_ROOT/unit-bin/systemctl" <<'EOF'
#!/usr/bin/env bash
if [[ "$1" == list-units && "$BM_UNIT_STATE" == active ]]; then
    echo 'boxmunge-apid-worker.service loaded active running'; exit 0
fi
if [[ "$1" == list-unit-files && "$BM_UNIT_STATE" == enabled ]]; then
    echo 'boxmunge-gate.service enabled'; exit 0
fi
exec "$BM_REAL_SYSTEMCTL" "$@"
EOF
    chmod +x "$BOXMUNGE_ROOT/unit-bin/systemctl"
    PATH="$BOXMUNGE_ROOT/unit-bin:$PATH" run_shim force-target 0.12.5
    expect 1 "active or enabled UI units" "downgrade refuses $state UI units without registrations"
    drop_root
done

finish
