#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Gate code follows the restored slot before any gate rebuild or old apply.
set -euo pipefail
source "$(dirname "$0")/lib.sh"

new_root a
bundle="$(mktemp -d)"
mkdir -p "$bundle" "$BOXMUNGE_ROOT/gate/runtime"
cp -R "$REPO_DIR/gate" "$bundle/gate"
cp -R "$REPO_DIR/gate/." "$BOXMUNGE_ROOT/gate/"
echo 'old release gate' > "$BOXMUNGE_ROOT/gate/app.py"
echo 'new release gate' > "$bundle/gate/app.py"
echo 'private runtime key' > "$BOXMUNGE_ROOT/gate/runtime/proof.key"
BOXMUNGE_ROOT="$BOXMUNGE_ROOT" FROM_UPGRADE_SHIM=1 \
    bash "$REPO_DIR/bootstrap/gate-sources.sh" "$bundle" --record-only
[[ "$(cat "$BOXMUNGE_ROOT/env-a/boxmunge-gate/app.py")" == 'old release gate' ]] \
    && pass 'records existing 0.13 live gate before replacement' || fail 'old gate not recorded'
[[ "$(cat "$BOXMUNGE_ROOT/env-b/boxmunge-gate/app.py")" == 'new release gate' ]] \
    && pass 'records standby gate even without an installer run' || fail 'standby gate not recorded'
[[ ! -e "$BOXMUNGE_ROOT/env-a/boxmunge-gate/runtime" ]] \
    && pass 'gate record excludes runtime secrets' || fail 'runtime secrets entered source record'
mkdir -p "$BOXMUNGE_ROOT/env-a/boxmunge-systemd"
echo '[Service]' > "$BOXMUNGE_ROOT/env-a/boxmunge-systemd/boxmunge-gate.service"
cp "$bundle/gate/app.py" "$BOXMUNGE_ROOT/gate/app.py"
echo 'new module' > "$BOXMUNGE_ROOT/gate/retired.py"
with_shim_functions restore_slot_gate a
[[ "$(cat "$BOXMUNGE_ROOT/gate/app.py")" == 'old release gate' && ! -e "$BOXMUNGE_ROOT/gate/retired.py" ]] \
    && pass 'restore replaces newer sources and retires added modules' || fail 'wrong gate release restored'
[[ "$(cat "$BOXMUNGE_ROOT/gate/runtime/proof.key")" == 'private runtime key' ]] \
    && pass 'restore preserves mapped runtime credentials' || fail 'runtime key changed'
rm -rf "$BOXMUNGE_ROOT/env-a/boxmunge-gate"
if with_shim_functions restore_slot_gate a; then fail 'missing source record accepted'
else pass 'missing restored sources refuse a rebuild'; fi
rm -rf "$bundle"
drop_root

# The ordering matters: the previous release can rebuild its gate in --apply.
new_root a
mkdir -p "$BOXMUNGE_ROOT/env-b/boxmunge-systemd" "$BOXMUNGE_ROOT/gate"
cp -R "$REPO_DIR/gate" "$BOXMUNGE_ROOT/env-b/boxmunge-gate"
echo 'previous release gate' > "$BOXMUNGE_ROOT/env-b/boxmunge-gate/app.py"
echo '[Service]' > "$BOXMUNGE_ROOT/env-b/boxmunge-systemd/boxmunge-gate.service"
echo '[Timer]' > "$BOXMUNGE_ROOT/env-b/boxmunge-systemd/boxmunge-health.timer"
echo 'newer gate' > "$BOXMUNGE_ROOT/gate/app.py"
mock_server a 'if [[ "$1" == "health" ]]; then exec health-report 2; fi; exit 0'
mock_server b 'if [[ "$1" == upgrade && "${2:-}" == --apply ]]; then grep -q "previous release gate" "$BOXMUNGE_ROOT/gate/app.py" || exit 73; touch "$BOXMUNGE_ROOT/previous-gate-used"; fi; exit 0'
rm "$BOXMUNGE_ROOT/env-b/bin/python"
printf '#!/usr/bin/env bash\nexit 0\n' > "$BOXMUNGE_ROOT/env-b/bin/python"
chmod +x "$BOXMUNGE_ROOT/env-b/bin/python"
write_probation '1.2.3' b "$SOON"
run_shim check-probation
expect 1 'Rollback complete' 'failed probation restores sources before old apply'
[[ -f "$BOXMUNGE_ROOT/previous-gate-used" ]] \
    && pass 'old apply saw its own gate code' || fail 'old apply did not see restored gate'
drop_root
finish
