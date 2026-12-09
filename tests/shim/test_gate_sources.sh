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
mkdir -p "$BOXMUNGE_ROOT/env-b/boxmunge-gate/static"
cp "$REPO_DIR/gate/"*.py "$REPO_DIR/gate/Dockerfile" "$REPO_DIR/gate/Dockerfile.dockerignore" \
    "$REPO_DIR/gate/compose.yml" "$BOXMUNGE_ROOT/env-b/boxmunge-gate/"
cp "$REPO_DIR/gate/static/"* "$BOXMUNGE_ROOT/env-b/boxmunge-gate/static/"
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
# Installer and standalone rollback carry the same stdlib-only transfer code.
if python3 - "$REPO_DIR" <<'PY_HELPER'
from pathlib import Path
import sys
root = Path(sys.argv[1])
def helper(name):
    return (root / name).read_text().split("<<'PYGATE'\n", 1)[1].split('\nPYGATE', 1)[0]
assert helper('bootstrap/gate-sources.sh') == helper('scripts/boxmunge-upgrade.d/units.sh')
PY_HELPER
then pass 'installer and rollback transfer routines stay identical'
else fail 'installer and rollback transfer routines drifted'; fi

gate_fingerprint() {
    python3 - "$@" <<'PY_FINGERPRINT'
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
root = Path(sys.argv[1])
found = {}
for path in [root, *sorted(root.rglob('*'))]:
    st = path.lstat()
    identity = [] if sys.argv[2:] == ['attributes'] else [st.st_dev, st.st_ino]
    found[str(path.relative_to(root))] = [*identity, stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, st.st_mtime_ns,
        hashlib.sha256(path.read_bytes()).hexdigest() if stat.S_ISREG(st.st_mode) else None]
print(json.dumps(found, sort_keys=True))
PY_FINGERPRINT
}

# Slot reuse must replace the old snapshot. Three successive upgrades leave
# r4 live in b; rolling that failure back must select r3 in a, never r1.
new_root a
bundle="$(mktemp -d)"
cp -R "$REPO_DIR/gate" "$bundle/gate"
cp -R "$REPO_DIR/gate" "$BOXMUNGE_ROOT/gate"
mkdir "$BOXMUNGE_ROOT/gate/runtime"
echo 'private runtime key' > "$BOXMUNGE_ROOT/gate/runtime/proof.key"
chmod 0400 "$BOXMUNGE_ROOT/gate/runtime/proof.key"
runtime_before="$(gate_fingerprint "$BOXMUNGE_ROOT/gate/runtime" attributes)"
echo r1 > "$BOXMUNGE_ROOT/gate/app.py"
for slot in a b; do
    mkdir -p "$BOXMUNGE_ROOT/env-$slot/boxmunge-systemd"
    echo '[Service]' > "$BOXMUNGE_ROOT/env-$slot/boxmunge-systemd/boxmunge-gate.service"
    echo '[Timer]' > "$BOXMUNGE_ROOT/env-$slot/boxmunge-systemd/boxmunge-health.timer"
done
for hop in r2:b r3:a r4:b; do
    release="${hop%:*}"; slot="${hop#*:}"
    echo "$release" > "$bundle/gate/app.py"
    BOXMUNGE_ROOT="$BOXMUNGE_ROOT" FROM_UPGRADE_SHIM=1 \
        bash "$REPO_DIR/bootstrap/gate-sources.sh" "$bundle"
    [[ "$(cat "$BOXMUNGE_ROOT/env-$slot/boxmunge-gate/app.py")" == "$release" ]] \
        && pass "$release replaces reused standby slot $slot source record" || fail "$release left a stale slot source record"
    with_shim_functions swap_to "$slot"
done
[[ "$(cat "$BOXMUNGE_ROOT/env-a/boxmunge-gate/app.py")" == r3 ]] \
    && pass 'active r3 seed survives the r4 upgrade' || fail 'active snapshot was overwritten'
mock_server b 'if [[ "$1" == health ]]; then exec health-report 2; fi; exit 0'
mock_server a 'if [[ "$1" == upgrade && "${2:-}" == --apply ]]; then grep -qx r3 "$BOXMUNGE_ROOT/gate/app.py" || exit 73; touch "$BOXMUNGE_ROOT/r3-gate-used"; fi; exit 0'
rm "$BOXMUNGE_ROOT/env-a/bin/python"
printf '#!/usr/bin/env bash\nexit 0\n' > "$BOXMUNGE_ROOT/env-a/bin/python"
chmod +x "$BOXMUNGE_ROOT/env-a/bin/python"
write_probation '1.2.4' a "$SOON"
run_shim check-probation
expect 1 'Rollback complete' 'rollback after three upgrades restores the latest prior release'
[[ -f "$BOXMUNGE_ROOT/r3-gate-used" && "$(cat "$BOXMUNGE_ROOT/gate/app.py")" == r3 ]] \
    && pass 'rollback uses r3 gate rather than obsolete r1' || fail 'rollback used an obsolete gate record'
[[ "$(cat "$BOXMUNGE_ROOT/gate/runtime/proof.key")" == 'private runtime key' ]] \
    && pass 'atomic gate replacement retains runtime credentials' || fail 'runtime credentials changed'
[[ "$(gate_fingerprint "$BOXMUNGE_ROOT/gate/runtime" attributes)" == "$runtime_before" ]] \
    && pass 'runtime modes ownership timestamps and contents are preserved' || fail 'runtime attributes changed'
[[ -d "$BOXMUNGE_ROOT/gate" && ! -L "$BOXMUNGE_ROOT/gate" && ! -L "$BOXMUNGE_ROOT/env-a/boxmunge-gate" ]] \
    && pass 'live gate and slot records remain real directories' || fail 'gate paths became symlinks'

# Fail after a few source files have copied, then during runtime copying.
# Both leave the live tree (including inode/owner/mode/content) untouched.
mkdir "$BOXMUNGE_ROOT/failing-bin"
export BM_GATE_REAL_PYTHON="$REAL_PYTHON3_FOR_VENV" BM_GATE_FAULT_SCRIPT="$BOXMUNGE_ROOT/fail-copy.py"
cat > "$BOXMUNGE_ROOT/failing-bin/python3" <<'SH_COPY'
#!/usr/bin/env bash
exec "$BM_GATE_REAL_PYTHON" "$BM_GATE_FAULT_SCRIPT" "$@"
SH_COPY
chmod +x "$BOXMUNGE_ROOT/failing-bin/python3"
cat > "$BM_GATE_FAULT_SCRIPT" <<'PY_COPY'
import os
from pathlib import Path
import shutil
import sys
args = sys.argv[1:]
if args[:2] != ['-I', '-']:
    os.execv(os.environ['BM_GATE_REAL_PYTHON'], [os.environ['BM_GATE_REAL_PYTHON'], *args])
code = sys.stdin.read()
sys.argv = ['-', *args[2:]]
if 'BOXMUNGE_GATE_TRANSFER' in code:
    real_copy = shutil.copy2
    def copy(source, target, **kwargs):
        if Path(source).name == os.environ['BM_GATE_FAIL_LEAF']:
            raise OSError('injected gate copy failure')
        return real_copy(source, target, **kwargs)
    shutil.copy2 = copy
exec(compile(code, '<gate-transfer>', 'exec'), {'__name__': '__main__'})
PY_COPY
for leaf in security.py proof.key; do
    export BM_GATE_FAIL_LEAF="$leaf"
    before="$(gate_fingerprint "$BOXMUNGE_ROOT/gate")"
    if PATH="$BOXMUNGE_ROOT/failing-bin:$PATH" with_shim_functions restore_slot_gate b; then
        fail "copy failure at $leaf was accepted"
    else pass "copy failure at $leaf refuses restoration"; fi
    [[ "$(gate_fingerprint "$BOXMUNGE_ROOT/gate")" == "$before" ]] \
        && pass "copy failure at $leaf leaves the live gate intact" || fail "copy failure at $leaf changed the live gate"
    [[ -z "$(compgen -G "$BOXMUNGE_ROOT/.gate.*" || true)" ]] \
        && pass 'failed restoration removes its staged tree' || fail 'failed restoration left a staged tree'
done
# The same staged publication protects an existing standby snapshot.
export BM_GATE_FAIL_LEAF=security.py
before="$(gate_fingerprint "$BOXMUNGE_ROOT/env-b/boxmunge-gate")"
if PATH="$BOXMUNGE_ROOT/failing-bin:$PATH" FROM_UPGRADE_SHIM=1 \
        bash "$REPO_DIR/bootstrap/gate-sources.sh" "$bundle" --record-only; then
    fail 'failed standby replacement was accepted'
else pass 'failed standby replacement is refused'; fi
[[ "$(gate_fingerprint "$BOXMUNGE_ROOT/env-b/boxmunge-gate")" == "$before" ]] \
    && pass 'failed standby replacement retains its complete old record' || fail 'failed standby replacement changed the record'

for missing in client.py static/gate.css; do
    before="$(gate_fingerprint "$BOXMUNGE_ROOT/gate")"
    mv "$BOXMUNGE_ROOT/env-b/boxmunge-gate/$missing" "$BOXMUNGE_ROOT/saved-required"
    if with_shim_functions restore_slot_gate b; then fail "incomplete record without $missing was accepted"
    else pass "incomplete record without $missing is refused"; fi
    [[ "$(gate_fingerprint "$BOXMUNGE_ROOT/gate")" == "$before" ]] \
        && pass 'validation failure leaves the live gate intact' || fail 'validation failure changed the live gate'
    mv "$BOXMUNGE_ROOT/saved-required" "$BOXMUNGE_ROOT/env-b/boxmunge-gate/$missing"
done
rm -rf "$bundle"
drop_root

finish
