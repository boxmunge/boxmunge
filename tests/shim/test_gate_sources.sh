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
failed_once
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
failed_once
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
    fault = os.environ.get('BM_GATE_FAULT', 'copy')
    if fault == 'copy':
        real_copy = shutil.copy2
        def copy(source, target, **kwargs):
            if Path(source).name == os.environ['BM_GATE_FAIL_LEAF']:
                raise OSError('injected gate copy failure')
            return real_copy(source, target, **kwargs)
        shutil.copy2 = copy
    elif fault == 'cleanup':
        def remove(*args, **kwargs):
            raise PermissionError('injected old tree removal failure')
        shutil.rmtree = remove
    elif fault == 'unsupported':
        import ctypes
        from types import SimpleNamespace
        def unsupported(*args):
            ctypes.set_errno(int(os.environ['BM_GATE_EXCHANGE_ERRNO']))
            return -1
        ctypes.CDLL = lambda *a, **kw: SimpleNamespace(renameat2=unsupported, renameatx_np=unsupported)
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
# Source exchange changes runtime's directory inode. The restored unit must
# recreate its gate after that exchange so Docker mounts the new runtime.
check_gate_restart() {
    systemctl() {
        if [[ "$1" == try-restart && "$2" == boxmunge-gate.service ]]; then
            [[ "$(cat "$BOXMUNGE_ROOT/gate/app.py")" == r4 ]] || return 73
            current_inode="$(python3 -c 'import os,sys; print(os.stat(sys.argv[1]).st_ino)' "$BOXMUNGE_ROOT/gate/runtime")"
            [[ "$current_inode" != "$runtime_inode" ]] || return 74
            echo restarted >> "$BOXMUNGE_ROOT/gate-restarts"
        fi
        return 0
    }
    restore_slot_units b
}
runtime_inode="$(python3 -c 'import os,sys; print(os.stat(sys.argv[1]).st_ino)' "$BOXMUNGE_ROOT/gate/runtime")"
with_shim_functions check_gate_restart
[[ -f "$BOXMUNGE_ROOT/gate-restarts" && "$(wc -l < "$BOXMUNGE_ROOT/gate-restarts")" -eq 1 ]] \
    && pass 'restored gate unit restarts after the runtime source exchange' || fail 'gate did not restart after source exchange'

# Even an unchanged active seed must sweep abandoned source records; a live
# source restore also sweeps stages that may still contain runtime keys.
for abandoned in "$BOXMUNGE_ROOT/.gate.abandoned" "$BOXMUNGE_ROOT/env-a/.boxmunge-gate.abandoned"; do
    mkdir -p "$abandoned/runtime"
    echo sensitive-old-key > "$abandoned/runtime/proof.key"
done
BOXMUNGE_ROOT="$BOXMUNGE_ROOT" FROM_UPGRADE_SHIM=1 \
    bash "$REPO_DIR/bootstrap/gate-sources.sh" "$bundle" --record-only
[[ ! -e "$BOXMUNGE_ROOT/env-a/.boxmunge-gate.abandoned" ]] \
    && pass 'active seed sweeps stale source record stages' || fail 'active seed retained a stale source stage'
with_shim_functions restore_slot_gate b
[[ ! -e "$BOXMUNGE_ROOT/.gate.abandoned" ]] \
    && pass 'source restoration sweeps stale runtime-key stages' || fail 'source restoration retained old runtime keys'
external="$(mktemp -d)"
echo untouched > "$external/sentinel"
ln -s "$external" "$BOXMUNGE_ROOT/.gate.unsafe"
if with_shim_functions restore_slot_gate b; then fail 'stage sweep accepted a linked directory'
else pass 'stage sweep refuses linked directories'; fi
[[ "$(cat "$external/sentinel")" == untouched ]] \
    && pass 'stage sweep does not follow a link outside the root' || fail 'stage sweep followed a link'
rm "$BOXMUNGE_ROOT/.gate.unsafe"
rm -rf "$external"

# Older development installations need a precise missing-file remedy.
mv "$BOXMUNGE_ROOT/env-a/boxmunge-gate" "$BOXMUNGE_ROOT/env-a/saved-record"
mv "$BOXMUNGE_ROOT/gate/client.py" "$BOXMUNGE_ROOT/saved-client"
mv "$BOXMUNGE_ROOT/gate/static/gate.css" "$BOXMUNGE_ROOT/saved-css"
RC=0
OUT="$(BOXMUNGE_ROOT="$BOXMUNGE_ROOT" FROM_UPGRADE_SHIM=1 \
    bash "$REPO_DIR/bootstrap/gate-sources.sh" "$bundle" --record-only 2>&1)" || RC=$?
[[ "$RC" -eq 1 && "$OUT" == *'missing: client.py, static/gate.css'* && "$OUT" == *'Reinstall the current complete 0.13 build first, then retry the upgrade'* ]] \
    && pass 'older active sources name missing files and current-build reinstall remedy' || fail "missing-file remedy is incomplete: $OUT"
mv "$BOXMUNGE_ROOT/saved-client" "$BOXMUNGE_ROOT/gate/client.py"
mv "$BOXMUNGE_ROOT/saved-css" "$BOXMUNGE_ROOT/gate/static/gate.css"
mv "$BOXMUNGE_ROOT/env-a/saved-record" "$BOXMUNGE_ROOT/env-a/boxmunge-gate"

# No destructive fallback is allowed when the filesystem rejects exchange.
export BM_GATE_FAULT=unsupported
for error in EINVAL ENOTSUP; do
    BM_GATE_EXCHANGE_ERRNO="$(python3 -c 'import errno,sys; print(getattr(errno,sys.argv[1]))' "$error")"
    export BM_GATE_EXCHANGE_ERRNO
    before="$(gate_fingerprint "$BOXMUNGE_ROOT/gate")"
    RC=0
    OUT="$(PATH="$BOXMUNGE_ROOT/failing-bin:$PATH" with_shim_functions restore_slot_gate b 2>&1)" || RC=$?
    [[ "$RC" -eq 1 && "$OUT" == *'filesystem at '* && "$OUT" == *'does not support atomic directory exchange'* && "$OUT" == *'then retry the upgrade. No fallback was attempted'* ]] \
        && pass "unsupported exchange $error gives filesystem limit and remedy" || fail "unsupported exchange lacks remedy: $OUT"
    [[ "$(gate_fingerprint "$BOXMUNGE_ROOT/gate")" == "$before" ]] \
        && pass "unsupported exchange $error leaves the live gate intact" || fail 'unsupported exchange changed the live gate'
done
unset BM_GATE_FAULT

# After publication, cleanup failure is a warning with the sensitive path,
# not a false rollback failure. The next transfer sweeps the leftover tree.
export BM_GATE_FAULT=cleanup
RC=0
OUT="$(PATH="$BOXMUNGE_ROOT/failing-bin:$PATH" with_shim_functions restore_slot_gate b 2>&1)" || RC=$?
[[ "$RC" -eq 0 && "$OUT" == *'WARNING: cannot remove old gate tree after successful publication at '* && "$OUT" == *'may contain runtime keys'* && "$OUT" == *'inspect and remove that directory'* ]] \
    && pass 'old-tree removal failure warns with sensitive directory and remedy' || fail "old-tree cleanup diagnostic is incomplete: $OUT"
leftovers="$(compgen -G "$BOXMUNGE_ROOT/.gate.*" || true)"
[[ -n "$leftovers" && -f "$leftovers/runtime/proof.key" ]] \
    && pass 'cleanup warning identifies the retained runtime-key tree' || fail 'old-tree cleanup did not leave expected fixture'
unset BM_GATE_FAULT
with_shim_functions restore_slot_gate b
[[ -z "$(compgen -G "$BOXMUNGE_ROOT/.gate.*" || true)" ]] \
    && pass 'next transfer removes the warned old runtime-key tree' || fail 'old runtime-key tree was not swept'

rm -rf "$bundle"
drop_root

finish
