# shellcheck shell=bash
# units.sh — the systemd units of the release each venv slot holds, so a
# rollback puts the previous release's units back.
# Part of boxmunge-upgrade (runs as root); scripts/build-shim.py inlines it into
# the shim that releases ship.
#
# Releases add and retire units: 0.12 replaced the scan and container-update
# timers with boxmunge-maintenance.timer and added boxmunge-kev-watch.timer,
# boxmunge-autofix.service and the job runner's boxmunge-jobs.path and
# boxmunge-jobs.service. The new release's install.sh installs its units
# before the swap, and the older release a rollback returns to knows nothing of
# them: left as they are, its timers would run commands that release lacks.
# So each slot keeps its release's units in env-<slot>/boxmunge-systemd: the
# upgrade copies the bundle's there for the standby; the release's own
# bootstrap/systemd-units.sh records the units the live slot ran before it
# replaces them; a slot with no copy yet records the live units as its own
# (seed_slot_units). A rollback installs the slot's units, disables (timers,
# path units) or stops (services) and removes every boxmunge unit the slot
# does not ship, and enables its timers and path
# units (restore_slot_units). A shim from before 0.11.11 does not, so 0.12
# installs only over 0.11.12 or later (src/boxmunge/upgrade_floor.py): the upgrade that
# adds 0.12's units is run by a shim that can take them away again. Every
# check-probation and upgrade, holding the upgrade lock with nothing in
# flight, also puts the live slot's units back where they differ
# (heal_slot_units), which reverts hand edits to the unit files too. A
# rollback run by 0.11.11's shim, whose restore knows only .service and
# .timer units, leaves boxmunge-jobs.path behind; the heal of the 0.12
# shim's next check-probation removes it. A downgrade (force-target
# 0.11.11) leaves it for good, inert (nothing on 0.11.11 writes the queue);
# docs/on-server/ARCHITECTURE.md says how to tidy it.
# 0.13 adds the plugin API sockets (boxmunge-apid-gate.socket,
# boxmunge-apid-worker.socket, the boxmunge-apid@.socket template and its
# numeric instances). 0.12.8 has no plugin code: rollback and heal retire
# them (0.13 shim), the instances before their template. 0.13.5 adds the
# setup helper (boxmunge-setupd.socket and .service), retired the same way
# on a rollback past it and enabled again by a restore that ships it.

SYSTEMD_UNIT_DIR="${BOXMUNGE_SYSTEMD_DIR:-/etc/systemd/system}"

slot_units() { echo "$BOXMUNGE_ROOT/env-$1/boxmunge-systemd"; }

# Keep this helper identical in bootstrap/systemd-units.sh: that installer
# must also work when the running shim is the historical released 0.12.8 shim.
# An elapsed timer is still active, but daemon-reload can leave it without
# a next elapse. Restart every active timer, including unchanged ones. New,
# inactive Persistent= timers wait for apply, which runs the new code.
rearm_active_timers() {
    local unit timers=()
    for unit in "$1"/boxmunge-*.timer; do
        [[ -f "$unit" ]] || continue
        if systemctl is-active --quiet "${unit##*/}"; then timers+=("${unit##*/}"); fi
    done
    if [[ "${#timers[@]}" -gt 0 ]]; then systemctl restart "${timers[@]}"; fi
}

# The unit kinds a release ships: services, the timers that start most of
# them, and the path unit that starts the job runner.
UNIT_GLOBS=('boxmunge-*.service' 'boxmunge-*.timer' 'boxmunge-*.path' 'boxmunge-*.socket')

# units_in <dir>: the boxmunge unit files in <dir>, one per line.
units_in() {
    local glob unit
    for glob in "${UNIT_GLOBS[@]}"; do
        for unit in "$1"/$glob; do
            [[ -e "$unit" || -L "$unit" ]] && echo "$unit"
        done
    done
    return 0
}

# copy_units <from_dir> <record>: <record> anew, with the boxmunge-*.service,
# boxmunge-*.timer and boxmunge-*.path files of <from_dir>. The record is a
# link to a versioned directory beside it, written in full first and swapped
# in by rename, so a copy cut short leaves the previous record whole (the same
# scheme as bootstrap/systemd-units.sh's record_units).
copy_units() {
    local from="$1" to="$2" unit stage previous
    mkdir -p "$(dirname "$to")"
    stage="$(mktemp -d "$(dirname "$to")/.boxmunge-systemd.XXXXXX")"
    while IFS= read -r unit; do
        if [[ -f "$unit" ]] && ! cp "$unit" "$stage/"; then
            rm -rf "$stage"
            log "ERROR: could not copy $unit into a units record; $to is left as it was"
            return 1
        fi
    done < <(units_in "$from")
    previous="$(readlink "$to" 2>/dev/null || true)"
    ln -s "$(basename "$stage")" "$stage.link"
    python3 -I -c 'import os, sys; os.replace(sys.argv[1], sys.argv[2])' "$stage.link" "$to"
    if [[ "$previous" =~ ^\.boxmunge-systemd\.[A-Za-z0-9]+$ ]]; then
        rm -rf "${to%/*}/$previous"
    fi
}

# Units every release ships: a record without one of them that is live is
# damaged (cut short, emptied), and is never installed.
ALWAYS_SHIPPED_UNITS=(boxmunge-health.timer boxmunge-health.service boxmunge-backup.timer
                      boxmunge-backup-sync.timer boxmunge-auto-update.timer)

# record_damaged <dir>: why <dir> cannot be a release's units, or nothing.
record_damaged() {
    local name
    [[ -f "$1/boxmunge-health.timer" ]] || { echo "it has no boxmunge-health.timer"; return 0; }
    for name in "${ALWAYS_SHIPPED_UNITS[@]}"; do
        if [[ -e "$SYSTEMD_UNIT_DIR/$name" && ! -f "$1/$name" ]]; then
            echo "it lacks $name, which every release ships"
            return 0
        fi
    done
}

# seed_slot_units <slot>: a slot without its own copy (installed by install.sh
# or by an older shim) records the live units as its own.
seed_slot_units() {
    local dest
    dest="$(slot_units "$1")"
    if [[ ! -d "$dest" ]] && compgen -G "$SYSTEMD_UNIT_DIR/boxmunge-*.timer" >/dev/null; then
        copy_units "$SYSTEMD_UNIT_DIR" "$dest"
    fi
}

# units_match <dir>: the live boxmunge units are exactly <dir>'s, by name
# and content.
units_match() {
    local unit name
    while IFS= read -r unit; do
        [[ -f "$unit" ]] || continue
        cmp -s "$unit" "$SYSTEMD_UNIT_DIR/${unit##*/}" || return 1
    done < <(units_in "$1")
    while IFS= read -r unit; do
        name="${unit##*/}"
        [[ -e "$1/$name" ]] || return 1
    done < <(units_in "$SYSTEMD_UNIT_DIR")
    return 0
}

# heal_slot_units: the live slot has a record of its units and the live
# units are not those, so a rollback left the newer release's: put them back.
# The caller holds the upgrade lock and nothing is in flight. The jobs gate is
# taken before anything changes (an upgrade already holds it; check-probation
# skips its run while jobs hold it).
heal_slot_units() {
    local src
    src="$(slot_units "$ACTIVE_SLOT")"
    compgen -G "$src/boxmunge-*.timer" >/dev/null || return 0
    units_match "$src" && return 0
    take_jobs_gate skip
    log "The live systemd units are not those of the release on slot $ACTIVE_SLOT (a rollback left them); restoring them"
    bm_log warn upgrade "systemd units differ from the live slot's; restoring" "{\"slot\": \"$ACTIVE_SLOT\"}"
    restore_slot_units "$ACTIVE_SLOT" || true   # a refusal is logged; the check goes on
}

# Numeric socket instances have no files of their own. Retire them before
# removing a template, otherwise they could keep serving the newer code.
retire_apid_instances() {
    local kind="$1" units candidate rest
    units="$(systemctl list-units --all --plain --no-legend "boxmunge-apid@*.${kind}")" || return 1
    while read -r candidate rest; do
        [[ "$candidate" =~ ^boxmunge-apid@[0-9]+\.(socket|service)$ ]] || continue
        if [[ "$kind" == socket ]]; then systemctl disable --now "$candidate" || return 1
        else systemctl stop "$candidate" || return 1; fi
    done <<< "$units"
}

# Used by both slot restoration and a forced return to an older bundle.
retire_unshipped_units() {
    local src="$1" label="$2" unit name ok=1
    local damaged
    damaged="$(record_damaged "$src")"
    [[ -z "$damaged" ]] || { log "ERROR: refusing target units: $damaged"; return 1; }
    # Disable triggers before stopping services and removing their unit files.
    # Timers and path units are disabled
    # first, so none starts a service again, then the services are stopped
    # (one still running, the job runner say, would go on running the code
    # of the release rolled back from), then all are removed. Services keep
    # their enablement links: the next upgrade's installer knows by the link
    # that the identity service was in use (bootstrap/identity-in-use.sh).
    local removed=()
    while IFS= read -r unit; do
        [[ -e "$src/${unit##*/}" ]] || removed+=("$unit")
    done < <(units_in "$SYSTEMD_UNIT_DIR")
    for unit in "${removed[@]+"${removed[@]}"}"; do
        name="${unit##*/}"
        [[ "$name" != *.service ]] || continue
        if [[ "$name" == boxmunge-apid@.socket ]]; then
            retire_apid_instances socket || { ok=0; log "ERROR: could not retire plugin socket instances"; }
        fi
        # A template may have enablement links, but is not a running unit.
        # Its instances were stopped above; --now would try to stop @.socket.
        if [[ "$name" == *@.socket ]]; then
            systemctl disable "$name" || { ok=0; log "ERROR: could not disable $name"; }
        else
            systemctl disable --now "$name" || { ok=0; log "ERROR: could not disable $name"; }
        fi
    done
    for unit in "${removed[@]+"${removed[@]}"}"; do
        name="${unit##*/}"
        [[ "$name" == *.service ]] || continue
        if [[ "$name" == boxmunge-apid@.service ]]; then
            retire_apid_instances service || { ok=0; log "ERROR: could not retire plugin API instances"; }
        fi
        [[ "$name" != *@.service ]] || continue
        systemctl stop "$name" || { ok=0; log "ERROR: could not stop $name"; }
    done
    for unit in "${removed[@]+"${removed[@]}"}"; do
        rm -f "$unit"
        log "Removed ${unit##*/}: $label does not ship it"
    done
    [[ "$ok" -eq 1 ]]
}

# Gate source records omit runtime/, whose mapped keys belong to the box.
# Restore before re-apply as well as before restarting a restored gate unit.
restore_slot_gate() {
    local src="$BOXMUNGE_ROOT/env-$1/boxmunge-gate" dest="$BOXMUNGE_ROOT/gate"
    [[ -f "$(slot_units "$1")/boxmunge-gate.service" ]] || return 0
    python3 -I - "$src" "$dest" restore replace <<'PYGATE'
# BOXMUNGE_GATE_TRANSFER: kept identical in the installer and self-contained shim.
import ctypes
import errno
import hashlib
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile

src, dest, mode, seed = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4] == 'seed'
required = {'__init__.py', '__main__.py', 'app.py', 'client.py', 'security.py', 'wall_paths.py',
            'Dockerfile', 'Dockerfile.dockerignore', 'compose.yml'}
assets = {'index.html', 'session.html', 'gate.js', 'session.js', 'gate.css', 'wall-session.html', 'wall-session.js'}
image = sorted(name for name in required if name.endswith('.py'))  # gate/Dockerfile COPYs


def directory(path, *, private_owner=True):
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_mode & 0o022 or (private_owner and st.st_uid != os.geteuid()):
        raise ValueError(f'{path}: expected a trusted directory without other writers')
    return st


def regular(path, *, private_owner=True):
    st = path.lstat()
    if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_mode & 0o022
            or (private_owner and st.st_uid != os.geteuid())):
        raise ValueError(f'{path}: expected a trusted plain file without other writers')
    return st


def status_screen_sources(path):
    dockerfile = path / 'Dockerfile'
    regular(dockerfile)
    return b'gate/wall_paths.py' in dockerfile.read_bytes()


def sources(path):
    directory(path)
    names = {entry.name for entry in path.iterdir()}
    static_names = set()
    if os.path.lexists(path / 'static'):
        directory(path / 'static')
        static_names = {entry.name for entry in (path / 'static').iterdir()}
    screens = status_screen_sources(path)
    expected = required if screens else required - {'wall_paths.py'}
    expected_assets = assets if screens else assets - {'wall-session.html', 'wall-session.js'}
    missing = sorted(expected - names) + ['static/' + name for name in sorted(expected_assets - static_names)]
    if missing:
        hint = ('Reinstall the current complete 0.13 build first, then retry the upgrade.'
                if mode == 'record' and seed else
                'Restore the selected release\'s complete gate sources, then retry.')
        raise ValueError(f'{path}: incomplete gate source record; missing: {", ".join(missing)}. {hint}')
    selected = expected | {name for name in names if name.endswith('.py')}
    if mode == 'restore' and names != selected | {'static'}:
        raise ValueError(f'{path}: unexpected entries in gate source record')
    files = [path / name for name in sorted(selected)]
    files += [path / 'static' / name for name in sorted(static_names)]
    for file in files:
        regular(file)
    return files


def copy_file(source, target, *, preserve_owner=False):
    st = regular(source, private_owner=not preserve_owner)
    shutil.copy2(source, target, follow_symlinks=False)
    if preserve_owner:
        copied = target.lstat()
        if (copied.st_uid, copied.st_gid) != (st.st_uid, st.st_gid):
            os.chown(target, st.st_uid, st.st_gid, follow_symlinks=False)
    else:
        target.chmod(0o644)


def image_digest(tree):
    # What gate/Dockerfile's check computes over /app/gate:
    # find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum
    modules = image if status_screen_sources(tree) else [name for name in image if name != 'wall_paths.py']
    names = modules + ['static/' + entry.name for entry in (tree / 'static').iterdir()]
    lines = ''.join(f'{hashlib.sha256((tree / name).read_bytes()).hexdigest()}  ./{name}\n'
                    for name in sorted(names, key=os.fsencode))
    return hashlib.sha256(lines.encode()).hexdigest()


def publish(stage, files):
    # BuildKit's context sync keeps a file whose size and mtime it already
    # holds, so a published source always gets a fresh mtime. The build also
    # checks its sources against this digest (compose.yml reads .env), and
    # fails rather than run a stale image.
    for file in files:
        os.utime(stage / file)
    env = stage / '.env'
    env.write_text(f'BOXMUNGE_GATE_SOURCES={image_digest(stage)}\n')
    env.chmod(0o644)


def runtime(source, target):
    # The upgrade lock excludes concurrent plugin provisioning. Preserve the
    # mapped gate ownership and modes, without following runtime links.
    st = directory(source, private_owner=False)
    target.mkdir(mode=0o700)
    for entry in source.iterdir():
        if stat.S_ISDIR(entry.lstat().st_mode):
            runtime(entry, target / entry.name)
        else:
            copy_file(entry, target / entry.name, preserve_owner=True)
    current = target.stat()
    if (current.st_uid, current.st_gid) != (st.st_uid, st.st_gid):
        os.chown(target, st.st_uid, st.st_gid)
    shutil.copystat(source, target, follow_symlinks=False)


def exchange(left, right):
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform.startswith('linux'):
        call, at_cwd, flag = getattr(libc, 'renameat2', None), -100, 2
    elif sys.platform == 'darwin':
        call, at_cwd, flag = getattr(libc, 'renameatx_np', None), -2, 2
    else:
        call, at_cwd, flag = None, 0, 0
    def unsupported(error):
        return OSError(error,
            f'the filesystem at {right.parent} does not support atomic directory exchange for gate sources. '
            'As supervisor, move the boxmunge root to a filesystem supporting atomic directory exchange, '
            'then retry the upgrade. No fallback was attempted', str(right))
    if call is None:
        raise unsupported(errno.ENOTSUP)
    call.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    call.restype = ctypes.c_int
    if call(at_cwd, os.fsencode(left), at_cwd, os.fsencode(right), flag):
        error = ctypes.get_errno()
        if error in (errno.ENOTSUP, errno.EINVAL):
            raise unsupported(error)
        raise OSError(error, os.strerror(error), str(right))


def sync_tree(path):
    for folder, _, files in os.walk(path, topdown=False):
        for name in [*files, '.']:
            fd = os.open(os.path.join(folder, name), os.O_RDONLY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)


def sweep_stages():
    # These reserved stage names are root's. rmtree never follows links;
    # refuse an unexpected owner/type instead of deleting an unrelated tree.
    for stale in sorted(dest.parent.glob(f'.{dest.name}.*')):
        directory(stale)
        try:
            shutil.rmtree(stale)
        except OSError as error:
            raise OSError(f'cannot remove stale gate stage {stale}, which may contain runtime keys. '
                          'As supervisor, inspect and remove that stage, then retry') from error


def transfer():
    sweep_stages()
    exists = os.path.lexists(dest)
    if exists:
        directory(dest)
    if mode == 'record' and seed and exists:
        return  # Only the active slot's original seed is immutable.
    files = sources(src)  # Validate the entire source set before creating scratch.
    stage = Path(tempfile.mkdtemp(prefix=f'.{dest.name}.', dir=dest.parent))
    published = False
    try:
        (stage / 'static').mkdir(mode=0o755)
        for file in files:
            copy_file(file, stage / file.relative_to(src))
        if mode in ('restore', 'install'):
            publish(stage, [file.relative_to(src) for file in files])
        if mode in ('restore', 'install') and os.path.lexists(dest / 'runtime'):
            runtime(dest / 'runtime', stage / 'runtime')
        stage.chmod(0o755)
        sync_tree(stage)
        if exists:
            exchange(stage, dest)  # The old complete tree moves to stage.
        else:
            os.replace(stage, dest)
        published = True
        fd = os.open(dest.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if stage.exists():
            try:
                shutil.rmtree(stage)
            except OSError as error:
                what = 'old gate tree after successful publication' if published else 'failed gate stage'
                print(f'WARNING: cannot remove {what} at {stage}: {error}. '
                      'This directory may contain runtime keys. As supervisor, inspect and remove '
                      'that directory before retrying the upgrade.', file=sys.stderr)


try:
    transfer()
except (OSError, ValueError) as error:
    sys.exit(f'ERROR: gate source transfer failed: {error}')
PYGATE
}

# restore_slot_units <slot>: best effort, since a units failure must not undo
# the rollback; each failure is logged loudly. The installer fingerprint
# named the newer release's units, so it is dropped: the next upgrade runs
# its install.sh again.
restore_slot_units() {
    local src unit name ok=1 enabled=() changed=()
    src="$(slot_units "$1")"
    if ! compgen -G "$src/boxmunge-*.timer" >/dev/null; then
        log "ERROR: slot $1 has no record of its systemd units ($src), so the units of the release rolled back from stay installed; put the running release's own back by reinstalling it (sudo bash boxmunge-install.sh)"
        bm_log error upgrade "systemd units not restored" "{\"slot\": \"$1\"}"
        return 0
    fi
    local damaged
    damaged="$(record_damaged "$src")"
    if [[ -n "$damaged" ]]; then
        log "ERROR: refusing slot $1's record of its systemd units ($src): $damaged. The live units are left as they are; reinstall the running release to put its own back (sudo bash boxmunge-install.sh)"
        bm_log error upgrade "systemd units record refused" "{\"slot\": \"$1\"}"
        return 1
    fi
    restore_slot_gate "$1" || return 1
    retire_unshipped_units "$src" "the release on slot $1" || ok=0
    # Timers are re-armed below, including unchanged elapsed timers. Path
    # units keep the watch they loaded, so changed paths are restarted too.
    while IFS= read -r unit; do
        name="${unit##*/}"
        # Sockets stay as `ui enable` left them, but the setup helper's
        # listens on every box (bootstrap/systemd-units.sh), so it comes back too.
        [[ "$name" != *.service && "$name" != *.socket ]] || [[ "$name" == boxmunge-setupd.socket ]] || continue
        enabled+=("$name")
        if [[ "$name" == *.path ]] && ! cmp -s "$unit" "$SYSTEMD_UNIT_DIR/$name"; then changed+=("$name"); fi
    done < <(units_in "$src")
    while IFS= read -r unit; do
        if [[ -f "$unit" ]]; then cp "$unit" "$SYSTEMD_UNIT_DIR/" || ok=0; fi
    done < <(units_in "$src")
    systemctl daemon-reload || ok=0
    systemctl enable --now "${enabled[@]}" || ok=0
    rearm_active_timers "$SYSTEMD_UNIT_DIR" || ok=0
    if [[ "${#changed[@]}" -gt 0 ]]; then systemctl restart "${changed[@]}" || ok=0; fi
    if [[ -f "$src/boxmunge-health.timer" ]]; then
        # A rollback can restore the older boot-relative health timer. Run
        # its safe job once to seed OnUnitActiveSec even long after boot.
        # Queue under the shim lock; never replay backup/update/commit jobs.
        systemctl start --no-block boxmunge-health.service || ok=0
    fi
    for unit in "$src"/boxmunge-apid*.service; do
        [[ -f "$unit" ]] || continue
        name="${unit##*/}"
        if [[ "$name" == boxmunge-apid@.service ]]; then
            systemctl try-restart 'boxmunge-apid@*.service' || ok=0
        else
            systemctl try-restart "$name" || ok=0
        fi
    done
    if [[ -f "$src/boxmunge-gate.service" ]] && systemctl is-enabled --quiet boxmunge-gate.service; then
        systemctl try-restart boxmunge-gate.service || ok=0
    fi
    rm -f "$INSTALLER_HASH_FILE"
    if [[ "$ok" -eq 1 ]]; then
        log "Restored the systemd units of the release on slot $1"
    else
        log "ERROR: restoring the systemd units of slot $1 did not finish (see above); as supervisor, check: systemctl list-timers 'boxmunge-*' and systemctl list-units 'boxmunge-*.path'"
        bm_log error upgrade "systemd units restore incomplete" "{\"slot\": \"$1\"}"
    fi
}

# The gate's and the plugins' API services (boxmunge-apid-gate, boxmunge-apid@N)
# exit when idle (0.13.7) and their sockets start them on the next request. A
# start after the swap and before the apply would run the new release on state
# the apply has not migrated yet (plugin grants, plugin repair). So across that
# window they are kept running on the release being replaced: the hold file
# stops an idle exit, every service whose socket listens is started now, and
# the apply's platform-service refresh restarts them on the new code. A
# rollback holds them the same way across its swap back and re-apply
# (complete_rollback). Without
# the UI no socket listens and nothing is held. release_apid_hold runs after
# the apply and from the EXIT trap (cleanup_scratch); a hold a killed upgrade
# leaves only keeps the services running until boot empties /run.
APID_HOLD_FILE="${BOXMUNGE_APID_HOLD:-/run/boxmunge/apid-upgrade-hold}"
APID_HELD=""
hold_apid_services() {
    local sockets unit
    if ! sockets="$(systemctl list-units --plain --no-legend --state=listening \
            'boxmunge-apid-gate.socket' 'boxmunge-apid@*.socket')"; then
        log "WARN: cannot list the API sockets; a sign-in during the upgrade may start the new release before its apply"
        return 0
    fi
    [[ -n "$sockets" ]] || return 0
    mkdir -p "${APID_HOLD_FILE%/*}"
    : > "$APID_HOLD_FILE"
    APID_HELD=1
    # Every exit path ends the hold (cleanup_scratch); check-probation's
    # rollback has no trap of its own.
    [[ -n "$(trap -p EXIT)" ]] || trap cleanup_scratch EXIT
    # A service that decided to exit just before the hold appeared is gone
    # within the second, so the start below brings it back on this release.
    sleep 1
    while read -r unit _; do
        [[ "$unit" =~ ^boxmunge-apid(-gate|@[0-9]+)\.socket$ ]] || continue
        systemctl start "${unit%.socket}.service" \
            || log "WARN: could not start ${unit%.socket}.service before the swap; a sign-in during the upgrade starts it on the new release"
    done <<< "$sockets"
}

release_apid_hold() {
    [[ -n "$APID_HELD" ]] || return 0
    rm -f "$APID_HOLD_FILE"
    APID_HELD=""
}
