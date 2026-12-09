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

SYSTEMD_UNIT_DIR="${BOXMUNGE_SYSTEMD_DIR:-/etc/systemd/system}"

slot_units() { echo "$BOXMUNGE_ROOT/env-$1/boxmunge-systemd"; }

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
    # of the release rolled back from), then all are removed.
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
        systemctl disable --now "$name" || { ok=0; log "ERROR: could not disable $name"; }
    done
    for unit in "${removed[@]+"${removed[@]}"}"; do
        name="${unit##*/}"
        [[ "$name" == *.service ]] || continue
        if [[ "$name" == boxmunge-apid@.service ]]; then
            retire_apid_instances service || { ok=0; log "ERROR: could not retire plugin API instances"; }
        fi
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
    if [[ ! -f "$src/compose.yml" || ! -f "$src/Dockerfile" ]]; then
        log "ERROR: slot $1 has no gate source record; refusing to rebuild the gate from another release. Reinstall the restored release's gate sources before restarting it."
        return 1
    fi
    mkdir -p "$dest/static" || return 1
    rm -f "$dest/"*.py "$dest/static/"* || return 1
    cp "$src/"*.py "$src/Dockerfile" "$src/Dockerfile.dockerignore" "$src/compose.yml" "$dest/" || return 1
    cp "$src/static/"* "$dest/static/" || return 1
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
    # Timers and path units are enabled; a running one keeps the schedule or
    # watch it loaded, so each whose file changes is restarted.
    while IFS= read -r unit; do
        name="${unit##*/}"
        [[ "$name" != *.service && "$name" != *.socket ]] || continue
        enabled+=("$name")
        cmp -s "$unit" "$SYSTEMD_UNIT_DIR/$name" || changed+=("$name")
    done < <(units_in "$src")
    while IFS= read -r unit; do
        if [[ -f "$unit" ]]; then cp "$unit" "$SYSTEMD_UNIT_DIR/" || ok=0; fi
    done < <(units_in "$src")
    systemctl daemon-reload || ok=0
    systemctl enable --now "${enabled[@]}" || ok=0
    if [[ "${#changed[@]}" -gt 0 ]]; then systemctl restart "${changed[@]}" || ok=0; fi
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
