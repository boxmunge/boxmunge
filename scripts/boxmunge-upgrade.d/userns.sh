# shellcheck shell=bash
# userns.sh — the root-only user-namespace migration (OPERATIONS.md,
# "User-namespace remapping"). The supervisor runs these through sudo; they
# are not in deploy's sudo rule. The Python core (`boxmunge-server userns
# ...`) refuses to run unless it inherits this shim's upgrade.lock.

USERNS_JOURNAL="$UPGRADE_ROOT_DIR/userns-migration.json"
# The first release that understands a remapped daemon. A release before it
# would start the system container in the remapped namespace.
FIRST_USERNS_RELEASE="0.11.0"

# userns_state: "<direction> <phase>" from the journal ("forward commit"
# for an applied migration whose commit began), or nothing when there is
# none. The directory is root-only; the file is still opened
# without following a link.
userns_state() {
    refuse_symlink "$UPGRADE_ROOT_DIR"
    refuse_symlink "$USERNS_JOURNAL"
    [[ -e "$USERNS_JOURNAL" ]] || return 0
    BM_FILE="$USERNS_JOURNAL" python3 -c 'import json, os
fd = os.open(os.environ["BM_FILE"], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
with os.fdopen(fd) as f:
    doc = json.load(f)
d, p = doc["direction"], doc["phase"]
assert isinstance(d, str) and isinstance(p, str) and d.isalpha() and p.replace("-", "").isalpha()
if p == "applied" and "commit-before" in (doc.get("items") or {}):
    p = "commit"
print(d, p)' 2>/dev/null || die "$USERNS_JOURNAL is malformed; inspect it (boxmunge-server userns check)"
}

# userns_guard_target <version>: force-target may not go below the first
# release that understands remapping while the box is remapped.
userns_guard_target() {
    local state
    state="$(userns_state)"
    if [[ "$state" == "forward applied" || "$state" == "forward commit" || "$state" == "forward committed" ]] \
            && semver_lt "$1" "$FIRST_USERNS_RELEASE"; then
        die "Refusing $1: this box's Docker daemon is remapped (userns migration ${state#* }), and releases before $FIRST_USERNS_RELEASE would start the system container in the remapped namespace."
    fi
}

# userns_finish <state>: the subcommand that finishes a stopped <state>.
userns_finish() {
    case "$1" in
        "forward commit") echo "userns-commit" ;;
        rollback\ *) echo "userns-rollback" ;;
        *) echo "userns-migrate (to resume) or userns-rollback" ;;
    esac
}

# userns_refuse_mid_migration <version> <mode>: no upgrade while a migration,
# its rollback or its commit is stopped part-way: an upgrade restarts
# projects, which would start them on data that is only partly shifted, or
# from a store being deleted.
userns_refuse_mid_migration() {
    local state
    state="$(userns_state)"
    case "${state#* }" in
        ""|applied|committed|rolled-back) return 0 ;;
    esac
    if [[ "$state" == forward\ * && "$state" != "forward commit" && "$2" != run ]] \
            && ! semver_lt "$1" "$FIRST_REMAP_REQUIRED"; then
        return 0  # the bridge resumes this migration before stash/swap
    fi
    bm_log warn upgrade "upgrade deferred: userns migration in progress" "{\"version\": \"$1\"}"
    if [[ "$2" == "run" ]]; then
        log "Not upgrading to $1: a userns $state is in progress. Deferred; auto-update retries on its next run."
        exit 0
    fi
    die "Not upgrading to $1: a userns $state is stopped part-way. Finish it first: sudo $BOXMUNGE_ROOT/bin/boxmunge-upgrade $(userns_finish "$state")."
}

userns_run() {  # userns_run <check|migrate|rollback|commit>
    load_active_slot
    if [[ "$1" != "check" ]]; then
        acquire_lock
        if [[ "$1" == "migrate" ]]; then
            if [[ -e "$(inflight_marker "$ACTIVE_SLOT")" || -e "$(rollback_marker a)" || -e "$(rollback_marker b)" ]]; then
                die "Not migrating: an upgrade or rollback was interrupted; $(interrupted_recovery). Retry after that."
            fi
            if load_probation; then
                die "Not migrating: $PROB_VERSION is on probation until $PROB_EXPIRES_AT. Migrate after it ends."
            fi
            userns_prepare_ack manual "${2:-}"
        fi
    fi
    bm_log info userns "userns $1 started" "{}"
    local rc=0
    "$(active_venv)/bin/boxmunge-server" userns "$1" || rc=$?
    if [[ "$1" == rollback && "$rc" -eq 4 ]]; then
        # userns_cmd.ROLLBACK_PROJECTS_FAILED: recovery completed. Preserve
        # the status for the supervisor; only the listed projects need repair.
        bm_log warn userns "userns rollback completed; some projects did not come back" "{}"
    fi
    return "$rc"
}

cmd_userns_migrate() {
    case "$#:${1:-}" in
        0:) userns_run migrate ;;
        1:--accept-no-offsite-backup)
            userns_check_ack_flag
            userns_run migrate --accept-no-offsite-backup ;;
        1:--check) userns_run check ;;
        *) die "Usage: boxmunge-upgrade userns-migrate [--check|--accept-no-offsite-backup]" ;;
    esac
}

cmd_userns_rollback() { [[ $# -eq 0 ]] || die "Usage: boxmunge-upgrade userns-rollback"; userns_run rollback; }
cmd_userns_commit() {
    if [[ "$#:${1:-}" == "1:--auto" ]]; then
        load_active_slot
        acquire_lock try || return 0
        if [[ -e "$PROBATION_FILE" || -L "$PROBATION_FILE" || -e "$(inflight_marker a)" || -L "$(inflight_marker a)" || -e "$(inflight_marker b)" || -L "$(inflight_marker b)" || -e "$(rollback_marker a)" || -L "$(rollback_marker a)" || -e "$(rollback_marker b)" || -L "$(rollback_marker b)" ]]; then
            return 0
        fi
        # As the manual commit, never beside running jobs; skip, not wait: the
        # timer tries again within the hour.
        take_jobs_gate skip
        "$(active_venv)/bin/boxmunge-server" userns commit --auto
    elif [[ $# -eq 0 ]]; then
        userns_run commit
    else
        die "Usage: boxmunge-upgrade userns-commit [--auto]"
    fi
}

# A release without the UI must never inherit active UI identities or units.
plugins_guard_target() {
    # The whole 0.13 line, including release candidates, understands the UI.
    semver_lt "${1%%[-+]*}" 0.13.0 || return 0
    local reason units unit_files name state rest
    reason="$(BM_ROOT="$BOXMUNGE_ROOT" python3 -I -c '
import os, re, stat
root = os.environ["BM_ROOT"]
try:
    config = os.open(root + "/config", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
except FileNotFoundError:
    raise SystemExit(0)
try:
    st = os.fstat(config)
    assert st.st_uid == os.geteuid() and not st.st_mode & 0o022, "config ownership/mode"
    try:
        fd = os.open("plugins.yml", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=config)
    except FileNotFoundError:
        pass
    else:
        with os.fdopen(fd, "rb") as stream:
            st = os.fstat(stream.fileno())
            assert stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.geteuid() and not st.st_mode & 0o022 and st.st_size <= 131072
            text = stream.read(131073)
        if not re.fullmatch(rb"(?:plugins: \{\}\s+version: 1|version: 1\s+plugins: \{\})\s*", text):
            print("plugin registrations remain")
    try:
        keys = os.open("app-keys", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=config)
    except FileNotFoundError:
        pass
    else:
        try:
            st = os.fstat(keys)
            assert st.st_uid == os.geteuid() and not st.st_mode & 0o022
            if os.listdir(keys): print("app signing keys remain")
        finally:
            os.close(keys)
finally:
    os.close(config)
' 2>&1)" || die "Cannot check UI state before downgrading: $reason. Inspect it as supervisor; no downgrade was started."
    units="$(systemctl list-units --all --no-legend --no-pager --state=active,activating,reloading 'boxmunge-apid*' 'boxmunge-gate.service' 'boxmunge-app-admin.service')" \
        || die "Cannot check active UI units; inspect systemctl before downgrading."
    # An unmatched list-unit-files pattern returns 1 on Debian 13. Query
    # the complete installed inventory, then filter names and enabled state.
    unit_files="$(systemctl list-unit-files --no-legend --no-pager)" \
        || die "Cannot check enabled UI units; inspect systemctl before downgrading."
    while read -r name state rest; do
        [[ "$name" == boxmunge-apid* || "$name" == boxmunge-gate.service || "$name" == boxmunge-app-admin.service ]] || continue
        case "$state" in
            enabled|enabled-runtime|linked|linked-runtime) units+=$'\n'"$name $state" ;;
        esac
    done <<< "$unit_files"
    if [[ -n "$reason" || "$units" == *boxmunge-* ]]; then
        die "Refusing $1 while UI features remain (${reason:-active or enabled UI units}). First run: sudo boxmunge-server plugin remove NAME for each plugin; sudo boxmunge-server ui app-keys remove PROJECT for each app key; remove admin from those manifests and redeploy; then sudo boxmunge-server ui teardown --yes. Retry force-target only after those commands succeed."
    fi
}
