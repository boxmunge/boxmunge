# shellcheck shell=bash
# usernsbridge.sh — migrate with the active release before the upgrade stash.
FIRST_REMAP_REQUIRED="0.13.0"

# Pre-releases of a remap-requiring release need the migration too: semver
# precedence puts 0.13.0-rc.1 below 0.13.0, so compare the core version.
remap_required() {
    local core="${1%%+*}"
    ! semver_lt "${core%%-*}" "$FIRST_REMAP_REQUIRED"
}
USERNS_DEFER_FILE="$UPGRADE_ROOT_DIR/userns-upgrade-deferred"

userns_check_ack_flag() {
    [[ "$(id -u)" -eq 0 && "${SUDO_USER:-}" != deploy ]] \
        || die "--accept-no-offsite-backup is for the root supervisor only; deploy must type YES at the prompt or ask the supervisor."
}

userns_ack_refused() {
    bm_log warn userns "off-site backup acknowledgement refused"
    send_notification "boxmunge migration refused" "$1" 1
    die "$1"
}

# userns_prepare_upgrade_ack <target|force> <version> [<flag>]: before
# detach_from_caller, while the caller still has its controlling terminal.
userns_prepare_upgrade_ack() {
    local mode="$1"
    shift
    remap_required "$1" || return 0
    # A downgrade migrates nothing: no prompt, no acknowledgement recorded.
    ! semver_lt "${1%%+*}" "$(installed_version)" || return 0
    userns_prepare_ack "$1" "${2:-}" "$mode"
}

# userns_refuse_before_ack <version> <target|force>: what upgrade_to refuses
# anyway (an interrupted upgrade, a probation), refused before anyone types
# YES. force-target holds the lock. target has not detached and holds none, so
# it reads the probation once and writes nothing: a stale or unrecorded one
# is left to the detached run, under the lock.
userns_refuse_before_ack() {
    local why
    # A running upgrade holds the lock and its in-flight marker, which would
    # read as an interrupted one: say what acquire_lock would. The weekly
    # self-test's hold is acquire_lock's to end.
    [[ "$2" == force ]] || ! userns_lock_held || self_test_invocation > /dev/null \
        || die "Another upgrade is in progress"
    if [[ "$2" == force ]] || work_interrupted; then
        refuse_during_probation "$1" "$2"
        return 0
    fi
    [[ -e "$PROBATION_FILE" || -L "$PROBATION_FILE" ]] || return 0
    read_probation
    [[ "$PROB_STATUS" == recorded && "$PROB_PREV_SLOT" != "$ACTIVE_SLOT" ]] || return 0
    # Refused from this one read, in refuse_during_probation's words: a second
    # read (load_probation) may rewrite the record, which needs the lock.
    why="$PROB_VERSION is on probation (it ends $PROB_EXPIRES_AT)"
    [[ "$PROB_EXPIRED" == "no" ]] || why="$PROB_VERSION is on probation (it has expired and the health timer promotes it within minutes)"
    if rollback_target_ok "$PROB_PREV_SLOT"; then
        why="$why and slot $PROB_PREV_SLOT holds the previous release, the only rollback target"
    else
        why="$why; its rollback target, slot $PROB_PREV_SLOT, is not a working venv, so a failing health check cannot roll it back"
    fi
    bm_log warn upgrade "upgrade deferred: probation active" "{\"version\": \"$1\", \"mode\": \"$2\"}"
    die "Not upgrading to $1: $why. Retry after the probation ends."
}

# userns_lock_held: another run holds upgrade.lock (a probe that never blocks,
# for target before it detaches; acquire_lock takes it after).
userns_lock_held() {
    refuse_symlink "$UPGRADE_ROOT_DIR"
    refuse_symlink "$LOCK_FILE"
    [[ -e "$LOCK_FILE" ]] || return 1
    ! ( exec 6<"$LOCK_FILE" && flock -n 6 )
}

# userns_prepare_ack <target> [<flag>] [<target|force>]: the off-site backup
# acknowledgement, when one is needed; an upgrade (the third argument) first
# refuses what it would refuse after it.
userns_prepare_ack() {
    local target="$1" flag="${2:-}" rc=0 how=typed answer
    load_active_slot
    "$(active_venv)/bin/boxmunge-server" userns offsite-needed || rc=$?
    # 3 alone means no acknowledgement is needed (userns_cmd.OFFSITE_NOT_NEEDED):
    # 1 is also a crash or the non-root refusal.
    case "$rc" in
        3) return 0 ;;
        0) ;;
        *) userns_ack_refused "Cannot check the off-site backup state; run userns-migrate --check and fix it before retrying." ;;
    esac
    [[ -z "${3:-}" ]] || userns_refuse_before_ack "$target" "$3"
    if [[ "$flag" == --accept-no-offsite-backup ]]; then
        userns_check_ack_flag
        how=flag
    else
        if ! answer="$(userns_read_answer)"; then
            userns_ack_refused "This box has no off-site backup and no terminal for YES. Ask the supervisor to run sudo $BIN_DIR/boxmunge-upgrade target $target --accept-no-offsite-backup (or userns-migrate --accept-no-offsite-backup). Nothing was changed."
        fi
        [[ "$answer" == YES ]] \
            || userns_ack_refused "Migration cancelled; configure an off-site backup, or type exactly YES when retrying. Nothing was changed."
    fi
    "$(active_venv)/bin/boxmunge-server" userns offsite-ack --how "$how" --target "$target" \
        || userns_ack_refused "Could not record the off-site backup acknowledgement; fix the error and retry. Nothing was changed."
}

# Keep tty IO separate from exact-answer validation. No stdin pipe can
# silently acknowledge a migration, and a closed terminal is a refusal.
userns_read_answer() {
    local answer
    ( : <>/dev/tty ) 2>/dev/null || return 1
    printf '%s' 'This box has no off-site backup. During the daemon switch every container, including Caddy, stops. Sites will be unreachable (connections refused) for about the printed downtime window per site, usually 2-3 minutes. The migration keeps local pre-migration backups and a 48-hour rollback, but a disk loss during it has no copy elsewhere. Type YES to continue without one: ' >/dev/tty || return 1
    IFS= read -r answer </dev/tty || return 1
    printf '%s' "$answer"
}

# No automatic daemon migration. The stamp limits this message to once a
# day, even when the discovery timer repeatedly offers the same release.
userns_defer_run() {
    [[ "$2" == run ]] && remap_required "$1" || return 0
    local state last="" today
    state="$(userns_state)"
    case "$state" in
        "forward applied"|"forward committed") return 0 ;;
    esac
    today="$(date -u +%Y-%m-%d)"
    refuse_symlink "$USERNS_DEFER_FILE"
    [[ ! -e "$USERNS_DEFER_FILE" ]] || last="$(cat "$USERNS_DEFER_FILE")"
    if [[ "$last" != "$today" ]]; then
        log "0.13.x migrates the Docker daemon; run upgrade --target by hand. Deferred."
        bm_log info upgrade "0.13.x migrates the Docker daemon; run upgrade --target by hand"
        write_root_file "$USERNS_DEFER_FILE" "$today"
    fi
    exit 0
}

# A box-state refusal is never a release failure. Migration may already have
# switched the daemon, so do not claim the box is unchanged or roll it back.
userns_refused() {
    local version="$1" msg="Not upgrading to $1 ($1 is not blocklisted).${USERNS_NOTES:+ ${USERNS_NOTES%.}.} $2"
    remove_slot "$(standby_slot)"
    bm_log warn upgrade "upgrade stopped at userns migration" "{\"version\": \"$version\"}"
    send_notification "boxmunge upgrade to $version stopped" "$msg" 1
    die "$msg"
}

# Called after the target dry run, before stash. fd 9 remains inherited by
# the active server, exactly as for the manual userns shim commands.
userns_upgrade_step() {
    local version="$1" mode="$2" state out line
    remap_required "$version" || return 0
    [[ "$mode" != run ]] || userns_defer_run "$version" "$mode"
    state="$(userns_state)" || userns_refused "$version" "$USERNS_UNREADABLE"
    case "$state" in
        "forward applied"|"forward committed")
            log "already remapped; nothing to migrate"
            userns_note_archives "$version"
            return 0 ;;
        "forward commit") userns_refused "$version" "userns-commit stopped part-way; finish it: userns-commit" ;;
        ""|"rollback rolled-back"|forward\ *) ;;
        *) userns_refused "$version" "a userns $state is stopped part-way; finish it: $(userns_finish "$state")" ;;
    esac
    out="$("$(active_venv)/bin/boxmunge-server" userns check 2>&1)" \
        || userns_refused "$version" "$out; fix the cause and re-run"
    log "$out"
    if ! grep -q '^VERDICT:' <<<"$out"; then
        userns_refused "$version" "userns check gave no verdict; fix the check and re-run"
    fi
    if grep -q '^REFUSED:' <<<"$out"; then
        userns_refused "$version" "$out"
    fi
    log "Migrating the Docker daemon before the upgrade stash..."
    local rc=0
    # Keep stdout in the capture; copy stderr to both it and the operator
    # as each line arrives. pipefail preserves migrate's refusal status.
    out="$(
        exec 3>&1
        "$(active_venv)/bin/boxmunge-server" userns migrate --upgrade-target "$version" 2>&1 >&3 |
            while IFS= read -r line || [[ -n "$line" ]]; do
                printf '%s\n' "$line" >&2
                printf '%s\n' "$line"
            done
    )" || rc=$?
    log "$out"
    userns_add_note "$(userns_step_notes "$out")"
    userns_note_archives "$version"
    if [[ "$rc" -ne 0 ]]; then
        # No journal, or only an earlier attempt's completed rollback: this
        # migration stopped before its first step (a busy project, a refused
        # check), so there is nothing to resume or undo.
        state="$(userns_state)" || state="unreadable"
        case "${state#* }" in
            ""|rolled-back) userns_refused "$version" "${out%.}; the migration had not started, so nothing changed; re-run the upgrade" ;;
        esac
        userns_refused "$version" "${out%.}; migration did not finish; run userns-migrate to resume, or userns-rollback, then re-run the upgrade"
    fi
    log "Checking health after the Docker migration..."
    health_run 180 "$baseline"
    case "${HEALTH_VERDICT%% *}" in
        failed) userns_refused "$version" "new health errors after migration: ${HEALTH_VERDICT#failed }; userns-rollback, or fix and re-run" ;;
        ok) ;;
        *) userns_refused "$version" "post-migration health gave no verdict ($HEALTH_VERDICT); userns-rollback, or fix and re-run" ;;
    esac
    # A later target failure is judged against the migrated bridge box: the
    # errors this run still found, all of them already in the old baseline.
    baseline="report${HEALTH_VERDICT#ok}"
}

# USERNS_NOTES: what the migration reported, for the upgrade's alert (its
# final checks, CrowdSec, orphan archives).
userns_add_note() { [[ -z "$1" ]] || USERNS_NOTES+="${USERNS_NOTES:+; }$1"; }

# userns_send_applied <title> <message>: the upgrade's applied alert. After a
# migration it carries the migration's report, at the priority that report
# has on its own (steps._final).
userns_send_applied() {
    send_notification "$1" "$2${USERNS_NOTES:+; $USERNS_NOTES}" "${USERNS_NOTES:+1}"
}

# userns_step_notes <migrate output>: the lines it marked for the upgrade's
# alert (steps.UPGRADE_NOTE), joined.
userns_step_notes() {
    local line notes=""
    while IFS= read -r line; do
        notes+="${notes:+; }${line#UPGRADE-NOTE: }"
    done < <(grep '^UPGRADE-NOTE: ' <<<"$1" || true)
    printf '%s' "$notes"
}

USERNS_UNREADABLE="the migration journal cannot be read; inspect it: sudo $BIN_DIR/boxmunge-upgrade userns-migrate --check"

# userns_note_archives <version>: the orphan archives, once: for the upgrade
# whose migration made them (the journal's upgrade-step), even after a kill
# between applied and stash, and not on every later upgrade.
userns_note_archives() {
    local notes
    notes="$(userns_archive_notes "$1")" || userns_refused "$1" "$USERNS_UNREADABLE"
    userns_add_note "$notes"
}

userns_archive_notes() {
    [[ -e "$USERNS_JOURNAL" ]] || return 0
    BM_FILE="$USERNS_JOURNAL" BM_VERSION="$1" python3 -c 'import json, os
fd = os.open(os.environ["BM_FILE"], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
with os.fdopen(fd) as f:
    doc = json.load(f)
items = doc.get("items", {})
if items.get("upgrade-step") != os.environ["BM_VERSION"]:
    items = {}  # a manual migration alerted them itself, and so did the upgrade that ran it
paths = [v.split(" ", 1)[1].rsplit(" ", 1)[0] for k, v in sorted(items.items())
         if k.startswith("orphan:") and v.startswith("archived ")]
print("orphan archives: " + ", ".join(paths) if paths else "")' \
        || die "Cannot read the orphan archive record; inspect userns-migrate --check before retrying."
}
