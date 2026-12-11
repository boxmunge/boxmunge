#!/usr/bin/env bash
# tests/shim/test_upgrade_lock.sh — one upgrade at a time, whatever deploy does.
#
# upgrade.lock is in root-only upgrade-root/, so deploy cannot replace it to
# let a second upgrade run beside one in progress. The shim that installs this
# one holds it until its upgrade ends (tests/integration/test_shim_hop.py runs
# that hop for real).
# pass() always returns 0, so "cond && pass || fail" is a safe if/else here.
# shellcheck disable=SC2015,SC2016  # SC2016: mock bodies are literal bash
set -euo pipefail
# shellcheck source=tests/shim/lib.sh
source "$(dirname "$0")/lib.sh"

ROOT_LOCK="upgrade-root/upgrade.lock"
ROOT_LOCKS=("$ROOT_LOCK")

mode_of() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }

# hold <file>: take the lock on <file> through fd 7 of this test shell, as a
# running upgrade would; release it with `exec 7>&-`.
hold() {
    mkdir -p "$(dirname "$1")"
    exec 7<>"$1"
    flock -n 7 || { echo "could not take $1 for the test" >&2; exit 1; }
}

# A run creates the root-only lock, 0600 in a 0700 directory, and no other.
new_root a
run_shim check-probation
expect 0 "" "check-probation runs with no lock files yet"
[[ -f "$BOXMUNGE_ROOT/$ROOT_LOCK" && "$(mode_of "$BOXMUNGE_ROOT/upgrade-root")" == 700 \
    && "$(mode_of "$BOXMUNGE_ROOT/$ROOT_LOCK")" == 600 ]] \
    && pass "upgrade.lock is created 0600 in a 0700 upgrade-root/" \
    || fail "upgrade-root/ is $(mode_of "$BOXMUNGE_ROOT/upgrade-root"): $(ls -l "$BOXMUNGE_ROOT/$ROOT_LOCK" 2>&1)"
[[ ! -e "$BOXMUNGE_ROOT/upgrade-state/upgrade.lock" ]] && pass "no lock is made in deploy-writable upgrade-state/" \
    || fail "a lock was made in upgrade-state/"
drop_root

# The lock held: another upgrade is running.
for held in "${ROOT_LOCKS[@]}"; do
    new_root a
    hold "$BOXMUNGE_ROOT/$held"
    PATH="$FAILVISUDO:$PATH" run_shim target 1.2.3
    expect 1 "Another upgrade is in progress" "target refuses while $held is held"
    run_shim check-probation
    expect 0 "Another upgrade is in progress; skipping" "check-probation skips while $held is held"
    exec 7>&-
    PATH="$FAILVISUDO:$PATH" run_shim target 1.2.3
    expect 1 "failed visudo" "target proceeds once $held is released"
    drop_root
done

# The auto-update timer's run waits for the lock, as its discovery does: a
# readiness check holds it for up to ten minutes, and must not hold off an
# update. One released meanwhile lets it go ahead; one held past the wait is
# an error in the operational log, naming how to find the holder.
for held in "${ROOT_LOCKS[@]}"; do
    new_root a
    mark_remapped
    hold "$BOXMUNGE_ROOT/$held"
    PATH="$FAILVISUDO:$PATH" bash "$SHIM" run 1.2.3 ignored-url feature > "$BOXMUNGE_ROOT/run.out" 2>&1 7>&- &
    waiter=$!
    sleep 1
    exec 7>&-
    RC=0; wait "$waiter" || RC=$?
    OUT="$(cat "$BOXMUNGE_ROOT/run.out")"
    expect 1 "failed visudo" "run waits for $held and goes ahead once it is released"
    drop_root
done
new_root a
printf '%s\n' '#!/usr/bin/env bash' \
    'if [[ "$1" == "-" ]]; then cat >/dev/null; echo "bm_log $BM_LEVEL $BM_MSG" >> "$BOXMUNGE_ROOT/calls"; fi' \
    > "$BOXMUNGE_ROOT/env-a/bin/python"
WAITLOCK="$(mktemp -d)"
printf '#!/usr/bin/env bash\necho "flock $*" >> "$BOXMUNGE_ROOT/calls"\nexit 1\n' > "$WAITLOCK/flock"
chmod +x "$WAITLOCK/flock"
PATH="$WAITLOCK:$PATH" run_shim run 1.2.3 ignored-url feature
expect 1 "upgrade.lock was held for the whole 15 minutes the auto-update timer waited" "run gives up after its wait, saying so"
grep -q "^flock -w 900 9$" "$BOXMUNGE_ROOT/calls" && grep -q "bm_log error .*sudo lslocks | grep upgrade.lock" "$BOXMUNGE_ROOT/calls" \
    && pass "run waits 900 s, and a lock held past it is an error naming the holder's search" \
    || fail "wait: $(cat "$BOXMUNGE_ROOT/calls")"
rm -rf "$WAITLOCK"
drop_root

# upgrade-root/ is root's; a link there is refused, not followed.
new_root a
elsewhere="$(mktemp -d)"
ln -s "$elsewhere" "$BOXMUNGE_ROOT/upgrade-root"
run_shim check-probation
expect 1 "upgrade-root is a symlink" "a linked upgrade-root/ is refused"
[[ ! -e "$elsewhere/upgrade.lock" ]] && pass "no lock was created through the link" \
    || fail "root created a lock through a linked upgrade-root/"
rm -rf "$elsewhere"
drop_root

# record_bm_log: the live slot's python records what bm_log writes.
record_bm_log() {
    printf '%s\n' '#!/usr/bin/env bash' \
        'if [[ "$1" == "-" ]]; then cat >/dev/null; echo "bm_log $BM_LEVEL $BM_MSG" >> "$BOXMUNGE_ROOT/calls"; fi' \
        > "$BOXMUNGE_ROOT/env-a/bin/python"
}

# A held lock makes check-probation skip, and each skip is counted: a skip is
# routine, but a whole hour of them means something is holding the lock (no
# upgrade takes that long), and no probation moves meanwhile. That is an error
# in the operational log, not a silent exit 0.
new_root a
record_bm_log
mkdir -m 0700 "$BOXMUNGE_ROOT/upgrade-root"
echo 10 > "$BOXMUNGE_ROOT/upgrade-root/lock-skips"
PATH="$BUSYLOCK:$PATH" run_shim check-probation
expect 0 "skipping (11 in a row: upgrade.lock is held)" "a skip is counted"
[[ "$(cat "$BOXMUNGE_ROOT/calls" 2>/dev/null)" != *"bm_log error"* ]] && pass "eleven skips are not an error yet" \
    || fail "logged too early: $(cat "$BOXMUNGE_ROOT/calls")"
PATH="$BUSYLOCK:$PATH" run_shim check-probation
expect 0 "skipping (12 in a row" "the twelfth skip is counted"
[[ "$(cat "$BOXMUNGE_ROOT/calls" 2>/dev/null)" == *"bm_log error check-probation could not take upgrade.lock 12 times in a row"*"lslocks"* ]] \
    && pass "an hour of skips is an error naming how to find the holder" || fail "not logged: $(cat "$BOXMUNGE_ROOT/calls" 2>/dev/null)"
run_shim check-probation
expect 0 "" "check-probation runs once the lock is free"
[[ ! -e "$BOXMUNGE_ROOT/upgrade-root/lock-skips" ]] && pass "taking the lock resets the count" \
    || fail "count left: $(cat "$BOXMUNGE_ROOT/upgrade-root/lock-skips")"
drop_root

# A lock file that is not root's is refused, never locked: only root runs
# upgrades. The refusal names the supervisor's command that gives it back
# (0.13 pre-releases handed it to deploy), so a stuck box recovers by hand.
# Not root, the test makes the shim's python see another euid instead.
GIVE_BACK="sudo chown root:root %s && sudo chmod 0600 %s"
new_root a
mkdir -m 0700 "$BOXMUNGE_ROOT/upgrade-root"
: > "$BOXMUNGE_ROOT/$ROOT_LOCK"
if [[ "$(id -u)" -eq 0 ]]; then
    chown nobody "$BOXMUNGE_ROOT/$ROOT_LOCK"
    run_shim check-probation
else
    FAKE_EUID="$(mktemp -d)"
    printf 'import os\nos.geteuid = lambda: %s\n' "$(($(id -u) + 1))" > "$FAKE_EUID/sitecustomize.py"
    RC=0
    OUT="$(PYTHONPATH="$FAKE_EUID" bash "$SHIM" check-probation 2>&1)" || RC=$?
    rm -rf "$FAKE_EUID"
fi
# shellcheck disable=SC2059  # the format is the command's own text
expect 1 "$ROOT_LOCK is not root's (uid $(stat -c %u "$BOXMUNGE_ROOT/$ROOT_LOCK" 2>/dev/null || stat -f %u "$BOXMUNGE_ROOT/$ROOT_LOCK") owns it); refusing to use it as root. Give it back to root as the supervisor, then re-run: $(printf "$GIVE_BACK" "$BOXMUNGE_ROOT/$ROOT_LOCK" "$BOXMUNGE_ROOT/$ROOT_LOCK")" \
    "a lock file that is not root's is refused, naming the command that gives it back"
drop_root

# A fresh install, then at once an upgrade: install.sh makes the lock root's
# 0600 (boxmunge.root_lock_heal), a supervisor plugin or UI command takes it
# (lock_file.root_lock), and the upgrade that follows is accepted.
new_root a
env PYTHONPATH="$REPO_DIR/src" python3 -P -m boxmunge.root_lock_heal "$BOXMUNGE_ROOT" \
    && pass "install makes upgrade.lock" || fail "install's lock step failed"
env PYTHONPATH="$REPO_DIR/src" python3 -P -c 'import sys
from pathlib import Path
from boxmunge.lock_file import root_lock
from boxmunge.paths import BoxPaths
paths = BoxPaths(Path(sys.argv[1]))
with root_lock(paths, paths.upgrade_lock):
    pass' "$BOXMUNGE_ROOT" && pass "a supervisor command takes upgrade.lock" || fail "the command could not take it"
[[ "$(mode_of "$BOXMUNGE_ROOT/$ROOT_LOCK")" == 600 ]] && pass "upgrade.lock is still 0600 after it" \
    || fail "upgrade.lock is $(mode_of "$BOXMUNGE_ROOT/$ROOT_LOCK")"
PATH="$FAILVISUDO:$PATH" run_shim target 1.2.3
expect 1 "failed visudo" "the upgrade right after the install takes upgrade.lock"
[[ "$OUT" != *"not root's"* ]] && pass "the upgrade does not refuse the install's lock" || fail "refused: $OUT"
drop_root

# --- a caller that stops reading does not keep the lock held ---------------
# auto, target and repair-deps run apart from the caller's stderr: with it a
# full pipe nobody reads, the run still finishes and frees upgrade.lock, and
# its output reaches the caller once it reads again.
new_root a
mock_server a ': > "$BOXMUNGE_ROOT/discovered"; echo "{\"action\": \"up_to_date\"}"'
STALL="$(mktemp -d)"
mkfifo "$STALL/stderr"
exec 6<>"$STALL/stderr"
# More than any pipe holds: it fills the pipe, and blocks until it is read.
head -c 1048576 /dev/zero | tr '\0' x > "$STALL/stderr" 6>&- &
sleep 1
bash "$SHIM" auto 2>"$STALL/stderr" 6>&- &
caller=$!
for _ in $(seq 600); do
    [[ -e "$BOXMUNGE_ROOT/discovered" && -z "$(pgrep -P "$caller")" ]] && break
    sleep 0.1
done
python3 -c 'import fcntl, sys
with open(sys.argv[1]) as f:
    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)' "$BOXMUNGE_ROOT/$ROOT_LOCK" 2>/dev/null \
    && kill -0 "$caller" 2>/dev/null \
    && pass "a stalled caller does not keep upgrade.lock held" || fail "upgrade.lock still held behind a stalled caller"
# The reader is open before the test's own end of the FIFO closes, so the
# relay never finds the caller gone.
exec 7<"$STALL/stderr"
cat <&7 > "$STALL/out" 6>&- 7<&- &
exec 6>&- 7<&-
RC=0; wait "$caller" || RC=$?
wait
OUT="$(tr -d x < "$STALL/out")"
expect 0 "Already on latest version" "the caller gets the output and the exit status once it reads"
rm -rf "$STALL"
drop_root

# --- a hang-up does not stop the run ------------------------------------------
# A dropped ssh session hangs up the caller: the run, in a session of its own,
# goes on to the end, and the relay still says how it went.
new_root a
mock_server a ': > "$BOXMUNGE_ROOT/started"; sleep 2; : > "$BOXMUNGE_ROOT/discovered"
echo "{\"action\": \"up_to_date\"}"'
HUP_OUT="$(mktemp)"
bash "$SHIM" auto > "$HUP_OUT" 2>&1 &
caller=$!
for _ in $(seq 600); do
    [[ -e "$BOXMUNGE_ROOT/started" ]] && break
    sleep 0.1
done
kill -HUP "$caller"
RC=0; wait "$caller" || RC=$?
OUT="$(cat "$HUP_OUT")"
expect 0 "Already on latest version" "a hang-up of the caller does not stop the run"
[[ -e "$BOXMUNGE_ROOT/discovered" ]] && pass "the run went on to the end after the hang-up" \
    || fail "the run stopped at the hang-up"
rm -f "$HUP_OUT"
drop_root

finish
