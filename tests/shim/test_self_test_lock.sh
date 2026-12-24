#!/usr/bin/env bash
# tests/shim/test_self_test_lock.sh — an upgrade or rollback the owner starts
# stops a weekly self-test that holds upgrade.lock, and nothing else does or is.
# pass() always returns 0, so "cond && pass || fail" is a safe if/else here.
# shellcheck disable=SC2015,SC2016  # SC2016: mock bodies are literal bash
set -euo pipefail
# shellcheck source=tests/shim/lib.sh
source "$(dirname "$0")/lib.sh"

INVOCATION=0123456789abcdef0123456789abcdef
STOPPING="Stopping the weekly self-test"
HOLDER=""

# A systemctl that knows the self-test service: MainPID from $BOXMUNGE_ROOT/main-pid,
# a stop that ends that process ($STUBBORN: one that does not; $TAKEN: the
# holder is then no longer the service), a kill that does ($UNKILLABLE: one
# that does not), and a service that is failed after either ($RESTARTED: it is
# another start of it by then; $NO_RESET: that cannot be cleared).
SELFTEST_SYSTEMCTL="$(mktemp -d)"
cat > "$SELFTEST_SYSTEMCTL/systemctl" <<STUB
#!/usr/bin/env bash
if [[ "\$*" != *boxmunge-self-test.service* ]]; then exec "$SYSTEMD_RUN_STUB/systemctl" "\$@"; fi
echo "systemctl \$*" >> "\$BOXMUNGE_ROOT/calls"
pid="\$(cat "\$BOXMUNGE_ROOT/main-pid")"
case "\$1" in
    show) id=$INVOCATION
          [[ -z "\${RESTARTED:-}" || "\$*" != *ActiveState* ]] || id=fedcba9876543210fedcba9876543210
          printf 'ActiveState=failed\nMainPID=%s\nInvocationID=%s\n' "\$pid" "\$id" ;;
    reset-failed) [[ -z "\${NO_RESET:-}" ]] ;;
    stop) [[ "\$2" == --no-block ]] || exit 0
          cp "\$BOXMUNGE_ROOT/upgrade-root/self-test-stopped" "\$BOXMUNGE_ROOT/marker-at-stop"
          [[ -z "\${TAKEN:-}" ]] || echo 0 > "\$BOXMUNGE_ROOT/main-pid"
          [[ -n "\${STUBBORN:-}" ]] || kill "\$pid" ;;
    kill) [[ -n "\${UNKILLABLE:-}" ]] || kill -9 "\$pid" ;;
esac
STUB
chmod +x "$SELFTEST_SYSTEMCTL/systemctl"
export PATH="$SELFTEST_SYSTEMCTL:$PATH"

# IMPATIENT: prepend to PATH for a flock that notes how long it was to wait and waits a second.
IMPATIENT="$(mktemp -d)"
cat > "$IMPATIENT/flock" <<STUB
#!/usr/bin/env bash
echo "flock \$*" >> "\$BOXMUNGE_ROOT/calls"
[[ "\$1" != -w ]] || set -- -w 1 "\$3"
exec "$(command -v flock)" "\$@"
STUB
chmod +x "$IMPATIENT/flock"

# hold: another process takes upgrade.lock, and shows in a /proc as it does on Linux.
hold() {
    [[ -d "$BOXMUNGE_ROOT/upgrade-root" ]] || mkdir -m 0700 "$BOXMUNGE_ROOT/upgrade-root"
    local lock="$BOXMUNGE_ROOT/upgrade-root/upgrade.lock"
    (umask 077; : >> "$lock")
    python3 -c 'import fcntl, pathlib, sys, time
f = open(sys.argv[1], "a")
fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
pathlib.Path(sys.argv[2]).touch()
time.sleep(120)' "$lock" "$BOXMUNGE_ROOT/held" &
    HOLDER=$!
    for _ in $(seq 100); do [[ ! -e "$BOXMUNGE_ROOT/held" ]] || break; sleep 0.1; done
    export SELF_TEST_PROC="$BOXMUNGE_ROOT/proc"
    mkdir -p "$SELF_TEST_PROC/$HOLDER/fd" "$SELF_TEST_PROC/$HOLDER/fdinfo"
    ln -s /dev/null "$SELF_TEST_PROC/$HOLDER/fd/0"
    printf 'pos:\t0\n' > "$SELF_TEST_PROC/$HOLDER/fdinfo/0"
    ln -s "$lock" "$SELF_TEST_PROC/$HOLDER/fd/5"
    printf 'pos:\t0\nlock:\t1: FLOCK  ADVISORY  WRITE %s fd:01:1234 0 EOF\n' "$HOLDER" \
        > "$SELF_TEST_PROC/$HOLDER/fdinfo/5"
}
let_go() { kill "$HOLDER" 2>/dev/null || true; wait "$HOLDER" 2>/dev/null || true; drop_root; }
calls() { cat "$BOXMUNGE_ROOT/calls" 2>/dev/null || true; }
killed() { [[ "$(calls)" == *"systemctl kill --signal=SIGKILL boxmunge-self-test.service"* ]]; }
cleared() { [[ "$(calls)" == *"systemctl reset-failed boxmunge-self-test.service"* ]]; }
stopped() { [[ "$(calls)" == *"systemctl stop --no-block boxmunge-self-test.service"* ]]; }

# expect_stopped <what>: the last run stopped the self-test, after recording which.
expect_stopped() {
    [[ "$(grep -c "$STOPPING" <<< "$OUT")" == 1 ]] && pass "$1 says so in one line" || fail "$1 said: $OUT"
    stopped && [[ "$(cat "$BOXMUNGE_ROOT/marker-at-stop")" == "$INVOCATION" ]] \
        && pass "$1 records the run it stops first" || fail "$1: $(calls)"
    [[ "$OUT" == *"can take a minute or two"* ]] && pass "$1 says how long it can take" || fail "$1 said: $OUT"
}

# --- an attempt holds the lock: the owner's run goes ahead -------------------
# "failed visudo" is the first step after the lock is taken.
for verb in "target 1.2.3" "force-target 0.12.5"; do
    new_root a
    mark_remapped
    hold; echo "$HOLDER" > "$BOXMUNGE_ROOT/main-pid"
    # shellcheck disable=SC2086
    PATH="$FAILVISUDO:$PATH" run_shim $verb
    expect 1 "failed visudo" "$verb goes ahead while a self-test runs"
    expect_stopped "$verb"
    cleared && pass "$verb clears the failed state it caused" || fail "$verb: $(calls)"
    killed && fail "$verb killed a self-test that stopped" || pass "$verb kills nothing that stops"
    let_go
done

new_root a
mock_server a 'echo "{\"action\": \"up_to_date\"}"'
hold; echo "$HOLDER" > "$BOXMUNGE_ROOT/main-pid"
run_shim auto
expect 0 "Already on latest version" "a plain upgrade goes ahead while a self-test runs"
expect_stopped "a plain upgrade"
let_go

new_root a
mark_remapped
mock_server a '[[ "$*" != "userns rollback" ]] || echo "the rollback ran"; exit 0'
hold; echo "$HOLDER" > "$BOXMUNGE_ROOT/main-pid"
run_shim userns-rollback
[[ "$OUT" == *"the rollback ran"* ]] && pass "userns-rollback goes ahead while a self-test runs" || fail "userns-rollback: $OUT"
expect_stopped "userns-rollback"
let_go

# The prompt for the off-site backup comes before the lock: not refused there.
new_root a
mock_server a 'case "$*" in "userns offsite-needed") exit 0 ;; esac'
hold; echo "$HOLDER" > "$BOXMUNGE_ROOT/main-pid"
run_shim target 0.13.0
expect 1 "no terminal for YES" "a self-test does not refuse target before its prompt"
stopped && fail "stopped before the owner answered" || pass "nothing is stopped before the owner answers"
let_go

# --- anything else that holds it is refused, as before -----------------------
# The service is running, between attempts or finished with the lock: the
# holder is some other process, a real upgrade.
new_root a
mark_remapped
hold
sleep 120 & idle=$!
mkdir -p "$SELF_TEST_PROC/$idle/fd" "$SELF_TEST_PROC/$idle/fdinfo"
echo "$idle" > "$BOXMUNGE_ROOT/main-pid"
PATH="$FAILVISUDO:$PATH" run_shim target 1.2.3
expect 1 "Another upgrade is in progress" "an upgrade that holds the lock is still refused"
stopped && fail "an idle self-test was stopped" || pass "a self-test that holds nothing is not stopped"
# The service has the file open, and does not hold the lock.
ln -s "$BOXMUNGE_ROOT/upgrade-root/upgrade.lock" "$SELF_TEST_PROC/$idle/fd/5"
printf 'pos:\t0\n' > "$SELF_TEST_PROC/$idle/fdinfo/5"
PATH="$FAILVISUDO:$PATH" run_shim target 1.2.3
expect 1 "Another upgrade is in progress" "an open lock file is not a held lock"
stopped && fail "a self-test that only opened the file was stopped" || pass "nor is one that only has the file open"
echo 0 > "$BOXMUNGE_ROOT/main-pid"
PATH="$FAILVISUDO:$PATH" run_shim target 1.2.3
expect 1 "Another upgrade is in progress" "no self-test service running: refused"
kill "$idle"; wait "$idle" 2>/dev/null || true
let_go

# check-probation never stops it: it waits for its next turn.
new_root a
hold; echo "$HOLDER" > "$BOXMUNGE_ROOT/main-pid"
run_shim check-probation
expect 0 "the probation check waits for its next turn (1 in a row)" "check-probation waits for a self-test"
stopped && fail "check-probation stopped the self-test" || pass "check-probation leaves the self-test alone"
let_go

# --- a self-test that does not let go ----------------------------------------
# stubborn [VAR]: an owner's upgrade while such a self-test holds the lock,
# with that variable set for the stub.
stubborn() {
    new_root a
    mark_remapped
    hold; echo "$HOLDER" > "$BOXMUNGE_ROOT/main-pid"
    (export STUBBORN=1 "${1:-STUBBORN}=1"; PATH="$IMPATIENT:$FAILVISUDO:$PATH" run_shim target 1.2.3
     printf '%s' "$RC" > "$BOXMUNGE_ROOT/rc"; printf '%s' "$OUT" > "$BOXMUNGE_ROOT/out")
    RC="$(cat "$BOXMUNGE_ROOT/rc")"; OUT="$(cat "$BOXMUNGE_ROOT/out")"
}

stubborn
expect 1 "failed visudo" "an upgrade goes ahead after it killed the self-test"
expect_stopped "an upgrade that has to kill"
killed && [[ "$(grep -c "killing it" <<< "$OUT")" == 1 ]] \
    && pass "it kills the whole service, and says so in one line" || fail "no kill: $OUT $(calls)"
[[ "$(calls | grep -E 'flock -w|systemctl (stop --no|kill)' | cut -d' ' -f1-3)" == \
   $'systemctl stop --no-block\nflock -w 90\nsystemctl kill --signal=SIGKILL\nflock -w 30' ]] \
    && pass "it waits 90 seconds before the kill and 30 after" || fail "order: $(calls)"
cleared && pass "the kill's failed state is cleared too" || fail "not cleared: $(calls)"
let_go

# Another command took the lock when the self-test let go of it.
stubborn TAKEN
expect 1 "another process holds upgrade.lock now" "a lock another command took is a refusal that says so"
killed && fail "killed when the self-test no longer held the lock" || pass "nothing is killed for another holder"
cleared && pass "and the stopped self-test is not left failed" || fail "not cleared: $(calls)"
let_go

stubborn UNKILLABLE
expect 1 "still holds upgrade.lock after it was killed" "a lock held after the kill is a plain refusal"
[[ "$OUT" != *visudo* ]] && pass "and nothing was changed" || fail "went on: $OUT"
cleared && fail "cleared a self-test that still runs" || pass "nothing is cleared while it runs"
let_go

# --- clearing the failed state -------------------------------------------------
for var in NO_RESET RESTARTED; do
    new_root a
    mark_remapped
    hold; echo "$HOLDER" > "$BOXMUNGE_ROOT/main-pid"
    export "$var=1"
    PATH="$FAILVISUDO:$PATH" run_shim target 1.2.3
    unset "$var"
    expect 1 "failed visudo" "$var: the upgrade goes ahead"
    if [[ "$var" == NO_RESET ]]; then
        [[ "$OUT" == *"WARN: systemctl reset-failed"* ]] && pass "a failed clearing is said" || fail "said: $OUT"
    else
        cleared && fail "cleared another start's failure" || pass "another start's failure stays"
    fi
    let_go
done

rm -rf "$SELFTEST_SYSTEMCTL" "$IMPATIENT"
finish
