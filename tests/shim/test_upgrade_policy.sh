#!/usr/bin/env bash
# tests/shim/test_upgrade_policy.sh — A-06: deploy's sudo rule and what each
# shim entry point may install.
# pass() always returns 0, so "cond && pass || fail" is a safe if/else here.
# shellcheck disable=SC2015,SC2016  # SC2016: mock bodies are literal bash
set -euo pipefail
# shellcheck source=tests/shim/lib.sh
source "$(dirname "$0")/lib.sh"

# run_past_policy <args...>: run the shim with a visudo that rejects everything,
# so an accepted request stops at the sudoers step instead of downloading.
run_past_policy() { PATH="$FAILVISUDO:$PATH" run_shim "$@"; }

blocklist() { printf '{"%s": {"reason": "apply", "failed_at": "x"}}\n' "$1" \
    > "$BOXMUNGE_ROOT/upgrade-state/blocklist.json"; }

# --- the sudoers rule -----------------------------------------------------

new_root a
run_shim install-sudoers
expect 0 "Wrote deploy sudo rule" "install-sudoers writes the rule"
shim="$BOXMUNGE_ROOT/bin/boxmunge-upgrade"
# The exact paths and argument patterns of every entry, named by an alias that
# carries its own env_reset, !setenv and secure_path.
signer="$BOXMUNGE_ROOT/bin/boxmunge-backup-sign"
shim_entries="$shim auto, $shim target *, $shim repair-deps, $shim check *, $shim guide *, $shim clear-blocklist *"
consent="$BOXMUNGE_ROOT/bin/boxmunge-consent-snapshot"
appkeys="$BOXMUNGE_ROOT/bin/boxmunge-app-keys"
identity="$BOXMUNGE_ROOT/bin/boxmunge-identity"
ui="$BOXMUNGE_ROOT/bin/boxmunge-ui"
patch="$BOXMUNGE_ROOT/bin/boxmunge-docker-patch"
access="$BOXMUNGE_ROOT/bin/boxmunge-access"
entries="$shim_entries, $signer check, $signer sign *, $consent publish *, $consent remove *, $appkeys ensure *, $identity *, $ui enable *, $ui theme install *, $ui theme remove *, $patch now, $access request *, $access issue *, $access revoke *"
defaults='Defaults!BOXMUNGE_DEPLOY_CMDS env_reset, !setenv, secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"'
expected_rule="Cmnd_Alias BOXMUNGE_DEPLOY_CMDS = $entries
$defaults
deploy ALL=(root) NOPASSWD: BOXMUNGE_DEPLOY_CMDS"
rules="$(grep -v '^#' "$BOXMUNGE_SUDOERS_FILE")"
[[ "$rules" == "$expected_rule" ]] && pass "sudoers grants exactly auto, target, repair-deps, check, guide, clear-blocklist, the signer's check and sign, consent publish and remove, app-keys ensure, identity, ui enable, ui theme install and remove, docker-patch now, and access request, issue and revoke" \
    || fail "unexpected sudoers rule: $rules"
# Every NOPASSWD command is the alias the Defaults line covers, nothing else.
nopasswd="$(grep 'NOPASSWD:' "$BOXMUNGE_SUDOERS_FILE" | sed 's/.*NOPASSWD:[[:space:]]*//')"
[[ "$nopasswd" == "BOXMUNGE_DEPLOY_CMDS" ]] && pass "every NOPASSWD command is covered by the Defaults alias" \
    || fail "NOPASSWD commands outside the Defaults alias: $nopasswd"
# The shim finds cosign on PATH: secure_path must keep its directory.
cosign_dir="$(sed -n 's/^COSIGN_BIN="\(.*\)\/cosign"$/\1/p' "$REPO_DIR/bootstrap/cosign.sh")"
[[ -n "$cosign_dir" && ":$(sed 's/.*secure_path="\(.*\)"$/\1/' <<<"$defaults"):" == *":$cosign_dir:"* ]] \
    && pass "secure_path keeps $cosign_dir, where cosign is" || fail "secure_path lacks cosign's directory '$cosign_dir'"
for forbidden in "upgrade run" "check-probation" "force-target" "install-sudoers" "_check-run"; do
    grep -v "^#" "$BOXMUNGE_SUDOERS_FILE" | grep -q -- "$forbidden" && fail "sudoers mentions $forbidden" \
        || pass "sudoers does not grant $forbidden"
done
mode="$(stat -c %a "$BOXMUNGE_SUDOERS_FILE" 2>/dev/null || stat -f %Lp "$BOXMUNGE_SUDOERS_FILE")"
[[ "$mode" == "440" ]] && pass "sudoers file is 0440" || fail "sudoers file mode is $mode"
if [[ -n "$REAL_VISUDO" ]]; then
    "$REAL_VISUDO" -cf "$BOXMUNGE_SUDOERS_FILE" >/dev/null && pass "visudo -cf accepts the rule" \
        || fail "visudo -cf rejects the rule"
else
    echo "SKIP: visudo not installed; rule text checked only"
fi
run_shim install-sudoers
expect 0 "" "install-sudoers is idempotent"
[[ "$OUT" != *"Wrote"* ]] && pass "unchanged rule is not rewritten" || fail "unchanged rule rewritten"

# The rule the previous release wrote (no alias, no Defaults) is replaced on
# the next install-sudoers, which every upgrade runs, and only once.
rm -f "$BOXMUNGE_SUDOERS_FILE"
printf '%s\n' "# Managed by boxmunge-upgrade install-sudoers; rewritten on every install and upgrade." \
    "deploy ALL=(root) NOPASSWD: $shim_entries" > "$BOXMUNGE_SUDOERS_FILE"
chmod 0440 "$BOXMUNGE_SUDOERS_FILE"
run_shim install-sudoers
expect 0 "Wrote deploy sudo rule" "install-sudoers replaces the previous release's rule"
[[ "$(grep -v '^#' "$BOXMUNGE_SUDOERS_FILE")" == "$expected_rule" ]] && pass "previous rule rewritten with its Defaults" \
    || fail "previous rule not rewritten: $(cat "$BOXMUNGE_SUDOERS_FILE")"
run_shim install-sudoers
[[ "$RC" -eq 0 && "$OUT" != *"Wrote"* ]] && pass "the rewritten rule is left alone after" || fail "rewritten again: $OUT"

# The 0.12.3 rule (the alias and its Defaults, without the backup signer)
# gains the signer's two entries in the same alias, under the same Defaults.
rm -f "$BOXMUNGE_SUDOERS_FILE"
printf '%s\n' "# Managed by boxmunge-upgrade install-sudoers; rewritten on every install and upgrade." \
    "Cmnd_Alias BOXMUNGE_DEPLOY_CMDS = $shim_entries" "$defaults" \
    "deploy ALL=(root) NOPASSWD: BOXMUNGE_DEPLOY_CMDS" > "$BOXMUNGE_SUDOERS_FILE"
chmod 0440 "$BOXMUNGE_SUDOERS_FILE"
run_shim install-sudoers
expect 0 "Wrote deploy sudo rule" "install-sudoers adds the signer to the 0.12.3 rule"
[[ "$(grep -v '^#' "$BOXMUNGE_SUDOERS_FILE")" == "$expected_rule" ]] && pass "the signer joins the alias" \
    || fail "0.12.3 rule not rewritten: $(cat "$BOXMUNGE_SUDOERS_FILE")"

# The shim runs with umask 022 whatever its caller's (visudo, run by the
# shim, reports the umask it inherited).
UMASKBIN="$(mktemp -d)"
printf '#!/usr/bin/env bash\numask > "%s/seen"\n' "$UMASKBIN" > "$UMASKBIN/visudo"
chmod +x "$UMASKBIN/visudo"
for caller in 077 000; do
    rm -f "$BOXMUNGE_SUDOERS_FILE" "$UMASKBIN/seen"
    (umask "$caller"; PATH="$UMASKBIN:$PATH" run_shim install-sudoers)
    [[ "$(cat "$UMASKBIN/seen" 2>/dev/null)" == 0022 ]] && pass "caller umask $caller: the shim runs with 022" \
        || fail "caller umask $caller: the shim ran with $(cat "$UMASKBIN/seen" 2>/dev/null)"
done
rm -rf "$UMASKBIN"

# An older, wider rule is tightened.
rm -f "$BOXMUNGE_SUDOERS_FILE"
echo "deploy ALL=(root) NOPASSWD: $BOXMUNGE_ROOT/bin/boxmunge-upgrade" > "$BOXMUNGE_SUDOERS_FILE"
run_shim install-sudoers
expect 0 "Wrote deploy sudo rule" "install-sudoers replaces a wide legacy rule"
[[ "$(grep -v '^#' "$BOXMUNGE_SUDOERS_FILE")" == "$expected_rule" ]] && pass "legacy rule tightened" \
    || fail "legacy rule not tightened"

# A rule visudo rejects is never installed.
rm -f "$BOXMUNGE_SUDOERS_FILE"
echo "legacy" > "$BOXMUNGE_SUDOERS_FILE"
PATH="$FAILVISUDO:$PATH" run_shim install-sudoers
expect 1 "failed visudo" "install-sudoers refuses a rule visudo rejects"
[[ "$(cat "$BOXMUNGE_SUDOERS_FILE")" == "legacy" ]] && pass "rejected rule leaves the old file" \
    || fail "rejected rule replaced the old file"
compgen -G "$BOXMUNGE_ROOT/sudoers.d/.boxmunge-deploy.*" >/dev/null && fail "temp sudoers file left behind" \
    || pass "no temp sudoers file left behind"
drop_root

# --- target (reachable by deploy) ----------------------------------------

new_root a
echo "1.4.0" > "$BOXMUNGE_ROOT/config/version"
run_shim target 1.5.0 --force
expect 1 "Usage: boxmunge-upgrade target" "target refuses extra arguments"
run_shim target "1.5.0 --force"
expect 1 "Invalid version" "target refuses a version with embedded words"
run_shim target 1.3.9
expect 1 "Refusing to downgrade from 1.4.0 to 1.3.9" "target refuses a downgrade"
[[ "$OUT" == *"force-target 1.3.9"* ]] && pass "downgrade refusal names the operator override" \
    || fail "downgrade refusal lacks the override hint"
run_shim target 1.4.0-rc.1
expect 1 "Refusing to downgrade" "target refuses a pre-release of the installed version"
blocklist 1.5.0
run_shim target 1.5.0
expect 1 "is blocklisted" "target refuses a blocklisted version"
rm "$BOXMUNGE_ROOT/upgrade-state/blocklist.json"
run_past_policy target 1.5.0
expect 1 "failed visudo" "target accepts a newer version"
run_past_policy target 1.4.0
expect 1 "failed visudo" "target accepts reinstalling the installed version"
echo "1.4.0-rc.2" > "$BOXMUNGE_ROOT/config/version"
run_past_policy target 1.4.0-rc.10
expect 1 "failed visudo" "pre-release identifiers compare numerically"
run_past_policy target 1.4.0
expect 1 "failed visudo" "a release outranks its pre-releases"
rm "$BOXMUNGE_ROOT/config/version"
run_shim target 1.5.0
expect 1 "No installed version" "target refuses when the installed version is unknown"
drop_root

# --- check and guide (reachable by deploy) ---------------------------------
# Exactly one semver argument, checked before anything else: sudo's `check *`
# and `guide *` would otherwise let extra words through.

new_root a
echo "1.4.0" > "$BOXMUNGE_ROOT/config/version"
for verb in check guide; do
    for args in "" "1.5.0 --force" "1.5.0 1.6.0" "1.5.0;id" "../1.5.0"; do
        # shellcheck disable=SC2086  # the words are the point
        run_shim "$verb" $args
        expect 2 "Usage: boxmunge-upgrade $verb <version>" "$verb refuses arguments '$args' (exit 2)"
    done
done
[[ ! -e "$BOXMUNGE_ROOT/upgrade-root" ]] && pass "a usage error touches nothing" \
    || fail "a usage error made $(ls -A "$BOXMUNGE_ROOT/upgrade-root")"
run_shim _check-run 1.5.0
expect 1 "Usage: boxmunge-upgrade _check-run <version> <installed>" "_check-run takes exactly two versions"
run_shim _check-run 1.5.0 1.4.0
expect 1 "holds no checked release; run: boxmunge-upgrade check 1.5.0" "_check-run alone, with no check, refuses"
drop_root

# --- force-target (operator only) ----------------------------------------

new_root a
echo "1.4.0" > "$BOXMUNGE_ROOT/config/version"
blocklist 1.3.0
run_past_policy force-target 1.3.0
expect 1 "failed visudo" "force-target installs a blocklisted older version"
[[ "$OUT" == *"operator override"* ]] && pass "force-target logs the override" \
    || fail "force-target did not log the override"
run_shim force-target "../../x"
expect 1 "Invalid version" "force-target still requires semver"
run_shim force-target 1.3.0 extra
expect 1 "Usage: boxmunge-upgrade force-target" "force-target refuses extra arguments"
drop_root

# --- run (auto-update timer) ---------------------------------------------

new_root a
echo "1.4.0" > "$BOXMUNGE_ROOT/config/version"
run_shim run '1.5.0$(id)' https://example.com/x feature
expect 1 "Invalid version" "run requires semver"
blocklist 1.5.0
run_shim run 1.5.0 https://example.com/x feature
expect 0 "blocklisted, skipping" "run skips a blocklisted version"
run_shim run 1.3.0 https://example.com/x feature
expect 1 "Refusing to downgrade" "run refuses a downgrade"
drop_root

# --- auto and clear-blocklist --------------------------------------------

new_root a
run_shim auto extra
expect 1 "Usage: boxmunge-upgrade auto" "auto refuses arguments"
mock_server a 'echo "{\"action\": \"upgrade\", \"version\": \"1.0.0;id\", \"url\": \"x\"}"'
run_shim auto
expect 1 "Invalid version" "auto refuses a malformed discovered version"
# discovery answers <json>: _discover-update prints it. Slot a's python records
# what the shim puts in the operational log (bm_log), as "bm_log <level> <msg>".
answers() { printf '%s' "$1" > "$BOXMUNGE_ROOT/answer"; mock_server a 'cat "$BOXMUNGE_ROOT/answer"'; }
printf '%s\n' '#!/usr/bin/env bash' \
    'if [[ "$1" == "-" ]]; then cat >/dev/null; echo "bm_log $BM_LEVEL $BM_MSG" >> "$BOXMUNGE_ROOT/calls"; exit 0; fi' \
    "exec $(printf %q "$REAL_PYTHON3_FOR_VENV") \"\$@\"" > "$BOXMUNGE_ROOT/env-a/bin/python"
# One parse of the answer: a line break cannot move a word into the next field.
answers '{"action": "upgrade", "version": "1.5.0\nsecurity"}'
run_shim auto
expect 1 "FATAL: _discover-update gave an answer the shim cannot read (a line break in its action, version or class" \
    "auto refuses a line break in a field"
answers '{"action": "error", "message": "feed down\nretry later"}'
run_shim auto
expect 1 "FATAL: Discovery error: feed down
retry later" "auto reports discovery's error message whole"
answers '{"action": "error", "message": "feed \u001b[2Jdown\u0007 now"}'
run_shim auto
expect 1 "FATAL: Discovery error: feed [2Jdown now" "auto drops control characters from discovery's error message"
for empty in '""' null '"  "'; do
    answers "{\"action\": \"error\", \"message\": $empty}"
    run_shim auto
    expect 1 "FATAL: Discovery error: (no message given)" "auto reports an error with message $empty"
done
answers '{"action": "error"}'
run_shim auto
expect 1 "FATAL: Discovery error: (no message given)" "auto reports an error with no message"
answers '{"action": "blocklisted", "message": ""}'
run_shim auto
expect 0 "blocklisted on this box" "an empty last field does not cut the answer short"
rm -f "$BOXMUNGE_ROOT/calls"
for bad in '{"action": "upgrade"}|an upgrade with no version' \
           '{"action": "upgrade", "version": null}|an upgrade with no version' \
           '{"action": "upgrade", "version": "1.5.0\rsecurity"}|a line break in its action' \
           'not json|Expecting value' \
           '["upgrade", "1.5.0"]|a JSON list, not an object' \
           '|Expecting value' \
           '{"action": 3}|its action, version and class must be strings'; do
    answers "${bad%%|*}"
    run_shim auto
    expect 1 "FATAL: _discover-update gave an answer the shim cannot read (${bad#*|}" \
        "auto refuses a malformed answer: ${bad%%|*}"
    [[ "$OUT" != *Traceback* ]] && pass "no traceback for ${bad%%|*}" \
        || fail "a traceback for ${bad%%|*}: $OUT"
done
[[ "$(grep -c "^bm_log error _discover-update gave an answer the shim cannot read" \
        "$BOXMUNGE_ROOT/calls")" == 7 ]] && pass "each malformed answer reaches the operational log" \
    || fail "malformed answers were not all logged: $(cat "$BOXMUNGE_ROOT/calls" 2>/dev/null)"
rm -f "$BOXMUNGE_ROOT/calls"
mock_python a
# Python's stderr is never read as a field: a python3 that warns there still parses.
WARNPY="$(mktemp -d)"
printf '%s\n' '#!/usr/bin/env bash' 'echo "DeprecationWarning: something" >&2' \
    "exec $(printf %q "$REAL_PYTHON3_FOR_VENV") \"\$@\"" > "$WARNPY/python3"
chmod +x "$WARNPY/python3"
answers '{"action": "up_to_date"}'
PATH="$WARNPY:$PATH" run_shim auto
expect 0 "Already on latest version" "a warning on the parser's stderr is not read as the action"
# The release class discovery gives names the success alert; anything else stops.
mock_server a 'echo "{\"action\": \"upgrade\", \"version\": \"1.5.0\", \"url\": \"x\", \"class\": \"urgent\"}"'
run_shim auto
expect 1 "Unknown release class 'urgent' for 1.5.0" "auto refuses an unknown discovered release class"
mock_server a 'echo "{\"action\": \"upgrade\", \"version\": \"1.5.0\", \"url\": \"x\", \"class\": \"security\"}"'
mark_remapped
PATH="$FAILVISUDO:$PATH" run_shim auto
expect 1 "failed visudo" "auto passes a known release class through to the upgrade"
run_shim run 1.5.0 https://example.com/x security extra
expect 1 "Usage: boxmunge-upgrade run <version> <url> <class>" "run refuses extra arguments"
run_shim run 1.5.0 https://example.com/x
expect 1 "Usage: boxmunge-upgrade run <version> <url> <class>" "run requires the release class"
run_shim clear-blocklist "1.0.0' or '1"
expect 1 "Invalid version" "clear-blocklist requires semver"
mock_server a 'echo "$*" >> "$BOXMUNGE_ROOT/calls"; echo "{\"action\": \"up_to_date\"}"'
PATH="$BUSYLOCK:$PATH" run_shim auto
expect 1 "Another upgrade is in progress" "auto refuses while upgrade.lock is held"
# The one call allowed asks systemd whether the weekly self-test is the holder.
! grep -qv '^systemctl show boxmunge-self-test.service ' "$BOXMUNGE_ROOT/calls" \
    && pass "auto takes upgrade.lock before discovery" \
    || fail "auto ran discovery without the lock"
drop_root

# --- install.sh delegates to the shim ------------------------------------

grep -q 'bin/boxmunge-upgrade" install-sudoers' "$REPO_DIR/install.sh" \
    && pass "install.sh writes the sudo rule through install-sudoers" \
    || fail "install.sh does not call install-sudoers"
grep -q 'NOPASSWD' "$REPO_DIR/install.sh" && fail "install.sh carries its own sudo rule" \
    || pass "install.sh carries no sudo rule of its own"

finish
