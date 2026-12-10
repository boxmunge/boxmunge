#!/usr/bin/env bash
# tests/shim/test_failure_report.sh — the failure report carries the bare
# from-version (unknown for a pre-release) and the reason, is never sent for
# a pre-release, and can never reach the production service.
# pass() always returns 0, so "cond && pass || fail" is a safe if/else here.
# shellcheck disable=SC2015,SC2016  # SC2016: mock bodies are literal bash
set -euo pipefail
# shellcheck source=tests/shim/lib.sh
source "$(dirname "$0")/lib.sh"

# A release whose bundle fails its checksum (a pre-flight failure that is
# reported); a download that fails is not reported (test_release_binding.sh).
UPGRADEBIN="$(mktemp -d)"
RELEASE="$(mktemp -d)"
export RELEASE
for v in 1.5.0 1.5.0-rc.1; do
    echo "not the signed bundle" > "$RELEASE/boxmunge-$v.tar.gz"
    echo "$(printf '0%.0s' {1..64})  boxmunge-$v.tar.gz" >> "$RELEASE/SHA256SUMS"
done
touch "$RELEASE/SHA256SUMS.sig" "$RELEASE/SHA256SUMS.cert"
printf '#!/usr/bin/env bash\ncp "$RELEASE/$(basename "${@: -1}")" "$3"\n' > "$UPGRADEBIN/curl"
printf '#!/usr/bin/env bash\nexit 0\n' > "$UPGRADEBIN/cosign"
chmod +x "$UPGRADEBIN"/*
export PATH="$UPGRADEBIN:$PATH"

[[ "$BOXMUNGE_VERSION_CHECK_URL" == http://127.0.0.1:* ]] \
    && pass "tests point the service at a local address" \
    || fail "BOXMUNGE_VERSION_CHECK_URL is '$BOXMUNGE_VERSION_CHECK_URL'; the tests could reach production"

# box <installed> <--version output>: the active venv's python records what
# the shim hands report_failure.
box() {
    new_root a
    mark_remapped
    echo "$1" > "$BOXMUNGE_ROOT/config/version"
    mock_server a "echo \"boxmunge $2\""
    rm "$BOXMUNGE_ROOT/env-a/bin/python"
    printf '%s\n' '#!/usr/bin/env bash' \
        'if [[ "$1" == "-c" && "$2" == *report_failure* ]]; then echo "report|$BM_VERSION|$BM_FROM_VERSION|$BM_STAGE|$BM_DETAIL" >> "$BOXMUNGE_ROOT/calls"; fi' \
        'exit 0' > "$BOXMUNGE_ROOT/env-a/bin/python"
    chmod +x "$BOXMUNGE_ROOT/env-a/bin/python"
}

box 1.4.0 1.4.0+abc1234
run_shim target 1.5.0
expect 1 "Checksum verification FAILED" "a bad checksum aborts the upgrade"
[[ "$(cat "$BOXMUNGE_ROOT/calls" 2>/dev/null)" == *"report|1.5.0|1.4.0|preflight|preflight_failed: checksum_mismatch"* ]] \
    && pass "report carries the bare from-version and the reason" \
    || fail "report args: $(cat "$BOXMUNGE_ROOT/calls" 2>/dev/null)"
drop_root

# The service takes releases only: a candidate source is sent as unknown, and
# a candidate's own failure is not reported.
box 1.4.0-rc.1 1.4.0-rc.1+abc1234
run_shim target 1.5.0
[[ "$(cat "$BOXMUNGE_ROOT/calls" 2>/dev/null)" == *"report|1.5.0|unknown|preflight|"* ]] \
    && pass "a candidate source is reported as unknown" \
    || fail "report args: $(cat "$BOXMUNGE_ROOT/calls" 2>/dev/null)"
drop_root
box 1.4.0 1.4.0
run_shim target 1.5.0-rc.1
expect 1 "Not reporting the failure of the pre-release 1.5.0-rc.1" "a candidate's failure is not reported"
[[ ! -s "$BOXMUNGE_ROOT/calls" ]] && pass "nothing reaches the fleet service" \
    || fail "report args: $(cat "$BOXMUNGE_ROOT/calls")"
drop_root

# A report that cannot be sent warns on stderr but never changes the outcome.
new_root a
mark_remapped
echo "1.4.0" > "$BOXMUNGE_ROOT/config/version"
mock_server a 'echo "boxmunge 1.4.0"'
rm "$BOXMUNGE_ROOT/env-a/bin/python"
printf '#!/usr/bin/env bash\n[[ -z "${BM_DETAIL+x}" ]] || exit 1\nexit 0\n' > "$BOXMUNGE_ROOT/env-a/bin/python"
chmod +x "$BOXMUNGE_ROOT/env-a/bin/python"
run_shim target 1.5.0
expect 1 "the upgrade failure report could not be sent" "an unsendable report is announced, and the upgrade still fails cleanly"
drop_root

rm -rf "$UPGRADEBIN" "$RELEASE"
finish
