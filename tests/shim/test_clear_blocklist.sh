#!/usr/bin/env bash
# tests/shim/test_clear_blocklist.sh — `clear-blocklist <version>`: deploy may run it
# (sudo -n), so it takes exactly one semver, says plainly when there is nothing to
# clear, and forgets one entry without touching the others.
# pass() always returns 0, so "cond && pass || fail" is a safe if/else here.
# shellcheck disable=SC2015
set -euo pipefail
# shellcheck source=tests/shim/lib.sh
source "$(dirname "$0")/lib.sh"

BL() { echo "$BOXMUNGE_ROOT/upgrade-state/blocklist.json"; }
two='{"1.5.0": {"reason": "apply", "failed_at": "x"}, "1.6.0": {"reason": "apply", "failed_at": "x"}}'

new_root a
# Slot a's python stands in for remove_from_blocklist (tested in tests/test_upgrade_state*):
# it drops $BM_VERSION from the blocklist file, as the real one does.
printf '%s\n' '#!/usr/bin/env bash' \
    "exec $(printf %q "$REAL_PYTHON3_FOR_VENV") -c '
import json, os
p = os.environ[\"BOXMUNGE_ROOT\"] + \"/upgrade-state/blocklist.json\"
d = json.load(open(p)); d.pop(os.environ[\"BM_VERSION\"], None); json.dump(d, open(p, \"w\"))' " \
    > "$BOXMUNGE_ROOT/env-a/bin/python"
printf '%s\n' "$two" > "$(BL)"
before="$(cat "$(BL)")"
run_shim clear-blocklist 1.5.0 1.6.0
expect 1 "Usage: boxmunge-upgrade clear-blocklist <version>" "extra arguments are refused"
run_shim clear-blocklist
expect 1 "Usage: boxmunge-upgrade clear-blocklist <version>" "no argument is refused"
run_shim clear-blocklist "1.5.0 1.6.0"
expect 1 "Invalid version" "a non-semver word is refused"
[[ "$(cat "$(BL)")" == "$before" ]] && pass "refusals leave the blocklist alone" \
    || fail "blocklist changed by a refusal: $(cat "$(BL)")"

run_shim clear-blocklist 1.7.0
expect 0 "Version 1.7.0 is not blocklisted on this box; its failure counts were reset." "a version not listed is said so"
[[ "$(cat "$(BL)")" == "$before" ]] && pass "clearing an unlisted version leaves the blocklist alone" \
    || fail "blocklist changed: $(cat "$(BL)")"

run_shim clear-blocklist 1.5.0
expect 0 "Cleared 1.5.0 from blocklist" "a listed version is cleared"
grep -q '1.5.0' "$(BL)" && fail "1.5.0 still listed: $(cat "$(BL)")" || pass "1.5.0 is gone from the blocklist"
grep -q '1.6.0' "$(BL)" && pass "the other entry is kept" || fail "1.6.0 lost: $(cat "$(BL)")"
drop_root

finish
