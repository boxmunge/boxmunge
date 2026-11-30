#!/usr/bin/env bash
# tests/shim/test_release_binding.sh — what the shim installs is named, and
# signed, exactly: a version must be X.Y.Z or X.Y.Z-rc.N before anything is
# fetched; cosign is given the exact identity of the requested release's tag,
# so a signature from another release does not verify it; a download that
# fails (a release not published yet) is alerted and never blocklisted; and a
# box on a release candidate keeps its full version (repair-deps, reports).
# Only cosign, curl and the venv are stubbed.
# pass() always returns 0, so "cond && pass || fail" is a safe if/else here.
# shellcheck disable=SC2015,SC2016  # SC2016: stub bodies are literal bash
set -euo pipefail
# shellcheck source=tests/shim/lib.sh
source "$(dirname "$0")/lib.sh"

FIXTURE="$(mktemp -d)"
REAL_PYTHON3="$(command -v python3)"
mkdir -p "$FIXTURE/bin" "$FIXTURE/venv/bin"
stub() {  # stub <path> <bash body>
    printf '#!/usr/bin/env bash\n%s\n' "$2" > "$1"
    chmod +x "$1"
}
stub "$FIXTURE/bin/python3" "if [[ \"\$1 \$2\" == '-m venv' ]]; then mkdir -p \"\$3\"; cp -R '$FIXTURE/venv/bin' \"\$3/\"; exit 0; fi
exec '$REAL_PYTHON3' \"\$@\""
stub "$FIXTURE/bin/curl" 'echo "curl ${@: -1}" >> "$BOXMUNGE_ROOT/calls"; cp "$RELEASE/$(basename "${@: -1}")" "$3"'
# cosign: records its arguments; verifies only the identity of SIGNED_TAG
# (the tag whose release workflow signed the files served), by default the
# tag of the release asked for.
stub "$FIXTURE/bin/cosign" 'echo "cosign $*" >> "$BOXMUNGE_ROOT/calls"
identity=""; prev=""
for a in "$@"; do [[ "$prev" != --certificate-identity ]] || identity="$a"; prev="$a"; done
[[ -n "$identity" ]] || { echo "Error: no exact identity" >&2; exit 1; }
[[ -z "${SIGNED_TAG:-}" || "$identity" == *"@refs/tags/$SIGNED_TAG" ]] \
    || { echo "Error: none of the expected identities matched what was in the certificate" >&2; exit 1; }
exit 0'
stub "$FIXTURE/venv/bin/pip" 'exit 0'
stub "$FIXTURE/venv/bin/boxmunge-server" '[[ "$1" != --version ]] || echo "boxmunge 1.6.0-rc.1"; exit 0'
stub "$FIXTURE/venv/bin/python" 'if [[ "$1" == "-" ]]; then cat >/dev/null; exit 0; fi
case "$2" in
    *write_probation*)
        printf "{\"version\": \"%s\", \"previous_slot\": \"%s\", \"expires_at\": \"'"$SOON"'\"}\n" \
            "$BM_VERSION" "$BM_PREV_SLOT" > "$BOXMUNGE_ROOT/upgrade-state/probation.json" ;;
    *get_build_version*) echo "1.6.0-rc.1" ;;
esac
exit 0'
export PATH="$FIXTURE/bin:$PATH"

# Correctly checksummed releases of 1.5.0 and 1.6.0-rc.1 (1.7.0 is not
# published: no bundle at all).
RELEASE="$(mktemp -d)"
export RELEASE
mkdir -p "$RELEASE/boxmunge/on-server"
for f in requirements-build.txt requirements-tui.txt requirements-mcp.txt; do
    echo "${f%.txt}==1" > "$RELEASE/boxmunge/$f"
done
echo "ops" > "$RELEASE/boxmunge/on-server/OPERATIONS.md"
for v in 1.5.0 1.6.0-rc.1; do
    tar czf "$RELEASE/boxmunge-$v.tar.gz" -C "$RELEASE" boxmunge
    (cd "$RELEASE" && sha256sum "boxmunge-$v.tar.gz") >> "$RELEASE/SHA256SUMS"
done
release_notes "$RELEASE" 1.6.0-rc.1
touch "$RELEASE/SHA256SUMS.sig" "$RELEASE/SHA256SUMS.cert"

ID="https://github.com/boxmunge/boxmunge/.github/workflows/release.yml@refs/tags/v"

# box <installed version> [<--version output>]: slot a live; its python
# records blocklist, report (with the source version), alert and log calls.
box() {
    new_root a
    echo "$1" > "$BOXMUNGE_ROOT/config/version"
    mock_server a "[[ \"\$1\" != --version ]] || echo \"boxmunge ${2:-$1}\"; exit 0"
    rm "$BOXMUNGE_ROOT/env-a/bin/python"
    stub "$BOXMUNGE_ROOT/env-a/bin/python" '[[ "$1" != "-" ]] || cat >/dev/null
case "$*" in
    *add_to_blocklist*) echo "blocklist reason=$BM_REASON" ;;
    *report_failure*) echo "report version=$BM_VERSION from=$BM_FROM_VERSION stage=$BM_STAGE" ;;
    *send_notification*) echo "alert title=$BM_TITLE msg=$BM_MESSAGE" ;;
    -) echo "log level=$BM_LEVEL msg=$BM_MSG" ;;
esac >> "$BOXMUNGE_ROOT/calls"'
    : > "$BOXMUNGE_ROOT/calls"
}
calls() { cat "$BOXMUNGE_ROOT/calls"; }
blocklisted() { grep -q "^blocklist " "$BOXMUNGE_ROOT/calls"; }
reported() { grep -q "^report " "$BOXMUNGE_ROOT/calls"; }
count_of() {
    python3 -c 'import json, os, sys
p = sys.argv[1]
print(json.load(open(p)).get(sys.argv[2], 0) if os.path.exists(p) else 0)' \
        "$BOXMUNGE_ROOT/upgrade-root/download-failures.json" "$1"
}

# --- the exact identity of the requested release --------------------------------

box 1.4.0
run_shim target 1.6.0-rc.1
expect 0 "probation started" "a release candidate installs by name"
grep -qF -- "--certificate-identity ${ID}1.6.0-rc.1 " "$BOXMUNGE_ROOT/calls" \
    && pass "cosign is given the candidate's exact tag identity" || fail "calls: $(calls)"
! grep -q -- "--certificate-identity-regexp" "$BOXMUNGE_ROOT/calls" \
    && pass "no identity regexp reaches cosign" || fail "calls: $(calls)"
drop_root

box 1.4.0
RC=0; OUT="$(SIGNED_TAG=v1.5.0 bash "$SHIM" target 1.6.0-rc.1 2>&1)" || RC=$?
expect 1 "Cosign verification of SHA256SUMS FAILED" "a signature from another release does not verify this release"
! blocklisted && pass "the first such refusal is not blocklisted (as any cosign refusal)" || fail "calls: $(calls)"
drop_root

# --- a version that is no release is refused before any download ---------------

for v in 1.6.0-foo 1.6.0-rc.0 1.6.0-rc1 1.6.0rc1 1.6.0-rc.1.1 1.6.0+abc v1.6.0; do
    box 1.4.0
    for verb in target force-target; do
        run_shim "$verb" "$v"
        expect 1 "Invalid version" "$verb $v is refused"
    done
    for verb in check guide; do
        run_shim "$verb" "$v"
        expect 2 "X.Y.Z or X.Y.Z-rc.N" "$verb $v is refused"
    done
    ! grep -q "^curl " "$BOXMUNGE_ROOT/calls" && ! blocklisted \
        && pass "$v: nothing downloaded or blocklisted" || fail "$v calls: $(calls)"
    drop_root
done

# --- a release that is not published: alerted, never blocklisted ---------------

box 1.4.0
for n in 1 2 3; do
    : > "$BOXMUNGE_ROOT/calls"
    RC=0; OUT="$(bash "$SHIM" run 1.7.0 https://example.invalid/ignored security 2>&1)" || RC=$?
    expect 1 "1.7.0 not blocklisted" "download failure $n fails the upgrade"
    ! blocklisted && ! reported && pass "download failure $n is neither blocklisted nor reported" \
        || fail "calls: $(calls)"
    grep -q "^alert title=boxmunge upgrade failed msg=Could not download release 1.7.0 (bundle_download, $n times in a row)" \
        "$BOXMUNGE_ROOT/calls" && pass "download failure $n is alerted with its count" || fail "calls: $(calls)"
done
[[ "$(count_of 1.7.0)" == 3 ]] && pass "the failures are counted" || fail "count: $(count_of 1.7.0)"
[[ ! -e "$BOXMUNGE_ROOT/env-b" ]] && pass "the standby is dropped" || fail "standby left"
drop_root

box 1.4.0
mkdir -m 0700 "$BOXMUNGE_ROOT/upgrade-root"
echo '{"1.6.0-rc.1": 2}' > "$BOXMUNGE_ROOT/upgrade-root/download-failures.json"
run_shim target 1.6.0-rc.1
expect 0 "probation started" "a verified download installs"
[[ "$(count_of 1.6.0-rc.1)" == 0 ]] && pass "a verified download clears its count" || fail "count: $(count_of 1.6.0-rc.1)"
drop_root

# --- a box on a release candidate ------------------------------------------------

box 1.6.0-rc.1 1.6.0-rc.1+abc1234
stub "$BOXMUNGE_ROOT/env-a/bin/pip" 'exit 0'
run_shim repair-deps
expect 0 "Installed every hash-pinned dependency of 1.6.0-rc.1" "repair-deps works on a candidate box"
grep -qF -- "--certificate-identity ${ID}1.6.0-rc.1 " "$BOXMUNGE_ROOT/calls" \
    && pass "repair-deps verifies the candidate's own signature" || fail "calls: $(calls)"
drop_root

box 1.6.0-rc.1 1.6.0-rc.1+abc1234
rm "$RELEASE/boxmunge/requirements-mcp.txt"
tar czf "$RELEASE/boxmunge-1.5.0.tar.gz" -C "$RELEASE" boxmunge
python3 - "$RELEASE" <<'PY'
import hashlib, sys
d = sys.argv[1]
lines = [l for l in open(f"{d}/SHA256SUMS") if not l.endswith("  boxmunge-1.5.0.tar.gz\n")]
digest = hashlib.sha256(open(f"{d}/boxmunge-1.5.0.tar.gz", "rb").read()).hexdigest()
open(f"{d}/SHA256SUMS", "w").write("".join(lines) + f"{digest}  boxmunge-1.5.0.tar.gz\n")
PY
run_shim force-target 1.5.0
expect 1 "no hash-pinned requirements-mcp.txt" "a failing pre-flight from a candidate box"
grep -qx "report version=1.5.0 from=unknown stage=preflight" "$BOXMUNGE_ROOT/calls" \
    && pass "the fleet report names a candidate source as unknown" || fail "calls: $(calls)"
drop_root

rm -rf "$FIXTURE" "$RELEASE"
finish
