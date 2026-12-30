# shellcheck shell=bash
# release.sh — release bundles: fetching one and verifying its signature and
# checksum, the hash-pinned requirements a slot is built from, how an upgrade
# fails before its swap (preflight_fail and the failures that are the box's
# doing, not the release's), and repair-deps, which installs the requirements
# into the live slot.
# Part of boxmunge-upgrade (runs as root); scripts/build-shim.py inlines it into
# the shim that releases ship.

# Cosign verification pins. The release workflow keyless-signs SHA256SUMS via
# Sigstore's Fulcio + Rekor. We pin the OIDC issuer and the workflow identity
# so a signature from any other workflow (or any other repo) is rejected: only
# release.yml of this repository, run on the tag of the very release asked
# for, vX.Y.Z or, for a release candidate, vX.Y.Z-rc.N. Never a branch, a pull
# request, another tag, or another release's tag: a signature from another
# release does not verify this one, so its SHA256SUMS (and so its
# upgrade-notes.json) cannot be served under this release's name. The regexp
# is the pin every identity built must match (the client pins the same);
# cosign is given the exact identity. Shims before release candidates pin
# vX.Y.Z alone, so they refuse a candidate's signature.
COSIGN_CERT_IDENTITY_REGEXP='^https://github\.com/boxmunge/boxmunge/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[1-9][0-9]*)?$'
# What a release a box installs is named: X.Y.Z, or X.Y.Z-rc.N (rc.1 up).
# The grammar of src/boxmunge/release_version.py: no leading zeros, bounded.
RELEASE_RE='^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})(-rc\.[1-9][0-9]{0,3})?$'
COSIGN_IDENTITY_PREFIX='https://github.com/boxmunge/boxmunge/.github/workflows/release.yml@refs/tags/v'
COSIGN_OIDC_ISSUER='https://token.actions.githubusercontent.com'

# verify_release_signature <download_dir> <version>
#
# Verifies $download_dir/SHA256SUMS against $download_dir/SHA256SUMS.sig with
# certificate $download_dir/SHA256SUMS.cert, pinning the certificate identity
# to this repo's release workflow on tag v<version> exactly. <version> must
# be a release or a release candidate (RELEASE_RE).
#
# Hard-requires cosign on PATH; aborts noisily if missing. Returns 0 on success
# and non-zero on any failure (a version that is no release, cosign missing,
# signature/cert files missing, verification failed), with COSIGN_REASON
# saying why: cosign's own error output, as cosign_reason cleans it.
COSIGN_REASON=""
verify_release_signature() {
    local download_dir="${1:?usage: verify_release_signature <download_dir> <version>}"
    local version="${2:?usage: verify_release_signature <download_dir> <version>}" identity
    if [[ ! "$version" =~ $RELEASE_RE ]]; then
        COSIGN_REASON="the requested version is not a release X.Y.Z or a release candidate X.Y.Z-rc.N"
        return 1
    fi
    identity="${COSIGN_IDENTITY_PREFIX}${version}"
    if [[ ! "$identity" =~ $COSIGN_CERT_IDENTITY_REGEXP ]]; then
        COSIGN_REASON="the signing identity $identity is outside the pinned release identity"
        return 1
    fi
    cosign_verify_identity "$download_dir" "$identity"
}

# cosign_verify_identity <download_dir> <identity>: the cosign check itself,
# for exactly <identity> and the pinned issuer (verify_release_signature;
# the cosign rehearsal runs it with its own identity).
cosign_verify_identity() {
    local download_dir="$1" identity="$2"
    if ! command -v cosign >/dev/null 2>&1; then
        COSIGN_REASON="cosign is not installed"
        log "ERROR: cosign required for upgrade verification but not installed."
        log "       Re-run install.sh on this host, or install cosign manually."
        return 1
    fi
    local sums="$download_dir/SHA256SUMS"
    local sig="$download_dir/SHA256SUMS.sig"
    local cert="$download_dir/SHA256SUMS.cert"
    if [[ ! -f "$sig" || ! -f "$cert" ]]; then
        COSIGN_REASON="the release has no SHA256SUMS.sig or SHA256SUMS.cert"
        log "ERROR: cosign signature/certificate not found in release artifacts"
        log "       missing: $([[ -f "$sig" ]] || echo "SHA256SUMS.sig") $([[ -f "$cert" ]] || echo "SHA256SUMS.cert")"
        return 1
    fi
    local err rc=0
    err="$(cosign verify-blob \
        --certificate-identity "$identity" \
        --certificate-oidc-issuer "$COSIGN_OIDC_ISSUER" \
        --signature "$sig" \
        --certificate "$cert" \
        "$sums" 2>&1 >/dev/null)" || rc=$?
    [[ "$rc" -ne 0 ]] || return 0
    COSIGN_REASON="$(cosign_reason "$rc" "$err")"
    return 1
}

# cosign_reason <exit code> <stderr>: cosign's error output as one line of
# printable ASCII, cut to 300 characters. It goes into the log, an alert and
# the fleet failure report, so no control character or escape reaches them:
# line breaks and tabs become spaces, anything else unprintable a '?'. The
# warnings cosign 3 prints first for the detached flags are left out, so the
# error itself fits in the 200 characters a failure report carries.
cosign_reason() {
    local reason
    reason="$(printf '%s\n' "${2:0:4096}" | { grep -v '^Flag --[a-z-]* has been deprecated' || true; } \
        | LC_ALL=C tr '\n\r\t' '   ' | LC_ALL=C tr -c '[:print:]' '?' | LC_ALL=C tr -s ' ')"
    reason="${reason# }"
    reason="${reason% }"
    reason="${reason:-cosign exited $1 and said nothing}"
    printf '%s' "${reason:0:300}"
}

# preflight_fail <version> <from_version> <blocklist_reason> <message> [stage] [detail]
#
# Abort before the slot swap: drop the half-built standby venv, blocklist
# the version so auto-update stops retrying it, and report the failure, with
# <detail> (by default the blocklist reason) as the report's reason.
preflight_fail() {
    log "$4"
    remove_slot "$(standby_slot)"
    add_blocklist "$1" "$3"
    report_failure "$1" "$2" "${5:-preflight}" "${6:-$3}"
    exit 1
}

# dependency_install_failed <version> <from_version>: pip could not install
# the bundle's hash-pinned dependencies. That is rarely the release's fault
# (a network blip, the disk filling mid-install), so, as for an interrupted
# upgrade, the first failure of a version is not blocklisted or reported to
# the fleet service and auto-update retries it; a second in a row is.
dependency_install_failed() {
    local version="$1" from_version="$2" count
    count=$(( $(pip_failures "$version") + 1 ))
    pip_failures "$version" "$count"
    [[ "$count" -lt 2 ]] || preflight_fail "$version" "$from_version" "preflight_failed: pip_install_deps" \
        "Failed to install hash-pinned dependencies from bundle ($count times in a row); blocklisting $version"
    log "Failed to install hash-pinned dependencies from bundle; not blocklisted, auto-update will retry $version"
    remove_slot "$(standby_slot)"
    bm_log warn upgrade "dependency install failed" "{\"version\": \"$version\", \"failures\": $count}"
    send_notification "boxmunge upgrade failed" "Could not install the dependencies of $version (not blocklisted; auto-update will retry it)"
    exit 1
}

# stash_failed <version> <output>: the platform stash was refused (a symlink
# it cannot hold) or failed (a full disk) before anything changed. That is the
# box's doing, not the release's, so the version is not blocklisted or
# reported; the standby is dropped and the operator alerted, so an unattended
# auto-update stopping here every run is seen.
stash_failed() {
    local version="$1" output="$2"
    log "Stash creation failed, aborting; $version not blocklisted: $output"
    remove_slot "$(standby_slot)"
    bm_log error upgrade "upgrade to $version aborted before any change: stash creation failed: $output" \
        "{\"version\": \"$version\"}"
    send_notification "boxmunge upgrade failed" \
        "The platform stash failed, so the upgrade to $version stopped before changing anything (not blocklisted; auto-update will retry it). Fix this and retry: $output"
    exit 1
}

# extract_failed <version> <message>: the bundle passed its checksum but did
# not extract, so the box failed (a full disk under the download directory),
# not the release: like stash_failed, not blocklisted or reported, and the
# operator is alerted, so an auto-update stopping here every run is seen.
extract_failed() {
    local version="$1" message="$2"
    log "$message; $version not blocklisted"
    remove_slot "$(standby_slot)"
    bm_log error upgrade "upgrade to $version aborted before any change: bundle extract failed" \
        "{\"version\": \"$version\"}"
    send_notification "boxmunge upgrade failed" \
        "The verified bundle of $version did not extract, so the upgrade stopped before changing anything (not blocklisted; auto-update will retry it). Free disk space and retry: $message"
    exit 1
}

# cosign_verify_failed <version> <from_version>: an upgrade's fetch_release
# failed at cosign_verify. A bad signature and an unreachable Sigstore (cosign
# searches Rekor online) look alike, and cosign's error text is not a stable
# interface to tell them apart. So, as for a pip failure, the first refusal of
# a version is alerted and logged with cosign's reason but not blocklisted or
# reported, and auto-update retries it on its next run, with a fresh download;
# a second in a row blocklists and reports it. The count (cosign_failures,
# per version) lives in root-only upgrade-root/, so deploy can neither reset
# nor raise it; a verified signature of that same version clears it
# (fetch_release), and blocklisting forgets it.
cosign_verify_failed() {
    local version="$1" from_version="$2" count
    count=$(( $(cosign_failures "$version") + 1 ))
    if [[ "$count" -ge 2 ]]; then
        cosign_failures "$version" 0
        local detail="preflight_failed: cosign_verify: $COSIGN_REASON"
        preflight_fail "$version" "$from_version" "preflight_failed: cosign_verify" \
            "$FETCH_ERROR ($count times in a row); blocklisting $version" preflight "${detail:0:200}"
    fi
    cosign_failures "$version" "$count"
    log "$FETCH_ERROR; $version not blocklisted: auto-update retries it, and a second failure in a row blocklists it"
    remove_slot "$(standby_slot)"
    bm_log warn upgrade "signature verification of $version failed (not blocklisted; a second failure in a row blocklists it): $COSIGN_REASON" \
        "{\"version\": \"$version\", \"failures\": $count}"
    send_notification "boxmunge upgrade failed" \
        "Cosign could not verify the signature of $version: $COSIGN_REASON (not blocklisted; auto-update retries it, and a second failure in a row blocklists it)"
    exit 1
}

# download_failed <version>: an upgrade's fetch_release could not download
# the bundle or SHA256SUMS (FETCH_STEP bundle_download or checksum_download),
# or gate_prepare its upgrade-notes.json (notes_download, a transfer that
# failed: fetch_notes). That says nothing against the release: it may not
# be published yet (a 404: a version-check service listing it too early),
# or the network failed. So it is never blocklisted or reported to the fleet
# service, however often it repeats (a blocklisted release would stay
# uninstallable once it is published); each failure is counted and logged,
# alerted the first time and then at most once a day (download_failures), and
# auto-update retries it. Once every download of an upgrade has succeeded,
# gate_prepare clears the record (repair-deps, once its own have).
# (A missing signature or certificate of a release whose bundle downloaded is
# a defective release: upgrade_to sends that to cosign_verify_failed.)
download_failed() {
    local version="$1" counted count hours alert
    counted="$(download_failures "$version" record)" || exit 1
    read -r count hours alert <<<"$counted"
    log "$FETCH_ERROR ($FETCH_STEP; $count times in a row, failing for ${hours}h); $version not blocklisted: auto-update retries it"
    remove_slot "$(standby_slot)"
    bm_log warn upgrade "download of $version failed (not blocklisted): $FETCH_ERROR" \
        "{\"version\": \"$version\", \"step\": \"$FETCH_STEP\", \"failures\": $count, \"hours\": $hours}"
    [[ "$alert" != 1 ]] || send_notification "boxmunge upgrade failed" \
        "Could not download release $version ($FETCH_STEP, $count times in a row, failing for ${hours}h): it may not be published yet, or the network failed. Not blocklisted; auto-update retries it, and this alert repeats at most once a day. $FETCH_ERROR"
    exit 1
}

# require_free_space: an upgrade or a repair needs 250MB under BOXMUNGE_ROOT.
# A slot is about 90MB on Debian, MCP included. pip runs with --no-cache-dir,
# so no wheel cache builds up under /root; the rest is headroom for the stash.
require_free_space() {
    local avail_mb
    avail_mb=$(df -m "$BOXMUNGE_ROOT" | awk 'NR==2{print $4}')
    [[ "$avail_mb" -ge 250 ]] || die "Insufficient disk space: ${avail_mb}MB available, need 250MB"
}

# The shim's scratch, removed when it exits, by one EXIT trap (cleanup_scratch):
# TMP_DOWNLOAD (start_download) and, for a readiness check that took
# check.lock, OWNED_CHECK_DIR (check.sh). It also ends an API service hold an
# upgrade that failed or rolled back still has (units.sh hold_apid_services),
# and repeats last what access_downgrade warned of, below all the older
# release's own output.
ACCESS_WARNING=""
TMP_DOWNLOAD=""
OWNED_CHECK_DIR=""
cleanup_scratch() {
    [[ -z "${APID_HELD:-}" ]] || release_apid_hold
    [[ -z "$TMP_DOWNLOAD" ]] || rm -rf "$TMP_DOWNLOAD"
    [[ -z "$OWNED_CHECK_DIR" ]] || rm -rf "$OWNED_CHECK_DIR"
    [[ -z "$ACCESS_WARNING" ]] || log "$ACCESS_WARNING"
}

# start_download: TMP_DOWNLOAD becomes a fresh root-only directory in
# upgrade-root/ (not /tmp: the readiness gate runs the bundle's prerequisite
# scripts in units with a private /tmp, which cannot see this shim's), removed
# when the shim exits.
start_download() {
    TMP_DOWNLOAD="$(mktemp -d -p "$UPGRADE_ROOT_DIR")"
    trap cleanup_scratch EXIT
}

# fetch_release <version> <dir> [readonly]: download release <version>'s
# bundle and its signed SHA256SUMS into <dir>, verify both, and extract the
# bundle to <dir>/boxmunge. On failure it returns 1 with FETCH_STEP (the step
# that failed, for a blocklist reason) and FETCH_ERROR set; nothing outside
# <dir> has changed. Every step but the last fails on the release or its
# download; bundle_extract fails on the box (the bundle passed its checksum,
# so it is the release's own bytes: a full disk). Callers run it as
# `fetch_release ... || <handle the failure>`, which suspends set -e here, so
# every step checks its own result. With readonly (a readiness check), a
# verified signature leaves the cosign failure count alone (fetch_signed_sums).
FETCH_STEP=""
FETCH_ERROR=""
# release_url <version> <file>: where release <version> publishes <file>.
release_url() { echo "https://github.com/boxmunge/boxmunge/releases/download/v$1/$2"; }
# download <dest> <url> [<curl option>...]: every download of an upgrade runs
# with upgrade.lock held, so a stalled connection must not park the upgrade
# (and check-probation, which skips while the lock is held) indefinitely.
download() { curl -sLf -o "$1" --connect-timeout 30 --max-time 600 --proto =https --proto-redir =https "${@:3}" "$2"; }
# shellcheck disable=SC2034  # FETCH_STEP is read by upgrade_to, in the shim itself
fetch_failed() { FETCH_STEP="$1"; FETCH_ERROR="$2"; }

fetch_release() {
    local version="$1" dir="$2" mode="${3:-}"
    local bundle="boxmunge-${version}.tar.gz"

    log "Downloading bundle from $(release_url "$version" "$bundle")"
    download "$dir/$bundle" "$(release_url "$version" "$bundle")" \
        || { fetch_failed bundle_download "Failed to download bundle"; return 1; }
    fetch_signed_sums "$version" "$dir" "$mode" || return 1
    verify_listed "$dir" "$bundle" checksum || return 1

    # -m: every extracted file gets the extraction time, not the bundle's
    # normalised mtime 0 (scripts/build-bundle.py). BuildKit's context sync
    # skips a file whose size and mtime match what it holds, so two releases'
    # same-size edits, both at mtime 0, would build the older content into
    # an on-box image.
    local out
    out="$(tar xzmf "$dir/$bundle" -C "$dir" 2>&1)" \
        || { fetch_failed bundle_extract "Failed to extract the verified bundle in $dir: $out"; return 1; }
}

# fetch_signed_sums <version> <dir> [readonly]: download release <version>'s
# SHA256SUMS with its signature and certificate into <dir>, and verify the
# signature. A verified one clears the version's cosign failure count
# (cosign_verify_failed), except with readonly: a readiness check or a guide
# changes no upgrade state. Sets FETCH_STEP and FETCH_ERROR like fetch_release.
#
# The signature is checked BEFORE any checksum: SHA256SUMS and the bundle come
# from the same release URL, so an attacker who replaced the bundle could
# replace SHA256SUMS in lockstep. Cosign's keyless signature chains to a
# Fulcio cert tying SHA256SUMS to the release workflow on a tagged release of
# this exact repo (the OIDC issuer is pinned), so forging one means
# compromising GitHub Actions OIDC, not just the release artifacts. The
# identity is the tag of <version> itself, so another release's signed files
# do not pass for this one's. cosign is
# hard-required: if the host is missing it, this fails.
fetch_signed_sums() {
    local version="$1" dir="$2" mode="${3:-}"
    download "$dir/SHA256SUMS" "$(release_url "$version" SHA256SUMS)" \
        || { fetch_failed checksum_download "Failed to download SHA256SUMS"; return 1; }
    download "$dir/SHA256SUMS.sig" "$(release_url "$version" SHA256SUMS.sig)" \
        || { fetch_failed signature_download "Failed to download SHA256SUMS.sig (release is unsigned or sig artifact missing)"; return 1; }
    download "$dir/SHA256SUMS.cert" "$(release_url "$version" SHA256SUMS.cert)" \
        || { fetch_failed certificate_download "Failed to download SHA256SUMS.cert (release is unsigned or cert artifact missing)"; return 1; }
    verify_release_signature "$dir" "$version" \
        || { fetch_failed cosign_verify "Cosign verification of SHA256SUMS FAILED, refusing to install: $COSIGN_REASON"; return 1; }
    [[ "$mode" == readonly ]] || cosign_failures "$version" 0
    log "Cosign signature on SHA256SUMS verified (release-workflow identity)"
    bm_log info upgrade "signature verified" "{\"version\": \"$version\"}"
}

# verify_listed <dir> <file> <step>: <dir>/<file> is what the verified
# <dir>/SHA256SUMS says. SHA256SUMS lines are `sha256sum <file>` output,
# `<64-hex-hash>  <filename>` (two spaces, a bare filename), and must hold
# exactly one line ending `  <file>`. No --ignore-missing: it makes
# `sha256sum -c` pass when SHA256SUMS lists none of the files, so a SHA256SUMS
# published without the line would pass trivially. SHA256SUMS lists other
# artefacts too, so only that line is checked. Fails with FETCH_STEP
# <step>_missing_entry (no line) or <step>_mismatch (a wrong hash, or more
# than one line).
verify_listed() {
    local dir="$1" file="$2" step="$3" line count
    line="  ${file//./\\.}\$"
    count="$(grep -cE "$line" "$dir/SHA256SUMS")" || true
    [[ "$count" != 0 ]] \
        || { fetch_failed "${step}_missing_entry" "Checksum verification FAILED: SHA256SUMS does not list ${file}"; return 1; }
    [[ "$count" == 1 ]] \
        || { log "SHA256SUMS lists ${file} $count times"; fetch_failed "${step}_mismatch" "Checksum verification FAILED"; return 1; }
    (cd "$dir" && grep -E "$line" SHA256SUMS | sha256sum -c - >&2) \
        || { fetch_failed "${step}_mismatch" "Checksum verification FAILED"; return 1; }
}

# The bundle's hash-pinned requirements files (covered by the signed
# SHA256SUMS). A slot gets every one, in one pip run: it is built from
# scratch, so anything left out is gone after the swap, and without
# requirements-mcp.txt agents cannot operate the box.
PINNED_REQUIREMENTS=(requirements-build.txt requirements-tui.txt requirements-mcp.txt)

# missing_requirement <bundle>: print the first PINNED_REQUIREMENTS file
# <bundle> lacks; returns 1 when it has them all.
missing_requirement() {
    local req
    for req in "${PINNED_REQUIREMENTS[@]}"; do
        [[ -f "$1/$req" ]] || { echo "$req"; return 0; }
    done
    return 1
}

# install_pinned_deps_into <bundle> <venv_dir>: install every
# PINNED_REQUIREMENTS file of <bundle> into the venv, hash-checked, so nothing
# beyond the pins is resolved. No pip self-upgrade (one more unpinned
# download) and no cache (nothing builds up under /root). Check
# missing_requirement first.
install_pinned_deps_into() {
    local req reqs=()
    for req in "${PINNED_REQUIREMENTS[@]}"; do reqs+=(-r "$1/$req"); done
    "$2/bin/pip" install --quiet --no-cache-dir --require-hashes "${reqs[@]}"
}

# install_pinned_deps <bundle> <slot>: the same into env-<slot>.
install_pinned_deps() { install_pinned_deps_into "$1" "$BOXMUNGE_ROOT/env-$2"; }

# repair-deps: install the installed release's hash-pinned dependencies into
# the live slot, from that release's own bundle, fetched and verified as an
# upgrade fetches it. An upgrade is run by the box's current shim, which
# installs only the requirements files it knows: up to 0.10.1 that left
# requirements-mcp.txt out, so the new release came up without MCP. pip
# leaves what is already installed as pinned alone; no slot is built,
# swapped or removed. Deploy may sudo it (with no arguments). Allowed during
# probation: it changes only the live slot, never the standby a rollback
# needs.
cmd_repair_deps() {
    [[ $# -eq 0 ]] || die "Usage: boxmunge-upgrade repair-deps"
    load_active_slot
    acquire_lock
    if work_interrupted; then
        die "Not repairing: an earlier upgrade or rollback was interrupted, and $(interrupted_recovery). Retry after that."
    fi
    local version running missing
    version="$(installed_version)"
    require_release "$version" "$VERSION_FILE"
    running="$(slot_version "$ACTIVE_SLOT")"
    [[ "$running" == "$version" ]] \
        || die "The live slot env-$ACTIVE_SLOT runs boxmunge '${running:-nothing}', but $VERSION_FILE records $version; refusing to install $version's dependencies into it. Inspect it as supervisor"

    require_free_space
    log "Repairing the hash-pinned dependencies of $version in the live slot $ACTIVE_SLOT"
    start_download
    fetch_release "$version" "$TMP_DOWNLOAD" || die "$FETCH_ERROR (nothing was changed)"
    download_failures "$version" clear
    if missing="$(missing_requirement "$TMP_DOWNLOAD/boxmunge")"; then
        die "Bundle $version has no hash-pinned $missing; refusing an unpinned install. Nothing was changed."
    fi
    # A live slot this breaks: during probation the health timer rolls it back.
    local broken="inspect env-$ACTIVE_SLOT as supervisor"
    [[ ! -e "$PROBATION_FILE" ]] \
        || broken="$version is on probation, so the health timer rolls back to the previous release once two of its runs in a row (5 minutes apart) find it so"
    if ! install_pinned_deps "$TMP_DOWNLOAD/boxmunge" "$ACTIVE_SLOT"; then
        local state="its boxmunge-server still runs"
        slot_works "$ACTIVE_SLOT" || state="its boxmunge-server NO LONGER RUNS ($broken)"
        die "pip could not install the hash-pinned dependencies of $version into the live slot $ACTIVE_SLOT (see above), and $state; retry once the cause (network, disk space) is fixed"
    fi
    slot_works "$ACTIVE_SLOT" \
        || die "env-$ACTIVE_SLOT/bin/boxmunge-server no longer runs after the dependency install; $broken"
    bm_log info upgrade "dependencies repaired" "{\"version\": \"$version\", \"slot\": \"$ACTIVE_SLOT\"}"
    log "Installed every hash-pinned dependency of $version into the live slot $ACTIVE_SLOT"
}

# Refuse source registrations while the active release can still explain them.
# 0.13.0's reader rejects them before its dry run can name the plugin.
source_plugins_guard_target() {
    [[ "${1%%[-+]*}" == 0.13.0 ]] || return 0
    semver_lt "$1" "$(installed_version)" || return 0
    local reason
    reason="$(BM_ROOT="$BOXMUNGE_ROOT" BM_TARGET="$1" "$(active_venv)/bin/python" - <<'PYPLUGIN' 2>&1
import os
from pathlib import Path
from boxmunge.paths import BoxPaths
from boxmunge.plugin_downgrade import source_plugin_refusal
from boxmunge.safe_text import line
try:
    print(source_plugin_refusal(BoxPaths(root=Path(os.environ['BM_ROOT'])), os.environ['BM_TARGET']))
except Exception as exc:
    raise SystemExit(line(f'Cannot check source plugins before downgrading: {exc}'))
PYPLUGIN
)" || die "$reason. No downgrade was started and no blocklist entry was made. Inspect plugin registrations as supervisor before retrying."
    [[ -z "$reason" ]] || die "$reason"
}

# access_guard_target <version>: refuse a downgrade whose release cannot be given
# this box's plugin access and owner keys (boxmunge.access.downgrade).
access_guard_target() {
    local reason
    semver_lt "$1" "$(installed_version)" || return 0
    reason="$("$(active_venv)/bin/python" -P -m boxmunge.access.downgrade check "$BOXMUNGE_ROOT" "$1" 2>&1)" \
        || die "$reason"
}

# access_downgrade <version>: write those files, before anything of the older
# release is installed. Every rollback does the same in staging-teardown-all;
# only an owner's force-target needs this call. Its warnings are said here and
# again as the shim exits (cleanup_scratch).
access_downgrade() {
    local output
    if output="$("$(active_venv)/bin/python" -P -m boxmunge.access.downgrade write "$BOXMUNGE_ROOT" "$1" 2>&1)"; then
        [[ -z "$output" ]] || log "$output"
        ACCESS_WARNING="$(grep '^WARNING: ' <<<"$output" || true)"
        return 0
    fi
    remove_slot "$(standby_slot)"
    bm_log error upgrade "downgrade to $1 stopped: its access files could not be written" "{\"version\": \"$1\"}"
    die "The downgrade to $1 stopped before the older release was installed (not blocklisted): $output. Until this is resolved plugins may have no access; to stay on this release, run: sudo boxmunge-server upgrade --apply"
}

# A downgrade that goes ahead to a release without the identity service stops
# sign-in: logged and alerted here, and repeated when the downgrade is done.
SIGN_IN_STOPS=""
warn_sign_in_stops() {
    local rc=0
    SIGN_IN_STOPS="$(BM_ROOT="$BOXMUNGE_ROOT" BM_TARGET="$1" "$(active_venv)/bin/python" - <<'PYSIGNIN'
import os
from pathlib import Path
from boxmunge.paths import BoxPaths
from boxmunge.identity.downgrade import sign_in_stops
from boxmunge.safe_text import line
print(line(sign_in_stops(BoxPaths(root=Path(os.environ['BM_ROOT'])), os.environ['BM_TARGET'])))
PYSIGNIN
)" || SIGN_IN_STOPS="Could not check whether $1 stops sign-in on this box (see above). A release before 0.14.0 does not run the identity service."
    [[ -n "$SIGN_IN_STOPS" ]] || return 0
    bm_log warn upgrade "$SIGN_IN_STOPS"
    log "WARN: $SIGN_IN_STOPS"
    notify_via "$(active_venv)/bin/python" "boxmunge downgrade stops sign-in" "$SIGN_IN_STOPS" 1 || rc=$?
    [[ "$rc" -eq 0 ]] || bm_log warn upgrade "sign-in alert not delivered (exit $rc: no channel or send failed)"
}

# Refuse a downgrade below the rollback-safety floor while a project uses identity.
# Older releases would regenerate its Caddy site without the gate. The
# supervisor's --accept-ungated-identity-routes (ACCEPT_UNGATED_IDENTITY=1,
# force-target only) accepts that: it is audited and alerted, never silent.
identity_guard_target() {
    local reason
    if [[ "${ACCEPT_UNGATED_IDENTITY:-}" == 1 ]]; then
        semver_lt "$1" "$(installed_version)" \
            || die "--accept-ungated-identity-routes refused: $1 is not a downgrade, so there is nothing to accept. Run force-target without the flag."
        reason="$(BM_ROOT="$BOXMUNGE_ROOT" BM_TARGET="$1" "$(active_venv)/bin/python" - <<'PYACCEPT'
import os
from pathlib import Path
from boxmunge.paths import BoxPaths
from boxmunge.identity.downgrade import ungated_acceptance
from boxmunge.safe_text import line
try:
    print(", ".join(ungated_acceptance(BoxPaths(root=Path(os.environ['BM_ROOT'])), os.environ['BM_TARGET'])))
except Exception as exc:
    raise SystemExit(line(str(exc)))
PYACCEPT
)" || die "$reason No downgrade was started and no blocklist entry was made."
        local who msg rc=0
        who="$(printable "${SUDO_USER:-root}")"
        msg="Starting a downgrade to $1 with --accept-ungated-identity-routes (by $who): the gated routes of $reason become public the first time this release regenerates their sites. Redeploy those projects without identity: and route gate: first if that is not what you want."
        bm_log warn upgrade "$msg"
        log "WARN: $msg"
        notify_via "$(active_venv)/bin/python" "boxmunge downgrade ungates identity routes" "$msg" 1 || rc=$?
        [[ "$rc" -eq 0 ]] || bm_log warn upgrade "ungated-identity alert not delivered (exit $rc: no channel or send failed)"
        warn_sign_in_stops "$1"
        return 0
    fi
    semver_lt "$1" "$(installed_version)" || return 0
    reason="$(BM_ROOT="$BOXMUNGE_ROOT" BM_TARGET="$1" "$(active_venv)/bin/python" - <<'PYIDENT' 2>&1
import os
from pathlib import Path
from boxmunge.paths import BoxPaths
from boxmunge.identity.downgrade import identity_downgrade_refusal
from boxmunge.safe_text import line
try:
    print(identity_downgrade_refusal(BoxPaths(root=Path(os.environ['BM_ROOT'])), os.environ['BM_TARGET']))
except Exception as exc:
    raise SystemExit(line(f'Cannot check identity before downgrading: {exc}'))
PYIDENT
)" || die "$reason. No downgrade was started and no blocklist entry was made. Fix that, then retry."
    [[ -z "$reason" ]] || die "$reason Supervisors who accept publishing those routes can add --accept-ungated-identity-routes to force-target."
    warn_sign_in_stops "$1"
}
