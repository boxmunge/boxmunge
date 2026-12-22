# shellcheck shell=bash
# state.sh — validation of everything the shim reads, the active slot, the
# blocklist, per-version failure counts, and the upgrade policy (the locks are
# in locks.sh).
# Part of boxmunge-upgrade (runs as root); scripts/build-shim.py inlines it into
# the shim that releases ship.

# ---------------------------------------------------------------------------
# Deploy-writable state.
#
# upgrade-state/ is root:deploy 0770 so the deploy shell can end probation
# early. Everything read from it is therefore untrusted input to this root
# process. Each value is checked against a strict allowlist before it can
# reach an executable path, a URL, or an rm -rf, and anything else stops the
# shim. Symlinks are refused, every read opens without following a link or
# blocking on a FIFO (read_untrusted), and writes go through rename(2), so a
# planted link is replaced rather than followed.
# ---------------------------------------------------------------------------
SEMVER_RE='^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
ACTIVE_SLOT=""

printable() { local s="${1:0:80}"; printf '%s' "${s//[^[:alnum:]._+-]/?}"; }

# These four refuse corrupt or planted state, often under the health timer,
# which discards the shim's stderr: die_logged, so `boxmunge log` shows why.
require_slot() {  # require_slot <value> <where>
    [[ "$1" == "a" || "$1" == "b" ]] \
        || die_logged "Invalid slot '$(printable "$1")' in $2 (expected a or b); refusing to continue"
}

# require_release <value> <where>: a version to fetch and install, which the
# signing identity binds: X.Y.Z or X.Y.Z-rc.N (RELEASE_RE, release.sh).
# Anything else is refused here, before a download that could only fail.
require_release() {
    [[ "$1" =~ $RELEASE_RE ]] \
        || die "Invalid version '$(printable "$1")' in $2 (expected a release like 0.12.0, or a release candidate like 0.12.0-rc.1)"
}

require_semver() {  # require_semver <value> <where>
    [[ "$1" =~ $SEMVER_RE ]] \
        || die_logged "Invalid version '$(printable "$1")' in $2 (expected semver like 0.3.5 or 0.3.5-rc.1)"
}

refuse_symlink() {
    [[ ! -L "$1" ]] || die_logged "$1 is a symlink; refusing to use it as root. Remove it and re-run."
}

# read_untrusted <file>: print a deploy-writable file. A FIFO would block a
# plain read forever with upgrade.lock held, and a link swapped in after
# refuse_symlink would be read through, so the file is opened O_NOFOLLOW |
# O_NONBLOCK and anything but a regular file is refused; so is one over
# UNTRUSTED_MAX_BYTES, which no state file root reads comes near. Use it as
# value="$(read_untrusted <file>)" || exit 1 (it has already said why).
UNTRUSTED_MAX_BYTES=1048576
read_untrusted() {
    local rc=0
    python3 - "$1" "$UNTRUSTED_MAX_BYTES" <<'PYRU' || rc=$?
import errno, os, stat, sys
try:
    fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
except OSError as e:
    sys.exit(3 if e.errno == errno.ELOOP else f"{sys.argv[1]}: {e.strerror}")
with os.fdopen(fd, "rb") as f:
    if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
        sys.exit(3)
    data = f.read(int(sys.argv[2]) + 1)
    if len(data) > int(sys.argv[2]):
        sys.exit(4)
    sys.stdout.buffer.write(data)
PYRU
    case "$rc" in
        0) ;;
        3) die_logged "$1 is a symlink, FIFO or other non-regular file; refusing to read it as root. Remove it and re-run." ;;
        4) die_logged "$1 is over $UNTRUSTED_MAX_BYTES bytes; refusing to read it as root. Remove it and re-run." ;;
        *) die_logged "Cannot read $1; inspect it and repair or remove it" ;;
    esac
}

# replace_file <src> <dest>: rename(2), which never follows a link at <dest>.
# (GNU mv would move <src> INTO <dest> if <dest> were a link to a directory.)
replace_file() {
    python3 -c 'import os, sys; os.replace(sys.argv[1], sys.argv[2])' "$1" "$2"
}

# write_root_file <file> <line>: replace a file in root-only upgrade-root/
# (created if missing) by rename, so a reader never sees half of it. A temp a
# run killed before its rename left (every caller holds upgrade.lock, or
# check.lock for the readiness check's own stamp, so none is in use) is swept
# first, and a failed write removes its own. No trap: it would replace the
# shim's EXIT trap (cleanup_scratch), and SIGKILL skips one.
write_root_file() {
    local tmp prefix
    refuse_symlink "$UPGRADE_ROOT_DIR"
    [[ -d "$UPGRADE_ROOT_DIR" ]] || mkdir -m 0700 "$UPGRADE_ROOT_DIR"
    prefix="$UPGRADE_ROOT_DIR/.$(basename "$1")"
    rm -f "$prefix".*
    tmp="$(mktemp "$prefix.XXXXXX")"
    { printf '%s\n' "$2" > "$tmp" && replace_file "$tmp" "$1"; } || { rm -f "$tmp"; die_logged "Cannot write $1"; }
}

# load_active_slot: set ACTIVE_SLOT from the root-owned env-active symlink and
# the deploy-writable active-slot file. Both must name a or b, and they must
# agree: a forged active-slot would otherwise make the live venv look like
# the standby, and the next upgrade would rm -rf it. The one exception is a
# crash inside swap_to, proven by a root-owned upgrade-inflight or
# rollback-inflight marker in either slot (both are written before any swap):
# then root's env-active is the truth and active-slot is rewritten to match.
load_active_slot() {
    local from_file="" from_link="" target
    refuse_symlink "$ACTIVE_SLOT_FILE"
    if [[ -e "$ACTIVE_SLOT_FILE" ]]; then
        from_file="$(read_untrusted "$ACTIVE_SLOT_FILE")" || exit 1
        require_slot "$from_file" "$ACTIVE_SLOT_FILE"
    fi
    if [[ -L "$BOXMUNGE_ROOT/env-active" ]]; then
        target="$(readlink "$BOXMUNGE_ROOT/env-active")"
        case "$target" in
            "$BOXMUNGE_ROOT/env-a") from_link="a" ;;
            "$BOXMUNGE_ROOT/env-b") from_link="b" ;;
            *) die_logged "env-active points at '$(printable "$target")', not env-a or env-b; point it back at the live venv as supervisor: sudo ln -sfn $BOXMUNGE_ROOT/env-<a or b> $BOXMUNGE_ROOT/env-active" ;;
        esac
    fi
    if [[ -n "$from_file" && -n "$from_link" && "$from_file" != "$from_link" ]]; then
        [[ -e "$(inflight_marker a)" || -e "$(inflight_marker b)" || -e "$(rollback_marker a)" || -e "$(rollback_marker b)" ]] \
            || die_logged "active-slot says '$from_file' but env-active points at env-$from_link; refusing to guess which venv is live. env-active is root's and names the live venv: unless an upgrade is running, put it back as supervisor: echo $from_link | sudo tee $ACTIVE_SLOT_FILE"
        log "WARN: active-slot disagrees with env-active after an interrupted swap; following env-active (slot $from_link)"
        write_active_slot_file "$from_link"
    fi
    ACTIVE_SLOT="${from_link:-$from_file}"
    [[ -n "$ACTIVE_SLOT" ]] || die_logged "No active slot: neither $ACTIVE_SLOT_FILE nor $BOXMUNGE_ROOT/env-active exists; reinstall as root from the installed release's GitHub release (sudo bash boxmunge-install.sh)"
}

standby_slot() { [[ "$ACTIVE_SLOT" == "a" ]] && echo "b" || echo "a"; }
active_venv() { echo "$BOXMUNGE_ROOT/env-$ACTIVE_SLOT"; }

# is_blocklisted <version>: 0 if listed, 1 if not. A blocklist that is not a
# JSON object keyed by semver strings is corrupt or tampered with: stop.
is_blocklisted() {
    local rc=0 content
    refuse_symlink "$BLOCKLIST_FILE"
    [[ -e "$BLOCKLIST_FILE" ]] || return 1
    content="$(read_untrusted "$BLOCKLIST_FILE")" || exit 1
    printf '%s' "$content" | BM_VERSION="$1" BM_SEMVER_RE="$SEMVER_RE" python3 -c '
import json, os, re, sys
try:
    bl = json.loads(sys.stdin.read())
except ValueError as e:
    print(f"blocklist unreadable: {e}", file=sys.stderr)
    sys.exit(3)
pattern = re.compile(os.environ["BM_SEMVER_RE"])
if not isinstance(bl, dict) or not all(isinstance(k, str) and pattern.fullmatch(k) for k in bl):
    print("blocklist is not an object keyed by semver versions", file=sys.stderr)
    sys.exit(3)
sys.exit(0 if os.environ["BM_VERSION"] in bl else 1)
' || rc=$?
    case "$rc" in
        0|1) return "$rc" ;;
        *) die "$BLOCKLIST_FILE is malformed; inspect it and repair or remove it" ;;
    esac
}

# write_active_slot_file <slot>: the temp file is written, chmod'd and synced
# through the descriptor that created it. upgrade-state/ is deploy-writable,
# so reopening the temp by name could follow a link deploy renamed over it.
write_active_slot_file() {
    BM_SLOT="$1" BM_FILE="$ACTIVE_SLOT_FILE" python3 - <<'PYAS'
import os, tempfile
path = os.environ["BM_FILE"]
directory = os.path.dirname(path)
fd, tmp = tempfile.mkstemp(dir=directory, prefix=".active-slot.")
try:
    with os.fdopen(fd, "w") as f:
        f.write(os.environ["BM_SLOT"] + "\n")
        f.flush()
        os.fchmod(f.fileno(), 0o644)
        os.fsync(f.fileno())
    os.replace(tmp, path)
except BaseException:
    if os.path.lexists(tmp):
        os.unlink(tmp)
    raise
dir_fd = os.open(directory, os.O_RDONLY)
os.fsync(dir_fd)
os.close(dir_fd)
PYAS
}

add_blocklist() {
    local version="$1" reason="$2"
    BM_VERSION="$version" BM_REASON="$reason" "$(active_venv)/bin/python" -c "
import os
from boxmunge.upgrade_state import add_to_blocklist
from boxmunge.paths import BoxPaths
add_to_blocklist(BoxPaths(), os.environ['BM_VERSION'], os.environ['BM_REASON'])
"
}

# Failures that are rarely the release's fault are counted per version, so
# the first one is retried and only a repeat blocklists:
#   interruptions <version> [<count>]  the upgrade was interrupted after its
#                                      venv swap (a power cut, a kill)
#   pip_failures <version> [<count>]   its hash-pinned dependencies failed to
#                                      install (a network blip, a full disk)
#   cosign_failures <version> [<count>]  cosign refused its signature (an
#                                      unreachable Sigstore looks the same)
# Each prints the count, or sets it (0 forgets it).
interruptions() { failure_count "$INTERRUPTED_FILE" "$@"; }
pip_failures() { failure_count "$PIP_FAILURES_FILE" "$@"; }
cosign_failures() { failure_count "$COSIGN_FAILURES_FILE" "$@"; }

# download_failures <version> record|clear: failed downloads of a release's
# bundle or SHA256SUMS (download_failed), never blocklisted, so only the alert
# is throttled: record counts one and prints "<count> <hours failing> <alert>"
# (alert 1 on the first failure, then at most once a day per version); clear
# forgets the version. Entries with no failure for DOWNLOAD_FAILURES_KEEP_DAYS
# are pruned on every call. Root-only, like failure_count's files.
DOWNLOAD_FAILURES_KEEP_DAYS=30
download_failures() {
    refuse_symlink "$UPGRADE_ROOT_DIR"
    refuse_symlink "$DOWNLOAD_FAILURES_FILE"
    [[ -d "$UPGRADE_ROOT_DIR" ]] || mkdir -m 0700 "$UPGRADE_ROOT_DIR"
    BM_VERSION="$1" BM_ACTION="$2" BM_FILE="$DOWNLOAD_FAILURES_FILE" BM_SEMVER_RE="$SEMVER_RE" \
        BM_KEEP_DAYS="$DOWNLOAD_FAILURES_KEEP_DAYS" python3 - <<'PYDL' \
        || die "Cannot update $DOWNLOAD_FAILURES_FILE (the reason is above); inspect it and repair or remove it"
import json, os, re, sys, tempfile, time
path, version, action = os.environ["BM_FILE"], os.environ["BM_VERSION"], os.environ["BM_ACTION"]
now, day = int(time.time()), 86400
pattern = re.compile(os.environ["BM_SEMVER_RE"], re.ASCII)
if not pattern.fullmatch(version):
    sys.exit(f"download_failures: {ascii(version)[:80]} is not a semver version; nothing recorded")
entries = {}
if os.path.exists(path):
    with open(path) as f:
        try:
            entries = json.load(f)
        except ValueError as e:
            sys.exit(f"{os.path.basename(path)} is malformed: not JSON ({e})")
if not isinstance(entries, dict):
    sys.exit(f"{os.path.basename(path)} is malformed: not a JSON object")
fields = {"count", "since", "last", "alerted"}
def usable(k, v):
    return (pattern.fullmatch(k) and isinstance(v, dict) and set(v) == fields
            and all(type(v[x]) is int for x in fields))
# Throttling data only: an entry that is not semver version -> {fields} is
# dropped, saying so, and never stops an upgrade.
for k in [k for k, v in entries.items() if not usable(k, v)]:
    print(f"WARN: {os.path.basename(path)}: dropped an entry that is not a semver version -> "
          f"{sorted(fields)} ({ascii(k)[:80]})", file=sys.stderr)
    del entries[k]
entries = {k: v for k, v in entries.items()
           if now - v["last"] < int(os.environ["BM_KEEP_DAYS"]) * day}
if action == "clear":
    entries.pop(version, None)
elif action == "record":
    e = entries.setdefault(version, {"count": 0, "since": now, "last": now, "alerted": 0})
    e["count"] += 1
    e["last"] = now
    alert = e["alerted"] == 0 or now - e["alerted"] >= day
    if alert:
        e["alerted"] = now
    print(e["count"], (now - e["since"]) // 3600, int(alert))
else:
    sys.exit(f"download_failures: unknown action {action!r}")
directory = os.path.dirname(path)
fd, tmp = tempfile.mkstemp(dir=directory, prefix=f".{os.path.basename(path)}.")
with os.fdopen(fd, "w") as f:
    json.dump(entries, f)
    f.flush()
    os.fsync(f.fileno())
os.replace(tmp, path)
dir_fd = os.open(directory, os.O_RDONLY)
os.fsync(dir_fd)
os.close(dir_fd)
PYDL
}

# failure_count <file> <version> [<count>]: the counts behind the above. Kept
# in a root-only directory, not deploy-writable upgrade-state/, so deploy
# cannot wedge recovery with a malformed file. Written by fsync + rename +
# directory fsync.
failure_count() {
    local file="$1"
    shift
    refuse_symlink "$UPGRADE_ROOT_DIR"
    refuse_symlink "$file"
    [[ $# -eq 1 || -d "$UPGRADE_ROOT_DIR" ]] || mkdir -m 0700 "$UPGRADE_ROOT_DIR"
    BM_VERSION="$1" BM_COUNT="${2:-}" BM_FILE="$file" BM_SEMVER_RE="$SEMVER_RE" python3 - <<'PYINT' \
        || die "Cannot update $file (the reason is above); inspect it and repair or remove it"
import json, os, re, sys, tempfile
path, version, count = os.environ["BM_FILE"], os.environ["BM_VERSION"], os.environ["BM_COUNT"]
pattern = re.compile(os.environ["BM_SEMVER_RE"], re.ASCII)
if not pattern.fullmatch(version):
    sys.exit(f"failure_count: {ascii(version)[:80]} is not a semver version; nothing counted")
counts = {}
if os.path.exists(path):
    with open(path) as f:
        try:
            counts = json.load(f)
        except ValueError as e:
            sys.exit(f"{os.path.basename(path)} is malformed: not JSON ({e})")
if not isinstance(counts, dict):
    sys.exit(f"{os.path.basename(path)} is malformed: not a JSON object")
# A count that is not semver version -> integer is dropped, saying so: one
# bad entry must not stop every later upgrade.
for k in [k for k, v in counts.items() if not (pattern.fullmatch(k) and type(v) is int)]:
    print(f"WARN: {os.path.basename(path)}: dropped an entry that is not a semver version -> "
          f"count ({ascii(k)[:80]})", file=sys.stderr)
    del counts[k]
if not count:
    print(counts.get(version, 0))
    sys.exit(0)
counts.pop(version, None)
if int(count):
    counts[version] = int(count)
directory = os.path.dirname(path)
fd, tmp = tempfile.mkstemp(dir=directory, prefix=f".{os.path.basename(path)}.")
with os.fdopen(fd, "w") as f:
    json.dump(counts, f)
    f.flush()
    os.fsync(f.fileno())
os.replace(tmp, path)
dir_fd = os.open(directory, os.O_RDONLY)
os.fsync(dir_fd)
os.close(dir_fd)
PYINT
}

# ---------------------------------------------------------------------------
# Upgrade policy: what each entry point may install.
# ---------------------------------------------------------------------------

# semver_lt <a> <b>: true when <a> has lower semver precedence than <b>.
semver_lt() {
    BM_A="$1" BM_B="$2" python3 - <<'PYSV'
import os, sys
def key(v):
    core, _, pre = v.partition("-")
    nums = tuple(int(x) for x in core.split("."))
    if not pre:
        return nums, 1, ()
    return nums, 0, tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
sys.exit(0 if key(os.environ["BM_A"]) < key(os.environ["BM_B"]) else 1)
PYSV
}

# installed_version: the semver recorded in config/version (root-owned; the
# config dir is not deploy-writable).
installed_version() {
    local v
    [[ -f "$VERSION_FILE" ]] || die "No installed version recorded at $VERSION_FILE"
    v="$(cat "$VERSION_FILE")"
    v="${v%%+*}"
    require_semver "$v" "$VERSION_FILE"
    echo "$v"
}

# check_policy <version> <mode>: mode is run (timer), target (deploy) or
# force (operator). Only force may install a blocklisted or older version,
# no mode a release from before the hash-pinned MCP requirements, and run
# never a pre-release (a release candidate is installed by name only).
# Those refusals are about this shim, not the release, so they are never
# blocklisted.
check_policy() {
    local version="$1" mode="$2" installed operator_hint
    require_release "$version" "requested version"
    if [[ "$mode" == "run" && "$version" == *-* ]]; then
        die_logged "Refusing to install the pre-release $version automatically: discovery never offers one, and auto-update installs releases only. To try it, run: upgrade --target $version"
    fi
    if ! semver_lt "$LAST_RELEASE_WITHOUT_MCP_LOCK" "$version"; then
        die "Bundle $version predates the hash-pinned requirements-mcp.txt every install needs; force-target cannot go below the first release after $LAST_RELEASE_WITHOUT_MCP_LOCK"
    fi
    operator_hint="To override, run as supervisor: sudo $BIN_DIR/boxmunge-upgrade force-target $version"
    if [[ "$mode" == "force" ]]; then
        log "WARN: operator override: blocklist and downgrade floor not enforced for $version"
        return 0
    fi
    if is_blocklisted "$version"; then
        if [[ "$mode" == "run" ]]; then
            log "Version $version is blocklisted, skipping"
            bm_log warn upgrade "Version $version is blocklisted on this box, so it was not installed. Auto-update checks every 4 hours and moves on by itself when a newer release is published. To retry $version now, once the cause is fixed, run: upgrade --clear-blocklist $version, then upgrade (from the deploy shell)" \
                "{\"version\": \"$version\"}"
            exit 0
        fi
        die "Version $version is blocklisted on this box (it failed an earlier upgrade). Once the cause is fixed, run upgrade --clear-blocklist $version from the deploy shell, then upgrade --target $version. $operator_hint"
    fi
    installed="$(installed_version)"
    if semver_lt "$version" "$installed"; then
        die "Refusing to downgrade from $installed to $version. $operator_hint"
    fi
}
