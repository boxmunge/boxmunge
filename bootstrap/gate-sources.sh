#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Record each slot's first-party gate sources before replacing the live copy.
# Release records exclude runtime keys; live replacement preserves their
# contents and metadata.
set -euo pipefail
bundle="${1:?Usage: gate-sources.sh <bundle>}"
root="${BOXMUNGE_ROOT:?BOXMUNGE_ROOT is required}"

transfer_gate() {
    python3 -I - "$1" "$2" "$3" "${4:-replace}" <<'PYGATE'
# BOXMUNGE_GATE_TRANSFER: kept identical in the installer and self-contained shim.
import ctypes
import errno
import hashlib
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile

src, dest, mode, seed = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4] == 'seed'
required = {'__init__.py', '__main__.py', 'app.py', 'client.py', 'security.py', 'wall_paths.py',
            'Dockerfile', 'Dockerfile.dockerignore', 'compose.yml'}
assets = {'index.html', 'session.html', 'gate.js', 'session.js', 'gate.css', 'wall-session.html', 'wall-session.js'}
image = sorted(name for name in required if name.endswith('.py'))  # gate/Dockerfile COPYs


def directory(path, *, private_owner=True):
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_mode & 0o022 or (private_owner and st.st_uid != os.geteuid()):
        raise ValueError(f'{path}: expected a trusted directory without other writers')
    return st


def regular(path, *, private_owner=True):
    st = path.lstat()
    if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_mode & 0o022
            or (private_owner and st.st_uid != os.geteuid())):
        raise ValueError(f'{path}: expected a trusted plain file without other writers')
    return st


def status_screen_sources(path):
    dockerfile = path / 'Dockerfile'
    regular(dockerfile)
    return b'gate/wall_paths.py' in dockerfile.read_bytes()


def sources(path):
    directory(path)
    names = {entry.name for entry in path.iterdir()}
    static_names = set()
    if os.path.lexists(path / 'static'):
        directory(path / 'static')
        static_names = {entry.name for entry in (path / 'static').iterdir()}
    screens = status_screen_sources(path)
    expected = required if screens else required - {'wall_paths.py'}
    expected_assets = assets if screens else assets - {'wall-session.html', 'wall-session.js'}
    missing = sorted(expected - names) + ['static/' + name for name in sorted(expected_assets - static_names)]
    if missing:
        hint = ('Reinstall the current complete 0.13 build first, then retry the upgrade.'
                if mode == 'record' and seed else
                'Restore the selected release\'s complete gate sources, then retry.')
        raise ValueError(f'{path}: incomplete gate source record; missing: {", ".join(missing)}. {hint}')
    selected = expected | {name for name in names if name.endswith('.py')}
    if mode == 'restore' and names != selected | {'static'}:
        raise ValueError(f'{path}: unexpected entries in gate source record')
    files = [path / name for name in sorted(selected)]
    files += [path / 'static' / name for name in sorted(static_names)]
    for file in files:
        regular(file)
    return files


def copy_file(source, target, *, preserve_owner=False):
    st = regular(source, private_owner=not preserve_owner)
    shutil.copy2(source, target, follow_symlinks=False)
    if preserve_owner:
        copied = target.lstat()
        if (copied.st_uid, copied.st_gid) != (st.st_uid, st.st_gid):
            os.chown(target, st.st_uid, st.st_gid, follow_symlinks=False)
    else:
        target.chmod(0o644)


def image_digest(tree):
    # What gate/Dockerfile's check computes over /app/gate:
    # find . -type f | LC_ALL=C sort | xargs sha256sum | sha256sum
    modules = image if status_screen_sources(tree) else [name for name in image if name != 'wall_paths.py']
    names = modules + ['static/' + entry.name for entry in (tree / 'static').iterdir()]
    lines = ''.join(f'{hashlib.sha256((tree / name).read_bytes()).hexdigest()}  ./{name}\n'
                    for name in sorted(names, key=os.fsencode))
    return hashlib.sha256(lines.encode()).hexdigest()


def publish(stage, files):
    # BuildKit's context sync keeps a file whose size and mtime it already
    # holds, so a published source always gets a fresh mtime. The build also
    # checks its sources against this digest (compose.yml reads .env), and
    # fails rather than run a stale image.
    for file in files:
        os.utime(stage / file)
    env = stage / '.env'
    env.write_text(f'BOXMUNGE_GATE_SOURCES={image_digest(stage)}\n')
    env.chmod(0o644)


def runtime(source, target):
    # The upgrade lock excludes concurrent plugin provisioning. Preserve the
    # mapped gate ownership and modes, without following runtime links.
    st = directory(source, private_owner=False)
    target.mkdir(mode=0o700)
    for entry in source.iterdir():
        if stat.S_ISDIR(entry.lstat().st_mode):
            runtime(entry, target / entry.name)
        else:
            copy_file(entry, target / entry.name, preserve_owner=True)
    current = target.stat()
    if (current.st_uid, current.st_gid) != (st.st_uid, st.st_gid):
        os.chown(target, st.st_uid, st.st_gid)
    shutil.copystat(source, target, follow_symlinks=False)


def exchange(left, right):
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform.startswith('linux'):
        call, at_cwd, flag = getattr(libc, 'renameat2', None), -100, 2
    elif sys.platform == 'darwin':
        call, at_cwd, flag = getattr(libc, 'renameatx_np', None), -2, 2
    else:
        call, at_cwd, flag = None, 0, 0
    def unsupported(error):
        return OSError(error,
            f'the filesystem at {right.parent} does not support atomic directory exchange for gate sources. '
            'As supervisor, move the boxmunge root to a filesystem supporting atomic directory exchange, '
            'then retry the upgrade. No fallback was attempted', str(right))
    if call is None:
        raise unsupported(errno.ENOTSUP)
    call.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    call.restype = ctypes.c_int
    if call(at_cwd, os.fsencode(left), at_cwd, os.fsencode(right), flag):
        error = ctypes.get_errno()
        if error in (errno.ENOTSUP, errno.EINVAL):
            raise unsupported(error)
        raise OSError(error, os.strerror(error), str(right))


def sync_tree(path):
    for folder, _, files in os.walk(path, topdown=False):
        for name in [*files, '.']:
            fd = os.open(os.path.join(folder, name), os.O_RDONLY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)


def sweep_stages():
    # These reserved stage names are root's. rmtree never follows links;
    # refuse an unexpected owner/type instead of deleting an unrelated tree.
    for stale in sorted(dest.parent.glob(f'.{dest.name}.*')):
        directory(stale)
        try:
            shutil.rmtree(stale)
        except OSError as error:
            raise OSError(f'cannot remove stale gate stage {stale}, which may contain runtime keys. '
                          'As supervisor, inspect and remove that stage, then retry') from error


def transfer():
    sweep_stages()
    exists = os.path.lexists(dest)
    if exists:
        directory(dest)
    if mode == 'record' and seed and exists:
        return  # Only the active slot's original seed is immutable.
    files = sources(src)  # Validate the entire source set before creating scratch.
    stage = Path(tempfile.mkdtemp(prefix=f'.{dest.name}.', dir=dest.parent))
    published = False
    try:
        (stage / 'static').mkdir(mode=0o755)
        for file in files:
            copy_file(file, stage / file.relative_to(src))
        if mode in ('restore', 'install'):
            publish(stage, [file.relative_to(src) for file in files])
        if mode in ('restore', 'install') and os.path.lexists(dest / 'runtime'):
            runtime(dest / 'runtime', stage / 'runtime')
        stage.chmod(0o755)
        sync_tree(stage)
        if exists:
            exchange(stage, dest)  # The old complete tree moves to stage.
        else:
            os.replace(stage, dest)
        published = True
        fd = os.open(dest.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if stage.exists():
            try:
                shutil.rmtree(stage)
            except OSError as error:
                what = 'old gate tree after successful publication' if published else 'failed gate stage'
                print(f'WARNING: cannot remove {what} at {stage}: {error}. '
                      'This directory may contain runtime keys. As supervisor, inspect and remove '
                      'that directory before retrying the upgrade.', file=sys.stderr)


try:
    transfer()
except (OSError, ValueError) as error:
    sys.exit(f'ERROR: gate source transfer failed: {error}')
PYGATE
}

record_gate() { transfer_gate "$1" "$2" record "${3:-replace}"; }

live="$(readlink "$root/env-active")"
case "${live##*/}" in
    env-a) active="$root/env-a"; standby="$root/env-b" ;;
    env-b) active="$root/env-b"; standby="$root/env-a" ;;
    *) echo 'ERROR: gate sources need env-active to name env-a or env-b.' >&2; exit 1 ;;
esac
if [[ "${FROM_UPGRADE_SHIM:-0}" == 1 ]]; then
    # Older installed 0.13 releases have no record yet. Seed it from their
    # still-live sources BEFORE installing this bundle's newer gate.
    if [[ -f "$root/gate/compose.yml" ]]; then record_gate "$root/gate" "$active/boxmunge-gate" seed; fi
    record_gate "$bundle/gate" "$standby/boxmunge-gate"
else
    record_gate "$bundle/gate" "$active/boxmunge-gate"
fi
[[ "${2:-}" != --record-only ]] || exit 0
# Publish a complete source/runtime tree rather than deleting live files first.
transfer_gate "$bundle/gate" "$root/gate" install
