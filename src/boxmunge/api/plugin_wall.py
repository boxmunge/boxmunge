# SPDX-License-Identifier: Apache-2.0
"""Root's three-state status screen switch, separate from plugin grants."""
import os
import stat

from boxmunge.api.admission import canonical, parse
from boxmunge.api import root_state
from boxmunge.fs_nofollow import open_regular_nofollow, unlink_nofollow
from boxmunge.paths import validate_project_name
from boxmunge.plugin_host import private_directory
from boxmunge.fileutil import atomic_write_bytes, exclusive_lock
from boxmunge.state import StateError


def path(paths, name):
    validate_project_name(name)
    return root_state.directory(paths) / 'walls-support' / (name + '.json')


def read(paths, name):
    file = path(paths, name)
    try:
        fd = open_regular_nofollow(file, os.O_RDONLY)
    except FileNotFoundError:
        return None
    try:
        with os.fdopen(fd, 'rb') as stream:
            st = os.fstat(stream.fileno())
            if st.st_uid != root_state.OWNER or stat.S_IMODE(st.st_mode) != 0o600:
                raise ValueError('unexpected owner or mode')
            raw = stream.read(1025)
            if len(raw) > 1024:
                raise ValueError('record too large')
            doc = parse(raw.decode())
        if not isinstance(doc, dict) or set(doc) != {'state'} or doc['state'] not in ('on', 'denied'):
            raise ValueError('invalid state')
        return doc['state']
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise StateError(f'Cannot read status screen support at {file}: {exc}. Inspect it as root.') from exc


def _write(paths, name, state):
    if state not in ('on', 'denied'):
        raise ValueError('Invalid status screen support state.')
    file = path(paths, name)
    private_directory(file.parent, owner=root_state.OWNER)
    atomic_write_bytes(file, (canonical({'state': state})+'\n').encode(), mode=0o600,
                       owner=(root_state.OWNER, root_state.GROUP), refuse_link=True)


def require(paths, name):
    state = read(paths, name)
    if state == 'denied':
        from boxmunge.api.webauthn import VerificationError
        raise VerificationError(f'Root switched status screens off for {name}. Root command: '
                                f'sudo boxmunge-server plugin wall {name} on')
    return state


def enable_for_create(paths, name):
    """Caller holds the walls lock; enable only previously undecided support."""
    if require(paths, name) is None:
        _write(paths, name, 'on')


def set_support(paths, name, enabled):
    from boxmunge.api.wall_sessions import WallSessions
    from boxmunge.api.plugin_grants import PluginGrants
    walls = WallSessions.live(paths)
    with exclusive_lock(paths.config / "plugins.lock"), root_state.lock(walls.lock):
        grant = PluginGrants(paths, owner=root_state.OWNER).get(name)
        _write(paths, name, 'on' if enabled else 'denied')
        if not enabled:
            walls._end_host(grant.host, 'wall support dropped')


def remove(paths, name):
    from boxmunge.api.wall_sessions import WallSessions
    with root_state.lock(WallSessions.live(paths).lock):
        unlink_nofollow(path(paths, name), missing_ok=True)
