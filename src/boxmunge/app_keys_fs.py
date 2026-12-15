# SPDX-License-Identifier: Apache-2.0
"""Pinned, no-follow directories and atomic files for app-key setup."""
import errno
import os
import stat
from contextlib import ExitStack
from pathlib import Path

from boxmunge.fs_nofollow import open_regular_nofollow
from boxmunge.fs_walk import descend, open_dir_beneath
from boxmunge.plugin_host import exact_mode


def _directory(path, opener, *args):
    try:
        return opener(*args)
    except OSError as exc:
        if exc.errno in (errno.ENOTDIR, errno.ELOOP):
            raise OSError(f'{path} is not a real directory owned by root; '
                          'inspect it over SSH and remove what should not be there') from exc
        raise


class KeyFiles:
    def __init__(self, keys, project):
        self.keys, self.project = keys, project
        self.stack = ExitStack()
        self.dirs = {}
        self.specs = [(keys.paths.config, ['app-keys'], 0o700),
                      (keys.paths.state, ['app-public-keys'], 0o755),
                      (keys.paths.state, ['app-public-keys', project], 0o755),
                      (keys.runtime.parent.parent, [keys.runtime.parent.name], 0o755),
                      (keys.runtime.parent.parent, [keys.runtime.parent.name, keys.runtime.name], 0o755),
                      (keys.runtime.parent.parent, [keys.runtime.parent.name, keys.runtime.name, project], 0o700)]

    def _hold(self, fd):
        self.stack.callback(os.close, fd)
        return fd

    def _top(self, root):
        return _directory(root, open_dir_beneath, root.parent, [root.name])

    def _open_directories(self, *, create):
        for root, parts, _ in self.specs:
            top = self._hold(self._top(root))
            here = root
            for part in parts:
                here /= part
                if here in self.dirs:
                    top = self.dirs[here]
                    continue
                if create:
                    try:
                        os.mkdir(part, 0o700, dir_fd=top)
                    except FileExistsError:
                        pass
                try:
                    top = self._hold(_directory(here, descend, top, [part], here.parent))
                except FileNotFoundError:
                    if create:
                        raise
                    break
                self.dirs[here] = top
        for root, parts, _ in self.specs[:-1]:
            path = root.joinpath(*parts)
            if path not in self.dirs:
                continue
            st = os.fstat(self.dirs[path])
            if st.st_uid != self.keys.owner or st.st_mode & 0o022:
                raise ValueError(f'{path} must belong to UID {self.keys.owner} and not be writable by others.')

    def __enter__(self):
        try:
            # Inspect and pin existing directories before creating or changing any.
            self._open_directories(create=False)
            return self
        except BaseException:
            self.stack.close()
            raise

    def __exit__(self, *exc):
        self.stack.close()

    def prepare(self):
        self._open_directories(create=True)
        for root, parts, mode in self.specs[:-1]:
            path = root.joinpath(*parts)
            exact_mode(self.dirs[path], path, mode, owner=self.keys.owner)

    def exists(self, path):
        if path.parent not in self.dirs:
            return False
        try:
            os.stat(path.name, dir_fd=self.dirs[path.parent], follow_symlinks=False)
        except FileNotFoundError:
            return False
        return True

    def open_file(self, path):
        if path.parent not in self.dirs:
            raise FileNotFoundError(f'{path.parent} does not exist')
        return open_regular_nofollow(Path(path.name), os.O_RDONLY, dir_fd=self.dirs[path.parent])

    def private_bytes(self, path):
        with os.fdopen(self.open_file(path), 'rb') as stream:
            st = os.fstat(stream.fileno())
            raw = stream.read(33)
            if st.st_uid != self.keys.owner or st.st_mode & 0o077 or len(raw) != 32:
                raise ValueError('App private key has wrong owner, permissions or length.')
            return raw

    def write(self, path, body, *, mode, owner, refuse_link=True):
        parent = self.dirs[path.parent]
        if self.exists(path):
            # Refuse links, multiple links and special files before any chown.
            os.close(self.open_file(path))
        tmp = f'.{path.name}.{os.urandom(6).hex()}.tmp'
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=parent)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(body)
                stream.flush()
                exact_mode(stream.fileno(), path, mode, owner=owner[0], group=owner[1])
                os.fsync(stream.fileno())
            if self.exists(path):
                os.close(self.open_file(path))
            os.rename(tmp, path.name, src_dir_fd=parent, dst_dir_fd=parent)
            os.fsync(parent)
        finally:
            try:
                os.unlink(tmp, dir_fd=parent)
            except FileNotFoundError:
                pass

    def runtime_matches(self, uid, gid):
        fd = self.dirs.get(self.keys.socket_dir(self.project))
        if fd is None:
            return False
        st = os.fstat(fd)
        return (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (uid, gid, 0o700)

    def runtime(self, uid, gid):
        path = self.keys.socket_dir(self.project)
        fd = self.dirs[path]
        exact_mode(fd, path, 0o700, owner=uid, group=gid)
        os.fsync(fd)

    MAX_ENTRIES = 1000   # the app controls this directory, so the work is bounded
    AUDITED_NAMES = 20

    def clear_runtime(self, params, *, keep_uid):
        """Unlink non-directories beneath the pinned socket directory, without
        following links. `params` receives the first AUDITED_NAMES removed
        names and the count of all of them. Entries owned by `keep_uid` (the
        new host uid: a live listener's) are left alone."""
        directory = self.keys.socket_dir(self.project)
        fd = self.dirs[directory]
        names = sorted(os.listdir(fd))
        if len(names) > self.MAX_ENTRIES:
            raise ValueError(f'socket directory {directory} has {len(names)} entries; '
                             'remove them and redeploy')
        params['removed'], params['removed_count'] = [], 0
        for name in names:
            try:
                entry = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if not stat.S_ISDIR(entry.st_mode) and entry.st_uid != keep_uid:
                    os.unlink(name, dir_fd=fd)
                    params['removed_count'] += 1
                    if len(params['removed']) < self.AUDITED_NAMES:
                        params['removed'].append(name)
            except (FileNotFoundError, IsADirectoryError):
                continue  # Gone already (the old listener exited), or became a directory since the stat.
        os.fsync(fd)
