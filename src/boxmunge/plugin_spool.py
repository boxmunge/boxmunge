# SPDX-License-Identifier: Apache-2.0
"""Requests cross into root-held processing before they are read."""
import fcntl
import json
import os
import secrets
import stat
import sys
import time
from itertools import islice
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from boxmunge.fs_nofollow import open_regular_nofollow, read_bytes_nofollow
from boxmunge.fs_walk import open_dir_path, rename_noreplace

LIMIT = 4096


def sync_dir(directory):
    # Linux O_PATH lets deploy create names in a non-readable queue. Such a
    # descriptor cannot be synced; root syncs the queue when claiming it.
    if fcntl.fcntl(directory, fcntl.F_GETFL) & getattr(os, 'O_PATH', 0):
        return
    os.fsync(directory)


def write_at(directory, name, body, *, mode, owner=None):
    """Publish bytes through one held directory, without opening a named target."""
    temporary = '.write-' + secrets.token_hex(16)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(body)
            stream.flush()
            if owner is not None:
                os.fchown(stream.fileno(), *(owner if isinstance(owner, tuple) else (owner, -1)))
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        os.rename(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        sync_dir(directory)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass


class Spool:
    def __init__(self, paths, *, owner=0, group=None, on_result=None):
        self.paths, self.owner, self.on_result = paths, owner, on_result
        self.group = group if group is not None else (self._deploy_gid() if owner == 0 else os.getegid())
        self.deferred = set()
        self.claimed_count = 0
        self.malformed_count = 0
        self.base = paths.plugin_requests
        self.queue = self.base / 'queue'
        self.results = self.base / 'results'
        self.processing = self.base / 'processing'
        self.staging = self.base / 'staging'
        self.rejected = self.base / 'rejected'

    @staticmethod
    def _deploy_gid():
        from boxmunge.as_deploy import deploy_account
        return deploy_account().pw_gid

    @contextmanager
    def directory(self, path, mode, *, create=False):
        if path != self.base:
            with self.directory(self.base, 0o755) as base:
                with self._directory_at(base, path, mode, create=create) as child:
                    yield child
            return
        parent = open_dir_path(path.parent)
        try:
            with self._directory_at(parent, path, mode, create=create) as child:
                yield child
        finally:
            os.close(parent)

    @contextmanager
    def _directory_at(self, parent, path, mode, *, create=False):
        if create:
            try:
                os.mkdir(path.name, mode, dir_fd=parent)
            except FileExistsError:
                pass
        flags = os.O_RDONLY
        if path in (self.queue, self.staging) and os.geteuid() != self.owner:
            flags = getattr(os, 'O_PATH', None)
            if flags is None:
                raise ValueError('Writing the plugin queue requires Linux O_PATH directory descriptors.')
        fd = os.open(path.name, flags | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            info = os.fstat(fd)
            if info.st_uid != self.owner:
                raise ValueError(f'{path} must be owned by root; run sudo boxmunge-server _plugin-runner after restoring its ownership.')
            if create:
                os.fchown(fd, self.owner, self.group if path in (self.queue, self.staging, self.results) else (0 if self.owner == 0 else os.getegid()))
                os.fchmod(fd, mode)
            elif stat.S_IMODE(info.st_mode) != mode:
                raise ValueError(f'{path} must have mode {mode:04o}. Restore it as root.')
            yield fd
        finally:
            os.close(fd)

    def initialize(self):
        parent = open_dir_path(self.base.parent, create=True)
        try:
            info = os.fstat(parent)
            if info.st_uid != self.owner or stat.S_IMODE(info.st_mode) != 0o755:
                raise ValueError(f'{self.base.parent} must be root-owned with mode 0755.')
        finally:
            os.close(parent)
        with self.directory(self.base, 0o755, create=True):
            pass
        for path, mode in ((self.queue, 0o1730), (self.staging, 0o1730),
                           (self.results, 0o750), (self.processing, 0o700), (self.rejected, 0o700)):
            with self.directory(path, mode, create=True):
                pass

    def submit(self, request):
        from boxmunge.plugin_redeploy import parse_request
        data = json.dumps(request).encode()
        parse_request(data)
        with self.directory(self.base, 0o755), self.directory(self.staging, 0o1730) as stage, self.directory(self.queue, 0o1730) as queue:
            temporary = secrets.token_hex(16) + '.tmp'
            try:
                write_at(stage, temporary, data, mode=0o600)
                rename_noreplace(stage, temporary, request['id'] + '.json', dest_dir_fd=queue)
                sync_dir(queue)
                sync_dir(stage)
            finally:
                try:
                    os.unlink(temporary, dir_fd=stage)
                except FileNotFoundError:
                    pass

    def result(self, request_id):
        from boxmunge.plugin_redeploy import valid_id, strict_json
        valid_id(request_id)
        with self.directory(self.base, 0o755), self.directory(self.results, 0o750) as directory:
            name = request_id + '.result.json'
            try:
                fd = open_regular_nofollow(Path(name), os.O_RDONLY, dir_fd=directory)
            except FileNotFoundError:
                return None
            with os.fdopen(fd, 'rb') as stream:
                if os.fstat(stream.fileno()).st_uid != self.owner:
                    raise ValueError('Plugin result must be owned by root.')
                data = stream.read(16385)
            if len(data) > 16384:
                raise ValueError('Plugin result is oversized.')
            return strict_json(data)

    def finish(self, request_id, result, *, notify=True):
        from boxmunge.plugin_redeploy import valid_id
        valid_id(request_id)
        if self.result(request_id) is not None:
            return self.result(request_id)
        result = {**result, 'id': request_id, 'finished': result.get('finished') or datetime.now(timezone.utc).isoformat()}
        with self.directory(self.base, 0o755), self.directory(self.results, 0o750) as directory:
            write_at(directory, request_id + '.result.json', json.dumps(result).encode(), mode=0o640, owner=(self.owner, self.group))
            plugin = result.get('plugin')
            if plugin:
                from boxmunge.paths import validate_project_name
                validate_project_name(plugin)
                write_at(directory, plugin + '.latest.json', json.dumps({'id': request_id}).encode(), mode=0o640, owner=(self.owner, self.group))
            try:
                os.unlink(request_id + '.progress.json', dir_fd=directory)
            except FileNotFoundError:
                pass
            self._trim(directory)
        if notify and self.on_result:
            self.on_result(result)

    def _discard(self, directory, name):
        try:
            info = os.stat(name, dir_fd=directory, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                self._quarantine(directory, name)
            else:
                try:
                    os.unlink(name, dir_fd=directory)
                except OSError:
                    self._quarantine(directory, name)
            sync_dir(directory)
        except FileNotFoundError:
            pass
        except OSError as exc:
            print(f'Plugin request {name} could not be quarantined: {exc}; inspect processing/ as root.', file=sys.stderr)

    def _quarantine(self, directory, name):
        with self.directory(self.rejected, 0o700) as rejected:
            rename_noreplace(directory, name, name + '-' + secrets.token_hex(16), dest_dir_fd=rejected)
            from boxmunge.plugin_spool_retention import trim_rejected
            trim_rejected(rejected, self.owner, self.rejected)
            sync_dir(rejected)

    def claims(self, names=None, *, limit=64):
        """Yield (id, request, file uid); malformed entries get a refusal result."""
        from boxmunge.plugin_redeploy import parse_request
        with self.directory(self.base, 0o755), self.directory(self.queue, 0o1730) as queue, self.directory(self.processing, 0o700) as held:
            if names is None:
                with os.scandir(queue) as entries:
                    selected = [entry.name for entry in islice(entries, limit)]
            else:
                selected = list(islice(names, limit))
            for name in sorted(selected):
                self.claimed_count += 1
                request_id = name[:-5] if len(name) == 21 and name.endswith('.json') else ''
                malformed_name = len(request_id) != 16 or any(c not in '0123456789abcdef' for c in request_id)
                if malformed_name:
                    try:
                        info = os.stat(name, dir_fd=queue, follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                        self.malformed_count += 1
                        self._discard(queue, name)
                        continue
                    request_id = secrets.token_hex(8)
                claimed = request_id + '.json'
                try:
                    rename_noreplace(queue, name, claimed, dest_dir_fd=held)
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    self.finish(request_id, {'plugin': None, 'status': 'refused', 'requester_uid': None,
                                             'reason': f'Cannot claim or quarantine request: {exc}; inspect the spool as root.'})
                    print(f'Plugin request {name} could not be quarantined: {exc}', file=sys.stderr)
                    continue
                sync_dir(queue)
                os.fsync(held)
                uid, request, completed, info = None, None, False, None
                try:
                    info = os.stat(claimed, dir_fd=held, follow_symlinks=False)
                    uid = info.st_uid
                    if not stat.S_ISREG(info.st_mode):
                        raise ValueError('Request must be a regular file; quarantined in rejected/. Submit a new regular request file.')
                    if self.result(request_id) is not None:
                        if self.on_result:
                            self.on_result({'id': request_id, 'plugin': None, 'status': 'refused',
                                            'requester_uid': uid, 'reason': 'Request id was already consumed.'})
                        continue  # already completed: do not execute or replace the outcome
                    if malformed_name:
                        raise ValueError(f'Request {name!r} must be named <16 hex id>.json; quarantined in rejected/. Submit a new regular request file.')
                    request = parse_request(read_bytes_nofollow(Path(claimed), limit=LIMIT, dir_fd=held))
                    if request['id'] != request_id:
                        raise ValueError('Request id differs from its file name.')
                    yield request_id, request, uid
                    completed = True
                except (ValueError, OSError, UnicodeError) as exc:
                    reason = (f'Request {name!r}: {exc}' if malformed_name else str(exc))[:3500]
                    if info is not None and info.st_nlink != 1 and stat.S_ISREG(info.st_mode):
                        reason += '; quarantined in rejected/. Submit a new regular request file without extra links.'
                    self.finish(request_id, {'plugin': (request or {}).get('plugin'), 'status': 'refused',
                                             'reason': reason, 'requester_uid': uid})
                finally:
                    if request_id not in self.deferred and (completed or self.result(request_id) is not None):
                        self._discard(held, claimed)

    def progress(self, request_id, stage=None, *, plugin=None):
        from boxmunge.plugin_redeploy import valid_id
        valid_id(request_id)
        with self.directory(self.results, 0o750) as directory:
            name = request_id + '.progress.json'
            if stage is not None:
                value = {'stage': stage, 'plugin': plugin} if plugin else stage
                write_at(directory, name, json.dumps(value).encode(), mode=0o640, owner=(self.owner, self.group))
                self._trim(directory)
                return stage
            try:
                value = json.loads(read_bytes_nofollow(Path(name), limit=4096, dir_fd=directory))
                return value['stage'] if isinstance(value, dict) else value
            except FileNotFoundError:
                return None

    def _trim(self, directory):
        from boxmunge.plugin_spool_retention import trim
        trim(directory, self.owner)
        sync_dir(directory)

    def summarize_malformed(self):
        if self.malformed_count:
            count, self.malformed_count = self.malformed_count, 0
            if self.on_result:
                self.on_result({'id': secrets.token_hex(8), 'plugin': None, 'status': 'refused',
                                'requester_uid': None, 'reason': f'{count} malformed request names discarded in this drain.'})

    def cancel(self, plugin):
        from boxmunge.plugin_runner_lock import runner_lock
        with runner_lock(self.paths, timeout=10):
            self._cancel(plugin)

    def _cancel(self, plugin):
        from boxmunge.plugin_redeploy import parse_request
        names = []
        with self.directory(self.queue, 0o1730) as queue:
            for name in os.listdir(queue):
                try:
                    request = parse_request(read_bytes_nofollow(Path(name), limit=LIMIT, dir_fd=queue))
                except (ValueError, OSError):
                    continue
                if request['plugin'] == plugin:
                    names.append(name)
        for offset in range(0, len(names), 64):
            for rid, request, uid in self.claims(names[offset:offset + 64]):
                self.finish(rid, {'plugin': request['plugin'], 'requester_uid': uid,
                                  'status': 'refused', 'reason': 'Plugin removed by root; reinstall before submitting a new request.'})

        from boxmunge.root_record import read_json
        from boxmunge.fileutil import durable_unlink
        ready_path = self.paths.upgrade_root / 'plugin-ready.json'
        ready = read_json(self.paths, ready_path, 'prepared plugin swap')
        if ready and ready['request']['plugin'] == plugin:
            request = ready['request']
            self.finish(request['id'], {'plugin': plugin, 'requester_uid': ready['requester_uid'],
                        'status': 'refused', 'reason': 'Plugin removed by root; reinstall before submitting a new request.'})
            durable_unlink(ready_path)
            with self.directory(self.processing, 0o700) as held:
                self._discard(held, request['id'] + '.json')

    def interrupted(self):
        """A claimed request is never built a second time after a process crash."""
        with self.directory(self.processing, 0o700) as held:
            for name in sorted(os.listdir(held)):
                request_id = name.removesuffix('.json')
                if self.result(request_id) is None:
                    from boxmunge.plugin_redeploy import parse_request
                    plugin, uid = None, os.stat(name, dir_fd=held, follow_symlinks=False).st_uid
                    try:
                        plugin = parse_request(read_bytes_nofollow(Path(name), limit=LIMIT, dir_fd=held))['plugin']
                    except (ValueError, OSError):
                        pass
                    stale = time.time() - os.stat(name, dir_fd=held, follow_symlinks=False).st_mtime > 1800
                    self.finish(request_id, {'plugin': plugin, 'status': 'refused' if stale else 'failed', 'requester_uid': uid,
                                             'reason': ('Claim is older than 30 minutes; submit a new request.' if stale else
                                                        'Runner interrupted before completing this request; submit a new request.')})
                self._discard(held, name)

    def last_result(self, plugin):
        from boxmunge.plugin_redeploy import strict_json
        from boxmunge.paths import validate_project_name
        validate_project_name(plugin)
        with self.directory(self.results, 0o750) as directory:
            try:
                index = strict_json(read_bytes_nofollow(Path(plugin + '.latest.json'), limit=4096, dir_fd=directory))
            except FileNotFoundError:
                return None
        result = self.result(index['id'])
        if result is not None and result.get('plugin') != plugin:
            raise ValueError('Latest result index refers to another plugin.')
        return result

    def expire(self, *, now=None, limit=4096):
        cutoff = (time.time() if now is None else now) - 30 * 86400
        with self.directory(self.results, 0o750) as directory:
            with os.scandir(directory) as entries:
                for count, entry in enumerate(entries):
                    if count >= limit:
                        break
                    info = entry.stat(follow_symlinks=False)
                    if stat.S_ISREG(info.st_mode) and info.st_uid == self.owner and info.st_mtime < cutoff:
                        os.unlink(entry.name, dir_fd=directory)
            self._trim(directory)
