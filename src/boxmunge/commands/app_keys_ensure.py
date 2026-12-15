# SPDX-License-Identifier: Apache-2.0
"""Root's narrow app-key setup entry point for a production deploy."""
import hashlib
import os
import sys
import time

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from boxmunge.admin_manifest import contract
from boxmunge.api.admission import canonical
from boxmunge.api.audit import AuditError, AuditLog, audit_record
from boxmunge.api.passkey_audit import outcome
from boxmunge.app_keys import AppKeys
from boxmunge.app_keys_fs import KeyFiles
from boxmunge.commands.argv import usage_error
from boxmunge.fs_nofollow import read_text_nofollow
from boxmunge.lock_file import LockBusy, root_lock_bounded
from boxmunge.manifest import load_manifest
from boxmunge.paths import BoxPaths, validate_project_name
from boxmunge.plugin_host import systemctl
from boxmunge.plugin_store import require_stable_platform
from boxmunge.run_as import RunAsError, read_users
from boxmunge.state import StateError
from boxmunge.userns.offset import required_offset, RemapError
from boxmunge.ui_config import configured

# Exit status for a lock held past the wait. The deploy's client waits 30 s for
# this helper: the lock wait below (shared by both locks) is at most 15 s, which
# leaves the rest for the work, so a helper never outlives a deploy that gave up.
EXIT_BUSY = 75
LOCK_WAIT_SECONDS = 15
BUSY = 'an upgrade is running; retry the deploy'

PARTIAL = ('Partial app key setup exists. Inspect it and explicitly run ui app-keys rotate PROJECT; '
           'restore missing identity metadata from backup first.')


def ensure(paths, project):
    if os.geteuid() != 0:
        raise PermissionError(f'App key setup requires root. Run sudo {paths.bin / "boxmunge-app-keys"} ensure {project}.')
    validate_project_name(project)
    # Require an actual registry, without triggering legacy registry migration.
    try:
        registered = read_text_nofollow(paths.state / 'projects.txt', limit=1024 * 1024)
    except FileNotFoundError:
        raise ValueError(f'Project {project} is not registered on this server.') from None
    if project not in {name.strip() for name in registered.splitlines()}:
        raise ValueError(f'Project {project} is not registered on this server.')
    manifest = load_manifest(paths.project_manifest(project))
    if manifest.get('project') != project:
        raise ValueError('The deployed manifest names another project.')
    definition = contract(manifest)
    offset = required_offset(paths)
    users = read_users(paths, project)
    owner = users.get(definition['service'])
    ids = owner.owner_ids() if owner else None
    if (ids is None or type(ids[0]) is not int or not 1 <= ids[0] < 65536
            or type(ids[1]) is not int or not 0 <= ids[1] < 65536):
        raise ValueError('The admin service needs a numeric non-root user with UID 1..65535 and GID 0..65535; '
                         'set a numeric user for that service in compose.yml or the manifest, then redeploy.')
    deadline = time.monotonic() + LOCK_WAIT_SECONDS
    with (root_lock_bounded(paths, paths.upgrade_lock, deadline),
          root_lock_bounded(paths, paths.upgrade_root / 'app-keys.lock', deadline)):
        require_stable_platform(paths)
        keys = AppKeys(paths)
        with KeyFiles(keys, project) as files:
            keys._files = files
            try:
                operation = _ensure(keys, project, ids, offset, files)
            finally:
                keys._files = None
        if operation != 'noop':
            # The names are fixed platform units, independent of project input.
            # Boot-time restore only: ensure has just done this project's work, and
            # starting the unit now would run heal against the lock deploy holds.
            systemctl('enable', 'boxmunge-app-admin.service', retry='redeploy')
            if configured(paths):
                systemctl('enable', '--now', 'boxmunge-apid-worker.socket', retry='redeploy')
            else:
                print('Admin socket is ready; the UI is not enabled yet '
                      '(sudo boxmunge-server ui enable ...).')
        return operation


def _ensure(keys, project, ids, offset, files):
    private = keys.private_path(project)
    public = keys.public_dir(project)
    present = [files.exists(path) for path in (private, public / 'keys.json', public / 'binding.json')]
    if any(present) and not all(present):
        raise StateError(PARTIAL)
    before = None
    if all(present):
        binding = keys.published(project)
        signer = keys.signer(project)
        key_id = hashlib.sha256(signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).hexdigest()
        if binding['key_id'] != key_id:
            raise StateError(PARTIAL)
        before = (binding['uid'], binding['gid'])
        operation = 'uid-change' if before != ids else (
            'noop' if files.runtime_matches(offset + ids[0], offset + ids[1]) else 'repair')
    else:
        operation = 'create'
    if operation == 'noop':
        return operation
    params = {'project': project, 'operation': operation, 'old_ids': before, 'new_ids': ids}
    if operation == 'create':
        keys.provision_unlocked(project, *ids, offset, actor='operator:deploy', params=params)
    else:
        params['removed'] = []
        audit = AuditLog(keys.paths.audit_log, create=False)
        audit.append(audit_record('operator:deploy', 'ui.app_keys', 'accepted', params=params))
        try:
            files.prepare()
            keys._runtime(project, offset + ids[0], offset + ids[1])
            if operation == 'uid-change':
                files.clear_runtime(params, keep_uid=offset + ids[0])
            if operation == 'uid-change':
                binding.update(uid=ids[0], gid=ids[1])
                files.write(public / 'binding.json', (canonical(binding) + '\n').encode(),
                            mode=0o644, owner=(keys.owner, os.getgid()))
        except BaseException:
            outcome(audit, keys.paths, 'operator:deploy', 'ui.app_keys', 'failed', params)
            raise
        outcome(audit, keys.paths, 'operator:deploy', 'ui.app_keys', 'succeeded', params)
    return operation


def cmd_app_keys(args):
    if len(args) != 2 or args[0] != 'ensure' or args[1].startswith('-'):
        usage_error('app-keys', 'Use exactly ensure <project>; options are refused.')
    try:
        ensure(BoxPaths(), args[1])
    except LockBusy:
        print(f'boxmunge app-keys: ensure {args[1]} refused: {BUSY}', file=sys.stderr)
        sys.exit(EXIT_BUSY)
    except (OSError, ValueError, StateError, RemapError, AuditError, RunAsError) as exc:
        print(f'boxmunge app-keys: ensure {args[1]} refused: {exc}', file=sys.stderr)
        sys.exit(1)
