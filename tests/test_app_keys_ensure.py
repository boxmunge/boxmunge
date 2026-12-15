# SPDX-License-Identifier: Apache-2.0
"""The deploy helper derives bounded identities and preserves signing keys."""
import json
import os
import stat
from types import SimpleNamespace

import pytest
import yaml

from boxmunge.app_keys import AppKeys
from boxmunge.fileutil import project_lock
from boxmunge.project_registry import add_project
from boxmunge.run_as import RunAsError, ServiceUser, write_users
from tests.userns_helpers import ready_box


@pytest.fixture
def setup(paths, monkeypatch):
    from boxmunge.commands import app_keys_ensure as command
    from boxmunge import app_keys_fs
    ready_box(paths, monkeypatch)
    (paths.config / 'ui.json').write_text('{}')
    paths.audit_log.touch()
    add_project('shop', paths)
    paths.project_dir('shop').mkdir()
    manifest = {'schema_version': 3, 'project': 'shop', 'services': {'web': {'port': 8000}},
                'admin': {'service': 'web', 'data': {'stats': {'path': '/admin/stats'}}}}
    paths.project_manifest('shop').write_text(yaml.safe_dump(manifest))
    write_users(paths, 'shop', {'web': ServiceUser('1000:1001', 'manifest')})
    keys = AppKeys(paths, owner=os.getuid(), runtime=paths.root / 'run/apps')
    monkeypatch.setattr(command, 'os', SimpleNamespace(geteuid=lambda: 0, getgid=os.getgid))
    monkeypatch.setattr(command, 'AppKeys', lambda _: keys)
    units = []
    monkeypatch.setattr(command, 'systemctl', lambda *argv, **kw: units.append(argv))
    real_stat = os.fstat
    owners, chowns = {}, []
    def chown(fd, uid, gid):
        st = real_stat(fd)
        chowns.append((st.st_ino, uid, gid))
        owners[(st.st_dev, st.st_ino)] = (st.st_uid if uid == -1 else uid, st.st_gid if gid == -1 else gid)
    def fstat(fd):
        st = real_stat(fd)
        ids = owners.get((st.st_dev, st.st_ino))
        if ids is None:
            return st
        values = list(st)
        values[4:6] = ids
        return os.stat_result(values)
    monkeypatch.setattr(app_keys_fs.os, 'fchown', chown)
    monkeypatch.setattr(app_keys_fs.os, 'fstat', fstat)
    return SimpleNamespace(command=command, keys=keys, manifest=manifest, units=units, chowns=chowns)


def records(paths):
    return [json.loads(line) for line in paths.audit_log.read_text().splitlines()]


def test_create_noop_repair_and_uid_change_keep_key(paths, setup):
    s = setup
    assert s.command.ensure(paths, 'shop') == 'create'
    original = s.keys.private_path('shop').read_bytes()
    binding = s.keys.binding('shop')
    assert binding['uid'] == 1000 and binding['gid'] == 1001
    assert s.units == [('enable', 'boxmunge-app-admin.service'),
                       ('enable', '--now', 'boxmunge-apid-worker.socket')]
    initial = paths.audit_log.read_bytes()
    s.chowns.clear()
    s.units.clear()
    assert s.command.ensure(paths, 'shop') == 'noop'
    assert s.units == []
    assert paths.audit_log.read_bytes() == initial
    assert s.chowns == []
    s.keys.socket_dir('shop').chmod(0o755)
    assert s.command.ensure(paths, 'shop') == 'repair'
    s.keys.socket_dir('shop').rmdir()
    assert s.command.ensure(paths, 'shop') == 'repair'
    write_users(paths, 'shop', {'web': ServiceUser('2000:0', 'compose')})
    assert s.command.ensure(paths, 'shop') == 'uid-change'
    assert s.keys.private_path('shop').read_bytes() == original
    assert s.keys.binding('shop')['project'] == binding['project']
    succeeded = [r for r in records(paths) if r['outcome'] == 'succeeded']
    assert [r['params']['operation'] for r in succeeded] == ['create', 'repair', 'repair', 'uid-change']
    assert all(r['principal'] == 'operator:deploy' and r['action'] == 'ui.app_keys' for r in succeeded)
    assert succeeded[-1]['params']['old_ids'] == [1000, 1001]
    assert succeeded[-1]['params']['new_ids'] == [2000, 0]


@pytest.mark.parametrize('missing', ['private', 'keys', 'binding'])
def test_partial_setup_refuses_rotation_is_explicit(paths, setup, missing):
    setup.command.ensure(paths, 'shop')
    path = {'private': setup.keys.private_path('shop'),
            'keys': setup.keys.public_dir('shop') / 'keys.json',
            'binding': setup.keys.public_dir('shop') / 'binding.json'}[missing]
    path.unlink()
    with pytest.raises(Exception, match='Partial app key setup.*ui app-keys rotate'):
        setup.command.ensure(paths, 'shop')


@pytest.mark.parametrize('name', ['unknown', '../shop', '/shop', '-shop', 'shop-staging'])
def test_names_refused_before_users_or_keys(paths, setup, monkeypatch, name):
    monkeypatch.setattr(setup.command, 'read_users', lambda *a: pytest.fail('must not read users'))
    with pytest.raises(ValueError):
        setup.command.ensure(paths, name)
    assert not setup.keys.private_path('shop').exists()


def test_no_admin_refused_before_users(paths, setup, monkeypatch):
    del setup.manifest['admin']
    paths.project_manifest('shop').write_text(yaml.safe_dump(setup.manifest))
    monkeypatch.setattr(setup.command, 'read_users', lambda *a: pytest.fail('must not read users'))
    with pytest.raises(ValueError, match='admin'):
        setup.command.ensure(paths, 'shop')


@pytest.mark.parametrize('bad', ['symlink', 'oversize', 'json', 'root', 'large-uid', 'large-gid', 'missing'])
def test_hostile_users_refused_without_chown(paths, setup, bad):
    path = paths.project_users_record('shop')
    if bad == 'symlink':
        path.rename(path.with_suffix('.real'))
        path.symlink_to(path.with_suffix('.real'))
    elif bad == 'oversize':
        path.write_bytes(b' ' * (64 * 1024 * 1024 + 1))
    elif bad == 'json':
        path.write_text('{')
    elif bad == 'missing':
        path.unlink()
    else:
        ids = {'root': '0:1', 'large-uid': '65536:1', 'large-gid': '1:65536'}[bad]
        path.write_text(json.dumps({'web': {'user': ids, 'source': 'compose', 'image_user': ''}}))
    with pytest.raises((OSError, ValueError, RunAsError)):
        setup.command.ensure(paths, 'shop')
    assert not setup.chowns
    assert not setup.keys.private_path('shop').exists()


@pytest.mark.parametrize('location', ['socket', 'private', 'public', 'project-public', 'runtime', 'runtime-parent'])
@pytest.mark.parametrize('kind', ['symlink', 'file'])
def test_unsafe_directory_refused_before_any_chown(paths, setup, tmp_path, monkeypatch, location, kind):
    target = tmp_path / 'outside'
    target.mkdir()
    where = {'socket': setup.keys.socket_dir('shop'), 'private': paths.config / 'app-keys',
             'public': paths.state / 'app-public-keys', 'project-public': setup.keys.public_dir('shop'),
             'runtime': setup.keys.runtime, 'runtime-parent': setup.keys.runtime.parent}[location]
    where.parent.mkdir(parents=True, exist_ok=True)
    if kind == 'symlink':
        where.symlink_to(target)
    else:
        where.write_text('not a directory')
    monkeypatch.setattr(os, 'chown', lambda *a, **kw: pytest.fail('path chown'))
    with pytest.raises(OSError, match='is not a real directory owned by root; inspect it over SSH and remove what should not be there') as exc:
        setup.command.ensure(paths, 'shop')
    assert str(where) in str(exc.value)
    assert setup.chowns == []
    assert list(target.iterdir()) == []


@pytest.mark.parametrize('operation', ['uid-change'])
@pytest.mark.parametrize('target_kind', ['file', 'directory'])
def test_repair_clears_only_nondirectories_through_pinned_fd(paths, setup, tmp_path, monkeypatch, operation, target_kind):
    setup.command.ensure(paths, 'shop')
    directory = setup.keys.socket_dir('shop')
    stale = directory / 'admin.sock'
    # Model the old listener's inode without binding a sandbox socket.
    stale.write_text('old listener')
    real_stat = os.stat
    def entry_stat(name, *, dir_fd=None, follow_symlinks=True):
        entry = real_stat(name, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
        if name == 'admin.sock' and dir_fd is not None:
            assert follow_symlinks is False
            return SimpleNamespace(st_mode=stat.S_IFSOCK | 0o600, st_uid=1049576, st_gid=1049577)
        return entry
    monkeypatch.setattr(os, 'stat', entry_stat)
    target = tmp_path / 'target'
    if target_kind == 'directory':
        target.mkdir()
        (target / 'keep').write_text('keep')
    else:
        target.write_text('keep')
    (directory / 'link').symlink_to(target)
    (directory / 'leftover').write_text('old entry')
    (directory / 'subdir').mkdir()
    (directory / 'subdir' / 'keep').write_text('keep')
    if operation == 'repair':
        directory.chmod(0o755)
    else:
        write_users(paths, 'shop', {'web': ServiceUser('2000:2001', 'compose')})
    real_unlink = os.unlink
    removed = []
    def unlink(name, *, dir_fd=None):
        if name in ('admin.sock', 'leftover', 'link'):
            assert dir_fd is not None
            assert os.fstat(dir_fd).st_ino == directory.stat().st_ino
            assert os.fstat(dir_fd).st_uid == 1048576 + (2000 if operation == 'uid-change' else 1000)
            removed.append(name)
        return real_unlink(name, dir_fd=dir_fd)
    monkeypatch.setattr(os, 'unlink', unlink)
    assert setup.command.ensure(paths, 'shop') == operation
    assert sorted(removed) == ['admin.sock', 'leftover', 'link']
    assert sorted(p.name for p in directory.iterdir()) == ['subdir']
    assert (target / 'keep' if target_kind == 'directory' else target).read_text() == 'keep'
    assert (directory / 'subdir' / 'keep').read_text() == 'keep'
    assert records(paths)[-1]['params']['removed'] == ['admin.sock', 'leftover', 'link']


def test_create_and_noop_leave_socket_entries(paths, setup):
    directory = setup.keys.socket_dir('shop')
    directory.mkdir(parents=True)
    stale = directory / 'admin.sock'
    stale.write_text('keep')
    assert setup.command.ensure(paths, 'shop') == 'create'
    assert stale.read_text() == 'keep'
    assert setup.command.ensure(paths, 'shop') == 'noop'
    assert stale.read_text() == 'keep'


@pytest.mark.parametrize('configured', [False, True])
def test_enable_units_only_for_configured_ui(paths, setup, capsys, configured):
    if not configured:
        (paths.config / 'ui.json').unlink()
    assert setup.command.ensure(paths, 'shop') == 'create'
    expected = [('enable', 'boxmunge-app-admin.service')]
    if configured:
        expected.append(('enable', '--now', 'boxmunge-apid-worker.socket'))
    assert setup.units == expected
    assert capsys.readouterr().out == ('' if configured else
        'Admin socket is ready; the UI is not enabled yet (sudo boxmunge-server ui enable ...).\n')
    setup.units.clear()
    assert setup.command.ensure(paths, 'shop') == 'noop'
    assert setup.units == []
    assert capsys.readouterr().out == ''


def test_helper_does_not_retake_project_lock(paths, setup, monkeypatch):
    # Fail at a second take instead of blocking the test process on flock.
    import boxmunge.app_keys as module
    with project_lock('shop', paths):
        monkeypatch.setattr(module, 'project_lock', lambda *a: pytest.fail('non-reentrant lock'))
        setup.command.ensure(paths, 'shop')
    lock = paths.upgrade_root / 'app-keys.lock'
    assert lock.is_file() and lock.stat().st_mode & 0o777 == 0o600


def test_not_remapped_refuses_before_keys(paths, setup, monkeypatch):
    from boxmunge.userns.offset import RemapError
    def refuse(_):
        raise RemapError('not remapped')
    monkeypatch.setattr(setup.command, 'required_offset', refuse)
    with pytest.raises(RemapError, match='not remapped'):
        setup.command.ensure(paths, 'shop')
    assert not setup.chowns


def test_root_required_with_sudo_hint(paths, setup, monkeypatch):
    monkeypatch.setattr(setup.command, 'os', SimpleNamespace(geteuid=lambda: 1000))
    with pytest.raises(PermissionError, match='sudo.*boxmunge-app-keys ensure shop'):
        setup.command.ensure(paths, 'shop')


@pytest.mark.parametrize('verb', ['provision', 'remove'])
def test_manual_command_takes_project_before_upgrade(paths, setup, monkeypatch, verb):
    from contextlib import contextmanager
    from boxmunge.commands import ui_app_keys
    events = []
    @contextmanager
    def lock(*args):
        events.append('project')
        yield
    @contextmanager
    def upgrade(*args):
        assert events == ['project']
        events.append('upgrade')
        yield
    monkeypatch.setattr(ui_app_keys, 'os', SimpleNamespace(geteuid=lambda: 0))
    monkeypatch.setattr(ui_app_keys, 'project_lock', lock)
    monkeypatch.setattr(ui_app_keys, 'root_lock', upgrade)
    monkeypatch.setattr(ui_app_keys, 'AppKeys', lambda _: setup.keys)
    monkeypatch.setattr(ui_app_keys, 'systemctl', lambda *a: None)
    if verb == 'provision':
        args = [verb, 'shop', '--uid', '1000', '--gid', '1001']
    else:
        args = [verb, 'shop']
    ui_app_keys.run_app_keys(args, paths)
    assert events == ['project', 'upgrade']


def test_missing_audit_log_refuses_before_creating_key_directories(paths, setup):
    paths.audit_log.unlink()
    with pytest.raises(Exception, match='audit.jsonl is missing'):
        setup.command.ensure(paths, 'shop')
    assert not (paths.config / 'app-keys').exists()
    assert not (paths.state / 'app-public-keys').exists()
    assert not setup.keys.socket_dir('shop').exists()


def test_wrong_socket_owner_is_repaired_without_rewriting_key_or_binding(paths, setup):
    setup.command.ensure(paths, 'shop')
    key = setup.keys.private_path('shop').read_bytes()
    binding = (setup.keys.public_dir('shop') / 'binding.json').read_bytes()
    fd = os.open(setup.keys.socket_dir('shop'), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fchown(fd, 1234, 2345)
    finally:
        os.close(fd)
    assert setup.command.ensure(paths, 'shop') == 'repair'
    assert setup.keys.private_path('shop').read_bytes() == key
    assert (setup.keys.public_dir('shop') / 'binding.json').read_bytes() == binding
    assert setup.command.ensure(paths, 'shop') == 'noop'


@pytest.mark.parametrize('user', [ServiceUser(None, 'image', '1000:1001'),
                                 ServiceUser('1000:1001', 'compose'),
                                 ServiceUser('1000:1001', 'manifest')])
def test_helper_accepts_decided_numeric_image_compose_and_manifest_users(paths, setup, user):
    write_users(paths, 'shop', {'web': user})
    assert setup.command.ensure(paths, 'shop') == 'create'
    assert setup.keys.binding('shop')['uid'] == 1000


def test_unregistered_project_with_no_registry_is_refused(paths, setup, monkeypatch):
    (paths.state / 'projects.txt').unlink()
    monkeypatch.setattr(setup.command, 'load_manifest', lambda *a: pytest.fail('unregistered manifest'))
    with pytest.raises(ValueError, match='not registered'):
        setup.command.ensure(paths, 'shop')
    assert not setup.chowns


@pytest.mark.parametrize('bad', ['symlink', 'fifo', 'oversize'])
def test_helper_refuses_hostile_registry(paths, setup, bad, monkeypatch):
    path = paths.state / 'projects.txt'
    path.unlink()
    if bad == 'symlink':
        outside = paths.root / 'outside-registry'
        outside.write_text('shop\n')
        path.symlink_to(outside)
    elif bad == 'fifo':
        os.mkfifo(path)
    else:
        path.write_bytes(b' ' * (1024 * 1024 + 1))
    monkeypatch.setattr(setup.command, 'load_manifest', lambda *a: pytest.fail('unsafe registry'))
    with pytest.raises(OSError):
        setup.command.ensure(paths, 'shop')
    assert not setup.chowns


def test_held_upgrade_lock_makes_helper_give_up_without_changes(paths, setup, monkeypatch):
    import fcntl
    import time
    from boxmunge.lock_file import LockBusy, open_root_lock
    monkeypatch.setattr(setup.command, 'LOCK_WAIT_SECONDS', 0.3)
    fd = open_root_lock(paths, paths.upgrade_lock)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        start = time.monotonic()
        with pytest.raises(LockBusy):
            setup.command.ensure(paths, 'shop')
        assert time.monotonic() - start < 2
    finally:
        os.close(fd)
    assert not setup.keys.private_path('shop').exists()
    assert setup.units == [] and setup.chowns == []
    assert paths.audit_log.read_bytes() == b''


def test_busy_exit_status(paths, setup, monkeypatch, capsys):
    from boxmunge.lock_file import LockBusy
    def busy(*a):
        raise LockBusy('upgrade.lock')
    monkeypatch.setattr(setup.command, 'ensure', busy)
    monkeypatch.setattr(setup.command, 'BoxPaths', lambda: paths)
    with pytest.raises(SystemExit) as exc:
        setup.command.cmd_app_keys(['ensure', 'shop'])
    assert exc.value.code == 75
    assert 'an upgrade is running; retry the deploy' in capsys.readouterr().err


def test_entry_that_becomes_a_directory_does_not_abort_repair(paths, setup, monkeypatch):
    setup.command.ensure(paths, 'shop')
    directory = setup.keys.socket_dir('shop')
    (directory / 'racy').write_text('x')
    write_users(paths, 'shop', {'web': ServiceUser('2000:2001', 'compose')})
    real_unlink = os.unlink
    def unlink(name, *, dir_fd=None):
        if name == 'racy':
            raise IsADirectoryError(name)
        return real_unlink(name, dir_fd=dir_fd)
    monkeypatch.setattr(os, 'unlink', unlink)
    assert setup.command.ensure(paths, 'shop') == 'uid-change'
    assert records(paths)[-1]['params']['removed_count'] == 0


def test_repair_refuses_an_oversized_socket_directory_and_removes_nothing(paths, setup):
    setup.command.ensure(paths, 'shop')
    directory = setup.keys.socket_dir('shop')
    for n in range(1001):
        (directory / f'f{n}').write_text('x')
    write_users(paths, 'shop', {'web': ServiceUser('2000:2001', 'compose')})
    with pytest.raises(ValueError, match=r'socket directory .*shop has 1001 entries; remove them and redeploy'):
        setup.command.ensure(paths, 'shop')
    assert len(list(directory.iterdir())) == 1001


def test_audit_names_are_capped_with_a_count(paths, setup):
    setup.command.ensure(paths, 'shop')
    directory = setup.keys.socket_dir('shop')
    for n in range(50):
        (directory / f'f{n:02}').write_text('x')
    write_users(paths, 'shop', {'web': ServiceUser('2000:2001', 'compose')})
    assert setup.command.ensure(paths, 'shop') == 'uid-change'
    params = records(paths)[-1]['params']
    assert params['removed_count'] == 50 and len(params['removed']) == 20
    assert list(directory.iterdir()) == []


def test_plain_repair_removes_nothing_from_the_socket_directory(paths, setup):
    setup.command.ensure(paths, 'shop')
    directory = setup.keys.socket_dir('shop')
    (directory / 'admin.sock').write_text('live listener')
    directory.chmod(0o755)
    assert setup.command.ensure(paths, 'shop') == 'repair'
    assert (directory / 'admin.sock').read_text() == 'live listener'
    assert 'removed' not in records(paths)[-1]['params'] or records(paths)[-1]['params']['removed'] == []


def test_uid_change_spares_entries_owned_by_the_new_host_uid(paths, setup, monkeypatch):
    setup.command.ensure(paths, 'shop')
    directory = setup.keys.socket_dir('shop')
    (directory / 'old.sock').write_text('x')
    (directory / 'new.sock').write_text('x')
    real_stat = os.stat
    new_host = 1048576 + 2000
    def entry_stat(name, *, dir_fd=None, follow_symlinks=True):
        entry = real_stat(name, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
        if dir_fd is not None and name in ('old.sock', 'new.sock'):
            return SimpleNamespace(st_mode=entry.st_mode, st_uid=new_host if name == 'new.sock' else 1049576)
        return entry
    monkeypatch.setattr(os, 'stat', entry_stat)
    write_users(paths, 'shop', {'web': ServiceUser('2000:2001', 'compose')})
    assert setup.command.ensure(paths, 'shop') == 'uid-change'
    assert sorted(p.name for p in directory.iterdir()) == ['new.sock']


def test_first_admin_deploy_never_starts_the_heal_unit(paths, setup):
    """No key exists yet: creating one must not start the unit that runs heal under the deploy's lock."""
    assert not setup.keys.private_path('shop').exists()
    assert setup.command.ensure(paths, 'shop') == 'create'
    assert ('enable', '--now', 'boxmunge-app-admin.service') not in setup.units
    assert ('enable', 'boxmunge-app-admin.service') in setup.units


def test_heal_skips_a_busy_project_with_a_note_and_still_succeeds(paths, setup, monkeypatch, capsys):
    from contextlib import contextmanager
    from boxmunge.commands import ui_app_keys
    from boxmunge.fileutil import LockError
    setup.command.ensure(paths, 'shop')
    @contextmanager
    def busy(project, _paths):
        raise LockError(f"Another operation is in progress for '{project}'.")
        yield
    monkeypatch.setattr(ui_app_keys, 'project_lock', busy)
    monkeypatch.setattr(ui_app_keys, 'AppKeys', lambda _: setup.keys)
    ui_app_keys.heal(paths, 1048576)
    assert 'Skipped shop: another operation holds its lock' in capsys.readouterr().out
