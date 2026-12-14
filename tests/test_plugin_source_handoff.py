# SPDX-License-Identifier: Apache-2.0
"""Source extraction crosses the deploy/root handoff without sharing the build tree."""
import hashlib
import io
import os
import stat
import subprocess
import sys
import tarfile
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace

import pytest

from boxmunge import bundle, plugin_source as source
from boxmunge.commands import plugin_cmd
from tests.test_plugin_source import IMAGE, MANIFEST, tree as tree_fixture

tree = tree_fixture


@pytest.fixture
def split_owners(monkeypatch):
    """Record descriptor ownership without requiring real uid changes."""
    owners = {}
    account = SimpleNamespace(pw_uid=os.getuid() + 4242, pw_gid=os.getgid() + 4242)

    def identity(info):
        return info.st_dev, info.st_ino

    def fchown(fd, uid, gid):
        owners[identity(os.fstat(fd))] = (uid, gid)

    def owner(path):
        return owners.get(identity(path.stat()), (0, 0))

    monkeypatch.setattr(source, 'os', SimpleNamespace(**{
        **vars(os), 'geteuid': lambda: 0, 'fchown': fchown}))
    monkeypatch.setattr(source, 'deploy_account', lambda: account)
    return account, owner


@pytest.mark.parametrize('umask', [0o022, 0o077])
def test_deploy_extracts_then_root_builds_private_snapshot(paths, tree, tmp_path, monkeypatch, split_owners, umask):
    account, owner = split_owners
    archive = tmp_path / 'dashboard.tar.gz'
    with tarfile.open(archive, 'w:gz') as tar:
        tar.add(tree, arcname='dashboard')
    monkeypatch.setattr(source, 'STAGING_ROOT', tmp_path)
    monkeypatch.setattr(bundle, 'BUNDLE_SCRATCH', tmp_path)
    stages, snapshots = [], []

    def extract_as_deploy(argv, cwd, **kwargs):
        stage = Path(argv[-1])
        stages.append(stage)
        assert owner(stage.parent) == (0, 0)
        assert owner(stage) == (account.pw_uid, account.pw_gid)
        parent_mode = stat.S_IMODE(stage.parent.stat().st_mode)
        # O_RDONLY|O_DIRECTORY needs read and search, even with no extra groups.
        assert parent_mode & 0o005 == 0o005
        assert parent_mode & 0o022 == 0
        assert stat.S_IMODE(stage.stat().st_mode) == 0o700
        assert kwargs == {'supplementary_groups': False, 'timeout': 300}
        assert cwd == tmp_path and argv[1:3] == ['-I', '-c']
        stdout = io.StringIO()
        with monkeypatch.context() as helper:
            helper.setattr(sys, 'argv', ['-c', *argv[4:]])
            with redirect_stdout(stdout):
                exec(compile(argv[3], '<plugin-bundle-helper>', 'exec'), {})
        return subprocess.CompletedProcess(argv, 0, stdout.getvalue(), '')

    def build_as_root(box_paths, name, snapshot, manifest, **kwargs):
        snapshots.append(snapshot)
        assert owner(snapshot) == (0, 0)
        assert stat.S_IMODE(snapshot.stat().st_mode) == 0o700
        assert snapshot.is_relative_to(paths.upgrade_root)
        assert not snapshot.is_relative_to(stages[0].parent)
        assert name == 'dashboard' and manifest == MANIFEST
        assert (snapshot / 'Dockerfile').read_bytes() == (tree / 'Dockerfile').read_bytes()
        # Later deploy changes cannot affect the bytes root builds.
        (stages[0] / 'dashboard' / 'Dockerfile').write_text('changed by deploy')
        assert (snapshot / 'Dockerfile').read_bytes() == (tree / 'Dockerfile').read_bytes()
        return IMAGE

    monkeypatch.setattr(source, 'run_as_deploy', extract_as_deploy)
    monkeypatch.setattr(source, '_build', build_as_root)
    monkeypatch.setattr(source, 'run', lambda *a, **kw: SimpleNamespace(stdout='', returncode=0))
    old_umask = os.umask(umask)
    try:
        artifact = source.build_source(paths, None, {'bundle': str(archive)})
    finally:
        os.umask(old_umask)
    assert artifact.image_id == IMAGE
    assert artifact.commit_or_sha256 == hashlib.sha256(archive.read_bytes()).hexdigest()
    assert len(stages) == len(snapshots) == 1
    assert not stages[0].parent.exists() and not snapshots[0].exists()


@pytest.mark.parametrize('failure,reason', [
    ('stderr', 'PermissionError: deploy cannot read bundle'),
    ('bytes', 'BundleError: invalid bundle'),
    ('empty', 'helper exited with status 7'),
    ('timeout', 'helper timed out after 300 seconds'),
])
def test_helper_failure_cli_prints_reason_and_remedy_only(paths, tmp_path, monkeypatch, capsys, failure, reason):
    monkeypatch.setattr(source, 'STAGING_ROOT', tmp_path)
    stages = []

    def fail(argv, cwd, **kwargs):
        stages.append(Path(argv[-1]))
        if failure == 'timeout':
            raise subprocess.TimeoutExpired(argv, 300)
        stderr = ('Traceback (most recent call last):\n'
                  '  File "<string>", line 17, in <module>\n'
                  '    tree = extract_bundle(archive, stage)\n' + reason + '\n\n')
        if failure == 'bytes':
            stderr = stderr.encode()
        raise subprocess.CalledProcessError(7, argv, stderr='' if failure == 'empty' else stderr)

    monkeypatch.setattr(source, 'run_as_deploy', fail)
    monkeypatch.setattr(source, '_build', lambda *a, **kw: pytest.fail('failed fetch reached build'))
    monkeypatch.setattr(plugin_cmd, 'run', lambda args, box_paths: source.build_source(
        paths, None, {'bundle': 'dashboard.tar.gz'}))
    with pytest.raises(SystemExit) as caught:
        plugin_cmd.cmd_plugin(['install', '--source', 'dashboard.tar.gz'])
    assert caught.value.code == 1
    output = capsys.readouterr()
    assert not output.out
    assert reason in output.err
    assert 'deploy user' in output.err and 'retry' in output.err
    assert 'extract_bundle' not in output.err and 'Traceback' not in output.err
    assert 'import hashlib' not in output.err and 'Command [' not in output.err
    assert len(output.err.splitlines()) == 1
    assert stages and not stages[0].parent.exists()
