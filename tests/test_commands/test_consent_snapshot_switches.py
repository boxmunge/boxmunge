# SPDX-License-Identifier: Apache-2.0
"""A completed release switch keeps its result when consent publication fails."""
import fcntl
import json
import subprocess
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from boxmunge import consent_snapshot_client as client
from boxmunge.commands.deploy import run_deploy
from boxmunge.commands.rollback import run_rollback
from boxmunge.commands.project_delete_cmd import run_project_delete
from boxmunge.project_registry import add_project, is_registered
from tests.bundle_helpers import place_bundle
from tests.txn_helpers import docker_off

END = client.end   # before the suite's stub
V1, V2 = '2026-10-16T090000000000', '2026-10-16T100000000000'


@pytest.fixture
def refused_helper(paths, monkeypatch):
    calls = []
    def run(argv, **kwargs):
        # Another descriptor cannot take the lock, even in the same process.
        with paths.project_lock_file('myapp').open('r+') as lock:
            with pytest.raises(BlockingIOError):
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        operation = argv[-2]
        if operation == 'remove':
            assert not is_registered('myapp', paths)
            assert not paths.project_dir('myapp').exists()
        else:
            assert is_registered('myapp', paths)
            state = json.loads(paths.project_deploy_state('myapp').read_text())
            assert state['current_ref']
        calls.append(operation)
        return SimpleNamespace(returncode=1)
    monkeypatch.setattr(client, 'subprocess', SimpleNamespace(
        run=run, DEVNULL=subprocess.DEVNULL, TimeoutExpired=subprocess.TimeoutExpired))
    return calls


def deploy(paths, version):
    place_bundle(paths, timestamp=version)
    with docker_off():
        assert run_deploy('myapp', paths, ref=version) == 0


def test_deploy_failure_warning_keeps_success_with_project_lock(paths, refused_helper, capsys):
    add_project('myapp', paths)
    deploy(paths, V1)
    assert refused_helper == ['publish']
    assert f'deployed; plugin consent not updated; run `sudo {paths.bin / "boxmunge-consent-snapshot"} publish myapp`' in capsys.readouterr().err


def test_rollback_failure_warning_keeps_success_with_project_lock(paths, refused_helper, capsys):
    add_project('myapp', paths)
    deploy(paths, V1)
    deploy(paths, V2)
    refused_helper.clear()
    with docker_off():
        assert run_rollback('myapp', paths, yes=True) == 0
    assert refused_helper == ['publish']
    assert 'plugin consent not updated' in capsys.readouterr().err


def test_a_delete_that_cannot_end_access_says_so_and_fails(paths, refused_helper, fake_containers, capsys):
    add_project('myapp', paths)
    deploy(paths, V1)
    refused_helper.clear()
    with patch('boxmunge.commands.project_delete_cmd.os.geteuid', return_value=0), patch('boxmunge.commands.project_delete_cmd.compose_down'), patch('boxmunge.commands.project_delete_cmd.caddy_reload'), patch('boxmunge.commands.project_delete_cmd.end_project_access', side_effect=OSError('cleanup failed')) as clear:
        assert run_project_delete('myapp', paths, yes=True, force=True) == 1
    assert not is_registered('myapp', paths)
    clear.assert_called_once_with(paths, 'myapp')
    assert refused_helper == []
    assert f'sudo {paths.bin / "boxmunge-consent-snapshot"} remove myapp' in (err := capsys.readouterr().err)
    assert "Access to 'myapp' has not ended" in err


def test_automatic_publication_tracks_deploy_rollback_and_delete(paths, monkeypatch, fake_containers):
    import os
    from boxmunge import plugin_policy, plugin_consent_snapshot as snapshots
    from boxmunge.api.plugin_consent_source import consent_for
    from tests.bundle_helpers import manifest_text
    monkeypatch.setattr(plugin_policy, 'OWNER', os.getuid())
    monkeypatch.setattr(plugin_policy, 'GROUP', os.getgid())
    paths.audit_log.touch()
    def run(argv, **kwargs):
        getattr(snapshots, argv[-2])(paths, argv[-1])
        return SimpleNamespace(returncode=0)
    monkeypatch.setattr(client, 'subprocess', SimpleNamespace(
        run=run, DEVNULL=subprocess.DEVNULL, TimeoutExpired=subprocess.TimeoutExpired))
    monkeypatch.setattr(client, 'end', END)
    add_project('myapp', paths)
    for version, level in [(V1, 'observe'), (V2, 'manage')]:
        manifest = manifest_text(image_users=True).replace('schema_version: 2', 'schema_version: 3')
        manifest += f'plugins:\n  allow:\n    dashboard: {level}\n'
        place_bundle(paths, timestamp=version, files={'manifest.yml': manifest})
        with docker_off():
            assert run_deploy('myapp', paths, ref=version) == 0
        assert snapshots.read_snapshot(paths, 'myapp')[0] == f'myapp-{version}'
        assert consent_for(paths, 'myapp').allow['dashboard'] == level
    with docker_off():
        assert run_rollback('myapp', paths, yes=True) == 0
    assert snapshots.read_snapshot(paths, 'myapp')[0] == f'myapp-{V1}'
    assert consent_for(paths, 'myapp').allow['dashboard'] == 'observe'
    with patch('boxmunge.commands.project_delete_cmd.compose_down'), patch('boxmunge.commands.project_delete_cmd.caddy_reload'):
        assert run_project_delete('myapp', paths, yes=True, force=True) == 0
    assert not (paths.config / 'plugin-consent/myapp.json').exists()


def test_failed_first_deploy_does_not_publish(paths, refused_helper, monkeypatch):
    add_project('myapp', paths)
    place_bundle(paths, timestamp=V1)
    monkeypatch.setattr('boxmunge.commands.deploy._verify', lambda *a, **kw: 1)
    with docker_off():
        assert run_deploy('myapp', paths, ref=V1) == 1
    assert refused_helper == []


def test_finishing_interrupted_rollback_publishes(paths, monkeypatch):
    from boxmunge.commands import rollback
    calls = []
    monkeypatch.setattr(rollback, 'discard_previous_release', lambda *a: None)
    monkeypatch.setattr(rollback, 'close_txn', lambda *a: None)
    monkeypatch.setattr(rollback, 'update_consent_snapshot', lambda *a: calls.append(a))
    assert rollback._finish_rollback('myapp', paths, SimpleNamespace(ref='one')) == 0
    assert calls == [(paths, 'publish', 'myapp')]


def test_finishing_retired_promote_publishes_before_close(paths, monkeypatch):
    from boxmunge.commands import promote_cmd
    calls = []
    def close(*a):
        assert calls == [(paths, 'publish', 'myapp')]
        raise RuntimeError('stop after close')
    monkeypatch.setattr(promote_cmd, 'close_txn', close)
    monkeypatch.setattr(client, 'update', lambda *a: calls.append(a))
    # Patch the module symbol too once the finisher imports it.
    monkeypatch.setattr(promote_cmd, 'update_consent_snapshot', lambda *a: calls.append(a), raising=False)
    found = SimpleNamespace(resuming=True, txn=object())
    with pytest.raises(RuntimeError, match='stop after close'):
        promote_cmd._finish_retired('myapp', paths, found)


def test_deploy_user_delete_removes_snapshot_through_client(paths, monkeypatch, capsys):
    import os
    from boxmunge.commands import project_delete_cmd as delete
    add_project('myapp', paths)
    monkeypatch.setattr(delete.os, 'geteuid', lambda: os.getuid() or 1001)
    with patch.object(client, 'end', return_value=True) as end, \
            patch.object(delete, 'end_project_access', side_effect=PermissionError('needs root')) as clear:
        assert run_project_delete('myapp', paths, yes=True) == 0
    end.assert_called_once_with(paths, 'myapp')
    clear.assert_not_called()
    err = capsys.readouterr().err
    assert 'has not ended' not in err


def test_deploy_user_delete_fails_when_access_has_not_ended(paths, monkeypatch, capsys):
    import os
    from boxmunge.commands import project_delete_cmd as delete
    add_project('myapp', paths)
    monkeypatch.setattr(delete.os, 'geteuid', lambda: os.getuid() or 1001)
    monkeypatch.setattr(client, 'end', lambda *a: False)
    assert run_project_delete('myapp', paths, yes=True) == 1
    assert not is_registered('myapp', paths)
    assert "Project 'myapp' deleted." in capsys.readouterr().out


def test_plain_promote_publishes_snapshot_for_promoted_ref(paths, monkeypatch):
    import os
    from boxmunge import plugin_policy, plugin_consent_snapshot as snapshots
    from boxmunge.commands.promote_cmd import run_promote
    from boxmunge.release_txn import load_txn
    from tests.bundle_helpers import manifest_text
    from tests.stage_helpers import prod_and_stage, staging_docker_off
    monkeypatch.setattr(plugin_policy, 'OWNER', os.getuid())
    monkeypatch.setattr(plugin_policy, 'GROUP', os.getgid())
    paths.audit_log.touch()
    published = []
    def run(argv, **kwargs):
        snapshots.publish(paths, argv[-1])
        published.append(snapshots.read_snapshot(paths, argv[-1])[0])
        return SimpleNamespace(returncode=0)
    monkeypatch.setattr(client, 'subprocess', SimpleNamespace(
        run=run, DEVNULL=subprocess.DEVNULL, TimeoutExpired=subprocess.TimeoutExpired))
    manifest = manifest_text(image_users=True).replace('schema_version: 2', 'schema_version: 3')
    manifest += 'plugins:\n  allow:\n    dashboard: manage\n'
    prod_and_stage(paths, staged_files={'manifest.yml': manifest})
    assert load_txn(paths, 'myapp') is None
    published.clear()
    with staging_docker_off():
        assert run_promote('myapp', paths) == 0
    assert published == [f'myapp-{V2}']
    ref, consent = snapshots.read_snapshot(paths, 'myapp')
    assert ref == f'myapp-{V2}' and consent.allow['dashboard'] == 'manage'
