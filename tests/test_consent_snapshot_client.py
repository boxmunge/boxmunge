# SPDX-License-Identifier: Apache-2.0
"""The privileged handoff has a fixed argv and failures leave switches complete."""
import os
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.mark.parametrize('root', [False, True])
@pytest.mark.parametrize('operation', ['publish', 'remove'])
def test_client_uses_absolute_wrapper_and_scrubbed_environment(paths, monkeypatch, root, operation):
    from boxmunge import consent_snapshot_client as client
    calls = []
    monkeypatch.setattr(client.os, 'geteuid', lambda: 0 if root else 1000)
    monkeypatch.setenv('PYTHONPATH', '/tmp/hostile')
    monkeypatch.setenv('SUDO_UID', '999')
    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        return SimpleNamespace(returncode=0)
    monkeypatch.setattr(client.subprocess, 'run', run)
    assert client.update(paths, operation, 'shop') is True
    argv, opts = calls[0]
    assert argv == ([] if root else ['sudo', '-n']) + [str(paths.bin / 'boxmunge-consent-snapshot'), operation, 'shop']
    assert opts['env'] == {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}
    assert opts['timeout'] == 30 and opts['stdin'] == subprocess.DEVNULL
    assert not opts.get('shell', False)


@pytest.mark.parametrize('failure', ['exit', 'missing', 'timeout'])
@pytest.mark.parametrize('operation', ['publish', 'remove'])
def test_helper_failure_is_reported_with_the_command_to_run(paths, monkeypatch, capsys, failure, operation):
    from boxmunge import consent_snapshot_client as client
    def run(*a, **kw):
        if failure == 'missing':
            raise FileNotFoundError('wrapper missing')
        if failure == 'timeout':
            raise subprocess.TimeoutExpired('helper', 30)
        return SimpleNamespace(returncode=1)
    monkeypatch.setattr(client.subprocess, 'run', run)
    assert client.update(paths, operation, 'shop') is False
    text = capsys.readouterr().err
    assert ('deployed; plugin consent not updated' if operation == 'publish' else "access to 'shop' has not ended") in text
    assert f'sudo {paths.bin / "boxmunge-consent-snapshot"} {operation} shop' in text


def test_a_project_with_a_name_now_reserved_can_still_lose_its_access(paths, monkeypatch):
    from boxmunge import consent_snapshot_client as client
    monkeypatch.setattr(client.subprocess, 'run', lambda *a, **kw: SimpleNamespace(returncode=0))
    assert client.update(paths, 'remove', 'boxmunge-blog') is True
    assert client.update(paths, 'publish', 'boxmunge-blog') is False


def test_installer_writes_owned_executable_isolated_wrapper(tmp_path):
    root = tmp_path / 'root'
    (root / 'bin').mkdir(parents=True)
    repo = Path(__file__).resolve().parents[1]
    result = subprocess.run(['bash', str(repo / 'bootstrap/consent-snapshot.sh')],
                            env={'PATH': os.environ['PATH'], 'BOXMUNGE_ROOT': str(root)}, capture_output=True)
    assert result.returncode == 0, result.stderr
    wrapper = root / 'bin/boxmunge-consent-snapshot'
    assert stat.S_IMODE(wrapper.stat().st_mode) == 0o755
    assert wrapper.stat().st_uid == os.getuid()
    body = wrapper.read_text()
    for text in ['cd /', 'env -i', 'SUDO_UID', 'SUDO_USER', '/opt/boxmunge/env-active/bin/python -I',
                 'plugin-consent', '</dev/null']:
        assert text in body
    assert 'upgrade-state' not in body
    assert 'bootstrap/consent-snapshot.sh' in (repo / 'install.sh').read_text()


def test_sudoers_has_only_publish_and_remove_snapshot_verbs():
    repo = Path(__file__).resolve().parents[1]
    result = subprocess.run(['bash', '-c', 'source scripts/boxmunge-upgrade.d/system.sh; BIN_DIR=/root/bin; sudoers_rule'],
                            cwd=repo, capture_output=True, text=True, check=True)
    assert '/root/bin/boxmunge-consent-snapshot publish *' in result.stdout
    assert '/root/bin/boxmunge-consent-snapshot remove *' in result.stdout
    assert 'env_reset, !setenv, secure_path=' in result.stdout


@pytest.mark.parametrize('args', [[], ['publish'], ['publish', 'shop', 'extra'], ['--help'],
                                   ['publish', '--help'], ['--publish', 'shop']])
def test_generated_wrapper_refuses_invalid_argv_before_python(tmp_path, args):
    root = tmp_path / 'root'
    (root / 'bin').mkdir(parents=True)
    repo = Path(__file__).resolve().parents[1]
    subprocess.run(['bash', str(repo / 'bootstrap/consent-snapshot.sh')],
                   env={'PATH': os.environ['PATH'], 'BOXMUNGE_ROOT': str(root)}, check=True)
    wrapper = root / 'bin/boxmunge-consent-snapshot'
    result = subprocess.run([str(wrapper), *args], capture_output=True)
    assert result.returncode == 64


def test_wrapper_scrubs_environment_but_keeps_both_sudo_actor_fields(tmp_path):
    root = tmp_path / 'root'
    (root / 'bin').mkdir(parents=True)
    repo = Path(__file__).resolve().parents[1]
    subprocess.run(['bash', str(repo / 'bootstrap/consent-snapshot.sh')],
                   env={'PATH': os.environ['PATH'], 'BOXMUNGE_ROOT': str(root)}, check=True)
    fake = tmp_path / 'python'
    fake.write_text('#!/bin/sh\npwd\necho "args=$*"\nenv | sort\ncat\n')
    fake.chmod(0o755)
    wrapper = tmp_path / 'wrapper'
    wrapper.write_text((root / 'bin/boxmunge-consent-snapshot').read_text().replace(
        '/opt/boxmunge/env-active/bin/python', str(fake)))
    result = subprocess.run(['sh', str(wrapper), 'publish', 'shop'], input='caller input',
        env={'PATH': os.environ['PATH'], 'SUDO_UID': '1001', 'SUDO_USER': 'deploy',
             'PYTHONPATH': '/tmp/hostile', 'HOME': '/tmp/hostile', 'BASH_ENV': '/tmp/hostile'},
        capture_output=True, text=True, check=True)
    lines = result.stdout.splitlines()
    assert lines[:2] == ['/', 'args=-I -m boxmunge plugin-consent publish shop']
    env = dict(line.split('=', 1) for line in lines[2:] if '=' in line)
    for automatic in ('PWD', 'SHLVL', '_'):
        env.pop(automatic, None)
    assert env == {'LC_ALL': 'C', 'PYTHONSAFEPATH': '1', 'SUDO_UID': '1001', 'SUDO_USER': 'deploy',
                   'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'}


@pytest.mark.parametrize('failure,reason', [('exit', 'manifest is malformed'), ('os', 'wrapper missing'),
                                          ('value', 'invalid name'), ('timeout', 'timed out')])
def test_client_prints_failure_reason_before_absolute_remedy(paths, monkeypatch, capsys, failure, reason):
    from boxmunge import consent_snapshot_client as client
    def run(*a, **kw):
        if failure == 'os':
            raise OSError(reason)
        if failure == 'value':
            raise ValueError(reason)
        if failure == 'timeout':
            raise subprocess.TimeoutExpired('helper', 30)
        return SimpleNamespace(returncode=1, stderr=b'first line\nmanifest is malformed\n')
    monkeypatch.setattr(client.subprocess, 'run', run)
    assert client.update(paths, 'publish', 'shop') is False
    text = capsys.readouterr().err
    remedy = f'sudo {paths.bin / "boxmunge-consent-snapshot"} publish shop'
    assert reason in text and remedy in text
    assert text.index(reason) < text.index(remedy)
