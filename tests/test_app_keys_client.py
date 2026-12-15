# SPDX-License-Identifier: Apache-2.0
import os
import stat
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from boxmunge.release_target import DeployRefused
from boxmunge.run_as import ServiceUser

REPO = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize('root', [True, False])
def test_client_uses_fixed_argv_and_environment(paths, monkeypatch, root):
    from boxmunge import app_keys_client as client
    calls = []
    monkeypatch.setattr(client.os, 'geteuid', lambda: 0 if root else 1000)
    monkeypatch.setattr(client.subprocess, 'run', lambda argv, **kw:
                        calls.append((argv, kw)) or SimpleNamespace(returncode=0))
    client.ensure(paths, 'shop', (1000, 1001))
    argv, opts = calls[0]
    assert argv == ([] if root else ['sudo', '-n']) + [str(paths.bin / 'boxmunge-app-keys'), 'ensure', 'shop']
    assert opts['env'] == {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}
    assert opts['stdin'] == subprocess.DEVNULL and opts['timeout'] == 30


@pytest.mark.parametrize('failure', ['missing', 'sudo-missing', 'exit', 'timeout'])
def test_client_failure_refuses_with_repair_command(paths, monkeypatch, failure):
    from boxmunge import app_keys_client as client
    def run(*a, **kw):
        if failure in ('missing', 'sudo-missing'):
            raise FileNotFoundError('missing binary')
        if failure == 'timeout':
            raise subprocess.TimeoutExpired('helper', 30)
        return SimpleNamespace(returncode=1, stderr=b'manifest is malformed\n')
    monkeypatch.setattr(client.subprocess, 'run', run)
    with pytest.raises(DeployRefused) as exc:
        client.ensure(paths, 'shop', (1000, 1001))
    message = exc.value.problems[0]
    assert message.startswith('App admin key setup failed: ')
    assert 'Run sudo boxmunge-server ui app-keys provision shop --uid 1000 --gid 1001, then redeploy.' in message
    assert 'Nothing was changed' not in message
    if 'missing' in failure:
        assert 'the helper is missing; re-run the upgrade (install.sh may not have finished)' in message
    elif failure == 'exit':
        assert 'manifest is malformed' in message


@pytest.mark.parametrize('ids', [None, (0, 1), (65536, 1), (1, 65536)])
def test_unknown_or_invalid_identity_never_calls_helper(paths, monkeypatch, ids):
    from boxmunge import app_keys_client as client
    monkeypatch.setattr(client.subprocess, 'run', lambda *a, **kw: pytest.fail('invalid IDs'))
    with pytest.raises(DeployRefused, match='numeric non-root user'):
        client.ensure(paths, 'shop', ids)


@pytest.fixture
def wrapper(tmp_path):
    root = tmp_path / 'root'
    (root / 'bin').mkdir(parents=True)
    subprocess.run(['bash', str(REPO / 'bootstrap/app-keys.sh')],
                   env={'PATH': os.environ['PATH'], 'BOXMUNGE_ROOT': str(root)}, check=True)
    return root / 'bin/boxmunge-app-keys'


@pytest.mark.parametrize('args', [[], ['ensure'], ['ensure', 'shop', '1000'], ['rotate', 'shop'],
                                   ['ensure', '-shop'], ['ensure', '../shop'], ['ensure', '/shop']])
def test_wrapper_refuses_argv(wrapper, args):
    result = subprocess.run([str(wrapper), *args], capture_output=True, text=True)
    assert result.returncode == 64
    expected = ('boxmunge-app-keys: project name must be lowercase letters, digits and hyphens'
                if len(args) == 2 and args[0] == 'ensure' else
                'boxmunge-app-keys: use exactly: ensure <project>')
    assert result.stderr == expected + '\n'
    assert result.stdout == ''


def test_wrapper_installed_refreshed_and_scrubs_environment(wrapper, tmp_path):
    assert stat.S_IMODE(wrapper.stat().st_mode) == 0o755
    assert wrapper.stat().st_uid == os.getuid()
    body = wrapper.read_text()
    fake = tmp_path / 'python'
    fake.write_text('#!/bin/sh\npwd\necho "args=$*"\nenv | sort\ncat\n')
    fake.chmod(0o755)
    local = tmp_path / 'wrapper'
    local.write_text(body.replace('/opt/boxmunge/env-active/bin/python', str(fake)))
    result = subprocess.run(['sh', str(local), 'ensure', 'shop'], input='hidden input',
                            env={'PATH': os.environ['PATH'], 'SUDO_USER': 'deploy', 'SUDO_UID': '1000',
                                 'PYTHONPATH': '/evil', 'HOME': '/evil', 'BASH_ENV': '/evil'},
                            capture_output=True, text=True, check=True)
    lines = result.stdout.splitlines()
    assert lines[:2] == ['/', 'args=-I -m boxmunge app-keys ensure shop']
    env = dict(line.split('=', 1) for line in lines[2:] if '=' in line)
    for key in ('PWD', 'SHLVL', '_'):
        env.pop(key, None)
    assert env == {'LC_ALL': 'C', 'PYTHONSAFEPATH': '1', 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin',
                   'SUDO_USER': 'deploy', 'SUDO_UID': '1000'}
    installer = (REPO / 'install.sh').read_text()
    assert 'bootstrap/app-keys.sh' in installer
    # The system upgrade reruns this installer when its bootstrap fingerprint changes.
    assert "-path './bootstrap/*'" in (REPO / 'scripts/boxmunge-upgrade.d/system.sh').read_text()
    wrapper.write_text('stale')
    subprocess.run(['bash', str(REPO / 'bootstrap/app-keys.sh')],
                   env={'PATH': os.environ['PATH'], 'BOXMUNGE_ROOT': str(wrapper.parents[1])}, check=True)
    assert wrapper.read_text() == body
    sudoers = subprocess.run(['bash', '-c', 'source scripts/boxmunge-upgrade.d/system.sh; BIN_DIR=/root/bin; sudoers_rule'],
                             cwd=REPO, capture_output=True, text=True, check=True).stdout
    assert '/root/bin/boxmunge-app-keys ensure *' in sudoers
    assert 'boxmunge-app-keys rotate' not in sudoers
    assert 'env_reset, !setenv, secure_path=' in sudoers


def test_release_records_then_ensures_before_render(paths, monkeypatch):
    from boxmunge.commands import release_config
    from boxmunge import app_keys_client
    from boxmunge.run_as import read_users
    from boxmunge.supply_chain.release_digests import ReleaseDigests
    events = []
    users = {'web': ServiceUser('1000:1001', 'compose')}
    manifest = {'project': 'shop', 'services': {'web': {}}, 'admin': {'service': 'web'}}
    def ensure(paths, project, ids):
        assert read_users(paths, project) == users
        assert ids == (1000, 1001)
        events.append('ensure')
    monkeypatch.setattr(app_keys_client, 'ensure', ensure)
    monkeypatch.setattr(release_config, 'prepare_compose_override', lambda *a, **kw: events.append('render'))
    monkeypatch.setattr(release_config, 'prepare_caddy_config', lambda *a: events.append('caddy'))
    release_config.generate_release_config('shop', paths, manifest, 'deploy', users, ReleaseDigests({}, {}))
    assert events.index('ensure') < events.index('render')


@pytest.mark.parametrize('args', [[], ['ensure'], ['rotate', 'shop'], ['ensure', '-shop'],
                                  ['ensure', 'shop', '--uid', '1000']])
def test_python_entry_refuses_extra_words(args):
    from boxmunge.commands.app_keys_ensure import cmd_app_keys
    with pytest.raises(SystemExit) as exc:
        cmd_app_keys(args)
    assert exc.value.code == 2


def test_python_entry_wired():
    from boxmunge.cli import COMMANDS
    from boxmunge.commands.app_keys_ensure import cmd_app_keys
    assert COMMANDS['app-keys'] is cmd_app_keys


def test_non_admin_and_staging_do_not_ensure(paths, monkeypatch):
    from boxmunge.commands import deploy_images, release_config
    from boxmunge import app_keys_client
    from boxmunge.release_target import staging_release_target
    from boxmunge.supply_chain.release_digests import ReleaseDigests
    monkeypatch.setattr(app_keys_client, 'ensure', lambda *a: pytest.fail('must not ensure'))
    monkeypatch.setattr(release_config, 'prepare_compose_override', lambda *a, **kw: None)
    monkeypatch.setattr(release_config, 'prepare_caddy_config', lambda *a: None)
    users = {'web': ServiceUser('1000:1001', 'compose')}
    manifest = {'project': 'shop', 'services': {'web': {}}}
    release_config.generate_release_config('shop', paths, manifest, 'deploy', users, ReleaseDigests({}, {}))
    deploy_images.record_release_users(paths, staging_release_target(paths, 'shop'),
                                       {**manifest, 'admin': {'service': 'web'}}, users, component='stage')


def test_failed_helper_prevents_all_config_writes(paths, monkeypatch):
    from boxmunge.commands import release_config
    from boxmunge import app_keys_client
    from boxmunge.supply_chain.release_digests import ReleaseDigests
    def fail(*args):
        raise DeployRefused(['helper failed'])
    monkeypatch.setattr(app_keys_client, 'ensure', fail)
    monkeypatch.setattr(release_config, 'prepare_compose_override', lambda *a, **kw: pytest.fail('rendered'))
    monkeypatch.setattr(release_config, 'prepare_caddy_config', lambda *a: pytest.fail('wrote caddy'))
    with pytest.raises(DeployRefused, match='helper failed'):
        release_config.generate_release_config('shop', paths, {'project': 'shop', 'services': {'web': {}},
                                               'admin': {'service': 'web'}}, 'deploy',
                                               {'web': ServiceUser('1000:1001', 'compose')}, ReleaseDigests({}, {}))


def test_upgrade_refreshes_helper_when_installer_fingerprint_is_unchanged(tmp_path):
    root = tmp_path / 'root'
    (root / 'bin').mkdir(parents=True)
    bundle = tmp_path / 'bundle'
    (bundle / 'bootstrap').mkdir(parents=True)
    (bundle / 'bootstrap/app-keys.sh').write_text((REPO / 'bootstrap/app-keys.sh').read_text())
    (bundle / 'install.sh').write_text('#!/bin/bash\nexit 98\n')
    fakebin = tmp_path / 'fakebin'
    fakebin.mkdir()
    checksum = fakebin / 'sha256sum'
    checksum.write_text('#!/bin/sh\ncat >/dev/null\nprintf "samehash -\\n"\n')
    checksum.chmod(0o755)
    script = '''source scripts/boxmunge-upgrade.d/system.sh
installer_fingerprint() { echo samehash; }
log() { :; }
bm_log() { :; }
preflight_fail() { exit 99; }
system_upgrade "$BUNDLE" 0.13.2 0.13.1 previous
'''
    result = subprocess.run(['bash', '-c', script], cwd=REPO, capture_output=True, text=True,
                            env={**os.environ, 'PATH': str(fakebin) + ':' + os.environ['PATH'],
                                 'BOXMUNGE_ROOT': str(root), 'BUNDLE': str(bundle)})
    assert result.returncode == 0, result.stderr
    wrapper = root / 'bin/boxmunge-app-keys'
    assert wrapper.is_file()
    assert '/opt/boxmunge/env-active/bin/python -I' in wrapper.read_text()
    wrapper.write_text('stale')
    subprocess.run(['bash', '-c', script], cwd=REPO, capture_output=True, check=True,
                   env={**os.environ, 'PATH': str(fakebin) + ':' + os.environ['PATH'],
                        'BOXMUNGE_ROOT': str(root), 'BUNDLE': str(bundle)})
    assert 'stale' not in wrapper.read_text()


def test_busy_status_maps_to_retry_message(paths, monkeypatch):
    from boxmunge import app_keys_client as client
    monkeypatch.setattr(client.subprocess, 'run', lambda *a, **kw: SimpleNamespace(returncode=75, stderr=b''))
    with pytest.raises(DeployRefused) as exc:
        client.ensure(paths, 'shop', (1000, 1001))
    assert exc.value.problems == ['App admin key setup failed: an upgrade is running; retry the deploy. Nothing was changed.']


def test_refused_ensure_restores_the_users_record(paths, monkeypatch):
    from boxmunge.commands import release_config
    from boxmunge import app_keys_client
    from boxmunge.run_as import read_users, write_users
    from boxmunge.supply_chain.release_digests import ReleaseDigests
    manifest = {'project': 'shop', 'services': {'web': {}}, 'admin': {'service': 'web'}}
    def fail(*args):
        raise DeployRefused(['helper failed'])
    monkeypatch.setattr(app_keys_client, 'ensure', fail)
    for before in (None, {'web': ServiceUser('900:900', 'compose')}):
        record = paths.project_users_record('shop')
        record.unlink(missing_ok=True)
        if before:
            record.parent.mkdir(parents=True, exist_ok=True)
            write_users(paths, 'shop', before)
        with pytest.raises(DeployRefused, match='helper failed'):
            release_config.generate_release_config('shop', paths, manifest, 'deploy',
                                                   {'web': ServiceUser('1000:1001', 'compose')}, ReleaseDigests({}, {}))
        assert (read_users(paths, 'shop') == before) if before else not record.exists()


def _config(paths, monkeypatch, ensure_ok=True):
    from boxmunge.commands import release_config
    from boxmunge import app_keys_client
    monkeypatch.setattr(app_keys_client, 'ensure', lambda *a: None)
    monkeypatch.setattr(release_config, 'prepare_caddy_config', lambda *a: None)
    return release_config


@pytest.mark.parametrize('where', ['prepare_caddy_config', 'prepare_compose_override'])
@pytest.mark.parametrize('error', [OSError('disk full'), KeyboardInterrupt()])
def test_failure_after_ensure_restores_the_users_record(paths, monkeypatch, where, error):
    from boxmunge.run_as import read_users, write_users
    from boxmunge.supply_chain.release_digests import ReleaseDigests
    release_config = _config(paths, monkeypatch)
    monkeypatch.setattr(release_config, 'prepare_compose_override', lambda *a, **kw: None)
    def boom(*a, **kw):
        raise error
    monkeypatch.setattr(release_config, where, boom)
    paths.project_users_record('shop').parent.mkdir(parents=True, exist_ok=True)
    before = {'web': ServiceUser('900:900', 'compose')}
    write_users(paths, 'shop', before)
    manifest = {'project': 'shop', 'services': {'web': {}}, 'admin': {'service': 'web'}}
    with pytest.raises(type(error)):
        release_config.generate_release_config('shop', paths, manifest, 'deploy',
                                               {'web': ServiceUser('1000:1001', 'compose')}, ReleaseDigests({}, {}))
    assert read_users(paths, 'shop') == before


def test_restore_failure_is_added_to_the_refusal(paths, monkeypatch):
    from boxmunge import app_keys_client
    from boxmunge.commands import release_config
    from boxmunge.run_as import write_users
    from boxmunge.supply_chain.release_digests import ReleaseDigests
    paths.project_users_record('shop').parent.mkdir(parents=True, exist_ok=True)
    write_users(paths, 'shop', {'web': ServiceUser('900:900', 'compose')})
    def refuse(*a):
        raise DeployRefused(['helper failed'])
    def cannot(*a, **kw):
        raise OSError('read-only file system')
    monkeypatch.setattr(app_keys_client, 'ensure', refuse)
    monkeypatch.setattr('boxmunge.run_as.write_users', cannot)
    manifest = {'project': 'shop', 'services': {'web': {}}, 'admin': {'service': 'web'}}
    with pytest.raises(DeployRefused) as exc:
        release_config.generate_release_config('shop', paths, manifest, 'deploy',
                                               {'web': ServiceUser('1000:1001', 'compose')}, ReleaseDigests({}, {}))
    assert exc.value.problems == ['helper failed and the previous users record could not be restored: read-only file system']


def test_unreadable_old_record_is_replaced_as_before(paths, monkeypatch):
    from boxmunge.run_as import read_users
    from boxmunge.supply_chain.release_digests import ReleaseDigests
    release_config = _config(paths, monkeypatch)
    monkeypatch.setattr(release_config, 'prepare_compose_override', lambda *a, **kw: None)
    record = paths.project_users_record('shop')
    record.parent.mkdir(parents=True, exist_ok=True)
    record.write_text('{not json')
    manifest = {'project': 'shop', 'services': {'web': {}}, 'admin': {'service': 'web'}}
    release_config.generate_release_config('shop', paths, manifest, 'deploy',
                                           {'web': ServiceUser('1000:1001', 'compose')}, ReleaseDigests({}, {}))
    assert read_users(paths, 'shop')['web'].user == '1000:1001'


def test_helper_informational_lines_reach_the_deploy_output(paths, monkeypatch, capsys):
    from boxmunge import app_keys_client as client
    line = b'Admin socket is ready; the UI is not enabled yet (sudo boxmunge-server ui enable HOST).\n'
    monkeypatch.setattr(client.subprocess, 'run', lambda *a, **kw: SimpleNamespace(returncode=0, stdout=line, stderr=b''))
    client.ensure(paths, 'shop', (1000, 1001))
    assert 'Admin socket is ready; the UI is not enabled yet' in capsys.readouterr().out


def test_systemctl_failure_in_a_deploy_does_not_say_plugin_install():
    from boxmunge import plugin_host
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(plugin_host.subprocess, 'run', lambda *a, **kw: SimpleNamespace(returncode=1, stdout='', stderr=''))
        with pytest.raises(ValueError) as exc:
            plugin_host.systemctl('enable', 'x.service', retry='redeploy')
    assert 'then redeploy.' in str(exc.value) and 'plugin install' not in str(exc.value)


def test_control_characters_never_reach_deploy_output(paths, monkeypatch, capsys):
    from boxmunge import app_keys_client as client
    monkeypatch.setattr(client.subprocess, 'run', lambda *a, **kw: SimpleNamespace(
        returncode=0, stdout=b'ready \x1b[31mred\x07 name\n', stderr=b''))
    client.ensure(paths, 'shop', (1000, 1001))
    out = capsys.readouterr().out
    assert 'ready' in out and '\x1b' not in out and '\x07' not in out
    monkeypatch.setattr(client.subprocess, 'run', lambda *a, **kw: SimpleNamespace(
        returncode=1, stdout=b'', stderr=b'bad \x1b[2Jname\n'))
    with pytest.raises(DeployRefused) as exc:
        client.ensure(paths, 'shop', (1000, 1001))
    assert '\x1b' not in exc.value.problems[0] and 'bad' in exc.value.problems[0]
