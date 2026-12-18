# SPDX-License-Identifier: Apache-2.0
"""A downgrade explains source plugins before changing slots or blocklists."""
from pathlib import Path
from types import SimpleNamespace

import pytest


def test_source_plugins_refuse_0130_with_removal_and_blocklist_remedies(paths, monkeypatch):
    from boxmunge import plugin_downgrade, plugin_store
    monkeypatch.setattr(plugin_store, 'installed', lambda p: {
        'tinyplug': SimpleNamespace(release={'kind': 'source'}),
        'dashboard': SimpleNamespace(release={'kind': 'registry'}),
    })
    text = plugin_downgrade.source_plugin_refusal(paths, '0.13.0')
    assert 'source plugin tinyplug' in text
    assert 'sudo boxmunge-server plugin remove tinyplug' in text
    assert 'No blocklist entry was made' in text
    assert 'clear-blocklist 0.13.0' in text
    assert 'dashboard' not in text


@pytest.mark.parametrize('target', ['0.13.1', '0.13.2', '0.14.0'])
def test_source_plugin_guard_does_not_read_registrations_for_compatible_releases(paths, monkeypatch, target):
    from boxmunge import plugin_downgrade, plugin_store
    monkeypatch.setattr(plugin_store, 'installed', lambda p: pytest.fail('unneeded read'))
    assert plugin_downgrade.source_plugin_refusal(paths, target) == ''


def test_registry_plugins_allow_0130(paths, monkeypatch):
    from boxmunge import plugin_downgrade, plugin_store
    monkeypatch.setattr(plugin_store, 'installed', lambda p: {
        'dashboard': SimpleNamespace(release={'kind': 'registry'}),
    })
    assert plugin_downgrade.source_plugin_refusal(paths, '0.13.0') == ''


def test_downgrade_guard_runs_before_slot_preparation():
    script = (Path(__file__).resolve().parents[1] / 'scripts/boxmunge-upgrade').read_text()
    upgrade = script[script.index('upgrade_to() {'):script.index('cmd_auto() {')]
    assert upgrade.index('source_plugins_guard_target "$version"') < upgrade.index('cmd_install_sudoers')
    assert upgrade.index('source_plugins_guard_target "$version"') < upgrade.index('remove_slot "$standby"')


@pytest.mark.parametrize('mode', ['source', 'registry', 'unreadable'])
def test_shell_guard_reports_refusals_before_any_change(paths, tmp_path, mode):
    import os
    import shlex
    import subprocess
    import sys

    repo = Path(__file__).resolve().parents[1]
    venv = tmp_path / 'venv'
    (venv / 'bin').mkdir(parents=True)
    # Use the real current-side function, with root's reader represented by
    # known registration outcomes; the shell must preserve its refusal.
    script = f'''import os, sys
from pathlib import Path
from types import SimpleNamespace
sys.path.insert(0, {str(repo / 'src')!r})
from boxmunge import plugin_store
from boxmunge.state import StateError
def registrations(paths):
    assert paths.root == Path(os.environ['BOXMUNGE_ROOT'])
    if os.environ['BM_TEST_MODE'] == 'unreadable':
        raise StateError('registrations unavailable\\x1b[31m\\ntry again')
    return {{'tinyplug': SimpleNamespace(release={{'kind': os.environ['BM_TEST_MODE']}})}}
plugin_store.installed = registrations
exec(sys.stdin.read())
'''
    python = venv / 'bin/python'
    python.write_text('#!/bin/sh\nexec ' + shlex.quote(sys.executable) + ' -c ' + shlex.quote(script) + '\n')
    python.chmod(0o755)
    blocklist = paths.root / 'blocklist.json'
    blocklist.write_text('{"0.13.0": "earlier failure"}')
    command = '''set -eu
source "$1"
active_venv() { printf '%s\\n' "$BM_TEST_VENV"; }
installed_version() { printf '0.13.2\\n'; }
semver_lt() { return 0; }
die() { printf '%s\\n' "$*" >&2; exit 1; }
source_plugins_guard_target 0.13.0
printf 'allowed\\n'
'''
    result = subprocess.run(['bash', '-c', command, 'test', str(repo / 'scripts/boxmunge-upgrade.d/release.sh')],
                            text=True, capture_output=True, timeout=10,
                            env={**os.environ, 'BOXMUNGE_ROOT': str(paths.root),
                                 'BM_TEST_VENV': str(venv), 'BM_TEST_MODE': mode})
    assert blocklist.read_text() == '{"0.13.0": "earlier failure"}'
    if mode == 'registry':
        assert result.returncode == 0 and result.stdout == 'allowed\n'
    else:
        assert result.returncode == 1
        assert 'No blocklist entry was made' in result.stderr or 'no blocklist entry was made' in result.stderr
        assert 'allowed' not in result.stdout
        if mode == 'source':
            assert 'plugin remove tinyplug' in result.stderr
            assert 'clear-blocklist 0.13.0' in result.stderr
        else:
            assert 'registrations unavailable' in result.stderr
            assert '\x1b' not in result.stderr
            assert 'Inspect plugin registrations' in result.stderr
