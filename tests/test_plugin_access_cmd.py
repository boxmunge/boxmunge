# SPDX-License-Identifier: Apache-2.0
import os

import pytest

from boxmunge import plugin_policy
from boxmunge.commands.plugin_cmd import run
from boxmunge.plugin_access import BoxConsent
from boxmunge.plugin_root_flags import RootFlags


@pytest.fixture(autouse=True)
def owner(paths, monkeypatch):
    monkeypatch.setattr(plugin_policy, 'OWNER', os.getuid())
    monkeypatch.setattr(plugin_policy, 'GROUP', os.getgid())
    (paths.state / 'projects.txt').write_text('shop\n')
    monkeypatch.setattr('boxmunge.commands.confirm.confirm', lambda *a, **kw: True)


@pytest.mark.parametrize('tier', ['observe', 'operate', 'manage'])
@pytest.mark.parametrize('project', ['shop', '*'])
def test_add_remove(paths, tier, project, capsys):
    run(['access', 'add', 'dashboard', '--project', project, '--level', tier], paths)
    assert BoxConsent.load(paths).entries[project]['dashboard'].tier == tier
    assert 'dashboard' in capsys.readouterr().out
    run(['access', 'remove', 'dashboard', '--project', project], paths)
    assert not BoxConsent.load(paths).entries


def test_init_preserves_existing_file(paths):
    run(['access', 'init'], paths)
    assert not BoxConsent.load(paths).entries
    BoxConsent.add(paths, 'shop', 'dashboard', 'observe', 'operator')
    before = (paths.config / 'plugin-access.yml').read_bytes()
    run(['access', 'init'], paths)
    assert (paths.config / 'plugin-access.yml').read_bytes() == before


@pytest.mark.parametrize('read,op', [('logs', 'project.logs'), ('security', 'security.project')])
def test_sensitive_add_remove(paths, read, op):
    args = ['dashboard', '--read', read, '--project', 'shop']
    run(['access', 'sensitive', 'add', *args], paths)
    assert RootFlags.load(paths).permits_sensitive('shop', 'dashboard', op)
    run(['access', 'sensitive', 'remove', *args], paths)
    assert not RootFlags.load(paths).sensitive


def test_security_on_off(paths, capsys):
    run(['access', 'security', 'dashboard', 'on'], paths)
    assert RootFlags.load(paths).security == {'dashboard'}
    output = capsys.readouterr().out
    assert 'passkey' in output and 'ending other sessions' in output
    assert '/v1/security/*' in output and 'supply_chain.project' in output
    run(['access', 'security', 'dashboard', 'off'], paths)
    assert not RootFlags.load(paths).security


@pytest.mark.parametrize('verb', ['show', 'list'])
def test_show_all_sources_and_missing_names(paths, capsys, verb):
    BoxConsent.add(paths, 'gone', 'dashboard', 'manage', 'legacy origin')
    RootFlags.grant_sensitive(paths, 'shop', 'dashboard', 'project.logs')
    RootFlags.set_security(paths, 'dashboard', True)
    run(['access', verb, 'dashboard'], paths)
    output = capsys.readouterr().out
    for word in ['gone', 'unregistered', 'manage', 'legacy origin', 'project.logs', 'security']:
        assert word in output


@pytest.mark.parametrize('args', [ ['init'], ['add', 'dashboard', '--project', 'shop', '--level', 'manage'],
    ['remove', 'dashboard', '--project', 'shop'],
    ['sensitive', 'add', 'dashboard', '--read', 'logs', '--project', 'shop'],
    ['sensitive', 'remove', 'dashboard', '--read', 'logs', '--project', 'shop'],
    ['security', 'dashboard', 'on'], ['security', 'dashboard', 'off'] ])
def test_every_mutation_requires_confirmation(paths, monkeypatch, args):
    BoxConsent.create_empty(paths)
    before = (paths.config / 'plugin-access.yml').read_bytes()
    asked = []
    monkeypatch.setattr('boxmunge.commands.confirm.confirm', lambda *a, **kw: asked.append(a) or False)
    with pytest.raises(SystemExit) as exit_info:
        run(['access', *args], paths)
    assert exit_info.value.code == 1
    assert len(asked) == 1
    assert (paths.config / 'plugin-access.yml').read_bytes() == before
    assert not (paths.config / 'plugin-root-flags.yml').exists()


@pytest.mark.parametrize('args', [ ['add', 'dashboard', '--project', 'shop', '--level', 'root'],
    ['add', 'dashboard', '--project', '../bad', '--level', 'manage'],
    ['sensitive', 'add', 'dashboard', '--project', '*', '--read', 'logs'],
    ['security', 'dashboard', 'maybe'], ['remove', '../bad', '--project', 'shop'] ])
def test_invalid_changes_refused_before_prompt(paths, monkeypatch, args):
    monkeypatch.setattr('boxmunge.commands.confirm.confirm', lambda *a, **kw: pytest.fail('invalid change prompted'))
    with pytest.raises((ValueError, SystemExit)):
        run(['access', *args], paths)


def test_grants_removed_with_remedy(paths, capsys):
    with pytest.raises(SystemExit) as error:
        run(['grants', 'dashboard'], paths)
    assert error.value.code == 2
    assert 'plugin access' in capsys.readouterr().err


def test_nonroot_mutation_refused_before_prompt(paths, monkeypatch):
    monkeypatch.setattr(plugin_policy, 'OWNER', os.getuid() + 1)
    monkeypatch.setattr('boxmunge.commands.confirm.confirm', lambda *a, **kw: pytest.fail('nonroot prompted'))
    with pytest.raises(PermissionError, match='sudo boxmunge-server plugin access'):
        run(['access', 'init'], paths)


@pytest.mark.parametrize('installed,project', [(False, 'shop'), (True, 'gone'), (False, 'gone'), (True, 'shop'), (True, '*')])
def test_add_warns_about_missing_names_before_confirmation(paths, monkeypatch, capsys, installed, project):
    from boxmunge import plugin_store
    monkeypatch.setattr(plugin_store, 'installed', lambda p: {'dashboard': object()} if installed else {})
    def confirm(*args, **kwargs):
        output = capsys.readouterr().out
        assert ('WARNING: dashboard is not installed.' in output) is (not installed)
        assert (f'WARNING: {project} is not a registered project.' in output) is (project == 'gone')
        assert 'Allow dashboard' in output
        return False
    monkeypatch.setattr('boxmunge.commands.confirm.confirm', confirm)
    with pytest.raises(SystemExit):
        run(['access', 'add', 'dashboard', '--project', project, '--level', 'observe'], paths)
    assert not (paths.config / 'plugin-access.yml').exists()


@pytest.mark.parametrize('args', [['init'], ['add', 'dashboard', '--project', 'shop', '--level', 'manage'],
    ['remove', 'dashboard', '--project', 'shop'],
    ['sensitive', 'add', 'dashboard', '--read', 'logs', '--project', 'shop'],
    ['security', 'dashboard', 'on']])
def test_no_terminal_exits_nonzero_and_changes_nothing(paths, monkeypatch, capsys, args):
    import sys
    monkeypatch.undo()
    monkeypatch.setattr(plugin_policy, 'OWNER', os.getuid())
    monkeypatch.setattr(plugin_policy, 'GROUP', os.getgid())
    (paths.state / 'projects.txt').write_text('shop\n')
    monkeypatch.setattr(sys, 'stdin', None)
    with pytest.raises(SystemExit) as exit_info:
        run(['access', *args], paths)
    assert exit_info.value.code == 1
    assert 'Nothing was changed' in capsys.readouterr().err
    assert not (paths.config / 'plugin-access.yml').exists()
    assert not (paths.config / 'plugin-root-flags.yml').exists()
