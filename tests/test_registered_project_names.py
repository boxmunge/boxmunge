# SPDX-License-Identifier: Apache-2.0
"""An old registration admits management, never a new platform-named project."""
import os

import pytest
import yaml

from boxmunge.api.result import ActionError, ErrorCode
from boxmunge.api.sessions import make_proof
from boxmunge.api.webauthn import VerificationError
from boxmunge.app_keys import AppKeys
from boxmunge.commands import secrets_cmd
from boxmunge.holds.model import check_project
from boxmunge.offsite_deleted import deletion_record, recorded_deleted
from boxmunge.offsite_expiry import _snapshot_name
from boxmunge.paths import InvalidProjectName, validate_project_name
from boxmunge.plugin_manifest import validate as plugin_manifest
from boxmunge.reception import receive_bundle
from boxmunge.state import StateError
from tests.api import test_plugin_authorization as shared
from tests.test_reception import _make_bundle

pytestmark = pytest.mark.usefixtures("owner_session")

system = shared.system
LEGACY = 'boxmunge-web'


def register(paths, name=LEGACY):
    (paths.state / 'projects.txt').write_text(name + '\n')


def grant(paths, doc, project):
    doc['plugins']['dashboard']['grant'] = {project: 'operate'}
    (paths.config / 'plugins.yml').write_text(yaml.safe_dump(doc))
    shared.consent(paths, {project: {'dashboard': 'manage'}})


def test_api_and_approvals_accept_registered_namespace(system, paths):
    invoker, auth, _, session, doc = system
    register(paths)
    paths.project_dir(LEGACY).mkdir()
    grant(paths, doc, LEGACY)
    job = invoker.invoke('project.backup', {'project': LEGACY}, shared.PLUGIN,
                         session_proof=make_proof(shared.KEY, session, 'dashboard')).data
    assert job['action'] == 'project.backup'
    request = auth.ceremonies.request_approval(shared.PLUGIN, 'project.pause', {'project': LEGACY})
    assert request['approval_id']


def test_registered_secret_and_bundle_updates_keep_working(paths, tmp_path):
    register(paths)
    secret, remaining, project = secrets_cmd._resolve_secrets([LEGACY, 'KEY'], paths)
    assert secret is not None and remaining == ['KEY'] and project == LEGACY
    assert paths.project_dir(LEGACY).is_dir()
    bundle = _make_bundle(tmp_path, name=LEGACY, manifest=f'project: {LEGACY}\n')
    received = receive_bundle(bundle, paths)
    assert received.name.startswith(LEGACY + '-') and received.is_file()
    assert not bundle.exists()


def test_unknown_namespace_cannot_create_secrets_or_receive_a_bundle(paths, tmp_path):
    name = 'boxmunge-new'
    secret, _, project = secrets_cmd._resolve_secrets([name, 'KEY'], paths)
    assert secret is None and project is None
    assert not paths.project_dir(name).exists()
    bundle = _make_bundle(tmp_path, name=name, manifest=f'project: {name}\n')
    with pytest.raises(ValueError, match="invalid project name"):
        receive_bundle(bundle, paths)
    assert bundle.exists()
    assert not list(paths.inbox.glob(name + '-*'))


def test_unknown_namespace_and_internal_canary_remain_refused_by_api(system, paths):
    invoker, auth, _, session, doc = system
    for name in ('boxmunge-new', 'boxmunge-selftest'):
        # Even a hand-added internal canary registration cannot admit public calls.
        if name == 'boxmunge-selftest':
            register(paths, name)
        grant(paths, doc, name)
        with pytest.raises(ActionError) as exc:
            invoker.invoke('project.backup', {'project': name}, shared.PLUGIN,
                           session_proof=make_proof(shared.KEY, session, 'dashboard'))
        assert exc.value.code is ErrorCode.INVALID_PARAMS
        with pytest.raises(VerificationError):
            auth.ceremonies.request_approval(shared.PLUGIN, 'project.pause', {'project': name})


def test_grants_refer_to_legacy_projects_without_relaxing_plugin_names(system, paths):
    _, auth, _, _, doc = system
    register(paths)
    grant(paths, doc, LEGACY)
    from boxmunge.api.plugin_permissions import enforce
    enforce(paths, auth.grants.get('dashboard'), 'project.backup', {'project': LEGACY})
    block = {'name': 'dashboard', 'api': '>=1.0,<2.0', 'grant': {'observe': [LEGACY]},
             'role': 'ui', 'routes': {'host': 'ui'}}
    assert plugin_manifest(block)['grant'] == {'observe': [LEGACY]}
    with pytest.raises(InvalidProjectName):
        plugin_manifest({**block, 'name': LEGACY})
    with pytest.raises(InvalidProjectName):
        plugin_manifest({**block, 'routes': {'host': LEGACY}})


def test_historical_offsite_and_hold_names_survive_registry_removal(paths):
    register(paths)
    record = deletion_record(paths, LEGACY)
    record.parent.mkdir(parents=True, exist_ok=True)
    record.write_text('{}')
    (paths.state / 'projects.txt').write_text('')
    assert check_project(LEGACY) == LEGACY
    assert recorded_deleted(paths) == {LEGACY}
    assert _snapshot_name(f'{LEGACY}/backups/snapshot.tar.gz.age') == (LEGACY, 'snapshot.tar.gz.age')
    with pytest.raises(InvalidProjectName):
        validate_project_name(LEGACY, paths=paths)


def test_old_app_key_artifacts_can_be_removed_after_the_project_is_forgotten(paths, tmp_path):
    paths.audit_log.touch()
    keys = AppKeys(paths, owner=os.getuid(), runtime=tmp_path / 'apps')
    key = keys.private_path(LEGACY)
    key.parent.mkdir(parents=True)
    key.write_text('retired key')
    keys.public_dir(LEGACY).mkdir(parents=True)
    keys.socket_dir(LEGACY).mkdir(parents=True)
    keys.remove(LEGACY)
    assert not key.exists()
    assert not keys.public_dir(LEGACY).exists()
    assert not keys.socket_dir(LEGACY).exists()


@pytest.mark.parametrize('name', ['../shop', 'shop/../other', 'caddy', 'system', 'shop-staging'])
def test_unsafe_or_previously_reserved_names_are_never_grandfathered(paths, name):
    register(paths, name)
    with pytest.raises((InvalidProjectName, StateError)):
        validate_project_name(name, paths=paths)
    with pytest.raises(ValueError):
        check_project(name)
    assert _snapshot_name(f'{name}/backups/snapshot.tar.gz.age') is None


def test_bad_registry_lines_never_admit_unsafe_names_or_strand_valid_projects(paths):
    (paths.state / 'projects.txt').write_text(LEGACY + '\n../other\n')
    validate_project_name(LEGACY, paths=paths)
    with pytest.raises(InvalidProjectName):
        validate_project_name('../other', paths=paths)


@pytest.mark.parametrize('kind', ['symlink', 'fifo'])
def test_unreadable_registry_cannot_admit_a_namespace_name(paths, kind):
    registry = paths.state / 'projects.txt'
    if kind == 'symlink':
        target = paths.state / 'other.txt'
        target.write_text(LEGACY + '\n')
        registry.symlink_to(target)
    else:
        os.mkfifo(registry)
    with pytest.raises(StateError):
        validate_project_name(LEGACY, paths=paths)


@pytest.mark.parametrize('module,command,core,args', [
    ('backup_cmd', 'cmd_backup', 'run_backup', [LEGACY]),
    ('deploy', 'cmd_deploy', 'run_deploy', [LEGACY]),
    ('stage_cmd', 'cmd_stage', 'run_stage', [LEGACY]),
    ('restore', 'cmd_restore', 'run_restore', [LEGACY]),
    ('inbox_cmd', 'cmd_inbox', 'run_inbox_list', [LEGACY]),
    ('inbox_cmd', 'cmd_inbox', '_run_inbox_list_json', [LEGACY, '--json']),
    ('inbox_cmd', 'cmd_inbox', 'run_inbox_clean', ['clean', LEGACY, '--yes']),
])
def test_cli_management_validates_against_its_box_registry(paths, monkeypatch, module, command, core, args):
    import importlib
    register(paths)
    target = importlib.import_module('boxmunge.commands.' + module)
    monkeypatch.setattr('boxmunge.paths.BoxPaths', lambda: paths)
    if hasattr(target, 'BoxPaths'):
        monkeypatch.setattr(target, 'BoxPaths', lambda: paths)
    calls = []
    def run(*values, **options):
        calls.append((values, options))
        return 0
    monkeypatch.setattr(target, core, run)
    if module == 'backup_cmd':
        monkeypatch.setattr(target, 'clear_probation_if_active', lambda *args: None)
    with pytest.raises(SystemExit) as exc:
        getattr(target, command)(args)
    assert exc.value.code == 0
    assert len(calls) == 1
    if module == 'inbox_cmd':
        assert calls[0][1]['project_filter'] == LEGACY
    else:
        assert calls[0][0][0] == LEGACY



def test_mcp_backup_uses_the_same_registry_as_its_command_core(paths, monkeypatch):
    from boxmunge import mcp_tools
    from boxmunge.commands import backup_cmd
    from boxmunge.mcp_server import call_tool
    register(paths)
    monkeypatch.setattr(mcp_tools, '_paths', paths)
    monkeypatch.setattr('boxmunge.probation.clear_probation_if_active', lambda *args: None)
    calls = []
    def backup(project, configured_paths):
        calls.append((project, configured_paths))
        return 0
    monkeypatch.setattr(backup_cmd, 'run_backup', backup)
    assert call_tool('backup', {'project': LEGACY})['success']
    assert calls == [(LEGACY, paths)]


@pytest.mark.parametrize('name', ['boxmunge-new', LEGACY, 'boxmunge-selftest'])
def test_mcp_refuses_unregistered_namespace_and_internal_canary_before_dispatch(paths, monkeypatch, name):
    from boxmunge import mcp_server, mcp_tools
    # A leftover directory must not turn a public request into storage admission.
    paths.project_dir(name).mkdir()
    if name == 'boxmunge-selftest':
        register(paths, name)
    monkeypatch.setattr(mcp_tools, '_paths', paths)
    monkeypatch.setattr(mcp_server, '_handler', lambda _: pytest.fail('refused name reached the command core'))
    result = mcp_server.call_tool('backup', {'project': name})
    assert not result['success'] and result['exit_code'] == 2
    assert 'Invalid project name' in '\n'.join(result['messages'])


def test_mcp_project_schema_is_strict_without_a_box_context(paths):
    from boxmunge.mcp_args import argument_problem
    register(paths)
    schema = {'properties': {'project': {'type': 'string', 'format': 'project'}}}
    assert argument_problem(schema, {'project': LEGACY}) is not None
    assert argument_problem(schema, {'project': LEGACY}, paths=paths) is None


@pytest.mark.parametrize('kind', ['symlink', 'fifo'])
def test_mcp_refuses_an_unreadable_registry_before_dispatch(paths, monkeypatch, kind):
    from boxmunge import mcp_server, mcp_tools
    registry = paths.state / 'projects.txt'
    if kind == 'symlink':
        target = paths.state / 'other.txt'
        target.write_text(LEGACY + '\n')
        registry.symlink_to(target)
    else:
        os.mkfifo(registry)
    monkeypatch.setattr(mcp_tools, '_paths', paths)
    monkeypatch.setattr(mcp_server, '_handler', lambda _: pytest.fail('unreadable registry reached the command core'))
    result = mcp_server.call_tool('backup', {'project': LEGACY})
    assert not result['success'] and result['exit_code'] == 2
    assert 'Cannot read the project registry' in '\n'.join(result['messages'])
