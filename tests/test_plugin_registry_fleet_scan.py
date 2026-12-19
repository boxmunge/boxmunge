# SPDX-License-Identifier: Apache-2.0
"""Nightly fleet scans judge a registry plugin through the plugin path, as
source plugins: its current image by ID and running containers, scan and
alert. Its project directory holds a manifest and Compose file, so it used
to reach the ordinary project path, whose quarantine wrote a record and then
failed (a plugin manifest names no hosts), leaving the plugin running."""
import os
from dataclasses import asdict

import pytest
import yaml

from boxmunge.plugin_overlay import generate
from tests.test_plugin_publisher import pin
from boxmunge.plugin_publisher import TAG_SUFFIXES

REPO = 'ghcr.io/owner/dashboard'
OLD = f'{REPO}@sha256:' + '1' * 64
NEW = f'{REPO}@sha256:' + '2' * 64


@pytest.fixture
def registry_plugin(paths, monkeypatch):
    """A registry plugin as install publishes it, then updated by the runner:
    the project directory keeps install's Compose file; root's runtime copy
    names the image that runs now."""
    from boxmunge import plugin_policy
    from boxmunge.plugin_store import PluginStore
    from boxmunge.project_registry import read_registry, register_project_locked
    monkeypatch.setattr(plugin_policy, 'OWNER', os.getuid())
    monkeypatch.setattr(plugin_policy, 'GROUP', os.getgid())
    release = {'image': NEW, 'version': '1.1.0', 'publisher': asdict(pin(TAG_SUFFIXES[3])), 'role': 'ui',
               'previous': {'image': OLD, 'version': '1.0.0', 'publisher': asdict(pin(TAG_SUFFIXES[3])),
                            'role': 'ui', 'previous': None}}
    store = PluginStore(paths, owner=os.getuid())
    store.write({'dashboard': {'revision': 'r', 'grant': {}, 'host': 'ui.example.com', 'uid': 62000,
                               'security_view': False, 'phase': 'active', 'release': release}})
    monkeypatch.setattr('boxmunge.plugin_store.installed', lambda _: store.read())
    project = paths.project_dir('dashboard')
    project.mkdir(parents=True)
    (project / 'manifest.yml').write_text(yaml.safe_dump({
        'schema_version': 4, 'project': 'dashboard',
        'plugin': {'name': 'dashboard', 'api': '>=1.0,<2.0', 'role': 'ui', 'routes': {'host': 'ui'}},
        'services': {'ui': {'port': 8000, 'internal': True}}}))
    (project / 'compose.yml').write_text(yaml.safe_dump(generate('dashboard', OLD, 62000, 162000)))
    runtime = paths.config / 'plugin-runtime' / 'dashboard'
    runtime.mkdir(parents=True)
    (runtime / 'compose.yml').write_text(yaml.safe_dump(generate('dashboard', NEW, 62000, 162000)))
    if 'dashboard' not in read_registry(paths).names:  # the first read migrates existing directories
        register_project_locked('dashboard', paths, plugin=True)
    return runtime


def test_fleet_scan_takes_the_plugin_path_with_current_image(paths, registry_plugin, monkeypatch):
    from boxmunge.commands import security_scan_core as core, security_scan_plugins as plugins
    from boxmunge.commands.security_scan_inputs import plugin_inventory, scanned_plugins
    from boxmunge.commands.security_scan_targets import parse_scan_targets
    from boxmunge import plugin_registry_update as reg
    from types import SimpleNamespace
    assert 'dashboard' in parse_scan_targets([], paths)[0] and 'dashboard' in scanned_plugins(paths)
    local = {NEW: 'sha256:' + 'b' * 64}
    monkeypatch.setattr(reg, 'local_image', lambda ref: local[ref])
    monkeypatch.setattr('boxmunge.docker_containers.project_containers',
                        lambda _: [SimpleNamespace(image_ref='sha256:' + 'a' * 64)])
    targets = plugin_inventory(paths, 'dashboard').targets
    assert [t.image_ref for t in targets] == [local[NEW], 'sha256:' + 'a' * 64]
    assert all(t.tier is None for t in targets)
    called = []
    monkeypatch.setattr(plugins, 'scan_plugin_locked', lambda paths, project, **kw: called.append(project))
    monkeypatch.setattr(core, 'load_project_meta', lambda *a: pytest.fail('ordinary project path'))
    core.scan_one_project_locked(paths, 'dashboard', kev=None, audit_only=True)
    assert called == ['dashboard']


def test_fleet_quarantine_phase_skips_registry_plugins(paths, registry_plugin, monkeypatch):
    from types import SimpleNamespace
    from boxmunge.commands import security_actions as actions
    seen = []
    monkeypatch.setattr(actions, 'apply_new_quarantines',
                        lambda paths, scans: seen.append(dict(scans)) or SimpleNamespace(errors={}, held={}))
    run = actions.FleetRun()
    run.scans = {'dashboard': object(), 'shop': object()}
    actions._enforce_fleet(paths, run)
    assert list(seen[0]) == ['shop']


def test_project_path_quarantine_could_not_reach_a_plugin(paths, registry_plugin):
    """Why plugins stay off the project path: its maintenance page needs the
    manifest's hosts, which a plugin manifest does not have."""
    from boxmunge.commands.security_scan_inputs import load_project_meta
    from boxmunge.cve import quarantine
    meta = load_project_meta(paths, 'dashboard')
    with pytest.raises(quarantine.QuarantineError, match='at least one host'):
        quarantine._complete_action('dashboard', paths, {}, project_dir=paths.project_dir('dashboard'),
                                    hosts=meta.hosts, compose_files=meta.compose_files)
