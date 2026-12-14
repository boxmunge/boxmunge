# SPDX-License-Identifier: Apache-2.0
"""First-run UI installs the running release's signed starter, or stays inert."""
import os
import re
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from contextlib import contextmanager

import pytest

from boxmunge import ui_config, ui_enable
from boxmunge.commands import ui_cmd
from boxmunge.commands.confirm import confirm as REAL_CONFIRM
from boxmunge.dns_preflight import DnsReport, HostCheck
from boxmunge.plugin_lifecycle import PluginManager
from boxmunge.plugin_store import PluginStore
from boxmunge.state import StateError
from tests.readiness_helpers import tree_state
from tests.userns_helpers import ready_box
from tests.test_plugin_lifecycle import Backend

HOST = "auth.example.com"
PIN = ui_enable.StarterPin("registry.example.com/plugins/dashboard", "1.2.3",
                          "https://token.actions.githubusercontent.com", "^publisher$", "example/dashboard")


@pytest.fixture
def box(paths, monkeypatch):
    # Keep real setup, root-state, plugin lifecycle and enrollment writes;
    # the test runner owns their temporary tree instead of the real root.
    for module in (ui_enable, ui_config):
        monkeypatch.setattr(module, "os", SimpleNamespace(**{**vars(os), "geteuid": lambda: 0}))
    writer, reader = ui_config.atomic_write_bytes, ui_config.read
    monkeypatch.setattr(ui_config, "atomic_write_bytes",
                        lambda *a, **kw: writer(*a, **{**kw, "owner": (os.getuid(), os.getgid())}))
    monkeypatch.setattr(ui_config, "read", lambda p: reader(p, owner=os.getuid()))
    monkeypatch.setattr(ui_enable, "PluginStore", lambda p: PluginStore(p, owner=os.getuid()))
    monkeypatch.setattr("boxmunge.plugin_store.installed", lambda p: PluginStore(p, owner=os.getuid()).read()
                        if (p.config / "plugins.yml").exists() else {})
    monkeypatch.setattr(ui_enable, "check_hosts", lambda p, hosts: DnsReport(
        ("203.0.113.10", "2001:db8::10"), "fixture", tuple(HostCheck(h) for h in hosts)))
    ready_box(paths, monkeypatch)
    paths.audit_log.touch()
    return paths


@pytest.fixture
def published(box, monkeypatch):
    monkeypatch.setattr(ui_enable, "DASHBOARD_STARTER_PIN", PIN)
    # Never use the network in the orchestration tests.
    monkeypatch.setattr(ui_enable, "probe_starter_registry", lambda version: None, raising=False)
    backend = Backend()
    monkeypatch.setattr(ui_enable, "DockerPluginBackend", lambda p, **kw: backend)
    monkeypatch.setattr(ui_enable, "PluginManager", lambda p, b: PluginManager(
        p, b, store=PluginStore(p, owner=os.getuid())))
    monkeypatch.setattr("boxmunge.commands.confirm.confirm", lambda *a, **kw: True)
    systemctl = []
    monkeypatch.setattr("boxmunge.plugin_host.systemctl", lambda *a: systemctl.append(a))
    return backend, systemctl


@pytest.mark.parametrize("configured", [False, True])
def test_unset_starter_pin_does_not_create_any_state_or_lock(box, monkeypatch, configured):
    monkeypatch.setattr(ui_enable, "DASHBOARD_STARTER_PIN", None)
    monkeypatch.setattr(ui_enable, 'probe_starter_registry',
                        lambda _: pytest.fail('unpublished builds must not probe the registry'), raising=False)
    if configured:
        ui_config.setup(box, HOST)
    seen = []
    real_dns = ui_enable.check_hosts
    monkeypatch.setattr(ui_enable, "check_hosts", lambda p, hosts: seen.append(hosts) or real_dns(p, hosts))
    before = tree_state(box.root)
    with pytest.raises(StateError, match="no published dashboard-starter is pinned for this release") as refused:
        ui_cmd.run(["enable", HOST], box)
    assert seen == [[HOST, 'ui.box.example.com']]
    assert tree_state(box.root) == before
    assert not box.upgrade_lock.exists()
    assert "plugin install REVIEWED_REPOSITORY" in str(refused.value)
    for flag in ("--version", "--publisher-issuer", "--publisher-subject"):
        assert flag in str(refused.value)
    # GitHub's issuer needs the signing repository: without it the hinted install is refused.
    assert "--publisher-repository boxmunge/boxmunge" in str(refused.value)


def _shim_regexp():
    text = (Path(__file__).resolve().parents[1] / "scripts/boxmunge-upgrade.d/release.sh").read_text()
    return re.search(r"^COSIGN_CERT_IDENTITY_REGEXP='([^']+)'", text, re.M).group(1)


@pytest.mark.parametrize('metadata,version', [('0.13.0', '0.13.0'), ('0.13.0rc2', '0.13.0-rc.2')])
def test_starter_pin_comes_from_running_package_with_the_stable_release_identity(monkeypatch, metadata, version):
    monkeypatch.setattr('importlib.metadata.version', lambda name: metadata)
    pin = ui_enable._starter_pin()
    assert pin.image_reference == 'ghcr.io/boxmunge/dashboard-starter'
    assert pin.version == version
    assert pin.publisher_issuer == 'https://token.actions.githubusercontent.com'
    assert pin.publisher_repository == 'boxmunge/boxmunge'
    # The upgrade shim's pin, so the stored publisher survives every upgrade.
    assert pin.publisher_subject == _shim_regexp()
    identity = pin.identity()
    prefix = 'https://github.com/boxmunge/boxmunge/.github/workflows/release.yml@refs/tags/v'
    for tag in (version, '0.13.1', '0.13.0-rc.1', '1.2.3-rc.10', '10.20.30'):
        assert re.fullmatch(identity.subject_regexp, prefix + tag)
    subject = prefix + version
    for other in (subject + '/extra', subject.replace('release.yml', 'other.yml'),
                  subject.replace('boxmunge/boxmunge', 'other/boxmunge'),
                  subject.replace('refs/tags/', 'refs/heads/'), prefix + '0.13.0-rc.0',
                  prefix + '0.13', prefix + '0.13.0-beta.1', subject.replace('.', 'x')):
        assert not re.fullmatch(identity.subject_regexp, other)


@pytest.mark.parametrize('metadata,version', [('0.13.0', '0.13.0'), ('0.13.0rc2', '0.13.0-rc.2')])
def test_shipped_pin_is_initialized_from_metadata(metadata, version):
    # A fresh process exercises the shipped constant, rather than just its factory.
    proc = subprocess.run([sys.executable, '-c', '''
import sys
import importlib.metadata
importlib.metadata.version = lambda name: sys.argv[1]
from boxmunge.ui_enable import DASHBOARD_STARTER_PIN
assert DASHBOARD_STARTER_PIN is not None
assert DASHBOARD_STARTER_PIN.version == sys.argv[2]
''', metadata, version], capture_output=True, text=True, timeout=20,
                          # The tree under test, not whichever checkout the venv installs.
                          env={**os.environ, 'PYTHONPATH': str(Path(__file__).resolve().parents[1] / 'src')})
    assert proc.returncode == 0, proc.stderr


@pytest.mark.parametrize('metadata', ['0.0.0', '0.13.0.dev1', '0.13.0+local', '0.13.0a1', 'not-a-version'])
def test_development_versions_have_no_starter_and_refuse_without_writes(box, monkeypatch, metadata):
    monkeypatch.setattr('importlib.metadata.version', lambda name: metadata)
    pin = ui_enable._starter_pin()
    assert pin is None
    monkeypatch.setattr(ui_enable, 'DASHBOARD_STARTER_PIN', pin)
    before = tree_state(box.root)
    with pytest.raises(StateError, match='no published dashboard-starter') as refused:
        ui_cmd.run(['enable', HOST], box)
    assert 'plugin install' in str(refused.value)
    assert tree_state(box.root) == before


def test_missing_package_metadata_has_no_starter(monkeypatch):
    from importlib.metadata import PackageNotFoundError
    def missing(name):
        raise PackageNotFoundError(name)
    monkeypatch.setattr('importlib.metadata.version', missing)
    assert ui_enable._starter_pin() is None


@pytest.mark.parametrize('configured', [False, True])
@pytest.mark.parametrize('reason,kind,remedy', [
    ("could not reach ghcr.io", {'unreachable': ['ghcr.io']}, "Allow HTTPS from this box to ghcr.io,"),
    ("image isn't available (HTTP 401)", {'unavailable': True}, "isn't published or public"),
    ("image isn't available (HTTP 404)", {'unavailable': True}, "isn't published or public"),
    ("could not reach rekor.sigstore.dev over HTTPS (timed out)", {'unreachable': ['rekor.sigstore.dev']},
     "Allow HTTPS from this box to rekor.sigstore.dev,"),
    ("ghcr.io returned HTTP 503 for dashboard-starter", {}, "Retry later; the hosts it needs are ghcr.io, "
     "pkg-containers.githubusercontent.com, rekor.sigstore.dev, tuf-repo-cdn.sigstore.dev")])
def test_registry_refusal_preserves_all_state_and_names_the_remedy(
        box, published, monkeypatch, configured, reason, kind, remedy):
    from boxmunge.starter_registry import RegistryProbeError
    if configured:
        ui_config.setup(box, HOST)
    before, calls = tree_state(box.root), []
    def probe(version):
        calls.append(version)
        assert tree_state(box.root) == before
        raise RegistryProbeError(reason, **kind)
    monkeypatch.setattr(ui_enable, 'probe_starter_registry', probe)
    with pytest.raises(StateError, match='stopped at starter registry') as refused:
        ui_cmd.run(['enable', HOST], box)
    message = str(refused.value)
    assert reason in message and remedy in message
    # An unpublished or private image is not an egress problem.
    assert ('Allow HTTPS' in message) == bool(kind.get('unreachable'))
    if kind.get('unavailable'):
        assert f'{PIN.image_reference}:{PIN.version}' in message
    assert 'mirror' not in message
    assert calls == [PIN.version]
    assert tree_state(box.root) == before
    assert not box.upgrade_lock.exists() and published[0].calls == []


def test_registry_probe_runs_once_before_any_changes(box, published, monkeypatch):
    before, calls = tree_state(box.root), []
    def probe(version):
        assert tree_state(box.root) == before
        calls.append(version)
    monkeypatch.setattr(ui_enable, 'probe_starter_registry', probe)
    ui_cmd.run(['enable', HOST], box)
    assert calls == [PIN.version]
    assert published[0].calls[0] == 'artifact'


def test_dns_mismatch_refuses_before_keys_and_prints_records(box, published, monkeypatch):
    monkeypatch.setattr(ui_enable, "check_hosts", lambda p, hosts: DnsReport(
        ("203.0.113.10", "2001:db8::10"), "fixture", (HostCheck(HOST, problems=("wrong A address",)),)))
    before = tree_state(box.root)
    with pytest.raises(StateError, match="stopped at DNS") as refused:
        ui_cmd.run(["enable", HOST], box)
    assert f"{HOST} A 203.0.113.10" in str(refused.value)
    assert f"{HOST} AAAA 2001:db8::10" in str(refused.value)
    assert "remove A/AAAA records pointing elsewhere" in str(refused.value)
    assert tree_state(box.root) == before and published[0].calls == []


@pytest.mark.parametrize('missing', [('ui.box.example.com',), (HOST, 'ui.box.example.com')])
def test_all_needed_dns_failures_stop_without_changes(box, published, monkeypatch, missing):
    seen = []
    before = tree_state(box.root)
    def check(paths, hosts):
        seen.append(hosts)
        assert tree_state(box.root) == before
        return DnsReport(('203.0.113.10', '2001:db8::10'), 'fixture', tuple(
            HostCheck(h, problems=(f'{h}: does not resolve',) if h in missing else ()) for h in hosts))
    monkeypatch.setattr(ui_enable, 'check_hosts', check)
    monkeypatch.setattr(ui_enable, 'probe_starter_registry', lambda _: pytest.fail('DNS must pass first'))
    with pytest.raises(StateError, match='stopped at DNS') as refused:
        ui_cmd.run(['enable', HOST], box)
    message = str(refused.value)
    for host in missing:
        assert f'{host}: does not resolve' in message
        assert f'{host} A 203.0.113.10' in message
        assert f'{host} AAAA 2001:db8::10' in message
    assert 'Nothing was changed' in message and 'Finish by hand' not in message
    assert seen == [[HOST, 'ui.box.example.com']]
    assert tree_state(box.root) == before and published[0].calls == []
    assert not box.upgrade_lock.exists()


@pytest.mark.parametrize('route', ['ui', 'other'])
def test_both_dns_names_pass_and_install_uses_the_checked_host(box, published, monkeypatch, route):
    seen = []
    published[0].block['routes']['host'] = route
    real_check = ui_enable.check_hosts
    monkeypatch.setattr(ui_enable, 'check_hosts', lambda p, hosts: seen.append(hosts) or real_check(p, hosts))
    ui_cmd.run(['enable', HOST], box)
    entry = PluginStore(box, owner=os.getuid()).entries()['dashboard']
    assert seen == [[HOST, 'ui.box.example.com']]
    assert entry['phase'] == 'active' and entry['host'] == seen[0][1]


def test_preflight_uses_stored_host_when_resuming_an_installed_starter(box, published, monkeypatch):
    ui_cmd.run(['enable', HOST], box)
    store = PluginStore(box, owner=os.getuid())
    entries = store.entries()
    entries['dashboard']['host'] = 'dashboard.example.com'
    entries['dashboard']['phase'] = 'failed'
    store.write(entries)
    seen = []
    real_check = ui_enable.check_hosts
    monkeypatch.setattr(ui_enable, 'check_hosts', lambda p, hosts: seen.append(hosts) or real_check(p, hosts))
    ui_cmd.run(['enable', HOST], box)
    assert seen == [[HOST, 'dashboard.example.com']]
    assert store.entries()['dashboard']['host'] == 'dashboard.example.com'
    assert store.entries()['dashboard']['phase'] == 'active'


def test_rerun_from_setup_only_installs_starter_without_duplicate_setup(box, published, monkeypatch, capsys):
    ui_cmd.setup_locked(box, HOST)
    key = (box.config / 'ui-admission.key').read_bytes()
    assert not (box.config / 'plugins.yml').exists()
    capsys.readouterr()
    monkeypatch.setattr(ui_cmd, 'setup_locked', lambda *a: pytest.fail('setup must not repeat'))
    ui_cmd.run(['enable', HOST], box)
    output = capsys.readouterr().out
    assert PluginStore(box, owner=os.getuid()).entries()['dashboard']['phase'] == 'active'
    assert (box.config / 'ui-admission.key').read_bytes() == key
    assert published[1] == [('enable', '--now', 'boxmunge-apid-worker.socket')]
    assert 'Starter dashboard installed' in output and '#token=' in output
    assert 'Finish by hand' not in output and 'already installed' not in output


def test_ui_enable_help_and_docs_explain_both_names_before_running():
    from boxmunge.commands.usage_plugins import PLUGIN_USAGE
    root = Path(__file__).resolve().parents[1]
    for text in (PLUGIN_USAGE['ui'], (root / 'docs/on-server/OPERATIONS.md').read_text(),
                 (root / 'docs/plugins/BUILD_A_DASHBOARD.md').read_text()):
        text = ' '.join(text.split())
        assert 'two DNS names' in text
        assert 'ui.<box-hostname>' in text
        assert 'before changing anything' in text


def test_different_existing_auth_host_is_not_changed(box, published):
    ui_config.setup(box, "previous.example.com")
    before = tree_state(box.root)
    with pytest.raises(StateError, match="previous.example.com is already configured"):
        ui_cmd.run(["enable", HOST], box)
    assert tree_state(box.root) == before and published[0].calls == []


def test_fresh_enable_uses_existing_setup_install_and_one_time_enrollment(box, published, capsys, monkeypatch):
    from boxmunge import lock_file
    real_lock, attempts, held = lock_file.root_lock, [], []
    @contextmanager
    def once(paths, path, on_wait=None):
        assert path not in held, 'nested upgrade lock would deadlock'
        if path == box.upgrade_lock:
            attempts.append(path)
        with real_lock(paths, path, on_wait=on_wait):
            held.append(path)
            try:
                yield
            finally:
                held.remove(path)
    monkeypatch.setattr(lock_file, 'root_lock', once)
    monkeypatch.setattr(ui_enable, 'root_lock', once)
    backend, services = published
    ui_cmd.run(["enable", HOST], box)
    assert ui_config.read(box)["auth_host"] == HOST
    entry = PluginStore(box, owner=os.getuid()).entries()["dashboard"]
    assert entry["phase"] == "active"
    assert entry["release"]["publisher"] == {
        "issuer": PIN.publisher_issuer, "subject_regexp": PIN.publisher_subject,
        "match_prefix": PIN.image_reference, "source_repository": PIN.publisher_repository}
    assert services == [("enable", "--now", "boxmunge-apid-worker.socket")]
    assert backend.calls == ["artifact", "preflight", "check_provision", "provision", "activate", "refresh"]
    output = capsys.readouterr().out
    assert "Starter dashboard installed at https://ui.box.example.com" in output
    assert f"Open https://{HOST}/enroll/" in output and "#token=" in output
    assert "expires in ten minutes and works once" in output
    assert (box.config / "ui-state" / "ui-ceremonies.json").is_file()
    assert attempts == [box.upgrade_lock]


def test_successful_rerun_changes_nothing_and_does_not_mint_another_link(box, published, capsys, monkeypatch):
    ui_cmd.run(["enable", HOST], box)
    capsys.readouterr()
    before = tree_state(box.root)
    calls = list(published[0].calls)
    monkeypatch.setattr(ui_enable, "root_lock", lambda *a: pytest.fail("successful rerun opened a write lock"))
    ui_cmd.run(["enable", HOST], box)
    output = capsys.readouterr().out
    assert "already configured" in output and "already installed" in output
    assert "No change was made" in output and "#token=" not in output
    assert tree_state(box.root) == before and published[0].calls == calls


@pytest.mark.parametrize('before,after', [('0.13.0rc1', '0.13.0'), ('0.13.0', '0.13.1'),
                                          ('0.13.0rc1', '0.13.0rc2')])
def test_rerun_after_a_platform_upgrade_reinstalls_the_starter_at_the_running_version(
        box, published, capsys, monkeypatch, before, after):
    probed = []
    monkeypatch.setattr(ui_enable, 'probe_starter_registry', probed.append)
    artifact, verified_with = published[0].artifact, []
    def signed_artifact(*a):
        verified_with.append(a[2])
        return {**artifact(*a), 'image': 'ghcr.io/boxmunge/dashboard-starter@sha256:' + 'b' * 64}
    monkeypatch.setattr(published[0], 'artifact', signed_artifact)
    def run_at(metadata):
        monkeypatch.setattr('importlib.metadata.version', lambda name: metadata)
        monkeypatch.setattr(ui_enable, 'DASHBOARD_STARTER_PIN', ui_enable._starter_pin())
        ui_cmd.run(['enable', HOST], box)
        return ui_enable.DASHBOARD_STARTER_PIN
    old = run_at(before)
    entry = PluginStore(box, owner=os.getuid()).entries()['dashboard']
    assert entry['release']['version'] == old.version
    capsys.readouterr()
    ceremonies = (box.config / 'ui-state' / 'ui-ceremonies.json').read_bytes()
    published[0].calls.clear()
    new = run_at(after)
    output = capsys.readouterr().out
    entry = PluginStore(box, owner=os.getuid()).entries()['dashboard']
    assert entry['phase'] == 'active' and entry['release']['version'] == new.version != old.version
    assert entry['release']['publisher'] == {
        'issuer': new.publisher_issuer, 'subject_regexp': ui_enable.STARTER_SUBJECT_REGEXP,
        'match_prefix': new.image_reference, 'source_repository': 'boxmunge/boxmunge'}
    assert published[0].calls[0] == 'artifact' and 'activate' in published[0].calls
    assert probed == [old.version, new.version]
    # Stored: the stable pin. Verified: exactly the running release's signer.
    prefix = r'^https://github\.com/boxmunge/boxmunge/\.github/workflows/release\.yml@refs/tags/v'
    assert [i.subject_regexp for i in verified_with] == [
        prefix + re.escape(v.version) + '$' for v in (old, new)]
    assert {(i.issuer, i.match_prefix, i.source_repository) for i in verified_with} == {
        (new.publisher_issuer, new.image_reference, new.publisher_repository)}
    assert f'updated from {old.version} to {new.version}' in output
    assert 'already installed' not in output and '#token=' not in output
    # Passkeys enrolled for the auth host keep working: no new enrollment.
    assert (box.config / 'ui-state' / 'ui-ceremonies.json').read_bytes() == ceremonies
    # Once current, a further rerun changes nothing.
    state, calls = tree_state(box.root), list(published[0].calls)
    run_at(after)
    assert 'already installed' in capsys.readouterr().out
    assert tree_state(box.root) == state and published[0].calls == calls


def test_failed_install_names_step_and_pinned_manual_command_then_can_resume(box, published):
    backend, _ = published
    backend.fail = "provision"
    with pytest.raises(StateError, match="stopped at starter install") as refused:
        ui_cmd.run(["enable", HOST], box)
    message = str(refused.value)
    assert "sudo boxmunge-server plugin install " + PIN.image_reference in message
    assert "--version 1.2.3" in message and "--publisher-subject" in message
    assert "--publisher-repository example/dashboard" in message
    assert PluginStore(box, owner=os.getuid()).entries()["dashboard"]["phase"] == "failed"
    key = (box.config / "ui-admission.key").read_bytes()
    backend.fail = None
    ui_cmd.run(["enable", HOST], box)
    assert PluginStore(box, owner=os.getuid()).entries()["dashboard"]["phase"] == "active"
    assert (box.config / "ui-admission.key").read_bytes() == key


def test_failed_setup_names_manual_setup_without_installing(box, published, monkeypatch):
    def fail(*args):
        raise StateError("partial keys need inspection")
    monkeypatch.setattr(ui_config, "setup", fail)
    with pytest.raises(StateError, match="stopped at auth host and keys") as refused:
        ui_cmd.run(["enable", HOST], box)
    assert "sudo boxmunge-server ui setup --auth-host " + HOST in str(refused.value)
    # Setup runs once the starter's grant is confirmed, before anything is registered.
    assert published[0].calls == ["artifact", "preflight"]
    assert PluginStore(box, owner=os.getuid()).entries() == {}


def test_failed_enrollment_names_existing_manual_command(box, published, monkeypatch):
    def fail(*args):
        raise StateError("enrollment store is full")
    monkeypatch.setattr("boxmunge.api.ceremonies.Ceremonies.enrollment", fail)
    with pytest.raises(StateError, match="stopped at enrollment") as refused:
        ui_cmd.run(["enable", HOST], box)
    assert "Finish by hand: `ui enroll`" in str(refused.value)
    assert PluginStore(box, owner=os.getuid()).entries()["dashboard"]["phase"] == "active"


@pytest.mark.parametrize("args", [["enable"], ["enable", HOST, "extra"], ["enable", HOST, "--yes"]])
def test_enable_arguments_are_strict(paths, args):
    with pytest.raises(SystemExit) as exc:
        ui_cmd.run(args, paths)
    assert exc.value.code == 2


def test_a_skipped_dns_address_check_is_not_accepted_as_pointing_here(box, published, monkeypatch):
    monkeypatch.setattr(ui_enable, "check_hosts", lambda p, hosts: DnsReport(
        (), "local TLS", (HostCheck(HOST, skipped="local CA; DNS not checked"),)))
    before = tree_state(box.root)
    with pytest.raises(StateError, match="DNS not checked"):
        ui_cmd.run(["enable", HOST], box)
    assert tree_state(box.root) == before and published[0].calls == []


@pytest.mark.parametrize("configured", [False, True])
def test_probation_refuses_before_any_ui_setup_or_write_lock(box, published, configured):
    from boxmunge.upgrade_state import write_probation
    if configured:
        ui_config.setup(box, HOST)
    write_probation(box, "0.13.0", "blue")
    before = tree_state(box.root)
    with pytest.raises(StateError, match="stopped at upgrade readiness") as refused:
        ui_cmd.run(["enable", HOST], box)
    assert "upgrade status" in str(refused.value)
    assert tree_state(box.root) == before
    assert not box.upgrade_lock.exists() and published[0].calls == []


def test_operations_guide_shows_the_exact_stored_publisher_pin():
    text = (Path(__file__).resolve().parents[1] / 'docs/on-server/OPERATIONS.md').read_text()
    assert f"--publisher-subject '{ui_enable.STARTER_SUBJECT_REGEXP}'" in text
    assert f'`{ui_enable.STARTER_SUBJECT_REGEXP}`' in text


def test_ui_usage_is_true_for_release_and_development_builds():
    from boxmunge.commands.usage_plugins import PLUGIN_USAGE
    text = ' '.join(PLUGIN_USAGE['ui'].split())
    assert 'This release has no published starter' not in text
    assert 'installs the starter published with the running release' in text
    assert 'A development build has no published starter: enable refuses without changing state' in text
    assert 'Rerun it after an upgrade' in text


@pytest.mark.parametrize('metadata,version', [('0.13.1', '0.13.1'), ('0.13.0rc2', '0.13.0-rc.2')])
def test_the_image_must_be_signed_by_exactly_the_running_release(monkeypatch, metadata, version):
    monkeypatch.setattr('importlib.metadata.version', lambda name: metadata)
    pin = ui_enable._starter_pin()
    from boxmunge.plugin_publisher import for_version
    exact = for_version(pin.identity(), pin.version)
    assert (exact.issuer, exact.match_prefix, exact.source_repository) == (
        pin.publisher_issuer, pin.image_reference, pin.publisher_repository)
    prefix = 'https://github.com/boxmunge/boxmunge/.github/workflows/release.yml@refs/tags/v'
    assert re.fullmatch(exact.subject_regexp, prefix + version)
    for other in ('0.13.0', '0.13.0-rc.1', '0.13.10', '0.13.1-rc.1', version + '0', '0x13x1'):
        if other != version:
            assert not re.fullmatch(exact.subject_regexp, prefix + other)
    # The stable stored pin still accepts every one of them.
    assert re.fullmatch(pin.identity().subject_regexp, prefix + '0.13.0')


@pytest.mark.parametrize('signed_tag,accepted', [('v0.13.1', True), ('v0.13.0', False), ('v0.13.1-rc.1', False)])
def test_an_older_starter_retagged_as_this_release_is_refused(box, published, monkeypatch, signed_tag, accepted):
    """The real artifact inspection, with registry and signature fixtures: only
    a digest signed by this release's own run reaches the image pull."""
    from boxmunge import plugin_artifact
    from boxmunge.supply_chain.verify import VerifyError
    monkeypatch.setattr('importlib.metadata.version', lambda name: '0.13.1')
    monkeypatch.setattr(ui_enable, 'DASHBOARD_STARTER_PIN', ui_enable._starter_pin())
    monkeypatch.setattr(ui_enable, 'DockerPluginBackend', lambda p, **kw: SimpleNamespace(
        artifact=plugin_artifact.inspect))
    digest = 'sha256:' + 'c' * 64
    monkeypatch.setattr(plugin_artifact, 'probe_digest', lambda ref: digest)
    subject = 'https://github.com/boxmunge/boxmunge/.github/workflows/release.yml@refs/tags/' + signed_tag
    def verify(identity, repository, seen):
        assert (repository, seen) == ('ghcr.io/boxmunge/dashboard-starter', digest)
        if not re.fullmatch(identity.subject_regexp, subject):
            raise VerifyError(f'signature subject {subject!r} does not match {identity.subject_regexp}')
    monkeypatch.setattr(plugin_artifact, 'verify_identity', verify)
    def pulled(*args, **kwargs):
        raise OSError('fixture stops at the pull')
    monkeypatch.setattr(plugin_artifact, 'docker', pulled)
    with pytest.raises(StateError, match='stopped at starter install') as refused:
        ui_cmd.run(['enable', HOST], box)
    message = str(refused.value)
    if accepted:
        assert 'fixture stops at the pull' in message
    else:
        assert 'does not match' in message and 'fixture stops at the pull' not in message


@pytest.mark.parametrize('phase', ['failed', 'installing'])
def test_a_failed_update_is_retried_as_an_update_without_a_new_link(box, published, capsys, phase):
    ui_cmd.run(['enable', HOST], box)
    capsys.readouterr()
    ceremonies = (box.config / 'ui-state' / 'ui-ceremonies.json').read_bytes()
    store = PluginStore(box, owner=os.getuid())
    entries = store.entries()
    # failed: an install step failed; installing: the process died mid-install.
    entries['dashboard']['phase'] = phase
    store.write(entries)
    ui_cmd.run(['enable', HOST], box)
    output = capsys.readouterr().out
    assert store.entries()['dashboard']['phase'] == 'active'
    assert f'reinstalled at {PIN.version}' in output and 'run ui enroll over SSH' in output
    assert 'already installed' not in output and '#token=' not in output
    assert (box.config / 'ui-state' / 'ui-ceremonies.json').read_bytes() == ceremonies


@pytest.mark.parametrize("terminal", [False, True])
def test_unconfirmed_starter_grant_stops_before_any_setup(box, published, monkeypatch, capsys, terminal):
    from boxmunge.commands import confirm
    monkeypatch.setattr(confirm, "confirm", REAL_CONFIRM)
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: terminal))
    monkeypatch.setattr("builtins.input", lambda prompt: "n")
    backend, systemctl = published
    with pytest.raises(StateError) as refused:
        ui_cmd.run(["enable", HOST], box)
    assert str(refused.value) == ("UI enable stopped at the starter's operate grant: it was not confirmed. "
                                  "Nothing was changed.")
    # Nothing was changed: no UI config, keys, registration or units.
    assert not (box.config / "ui.json").exists() and not list(box.config.glob("ui-*.key"))
    assert PluginStore(box, owner=os.getuid()).entries() == {}
    assert systemctl == [] and backend.calls == ["artifact"]
    err = capsys.readouterr().err
    if not terminal:
        assert "'ui enable' asks" in err and "run ui enable again from a terminal (over SSH, use ssh -t)" in err
        assert "--yes" not in err


def test_messages_that_embed_a_sentence_have_one_full_stop(box, published, monkeypatch):
    backend, _ = published
    backend.fail = "provision"  # the injected error is wrapped with its own full stop
    with pytest.raises(StateError) as stopped:
        ui_cmd.run(["enable", HOST], box)
    assert "injected provision. Plugin dashboard" in str(stopped.value)
    assert ".." not in str(stopped.value)
    monkeypatch.setattr(ui_enable, "check_hosts", lambda p, hosts: DnsReport((), "fixture", (HostCheck(HOST),)))
    monkeypatch.setattr(ui_enable, "problem_lines", lambda report: ["auth.example.com: no address."])
    with pytest.raises(StateError) as dns:
        ui_enable._dns(box, HOST)
    assert "stopped at DNS: auth.example.com: no address. " in str(dns.value) and ".." not in str(dns.value)


@pytest.mark.parametrize("configured", [False, True])
@pytest.mark.parametrize("use_published_manifest", [False, True])
def test_observe_only_starter_needs_no_confirmation_and_prints_grant_hint(
        box, published, monkeypatch, capsys, configured, use_published_manifest):
    import yaml
    manifest = Path(__file__).resolve().parents[1] / "plugins/dashboard-starter/manifest.yml"
    published[0].block = yaml.safe_load(manifest.read_text())["plugin"]
    if not use_published_manifest:
        published[0].block["grant"] = {"observe": "all"}
    if configured:
        ui_config.setup(box, HOST)
    monkeypatch.setattr("boxmunge.commands.confirm.confirm",
                        lambda *a, **kw: pytest.fail("observe-only install must not prompt"))
    ui_cmd.run(["enable", HOST], box)
    entry = PluginStore(box, owner=os.getuid()).entries()["dashboard"]
    assert entry["grant"] == {} and entry["all"] == "observe"
    hint = "sudo boxmunge-server plugin grants dashboard --operate <project> --observe all"
    assert hint in capsys.readouterr().out
    ui_cmd.run(["enable", HOST], box)
    assert hint in capsys.readouterr().out


@pytest.mark.parametrize("granted", [
    {"operate": ["shop"], "observe": "all"},
    {"observe": ["blog"]},
    {"operate": ["chosen-project"]},
    {"operate": "all", "observe": ["blog"]},
])
def test_starter_upgrade_keeps_operator_grants(box, published, monkeypatch, capsys, granted):
    from dataclasses import replace
    if granted.get("operate") == "all":
        published[0].block["grant"] = {"observe": "all"}
        ui_cmd.run(["enable", HOST], box)
        manager = PluginManager(box, published[0], store=PluginStore(box, owner=os.getuid()))
        manager.grants("dashboard", operate="all", observe=["blog"], confirm_all=True)
    else:
        published[0].block["grant"] = granted
        ui_cmd.run(["enable", HOST], box)
    store = PluginStore(box, owner=os.getuid())
    before = store.entries()["dashboard"]
    monkeypatch.setattr(ui_enable, "DASHBOARD_STARTER_PIN", replace(PIN, version="1.2.4"))
    published[0].block["grant"] = {"observe": "all"}
    capsys.readouterr()
    ui_cmd.run(["enable", HOST], box)
    after = store.entries()["dashboard"]
    assert after["grant"] == before["grant"]
    assert after.get("all") == before.get("all")
    assert after["release"]["version"] == "1.2.4"


@pytest.mark.parametrize("mode", ["fresh", "update", "rerun", "retry"])
@pytest.mark.parametrize("projects", [[], ["shop", "warehouse"], ["blog", "shop"]])
def test_starter_dangling_operate_notice(box, published, monkeypatch, capsys, mode, projects):
    from dataclasses import replace
    from boxmunge.project_registry import add_project
    for project in projects:
        add_project(project, box)
    targets = ["warehouse", "shop", *(["blog"] if "blog" in projects else [])]
    published[0].block["grant"] = {"operate": targets, "observe": "all"}
    if mode != "fresh":
        ui_cmd.run(["enable", HOST], box)
        if mode == "update":
            monkeypatch.setattr(ui_enable, "DASHBOARD_STARTER_PIN", replace(PIN, version="1.2.4"))
        if mode == "retry":
            store = PluginStore(box, owner=os.getuid())
            entries = store.entries()
            entries["dashboard"]["phase"] = "failed"
            store.write(entries)
        published[0].block["grant"] = {"observe": "all"}
    capsys.readouterr()
    ui_cmd.run(["enable", HOST], box)
    output = capsys.readouterr().out
    command = "sudo boxmunge-server plugin grants dashboard "
    command += "--operate blog,shop " if "blog" in projects else ""
    command += "--observe all"
    if set(targets) - set(projects):
        assert output.count(f"to remove it run `{command}`.") == 1
        assert "`warehouse`" in output
    else:
        assert "not a project on this box" not in output
        assert "not projects on this box" not in output


@pytest.mark.parametrize("mode", ["update", "retry"])
@pytest.mark.parametrize("terminal", [False, True])
@pytest.mark.parametrize("real_target", [False, True])
def test_retained_operate_named_before_confirm(box, published, monkeypatch, capsys, mode, terminal, real_target):
    from dataclasses import replace
    from boxmunge.project_registry import add_project
    if real_target:
        add_project("blog", box)
    published[0].block["grant"] = {"operate": ["shop", *(["blog"] if real_target else [])], "observe": "all"}
    ui_cmd.run(["enable", HOST], box)
    store = PluginStore(box, owner=os.getuid())
    if mode == "update":
        monkeypatch.setattr(ui_enable, "DASHBOARD_STARTER_PIN", replace(PIN, version="1.2.4"))
    else:
        entries = store.entries()
        entries["dashboard"]["phase"] = "failed"
        store.write(entries)
    before = store.entries()
    published[0].block["grant"] = {"observe": "all"}
    monkeypatch.setattr("boxmunge.commands.confirm.confirm", REAL_CONFIRM)
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: terminal))
    capsys.readouterr()
    seen = []
    def answer(prompt):
        seen.append(capsys.readouterr().out)
        return "y"
    monkeypatch.setattr("builtins.input", answer)
    if terminal:
        ui_cmd.run(["enable", HOST], box)
        output = seen[0]
    else:
        with pytest.raises(StateError, match="not confirmed"):
            ui_cmd.run(["enable", HOST], box)
        captured = capsys.readouterr()
        output = captured.out
        assert "needs a terminal to confirm keeping the retained operate grant" in captured.err
        assert "ssh -t" in captured.err
        command = "sudo boxmunge-server plugin grants dashboard "
        command += "--operate blog " if real_target else ""
        assert command + "--observe all" in captured.err
        assert "--yes" not in captured.err
        assert store.entries() == before
    retained = "blog: operate; " if real_target else ""
    assert f"Keeping the dashboard's existing grant: {retained}shop: operate; all other projects: observe." in output


@pytest.mark.parametrize("mode", ["fresh", "update", "rerun", "retry"])
@pytest.mark.parametrize("error", [OSError, ValueError, StateError])
def test_operate_notice_failure_warns_and_succeeds(box, published, monkeypatch, capsys, mode, error):
    from dataclasses import replace
    published[0].block["grant"] = {"operate": ["shop"], "observe": "all"}
    if mode != "fresh":
        ui_cmd.run(["enable", HOST], box)
        if mode == "update":
            monkeypatch.setattr(ui_enable, "DASHBOARD_STARTER_PIN", replace(PIN, version="1.2.4"))
        if mode == "retry":
            store = PluginStore(box, owner=os.getuid())
            entries = store.entries()
            entries["dashboard"]["phase"] = "failed"
            store.write(entries)
    def unreadable(paths):
        raise error("registry unreadable\ncheck permissions")
    monkeypatch.setattr(ui_enable, "load_registered_projects", unreadable)
    monkeypatch.setattr(ui_cmd, "BoxPaths", lambda: box)
    before = tree_state(box.root) if mode == "rerun" else None
    capsys.readouterr()
    ui_cmd.cmd_ui(["enable", HOST])
    captured = capsys.readouterr()
    warning = ("Could not check the dashboard's operate grant against the project list: "
               "registry unreadable check permissions; run `sudo boxmunge-server plugin list` to check it.")
    assert captured.out.splitlines().count(warning) + captured.err.splitlines().count(warning) == 1
    expected = "No change was made." if mode == "rerun" else "Starter dashboard"
    assert expected in captured.out
    if mode == "rerun":
        assert tree_state(box.root) == before
    assert PluginStore(box, owner=os.getuid()).entries()["dashboard"]["phase"] == "active"


@pytest.mark.parametrize("observe", [None, ["blog", "shop"]])
def test_fleet_operate_advice_keeps_fleet_and_observe_exceptions(box, published, monkeypatch, capsys, observe):
    import shlex
    from boxmunge.commands.plugin_cmd import scope
    published[0].block["grant"] = {"observe": "all"}
    ui_cmd.run(["enable", HOST], box)
    store = PluginStore(box, owner=os.getuid())
    manager = PluginManager(box, published[0], store=store)
    manager.grants("dashboard", operate="all", observe=observe, confirm_all=True)
    entry = {"name": "dashboard", **store.entries()["dashboard"]}
    command = ui_enable._drop_operate_command(entry, set())
    exceptions = "--observe blog,shop " if observe else ""
    assert command == f"sudo boxmunge-server plugin grants dashboard --operate all {exceptions}--confirm-all-projects"
    args = shlex.split(command)
    manager.grants("dashboard", operate=scope(args[args.index("--operate") + 1]),
                   observe=scope(args[args.index("--observe") + 1]) if observe else None,
                   confirm_all="--confirm-all-projects" in args)
    assert store.entries()["dashboard"]["all"] == "operate"
    assert store.entries()["dashboard"]["grant"] == entry["grant"]
    capsys.readouterr()
    ui_cmd.run(["enable", HOST], box)
    assert "not projects on this box" not in capsys.readouterr().out


def test_drop_operate_advice_keeps_a_named_observe_scope():
    entry = {"name": "dashboard", "all": None,
             "grant": {"blog": "operate", "shop": "observe", "wiki": "observe"}}
    command = ui_enable._drop_operate_command(entry, {"blog"})
    assert command.endswith("--operate blog --observe shop,wiki")
    assert "--observe all" not in command
    entry_all = {"name": "dashboard", "all": "observe", "grant": {"blog": "operate"}}
    assert ui_enable._drop_operate_command(entry_all, {"blog"}).endswith("--operate blog --observe all")
