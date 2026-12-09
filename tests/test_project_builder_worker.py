# SPDX-License-Identifier: Apache-2.0
"""The per-project rootless BuildKit worker's lifecycle, against a fake docker."""
import subprocess
from pathlib import Path

import pytest

from boxmunge import project_builder as builders
from boxmunge.docker_run import DockerError

WORKER, BUILDER = 'boxmunge-build-shop', 'boxmunge-shop'


def done(out='', rc=0, err=''):
    return subprocess.CompletedProcess([], rc, out, err)


class FakeDocker:
    def __init__(self, *, spec=None, builder=None, bootstrap_fails=0, fail=None, remapped=True):
        self.remapped = remapped
        self.workers = {} if spec is None else {WORKER: spec}
        self.volumes = set(self.workers)
        self.builders = {} if builder is None else {BUILDER: builder}
        self.running, self.copied, self.calls = set(), {}, []
        self.bootstrap_fails, self.fail = bootstrap_fails, fail or {}

    def __call__(self, cmd, **kwargs):
        self.calls.append(cmd)
        key = ' '.join(cmd[1:3])
        if key in self.fail:
            failure = self.fail[key]
            if isinstance(failure, Exception):
                raise failure
            return failure
        args = [a for a in cmd[1:] if a != '--']
        match args:
            case ['info', '--format', _]:
                return done('["name=seccomp,profile=builtin"' + (',"name=userns"' if self.remapped else '') + ']\n')
            case ['container', 'inspect', '--format', _, name]:
                if name in self.workers:
                    return done(self.workers[name] + '\n')
                return done(rc=1, err=f'Error: No such container: {name}')
            case ['create', '--name', name, '--label', label, *_]:
                self.workers[name] = label.split('=', 1)[1]
                self.volumes.add(name)
            case ['cp', src, dst]:
                self.copied[dst] = Path(src).read_text()
            case ['rm', '--force', name]:
                self.workers.pop(name, None)
                self.running.discard(name)
            case ['start', name]:
                self.running.add(name)
            case ['stop', '--time', _, name]:
                self.running.discard(name)
            case ['volume', 'rm', name]:
                if name not in self.volumes:
                    return done(rc=1, err=f'Error: No such volume: {name}')
                self.volumes.discard(name)
            case ['buildx', 'inspect', '--bootstrap', _]:
                if self.bootstrap_fails:
                    self.bootstrap_fails -= 1
                    raise DockerError('worker unavailable')
            case ['buildx', 'inspect', name]:
                if name not in self.builders:
                    return done(rc=1, err=f'ERROR: no builder "{name}" found')
                driver, endpoint = self.builders[name]
                return done(f'Name: {name}\nDriver: {driver}\n\nNodes:\nName: {name}0\n'
                            f'Endpoint: {endpoint}\nStatus: running\n')
            case ['buildx', 'create', '--name', name, '--driver', driver, *_, endpoint]:
                self.builders[name] = (driver, endpoint)
            case ['buildx', 'rm', '--force', name]:
                if self.builders.pop(name, None) is None:
                    return done(rc=1, err=f'ERROR: no builder "{name}" found')
        return done()

    def verbs(self):
        return [' '.join(c[1:3]) if c[1] in ('buildx', 'container', 'volume') else c[1] for c in self.calls]


REGISTERED = ('remote', f'docker-container://{WORKER}')
CURRENT = builders._spec(True)


@pytest.fixture
def warnings(monkeypatch):
    logged = []
    from boxmunge import log
    monkeypatch.setattr(log, 'log_warning', lambda component, message, paths, project=None: logged.append(message))
    return logged


@pytest.mark.parametrize('remapped', [True, False])
def test_a_missing_worker_is_created_rootless_and_registered(monkeypatch, capsys, remapped):
    fake = FakeDocker(remapped=remapped)
    monkeypatch.setattr(builders, 'run', fake)
    assert builders.ensure('shop') == BUILDER
    create = next(c for c in fake.calls if c[1] == 'create')
    assert '--privileged' not in create and not any('userns' in a for a in create)
    assert create[create.index('--restart') + 1] == 'no'
    assert create[create.index('--') + 1] == builders.BUILDKIT_IMAGE
    assert f'type=volume,src={WORKER},dst=/home/user/.local/share/buildkit' in create
    assert '--allow-insecure-entitlement=network.host' in create
    ids = 'user:1:999\nuser:1001:64535\n'
    # Remapped: every container id but 0 and the worker's own; otherwise the
    # image's 100000-165535, which no host account uses.
    assert fake.copied == ({f'{WORKER}:/etc/subuid': ids, f'{WORKER}:/etc/subgid': ids} if remapped else {})
    assert fake.workers == {WORKER: builders._spec(remapped)}
    assert fake.builders == {BUILDER: REGISTERED}
    assert fake.running == {WORKER}
    assert fake.verbs()[-1] == 'buildx inspect' and '--bootstrap' in fake.calls[-1]
    assert all('other' not in part for c in fake.calls for part in c)
    assert 'Creating missing build worker' in capsys.readouterr().out


def test_a_current_worker_is_only_started(monkeypatch):
    fake = FakeDocker(spec=CURRENT, builder=REGISTERED)
    monkeypatch.setattr(builders, 'run', fake)
    builders.ensure('shop')
    assert fake.verbs() == ['info', 'container inspect', 'buildx inspect', 'start', 'buildx inspect']


def test_a_daemon_that_starts_remapping_gets_a_new_worker(monkeypatch):
    fake = FakeDocker(spec=builders._spec(False), builder=REGISTERED, remapped=True)
    monkeypatch.setattr(builders, 'run', fake)
    builders.ensure('shop')
    assert fake.workers == {WORKER: CURRENT} and f'{WORKER}:/etc/subuid' in fake.copied


@pytest.mark.parametrize('spec', ['0123456789abcdef', ''])
def test_a_worker_from_another_image_or_setup_is_recreated_keeping_its_cache(monkeypatch, capsys, spec):
    fake = FakeDocker(spec=spec, builder=REGISTERED)
    monkeypatch.setattr(builders, 'run', fake)
    builders.ensure('shop')
    assert fake.workers == {WORKER: CURRENT}
    assert ['docker', 'rm', '--force', '--', WORKER] in fake.calls
    assert not any(c[1:3] == ['volume', 'rm'] for c in fake.calls)
    assert 'cache is kept' in capsys.readouterr().out


@pytest.mark.parametrize('registered', [('docker-container', ''), ('remote', 'docker-container://elsewhere')])
def test_a_builder_entry_pointing_elsewhere_is_reregistered(monkeypatch, registered):
    fake = FakeDocker(spec=CURRENT, builder=registered)
    monkeypatch.setattr(builders, 'run', fake)
    builders.ensure('shop')
    assert fake.builders == {BUILDER: REGISTERED}
    assert ['docker', 'buildx', 'rm', '--force', BUILDER] in fake.calls


@pytest.mark.parametrize('key', ['container inspect', 'buildx inspect'])
def test_an_inspection_failure_is_not_treated_as_missing(monkeypatch, key):
    fake = FakeDocker(spec=CURRENT, fail={key: done(rc=1, err='permission denied')})
    monkeypatch.setattr(builders, 'run', fake)
    with pytest.raises(DockerError, match='Cannot inspect'):
        builders.ensure('shop')
    assert 'create' not in fake.verbs()


def test_a_worker_that_cannot_start_is_recreated_once(monkeypatch):
    fake = FakeDocker(spec=CURRENT, builder=REGISTERED, bootstrap_fails=1)
    monkeypatch.setattr(builders, 'run', fake)
    assert builders.ensure('shop') == BUILDER
    assert fake.verbs().count('create') == 1 and WORKER in fake.volumes


def test_a_new_worker_that_cannot_start_fails_the_build(monkeypatch):
    fake = FakeDocker(bootstrap_fails=1)
    monkeypatch.setattr(builders, 'run', fake)
    with pytest.raises(DockerError, match='worker unavailable') as raised:
        builders.ensure('shop')
    assert fake.verbs().count('create') == 1
    assert 'did not start' in str(raised.value) and 'user namespaces' in str(raised.value)
    assert ['docker', 'logs', '--tail', '20', WORKER] in fake.calls


@pytest.mark.parametrize('fails', [False, True])
def test_a_build_session_prunes_and_stops_its_worker_afterwards(monkeypatch, warnings, fails):
    fake = FakeDocker(spec=CURRENT, builder=REGISTERED)
    monkeypatch.setattr(builders, 'run', fake)
    with pytest.raises(DockerError) if fails else _nothing():
        with builders.session('shop') as name:
            assert name == BUILDER and fake.running == {WORKER}
            if fails:
                raise DockerError('build failed')
    prune, stop = fake.calls[-2:]
    assert prune[:4] == ['docker', 'buildx', 'prune', '--builder'] and BUILDER in prune
    assert f'{builders.CACHE_MAX_MB}mb' in prune
    assert stop[1] == 'stop' and fake.running == set() and warnings == []


@pytest.mark.parametrize('failing', ['buildx prune', 'stop --time'])
def test_a_failed_prune_or_stop_is_logged_without_failing_the_build(monkeypatch, capsys, warnings, failing):
    fake = FakeDocker(spec=CURRENT, builder=REGISTERED,
                      fail={failing: DockerError('timed out after 60s')})
    monkeypatch.setattr(builders, 'run', fake)
    with builders.session('shop'):
        pass
    assert len(warnings) == 1 and 'timed out' in warnings[0]
    assert 'Warning:' in capsys.readouterr().out
    if failing == 'buildx prune':
        assert fake.calls[-1][1] == 'stop'


def test_remove_deletes_the_worker_its_cache_and_the_entry(monkeypatch):
    fake = FakeDocker(spec=CURRENT, builder=REGISTERED)
    monkeypatch.setattr(builders, 'run', fake)
    builders.remove('shop')
    assert fake.workers == {} and fake.volumes == set() and fake.builders == {}


def test_remove_finishes_when_only_the_worker_exists(monkeypatch):
    """Another user's buildx store registered the worker: the container and
    its cache volume still go, by name."""
    fake = FakeDocker(spec=CURRENT)
    monkeypatch.setattr(builders, 'run', fake)
    builders.remove('shop')
    assert fake.workers == {} and fake.volumes == set()


def test_remove_reports_a_real_failure(monkeypatch):
    fake = FakeDocker(spec=CURRENT, fail={'volume rm': done(rc=1, err='volume is in use')})
    monkeypatch.setattr(builders, 'run', fake)
    with pytest.raises(DockerError, match='build cache volume'):
        builders.remove('shop')


def _nothing():
    from contextlib import nullcontext
    return nullcontext()


def test_a_failed_id_copy_leaves_no_worker_behind(monkeypatch):
    fake = FakeDocker()
    def run(cmd, **kwargs):
        if cmd[1] == 'cp':
            raise DockerError('no space left on device')
        return fake(cmd, **kwargs)
    monkeypatch.setattr(builders, 'run', run)
    with pytest.raises(DockerError, match='no space'):
        builders.ensure('shop')
    assert fake.workers == {}


def _worker_doc(name, **changes):
    doc = {'Name': '/' + name, 'Config': {'Image': builders.BUILDKIT_IMAGE,
                                          'Labels': {builders.WORKER_LABEL: 'abc'}}}
    doc['Config'].update(changes)
    return doc


def test_remove_all_workers_removes_each_worker_and_its_cache(monkeypatch):
    import json
    docs = [_worker_doc('boxmunge-build-shop'), _worker_doc('boxmunge-build-blog'),
            # A project's own service carrying the label is not a worker.
            _worker_doc('shop-web-1', Labels={builders.WORKER_LABEL: 'x', 'com.docker.compose.project': 'shop'}),
            _worker_doc('boxmunge-build-fake', Image='alpine:3.20')]
    calls = []
    def run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[1] == 'ps':
            assert f'label={builders.WORKER_LABEL}' in cmd
            return done('a\nb\nc\nd\n')
        if cmd[1:3] == ['container', 'inspect']:
            return done(json.dumps(docs))
        if cmd[1:3] == ['volume', 'rm'] and cmd[-1] == 'boxmunge-build-blog':
            return done(rc=1, err='Error: No such volume: boxmunge-build-blog')
        return done()
    monkeypatch.setattr(builders, 'run', run)
    assert builders.remove_all_workers() == ['boxmunge-build-shop', 'boxmunge-build-blog']
    assert ['docker', 'rm', '--force', '--', 'boxmunge-build-blog'] in calls
    assert ['docker', 'volume', 'rm', '--', 'boxmunge-build-shop'] in calls
    assert not any('shop-web-1' in c or 'boxmunge-build-fake' in c for c in calls)


@pytest.mark.parametrize('name, changes, worker', [
    ('boxmunge-build-shop', {}, True),
    ('shop-builder', {}, False),  # the label and image, but not a worker's name
    ('boxmunge-build-shop', {'Labels': {builders.WORKER_LABEL: 'x', 'com.docker.compose.project': 'shop'}},
     False),  # a Compose project's container
    ('boxmunge-build-shop', {'Labels': {}}, False),
    ('boxmunge-build-shop', {'Image': 'moby/buildkit:latest'}, False)])
def test_a_worker_needs_every_mark_at_once(name, changes, worker):
    assert builders.is_worker(_worker_doc(name, **changes)) is worker


@pytest.mark.parametrize('image_present', [False, True])
def test_a_worker_that_cannot_be_created_says_why(monkeypatch, image_present):
    fake = FakeDocker()
    def run(cmd, **kwargs):
        if cmd[1] == 'create':
            raise DockerError('Get "https://registry-1.docker.io/v2/": context deadline exceeded')
        if cmd[1:3] == ['image', 'inspect']:
            return done(rc=0 if image_present else 1)
        return fake(cmd, **kwargs)
    monkeypatch.setattr(builders, 'run', run)
    with pytest.raises(DockerError) as raised:
        builders.ensure('shop')
    message = str(raised.value)
    assert 'context deadline exceeded' in message  # Docker's own error stays visible
    assert ('first build pulls it' in message) is (not image_present)


LEGACY = 'boxmunge-web'


def test_a_registered_platform_prefixed_project_builds_and_is_removed(monkeypatch):
    """Projects registered before the boxmunge prefix was reserved keep
    their worker; admission already happened before the build."""
    fake = FakeDocker(spec=None)
    monkeypatch.setattr(builders, 'run', fake)
    assert builders.ensure(LEGACY) == f'boxmunge-{LEGACY}'
    assert f'boxmunge-build-{LEGACY}' in fake.workers
    builders.remove(LEGACY)
    assert fake.workers == {} and fake.volumes == set() and fake.builders == {}


@pytest.mark.parametrize('bad', ['../x', 'caddy', 'shop-staging', ''])
def test_worker_names_still_refuse_unsafe_names(bad):
    from boxmunge.paths import InvalidProjectName
    with pytest.raises(InvalidProjectName):
        builders.worker_name(bad)
    with pytest.raises(InvalidProjectName):
        builders.builder_name(bad)


def test_deleting_a_registered_platform_prefixed_project_removes_its_worker(monkeypatch, tmp_path):
    """project-delete's teardown reaches the real builder removal (this file
    is exempt from the suite-wide build stub) and reports no failure."""
    from boxmunge.commands import project_delete_cmd as delete
    from boxmunge.paths import BoxPaths
    fake = FakeDocker(spec=None)
    monkeypatch.setattr(builders, 'run', fake)
    builders.ensure(LEGACY)
    monkeypatch.setattr(delete, '_staging_down', lambda name, paths: None)
    monkeypatch.setattr(delete, 'remove_built_images', lambda compose_project: None)
    assert delete._teardown(LEGACY, BoxPaths(root=tmp_path)) == []
    assert fake.workers == {} and fake.volumes == set() and fake.builders == {}
