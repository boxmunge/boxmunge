# SPDX-License-Identifier: Apache-2.0
"""The per-project rootless BuildKit worker's lifecycle, against a fake docker."""
import json
import subprocess
from pathlib import Path

import pytest

from boxmunge import build_cache
from boxmunge import project_builder as builders
from boxmunge.build_account import BuildIds
from boxmunge.docker_run import DockerError

WORKER, BUILDER, CACHE = 'boxmunge-build-shop', 'boxmunge-shop', 'boxmunge-build-shop.cache'
IDS = BuildIds(990, 991, 1048576)
USER = '990:991'
OWNER = '990:991:remapped'  # the cache label: the ids, and the daemon remapping them


def _use(monkeypatch, run):
    """Route every docker call of the worker and its cache through `run`."""
    monkeypatch.setattr(builders, 'run', run)
    monkeypatch.setattr(build_cache, 'run', run)


@pytest.fixture(autouse=True)
def build_account(monkeypatch):
    monkeypatch.setattr(builders, '_mem_total_kib', lambda: FAKE_MEM_KIB)
    monkeypatch.setattr(builders, 'worker_ids', lambda: IDS)
    monkeypatch.setattr(builders, 'step_ids_problem', lambda steps: None)


def done(out='', rc=0, err=''):
    return subprocess.CompletedProcess([], rc, out, err)


class FakeDocker:
    def __init__(self, *, spec=None, builder=None, bootstrap_fails=0, fail=None, remapped=True,
                 owner=OWNER, old_cache=False, worker_changes=None):
        self.remapped = remapped
        self.worker_changes = worker_changes or {}
        self.workers = {} if spec is None else {WORKER: spec}
        # volume -> its boxmunge.build-cache label; '' for none (before 0.12.8 the cache was
        # named like the worker, with no labels)
        self.volumes = {CACHE: owner} if spec is not None and owner is not None else {}
        if old_cache:
            self.volumes[WORKER] = ''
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
            case ['container', 'inspect', name]:
                if name in self.workers:
                    changes = {'Labels': {builders.WORKER_LABEL: self.workers[name]}, **self.worker_changes}
                    return done(json.dumps([_worker_doc(name, **changes)]))
                return done(rc=1, err=f'Error: No such container: {name}')
            case ['volume', 'inspect', '--format', _, name]:
                if name in self.volumes:
                    label = self.volumes[name]
                    return done(json.dumps({'boxmunge.build-cache': label} if label else None) + '\n')
                return done(rc=1, err=f'Error response from daemon: get {name}: no such volume')
            case ['volume', 'create', '--label', label, name]:
                self.volumes[name] = label.split('=', 1)[1]
            case ['create', '--name', name, '--label', label, *_]:
                assert f'{name}.cache' in self.volumes and f'src={name}.cache,' in ' '.join(cmd)
                self.workers[name] = label.split('=', 1)[1]
            case ['run', '--rm', *rest]:
                mount = next(a for a in rest if a.startswith('type=volume,src='))
                cache = mount.split('src=', 1)[1].split(',', 1)[0]
                assert cache.endswith('.cache') and cache in self.volumes, cache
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
                del self.volumes[name]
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
FAKE_MEM_KIB = 4 * 1024 * 1024
with pytest.MonkeyPatch.context() as _mp:
    _mp.setattr(builders, '_mem_total_kib', lambda: FAKE_MEM_KIB)
    CURRENT = builders._spec(True, IDS)


@pytest.fixture
def warnings(monkeypatch):
    logged = []
    from boxmunge import log
    monkeypatch.setattr(log, 'log_warning', lambda component, message, paths, project=None: logged.append(message))
    return logged


@pytest.mark.parametrize('remapped', [True, False])
def test_a_missing_worker_is_created_rootless_and_registered(monkeypatch, capsys, remapped):
    fake = FakeDocker(remapped=remapped)
    _use(monkeypatch, fake)
    assert builders.ensure('shop') == BUILDER
    create = next(c for c in fake.calls if c[1] == 'create')
    assert '--privileged' not in create and not any('userns' in a for a in create)
    assert create[create.index('--restart') + 1] == 'no'
    assert create[create.index('--') + 1] == builders.BUILDKIT_IMAGE
    assert f'type=volume,src={CACHE},dst=/home/user/.local/share/buildkit,volume-nocopy' in create
    assert '--allow-insecure-entitlement=network.host' in create
    # The build account's ids, never the image's uid 1000.
    assert create[create.index('--user') + 1] == USER
    assert create[create.index('--tmpfs') + 1] == '/run/user/1000:uid=990,gid=991,mode=0700'
    assert create[create.index('--env') + 1] == 'TMPDIR=/tmp'
    # Remapped: every container id but 0 and the worker's own; otherwise
    # 100000-165535, which no host account uses.
    sub = ({'subuid': 'user:1:989\nuser:991:64545\n', 'subgid': 'user:1:990\nuser:992:64544\n'}
           if remapped else {'subuid': 'user:1048576:65536\n', 'subgid': 'user:1048576:65536\n'})
    assert {k.split('/etc/')[1]: v for k, v in fake.copied.items() if 'sub' in k} == sub
    assert 'user:x:990:991::/home/user:/bin/sh\n' in fake.copied[f'{WORKER}:/etc/passwd']
    assert 'user:x:991:\n' in fake.copied[f'{WORKER}:/etc/group']
    assert ':1000:' not in fake.copied[f'{WORKER}:/etc/passwd']
    # Its cache volume is made for those ids on this daemon, its root (only) given to them.
    assert fake.volumes == {CACHE: OWNER if remapped else '990:991:host-1048576'}
    chown = next(c for c in fake.calls if c[1] == 'run')
    assert chown[chown.index('--user') + 1] == '0:0' and chown[chown.index('--network') + 1] == 'none'
    assert chown[chown.index('--cap-drop') + 1] == 'ALL' and chown[chown.index('--cap-add') + 1] == 'CHOWN'
    assert chown[chown.index('--entrypoint') + 1] == 'chown'
    assert chown[-2:] == [USER, '/home/user/.local/share/buildkit'] and '-R' not in chown
    assert f'type=volume,src={CACHE},dst=/home/user/.local/share/buildkit,volume-nocopy' in chown
    assert fake.calls.index(chown) < fake.calls.index(create)
    assert fake.workers == {WORKER: builders._spec(remapped, IDS)}
    assert fake.builders == {BUILDER: REGISTERED}
    assert fake.running == {WORKER}
    assert fake.verbs()[-1] == 'buildx inspect' and '--bootstrap' in fake.calls[-1]
    assert all('other' not in part for c in fake.calls for part in c)
    assert 'Creating missing build worker' in capsys.readouterr().out


def test_a_current_worker_is_only_started(monkeypatch):
    fake = FakeDocker(spec=CURRENT, builder=REGISTERED)
    _use(monkeypatch, fake)
    builders.ensure('shop')
    assert fake.verbs() == ['info', 'container inspect', 'buildx inspect', 'start', 'buildx inspect']


def test_a_daemon_that_starts_remapping_gets_a_new_worker(monkeypatch):
    fake = FakeDocker(spec=builders._spec(False, IDS), builder=REGISTERED, remapped=True)
    _use(monkeypatch, fake)
    builders.ensure('shop')
    assert fake.workers == {WORKER: CURRENT} and f'{WORKER}:/etc/subuid' in fake.copied


@pytest.mark.parametrize('spec', ['0123456789abcdef', ''])
def test_a_worker_from_another_image_or_setup_is_recreated_keeping_its_cache(monkeypatch, capsys, spec):
    fake = FakeDocker(spec=spec, builder=REGISTERED)
    _use(monkeypatch, fake)
    builders.ensure('shop')
    assert fake.workers == {WORKER: CURRENT}
    assert ['docker', 'rm', '--force', '--', WORKER] in fake.calls
    assert ['docker', 'volume', 'rm', '--', CACHE] not in fake.calls
    assert [c[1:3] for c in fake.calls].count(['volume', 'create']) == 0
    assert [c[1] for c in fake.calls].count('run') == 1  # its root given to the worker again
    assert 'Recreating build worker' in capsys.readouterr().out


@pytest.mark.parametrize('owner', ['', '1000:1000:remapped', '990:990:remapped', '990:991:host-1048576'])
def test_a_cache_made_for_other_ids_is_dropped_not_chowned(monkeypatch, capsys, owner):
    fake = FakeDocker(spec='0123456789abcdef', builder=REGISTERED, owner=owner)
    _use(monkeypatch, fake)
    builders.ensure('shop')
    assert ['docker', 'volume', 'rm', '--', CACHE] in fake.calls
    assert fake.volumes == {CACHE: OWNER} and fake.workers == {WORKER: CURRENT}
    chown = next(c for c in fake.calls if c[1] == 'run')
    assert '-R' not in chown
    assert f'Dropping build cache {CACHE}' in capsys.readouterr().out


def test_the_first_build_after_the_upgrade_starts_a_new_cache_and_removes_the_old(monkeypatch, capsys):
    """Before 0.12.8 the cache, uid 1000's, was a volume named like the worker.
    A worker of this release never mounts it, and removes it once made; a
    rolled-back release mounts that name and Docker makes it anew for uid 1000."""
    fake = FakeDocker(spec='0123456789abcdef', builder=REGISTERED, owner=None, old_cache=True)
    _use(monkeypatch, fake)
    builders.ensure('shop')
    assert fake.volumes == {CACHE: OWNER} and fake.workers == {WORKER: CURRENT}
    create = next(c for c in fake.calls if c[1] == 'create')
    assert f'src={WORKER},' not in ' '.join(create)
    assert fake.calls.index(create) < fake.calls.index(['docker', 'volume', 'rm', '--', WORKER])
    assert 'build cache of an earlier release' in capsys.readouterr().out


def test_an_old_cache_that_cannot_be_removed_is_logged_without_failing_the_build(monkeypatch, warnings):
    fake = FakeDocker(builder=REGISTERED, old_cache=True,
                      fail={'volume rm': done(rc=1, err='volume is in use')})
    _use(monkeypatch, fake)
    assert builders.ensure('shop') == BUILDER
    assert len(warnings) == 1 and WORKER in warnings[0] and 'docker volume rm' in warnings[0]


def test_a_volume_create_did_not_make_is_refused(monkeypatch):
    """`docker volume create` hands back an existing volume of that name unchanged."""
    fake = FakeDocker(fail={'volume create': done()})
    _use(monkeypatch, fake)
    monkeypatch.setattr(builders, '_has_image', lambda: True)
    with pytest.raises(DockerError, match='not the one boxmunge made'):
        builders.ensure('shop')
    assert fake.workers == {} and 'run' not in fake.verbs()


def test_a_cache_that_cannot_be_given_to_the_worker_is_not_left_behind(monkeypatch):
    fake = FakeDocker(fail={'run --rm': DockerError('no space left on device')})
    _use(monkeypatch, fake)
    monkeypatch.setattr(builders, '_has_image', lambda: True)
    with pytest.raises(DockerError, match='no space'):
        builders.ensure('shop')
    assert fake.volumes == {} and fake.workers == {}


def test_a_changed_build_account_recreates_the_worker(monkeypatch):
    fake = FakeDocker(spec=CURRENT, builder=REGISTERED)
    _use(monkeypatch, fake)
    monkeypatch.setattr(builders, 'worker_ids', lambda: BuildIds(995, 995, 1048576))
    builders.ensure('shop')
    assert fake.workers == {WORKER: builders._spec(True, BuildIds(995, 995, 1048576))}
    assert fake.volumes == {CACHE: '995:995:remapped'}


def test_a_missing_build_account_fails_the_build_before_docker_is_touched(monkeypatch):
    fake = FakeDocker()
    _use(monkeypatch, fake)
    def missing():
        raise DockerError('Cannot start a build worker: the build workers\' account '
                          'boxmunge-build does not exist')
    monkeypatch.setattr(builders, 'worker_ids', missing)
    with pytest.raises(DockerError, match='boxmunge-build'):
        builders.ensure('shop')
    assert [c[1] for c in fake.calls] in ([], ['info'])


@pytest.mark.parametrize('registered', [('docker-container', ''), ('remote', 'docker-container://elsewhere')])
def test_a_builder_entry_pointing_elsewhere_is_reregistered(monkeypatch, registered):
    fake = FakeDocker(spec=CURRENT, builder=registered)
    _use(monkeypatch, fake)
    builders.ensure('shop')
    assert fake.builders == {BUILDER: REGISTERED}
    assert ['docker', 'buildx', 'rm', '--force', BUILDER] in fake.calls


@pytest.mark.parametrize('key', ['container inspect', 'buildx inspect'])
def test_an_inspection_failure_is_not_treated_as_missing(monkeypatch, key):
    fake = FakeDocker(spec=CURRENT, fail={key: done(rc=1, err='permission denied')})
    _use(monkeypatch, fake)
    with pytest.raises(DockerError, match='Cannot inspect'):
        builders.ensure('shop')
    assert 'create' not in fake.verbs()


def test_a_worker_that_cannot_start_is_recreated_once(monkeypatch):
    fake = FakeDocker(spec=CURRENT, builder=REGISTERED, bootstrap_fails=1)
    _use(monkeypatch, fake)
    assert builders.ensure('shop') == BUILDER
    assert fake.verbs().count('create') == 1 and fake.volumes == {CACHE: OWNER}
    # Every (re)creation gives the volume's root to the worker again.
    assert fake.verbs().count('run') == 1


def test_a_new_worker_that_cannot_start_fails_the_build(monkeypatch):
    fake = FakeDocker(bootstrap_fails=1)
    _use(monkeypatch, fake)
    with pytest.raises(DockerError, match='worker unavailable') as raised:
        builders.ensure('shop')
    assert fake.verbs().count('create') == 1
    assert 'did not start' in str(raised.value) and 'user namespaces' in str(raised.value)
    assert ['docker', 'logs', '--tail', '20', WORKER] in fake.calls


@pytest.mark.parametrize('fails', [False, True])
def test_a_build_session_prunes_and_stops_its_worker_afterwards(monkeypatch, warnings, fails):
    fake = FakeDocker(spec=CURRENT, builder=REGISTERED)
    _use(monkeypatch, fake)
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
    _use(monkeypatch, fake)
    with builders.session('shop'):
        pass
    assert len(warnings) == 1 and 'timed out' in warnings[0]
    assert 'Warning:' in capsys.readouterr().out
    if failing == 'buildx prune':
        assert fake.calls[-1][1] == 'stop'


@pytest.mark.parametrize('old_cache', [False, True])
def test_remove_deletes_the_worker_its_cache_and_the_entry(monkeypatch, old_cache):
    fake = FakeDocker(spec=CURRENT, builder=REGISTERED, old_cache=old_cache)
    _use(monkeypatch, fake)
    builders.remove('shop')
    assert fake.workers == {} and fake.volumes == {} and fake.builders == {}


def test_remove_finishes_when_only_the_worker_exists(monkeypatch):
    """Another user's buildx store registered the worker: the container and
    its cache volume still go, by name."""
    fake = FakeDocker(spec=CURRENT)
    _use(monkeypatch, fake)
    builders.remove('shop')
    assert fake.workers == {} and fake.volumes == {}


def test_remove_reports_a_real_failure(monkeypatch):
    fake = FakeDocker(spec=CURRENT, fail={'volume rm': done(rc=1, err='volume is in use')})
    _use(monkeypatch, fake)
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
    _use(monkeypatch, run)
    with pytest.raises(DockerError, match='no space'):
        builders.ensure('shop')
    assert fake.workers == {}


def _worker_doc(name, **changes):
    doc = {'Name': '/' + name, 'Config': {'Image': builders.BUILDKIT_IMAGE,
                                          'Labels': {builders.WORKER_LABEL: 'abc'}}}
    doc['Config'].update(changes)
    project = name.removeprefix('boxmunge-build-')
    cache = name if project == 'old' else f'boxmunge-build-{project}.cache'
    doc['Mounts'] = [{'Type': 'volume', 'Name': cache, 'Destination': builders._STATE_DIR}]
    return doc


def test_remove_all_workers_removes_each_worker_and_every_cache(monkeypatch, capsys):
    docs = [_worker_doc('boxmunge-build-shop'), _worker_doc('boxmunge-build-blog'),
            # A worker from before 0.12.8 (a rolled-back release's) mounts its own name.
            _worker_doc('boxmunge-build-old'),
            # A project's own service carrying the label is not a worker.
            _worker_doc('shop-web-1', Labels={builders.WORKER_LABEL: 'x', 'com.docker.compose.project': 'shop'}),
            _worker_doc('boxmunge-build-fake', Image='alpine:3.20')]
    label = {'boxmunge.build-cache': '990:990:host'}
    volumes = [{'Name': 'boxmunge-build-shop.cache', 'Driver': 'local', 'Labels': label},
               {'Name': 'boxmunge-build-old', 'Driver': 'local', 'Labels': None},
               # Its worker pruned: an orphan, still a cache.
               {'Name': 'boxmunge-build-gone.cache', 'Driver': 'local', 'Labels': label},
               # Named like caches, not made as one: never removed.
               {'Name': 'boxmunge-build-x.cache', 'Driver': 'local',
                'Labels': {**label, 'com.docker.compose.project': 'x'}},
               {'Name': 'boxmunge-build-y', 'Driver': 'local', 'Labels': {'owner': 'me'}},
               {'Name': 'boxmunge-build-Bad.cache', 'Driver': 'local', 'Labels': label}]
    calls = []
    def run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[1] == 'ps' and f'label={builders.CHOWN_LABEL}' in cmd:
            return done('leaked\n')  # a one-shot a daemon crash left
        if cmd[1] == 'ps':
            assert f'label={builders.WORKER_LABEL}' in cmd
            return done('a\nb\nc\nd\ne\n')
        if cmd[1:3] == ['container', 'inspect'] and cmd[3:] == ['leaked']:
            return done(json.dumps([{'Id': 'leaked', 'Config': {'Labels': {builders.CHOWN_LABEL: 'x'}}}]))
        if cmd[1:3] == ['container', 'inspect']:
            return done(json.dumps(docs))
        if cmd[1:3] == ['volume', 'ls']:
            return done('\n'.join(v['Name'] for v in volumes) + '\n')
        if cmd[1:3] == ['volume', 'inspect']:
            return done(json.dumps([v for v in volumes if v['Name'] in cmd[3:]]))
        return done()
    _use(monkeypatch, run)
    assert builders.remove_all_workers() == ['boxmunge-build-shop', 'boxmunge-build-blog',
                                             'boxmunge-build-old']
    assert ['docker', 'rm', '--force', '--', 'boxmunge-build-blog'] in calls
    # The leaked one-shot goes before any cache, which it would hold.
    leaked = calls.index(['docker', 'rm', '--force', '--', 'leaked'])
    assert leaked < min(i for i, c in enumerate(calls) if c[1:3] == ['volume', 'rm'])
    removed = [c[-1] for c in calls if c[1:3] == ['volume', 'rm']]
    assert removed == ['boxmunge-build-gone.cache', 'boxmunge-build-old', 'boxmunge-build-shop.cache']
    assert not any('shop-web-1' in c or 'boxmunge-build-fake' in c for c in calls)
    out = capsys.readouterr().out
    assert out.count('which had no worker') == 1 and 'one-shot left behind' in out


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
    _use(monkeypatch, run)
    with pytest.raises(DockerError) as raised:
        builders.ensure('shop')
    message = str(raised.value)
    assert 'context deadline exceeded' in message  # Docker's own error stays visible
    assert ('first build pulls it' in message) is (not image_present)


@pytest.mark.parametrize('own, text', [
    (2, 'user:1:1\nuser:3:65533\n'),
    (990, 'user:1:989\nuser:991:64545\n'),
    (65534, 'user:1:65533\nuser:65535:1\n'),
])
def test_remapped_steps_get_every_container_id_but_0_and_the_workers(own, text):
    assert builders._subids(own, True, 1048576) == text
    starts = [tuple(map(int, line.split(':')[1:])) for line in text.splitlines()]
    covered = {i for start, count in starts for i in range(start, start + count)}
    assert covered == set(range(1, 65536)) - {own}
    # Not remapped: the account's own reserved block, never 100000-165535.
    assert builders._subids(own, False, 1048576) == 'user:1048576:65536\n'


def test_without_a_remap_another_account_in_the_steps_block_fails_the_build(monkeypatch):
    fake = FakeDocker(remapped=False)
    _use(monkeypatch, fake)
    monkeypatch.setattr(builders, 'step_ids_problem', lambda steps: f'/etc/subuid gives debian ids in {steps}')
    with pytest.raises(DockerError, match='debian ids in 1048576'):
        builders.ensure('shop')
    assert 'create' not in fake.verbs()


def test_a_remapped_box_ignores_the_steps_block(monkeypatch):
    fake = FakeDocker(remapped=True)
    _use(monkeypatch, fake)
    monkeypatch.setattr(builders, 'step_ids_problem', lambda steps: 'never asked')
    assert builders.ensure('shop') == BUILDER


def _one_shot(cid, **labels):
    return {'Id': cid, 'Config': {'Labels': {builders.CHOWN_LABEL: CACHE, **labels}}}


def _with_leaked(fake, docs):
    """`fake`, with `docs` as the containers the one-shot label finds."""
    def run(cmd, **kwargs):
        if cmd[1] == 'ps' and any(a.startswith(f'label={builders.CHOWN_LABEL}') for a in cmd):
            fake.calls.append(cmd)
            return done(''.join(d['Id'] + '\n' for d in docs))
        if cmd[1:3] == ['container', 'inspect'] and cmd[3:] == [d['Id'] for d in docs]:
            fake.calls.append(cmd)
            return done(json.dumps(docs))
        return fake(cmd, **kwargs)
    return run


def test_a_one_shot_a_crash_left_is_removed_before_the_cache_is_touched(monkeypatch):
    fake = FakeDocker()
    # A project's own service carrying the label is the project's: never removed.
    _use(monkeypatch, _with_leaked(fake, [_one_shot('leaked1'),
                                          _one_shot('shop-web-1', **{'com.docker.compose.project': 'shop'})]))
    builders.ensure('shop')
    rm = ['docker', 'rm', '--force', '--', 'leaked1']
    assert rm in fake.calls and ['docker', 'rm', '--force', '--', 'shop-web-1'] not in fake.calls
    assert fake.calls.index(rm) < next(i for i, c in enumerate(fake.calls) if c[1:3] == ['volume', 'create'])


def test_project_delete_clears_a_leaked_one_shot_before_the_cache(monkeypatch):
    fake = FakeDocker(spec=CURRENT, builder=REGISTERED)
    _use(monkeypatch, _with_leaked(fake, [_one_shot('leaked1')]))
    builders.remove('shop')
    rm = fake.calls.index(['docker', 'rm', '--force', '--', 'leaked1'])
    assert rm < fake.calls.index(['docker', 'volume', 'rm', '--', CACHE]) and fake.volumes == {}


def test_a_failed_chown_keeps_a_warm_cache_that_was_already_the_workers(monkeypatch):
    """The worker could not start and is recreated: its cache, made for these
    ids, stays; only a volume this call made is removed (the test above)."""
    fake = FakeDocker(spec='0123456789abcdef', builder=REGISTERED,
                      fail={'run --rm': DockerError('no space left on device')})
    _use(monkeypatch, fake)
    monkeypatch.setattr(builders, '_has_image', lambda: True)
    with pytest.raises(DockerError, match='no space'):
        builders.ensure('shop')
    assert fake.volumes == {CACHE: OWNER}


LEGACY = 'boxmunge-web'


def test_a_registered_platform_prefixed_project_builds_and_is_removed(monkeypatch):
    """Projects registered before the boxmunge prefix was reserved keep
    their worker; admission already happened before the build."""
    fake = FakeDocker(spec=None)
    _use(monkeypatch, fake)
    assert builders.ensure(LEGACY) == f'boxmunge-{LEGACY}'
    assert f'boxmunge-build-{LEGACY}' in fake.workers
    builders.remove(LEGACY)
    assert fake.workers == {} and fake.volumes == {} and fake.builders == {}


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
    _use(monkeypatch, fake)
    builders.ensure(LEGACY)
    monkeypatch.setattr(delete, '_staging_down', lambda name, paths: None)
    monkeypatch.setattr(delete, 'remove_built_images', lambda compose_project: None)
    assert delete._teardown(LEGACY, BoxPaths(root=tmp_path)) == []
    assert fake.workers == {} and fake.volumes == {} and fake.builders == {}


@pytest.mark.parametrize('operation', ['ensure', 'remove'])
@pytest.mark.parametrize('spec', [CURRENT, 'older-settings'])
@pytest.mark.parametrize('changes', [
    {'Image': 'alpine:3.20'},
    {'Image': 'moby/buildkit@sha256:' + '0' * 64},
    {'Labels': {}},
    {'Labels': None},
    {'Labels': {builders.WORKER_LABEL: CURRENT, 'com.docker.compose.project': 'other'}},
    {'Labels': {builders.WORKER_LABEL: CURRENT, 'com.docker.compose.project': ''}},
])
def test_same_named_container_without_worker_identity_is_refused(monkeypatch, operation, spec, changes):
    fake = FakeDocker(spec=spec, builder=REGISTERED, worker_changes=changes)
    _use(monkeypatch, fake)
    with pytest.raises(DockerError, match='not a boxmunge build worker') as raised:
        getattr(builders, operation)('shop')
    assert str(raised.value) == (
        f'Container {WORKER} is not a boxmunge build worker. '
        'Rename or remove it with Docker, then retry.')
    assert fake.verbs() == (['info', 'container inspect'] if operation == 'ensure'
                            else ['container inspect'])
    assert fake.workers == {WORKER: spec} and fake.running == set()
    assert fake.volumes == {CACHE: OWNER} and fake.builders == {BUILDER: REGISTERED}


def test_remove_clears_resources_when_the_worker_is_already_missing(monkeypatch):
    fake = FakeDocker(builder=REGISTERED, old_cache=True)
    _use(monkeypatch, fake)
    builders.remove('shop')
    assert fake.builders == {} and fake.volumes == {} and fake.workers == {}


@pytest.mark.parametrize('operation', ['ensure', 'remove'])
def test_worker_inspection_failure_leaves_all_resources_unchanged(monkeypatch, operation):
    fake = FakeDocker(spec=CURRENT, builder=REGISTERED,
                      fail={'container inspect': done(rc=1, err='permission denied')})
    _use(monkeypatch, fake)
    with pytest.raises(DockerError, match='Check docker ps -a and retry'):
        getattr(builders, operation)('shop')
    assert fake.workers == {WORKER: CURRENT} and fake.builders == {BUILDER: REGISTERED}
    assert fake.volumes == {CACHE: OWNER} and fake.running == set()
    assert fake.verbs() == (['info', 'container inspect'] if operation == 'ensure'
                            else ['container inspect'])


@pytest.mark.parametrize('kib, limit', [(4 * 1024 * 1024, '2048m'), (3_900_000, '1856m'), (1024 * 1024, '512m'), (512 * 1024, '512m')])
def test_the_worker_is_capped_at_half_the_ram_swap_included_with_a_floor(monkeypatch, kib, limit):
    monkeypatch.setattr(builders, '_mem_total_kib', lambda: kib)
    fake = FakeDocker()
    _use(monkeypatch, fake)
    builders.ensure('shop')
    create = next(c for c in fake.calls if c[1:2] == ['create'] and c[2:3] == ['--name'])
    assert create[create.index('--memory') + 1] == limit
    assert create[create.index('--memory-swap') + 1] == limit


def test_a_worker_made_without_the_cap_is_recreated(monkeypatch):
    fake = FakeDocker(spec='0123456789abcdef', builder=REGISTERED)
    _use(monkeypatch, fake)
    builders.ensure('shop')
    assert fake.workers == {WORKER: CURRENT}


def test_meminfo_is_read_or_refused(monkeypatch, tmp_path):
    monkeypatch.undo()
    good = tmp_path / 'meminfo'
    good.write_text('MemFree: 1 kB\nMemTotal:        2097152 kB\n')
    monkeypatch.setattr(builders, '_MEMINFO', str(good))
    assert builders._mem_total_kib() == 2097152 and builders._memory_limit() == '1024m'
    good.write_text('MemFree: 1 kB\n')
    with pytest.raises(DockerError, match='MemTotal'):
        builders._mem_total_kib()


@pytest.mark.parametrize('state, named', [('true 137', True), ('false 137', True), ('false 1', False), ('', False)])
def test_a_failed_build_that_hit_the_memory_cap_says_so(monkeypatch, state, named):
    fake = FakeDocker(spec=CURRENT, builder=REGISTERED)

    def run(cmd, **kw):
        if cmd[1:3] == ['container', 'inspect'] and '--format' in cmd:
            return done(state)
        return fake(cmd, **kw)
    _use(monkeypatch, run)
    with pytest.raises(DockerError) as caught:
        with builders.session('shop'):
            raise DockerError('exit code 137')
    text = str(caught.value)
    assert ('used more than its 2048 MB memory cap' in text and 'off-box or on a larger box' in text) is named
    assert 'exit code 137' in text


@pytest.mark.parametrize('state, certain', [('true 137', True), ('false 137', False)])
def test_only_oomkilled_makes_the_cap_certain(monkeypatch, state, certain):
    fake = FakeDocker(spec=CURRENT, builder=REGISTERED)

    def run(cmd, **kw):
        if cmd[1:3] == ['container', 'inspect'] and '--format' in cmd:
            return done(state)
        return fake(cmd, **kw)
    _use(monkeypatch, run)
    with pytest.raises(DockerError) as caught:
        with builders.session('shop'):
            raise DockerError('exit code: 137')
    assert str(caught.value).startswith('The build used more' if certain else 'The build most likely used more')


@pytest.mark.parametrize('error', ['process "/bin/sh -c make" did not complete successfully: exit code: 137',
                                   'step failed: signal: killed'])
def test_a_build_step_killed_in_a_running_worker_names_the_cap(monkeypatch, error):
    fake = FakeDocker(spec=CURRENT, builder=REGISTERED)

    def run(cmd, **kw):
        if cmd[1:3] == ['container', 'inspect'] and '--format' in cmd:
            return done('false 0')   # the worker itself is fine
        return fake(cmd, **kw)
    _use(monkeypatch, run)
    with pytest.raises(DockerError, match='used more than its 2048 MB memory cap'):
        with builders.session('shop'):
            raise DockerError(error)
