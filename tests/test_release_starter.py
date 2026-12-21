# SPDX-License-Identifier: Apache-2.0
"""The release publishes one signed, public dashboard starter per release, and
a re-run resumes a draft without replacing or re-signing anything.

The workflow steps' actual shell runs here with local stand-ins for docker,
cosign and gh: no Docker, registry or network.
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
WORKFLOW = yaml.safe_load((REPO / '.github/workflows/release.yml').read_text())
STEPS = WORKFLOW['jobs']['publish']['steps']
SHA = 'f' * 40
DIGEST = 'sha256:' + 'a' * 64
EXISTING_DIGEST = 'sha256:' + 'b' * 64
IMAGE = 'ghcr.io/boxmunge/dashboard-starter'


def _step(name):
    return next(s for s in STEPS if s.get('name') == name)


STAGE = _step('Publish signed dashboard starter')
ANONYMOUS = _step('Check the dashboard starter pulls anonymously')
GATE = _step('A published release is never re-run')
SINGLE = _step('Exactly one release has this tag')

_STUB = '''#!/usr/bin/env python3
import json, os, pathlib, sys
args = sys.argv[1:]
tool = pathlib.Path(sys.argv[0]).name
env = os.environ
config = env.get('DOCKER_CONFIG', '')
with open(env['CALLS'], 'a') as f:
    f.write(json.dumps([tool, *args, {'DOCKER_CONFIG': config,
        'config_files': sorted(os.listdir(config)) if config and os.path.isdir(config) else None,
        'REGISTRY_TOKEN': env.get('REGISTRY_TOKEN')}]) + '\\n')
def signed(digest):
    print(json.dumps([{'critical': {'identity': {'docker-reference': 'ghcr.io/boxmunge/dashboard-starter'},
                                    'image': {'docker-manifest-digest': digest}, 'type': 'cosign container image signature'},
                       'optional': {}}]))
if tool == 'gh':
    if env['GH_MODE'] == 'error':
        print('HTTP 502: Bad Gateway', file=sys.stderr); sys.exit(1)
    rows = [row.split(':') for row in env['GH_RELEASES'].split()]
    jq = args[args.index('--jq') + 1]
    for tag, draft in rows:
        print(tag + '\\t' + draft if '@tsv' in jq else tag)
    sys.exit(0)
if tool == 'curl':
    url = args[-1]
    if '/token?' in url:
        sys.stdin.read()
        if env['REGISTRY'] == 'token-refused':
            print('curl: (22) The requested URL returned error: 403', file=sys.stderr); sys.exit(22)
        assert '-f' in ''.join(a for a in args if a.startswith('-') and not a.startswith('--'))
        print(json.dumps({'token': 'registry-token'})); sys.exit(0)
    registry = env['REGISTRY']
    auth = pathlib.Path(args[args.index('-H') + 1][1:]).read_text()
    assert auth == 'Authorization: Bearer registry-token\\n', auth
    status, headers, body = {
        'absent': (404, '', {'errors': [{'code': 'MANIFEST_UNKNOWN'}]}),
        'no-repository': (404, '', {'errors': [{'code': 'NAME_UNKNOWN'}]}),
        'denied-404': (404, '', {'errors': [{'code': 'DENIED'}]}),
        'error': (503, '', {'errors': [{'code': 'UNAVAILABLE'}]}),
        'present': (200, 'Docker-Content-Digest: ' + env['EXISTING_DIGEST'] + '\\r\\n', {}),
    }[registry]
    pathlib.Path(args[args.index('-o') + 1]).write_text(json.dumps(body))
    pathlib.Path(args[args.index('-D') + 1]).write_text('HTTP/2 %d\\r\\n%s\\r\\n' % (status, headers))
    print(status, end=''); sys.exit(0)
if tool == 'docker' and args[0] == 'login':
    assert sys.stdin.read().strip() == 'local-token'
    pathlib.Path(config).mkdir(parents=True, exist_ok=True)
    pathlib.Path(config, 'config.json').write_text('{"auths": {"ghcr.io": {}}}')
if tool == 'docker' and args[:2] == ['buildx', 'build']:
    pathlib.Path(args[args.index('--metadata-file') + 1]).write_text(
        json.dumps({'containerimage.digest': env['DIGEST']}))
if tool == 'docker' and args[:3] == ['buildx', 'imagetools', 'inspect']:
    shape = env['INDEX']
    if shape == 'error':
        print('ERROR: unauthorized', file=sys.stderr); sys.exit(1)
    if shape == 'single':
        print(json.dumps({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.manifest.v1+json'})); sys.exit(0)
    image = lambda arch: {'mediaType': 'application/vnd.oci.image.manifest.v1+json', 'digest': 'sha256:' + '1' * 64,
                          'platform': {'architecture': arch, 'os': 'linux'}}
    attestation = {'mediaType': 'application/vnd.oci.image.manifest.v1+json', 'digest': 'sha256:' + '2' * 64,
                   'annotations': {'vnd.docker.reference.type': 'attestation-manifest'},
                   'platform': {'architecture': 'arm64' if shape == 'amd64' else 'unknown', 'os': 'linux'}}
    arches = {'both': ['amd64', 'arm64'], 'amd64': ['amd64'], 'arm64': ['arm64']}[shape]
    print(json.dumps({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.index.v1+json',
                      'manifests': [*map(image, arches), attestation]}))
    sys.exit(0)
if tool == 'cosign' and args[0] == 'verify' and args[-1].endswith('@' + env['EXISTING_DIGEST']):
    # The digest the tag already names, from an earlier run.
    counter = pathlib.Path(env['RUNNER_TEMP'], 'existing-verifies')
    n = int(counter.read_text()) + 1 if counter.exists() else 1
    counter.write_text(str(n))
    if env['VERIFY_ERROR'] == ('first', 'second')[n - 1]:
        print('Error: getting Rekor public keys: 503 Service Unavailable', file=sys.stderr); sys.exit(1)
    existing = env['EXISTING']
    with_sha = '--certificate-github-workflow-sha' in args
    if with_sha:
        assert args[args.index('--certificate-github-workflow-sha') + 1] == env['GITHUB_SHA']
    if existing == 'this-commit' or (existing == 'other-commit' and not with_sha):
        signed(env['EXISTING_DIGEST']); sys.exit(0)
    print('Error: no matching signatures: certificate extension mismatch' if existing == 'other-commit'
          else 'Error: no signatures found', file=sys.stderr)
    sys.exit(1)
if env['FAIL'] and (args[0] == env['FAIL'] or ' '.join(args[:2]) == env['FAIL']):
    sys.exit(1)
if tool == 'cosign' and args[0] == 'verify':
    signed(args[-1].split('@')[1])
'''


def _run(tmp_path, step, version='0.13.0', *, fail='', existing='', gh='ok', releases='', registry=None,
         verify_error='', index='both'):
    calls = tmp_path / 'calls.jsonl'
    for leftover in (calls, tmp_path / 'existing-verifies'):
        leftover.unlink(missing_ok=True)
    for tool in ('docker', 'cosign', 'gh', 'curl'):
        path = tmp_path / tool
        path.write_text(_STUB)
        path.chmod(0o755)
    if registry is None:
        registry = 'present' if existing else 'absent'
    env = {**os.environ, 'PATH': str(tmp_path) + os.pathsep + os.environ['PATH'],
           'GITHUB_REF_NAME': 'v' + version, 'GITHUB_ACTOR': 'boxmunge', 'RUNNER_TEMP': str(tmp_path),
           'GITHUB_REPOSITORY': 'boxmunge/boxmunge', 'GITHUB_SHA': SHA, 'CALLS': str(calls),
           'DIGEST': DIGEST, 'EXISTING_DIGEST': EXISTING_DIGEST, 'FAIL': fail, 'EXISTING': existing,
           'VERSION': version, 'TMPDIR': str(tmp_path), 'GH_MODE': gh, 'GH_RELEASES': releases,
           'REGISTRY': registry, 'VERIFY_ERROR': verify_error, 'INDEX': index}
    for name in ('DOCKER_CONFIG', 'REGISTRY_TOKEN', 'GH_TOKEN'):
        env.pop(name, None)
    env.update({k: v.replace('${{ github.token }}', 'local-token') for k, v in step.get('env', {}).items()})
    # The runner's own shell for a run step without `shell:`: bash -e {0}.
    script = tmp_path / 'step.sh'
    script.write_text(step['run'])
    proc = subprocess.run(['bash', '--noprofile', '--norc', '-e', str(script)],
                          cwd=REPO, capture_output=True, text=True, timeout=30, env=env)
    actual = [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []
    return proc, [c[:-1] for c in actual], [c[-1] for c in actual]


def _assert_release_identity(verify, version, ref, *, sha=False):
    assert verify[:2] == ['cosign', 'verify'] and verify[-1] == ref
    assert verify[verify.index('--certificate-oidc-issuer') + 1] == 'https://token.actions.githubusercontent.com'
    assert verify[verify.index('--certificate-identity') + 1] == (
        f'https://github.com/boxmunge/boxmunge/.github/workflows/release.yml@refs/tags/v{version}')
    assert verify[verify.index('--certificate-github-workflow-repository') + 1] == 'boxmunge/boxmunge'
    assert ('--certificate-github-workflow-sha' in verify) == sha
    if sha:
        assert verify[verify.index('--certificate-github-workflow-sha') + 1] == SHA


def test_privileges_order_and_one_run_per_tag():
    assert WORKFLOW['permissions'] == {'contents': 'read'}
    assert WORKFLOW['concurrency'] == {'group': 'release-${{ github.ref }}', 'cancel-in-progress': False}
    assert WORKFLOW['jobs']['build']['permissions'] == {'contents': 'read'}
    assert WORKFLOW['jobs']['publish']['permissions'] == {
        'contents': 'write', 'id-token': 'write', 'packages': 'write'}
    checkout = next(s for s in STEPS if s.get('uses', '').startswith('actions/checkout@'))
    # The commit the run started for: a moved tag cannot change what is signed.
    assert checkout['with']['ref'] == '${{ github.sha }}'
    draft = next(i for i, s in enumerate(STEPS) if s.get('with', {}).get('draft') is True)
    public = next(i for i, s in enumerate(STEPS) if '--draft=false' in s.get('run', ''))
    # The gate runs before anything else; nothing writes before it.
    assert STEPS.index(GATE) == 0
    assert draft < STEPS.index(SINGLE) < STEPS.index(STAGE) < STEPS.index(ANONYMOUS) < public
    for step in (GATE, SINGLE, STAGE, ANONYMOUS):
        assert not step.get('continue-on-error') and 'if' not in step


def test_no_credential_reaches_the_anonymous_check():
    assert 'env' not in ANONYMOUS
    for scope in (WORKFLOW, WORKFLOW['jobs']['publish']):
        assert 'env' not in scope or not any('token' in str(v) or 'secrets.' in str(v)
                                             for v in scope['env'].values())
    for credential in ('secrets.', 'github.token', 'REGISTRY_TOKEN', 'login', 'starter-docker'):
        assert credential not in ANONYMOUS['run']


def test_starter_image_names_its_source_repository():
    text = (REPO / 'plugins/dashboard-starter/Dockerfile').read_text()
    assert 'LABEL org.opencontainers.image.source="https://github.com/boxmunge/boxmunge"\n' in text


def test_every_new_step_runs_strict():
    for step in (GATE, SINGLE, STAGE, ANONYMOUS):
        assert step['run'].startswith('set -euo pipefail\n') and 'shell' not in step


@pytest.mark.parametrize('releases,ok,message', [
    ('', True, 'No release of v0.13.0 yet'),
    ('v0.12.0:false v0.13.0-rc.1:false', True, 'No release of v0.13.0 yet'),
    ('v0.13.0:true', True, 'resuming it'),
    ('v0.13.0:false', False, 'already published; a published release is not re-run'),
    # A published release beside a stray draft is still published.
    ('v0.13.0:true v0.13.0:false', False, 'already published'),
    ('v0.13.0:true v0.13.0:true', False, '2 draft releases have the tag v0.13.0'),
    ('v0.13.00:false v0.13.0-rc.1:true', True, 'No release of v0.13.0 yet')])
def test_a_published_release_is_never_re_run(tmp_path, releases, ok, message):
    proc, actual, _ = _run(tmp_path, GATE, releases=releases)
    assert (proc.returncode == 0) == ok, proc.stderr
    assert message in proc.stdout
    (call,) = actual
    assert call[:3] == ['gh', 'api', '--paginate'] and call[3] == 'repos/boxmunge/boxmunge/releases'


def test_a_release_list_error_fails_closed(tmp_path):
    proc, _, _ = _run(tmp_path, GATE, gh='error')
    assert proc.returncode != 0 and 'resuming' not in proc.stdout and 'No release' not in proc.stdout


@pytest.mark.parametrize('releases,ok', [('v0.13.0:true', True), ('v0.12.0:false v0.13.0:true v0.13.0-rc.1:false', True),
                                         ('v0.13.0:true v0.13.0:true', False), ('v0.12.0:false', False)])
def test_exactly_one_release_has_the_tag(tmp_path, releases, ok):
    proc, _, _ = _run(tmp_path, SINGLE, releases=releases)
    assert (proc.returncode == 0) == ok, proc.stderr


def test_listing_releases_fails_closed(tmp_path):
    assert _run(tmp_path, SINGLE, gh='error')[0].returncode != 0


def _cmds(actual):
    return [c[:2] for c in actual]


def _assert_tag_resolved(actual, version):
    token, manifest = [c for c in actual if c[0] == 'curl']
    assert token[-1] == 'https://ghcr.io/token?service=ghcr.io&scope=repository:boxmunge/dashboard-starter:pull'
    assert '--config' in token and token[token.index('--config') + 1] == '-'  # credentials on stdin
    for call in (token, manifest):  # bounded and retried
        assert call[call.index('--max-time') + 1] == '30' and call[call.index('--retry') + 1] == '3'
    assert manifest[-1] == f'https://ghcr.io/v2/boxmunge/dashboard-starter/manifests/{version}'
    assert not any('local-token' in arg or 'registry-token' in arg for call in actual for arg in call)


@pytest.mark.parametrize('version', ['0.13.0', '0.13.0-rc.1'])
@pytest.mark.parametrize('existing,registry', [('', 'absent'), ('', 'no-repository'), ('unsigned', 'present')])
@pytest.mark.parametrize('fail', ['', 'buildx build', 'sign', 'verify'])
def test_a_new_tag_is_built_pushed_and_signed_at_this_commit(tmp_path, version, existing, registry, fail):
    proc, actual, _ = _run(tmp_path, STAGE, version, fail=fail, existing=existing, registry=registry)
    tag = f'{IMAGE}:{version}'
    _assert_tag_resolved(actual, version)
    checks = [c for c in actual if c[:2] == ['cosign', 'verify'] and c[-1] == f'{IMAGE}@{EXISTING_DIGEST}']
    if existing:
        # The digest the tag names is checked for this commit's signature, then for any of this release's.
        _assert_release_identity(checks[0], version, f'{IMAGE}@{EXISTING_DIGEST}', sha=True)
        _assert_release_identity(checks[1], version, f'{IMAGE}@{EXISTING_DIGEST}')
        assert f'{tag} ({EXISTING_DIGEST}) is unsigned' in proc.stdout
    assert len(checks) == (2 if existing else 0)
    from tests.test_release_pinning import _release_buildkit_ref
    release_buildkit = 'moby/buildkit@' + _release_buildkit_ref().split('@', 1)[1]
    create = actual.index(['docker', 'buildx', 'create', '--name', 'starter-publish', '--driver', 'docker-container',
                           '--driver-opt', 'image=' + release_buildkit, '--use'])
    build = actual[create + 1]
    assert build[:3] == ['docker', 'buildx', 'build']
    assert build[build.index('--file') + 1] == 'plugins/dashboard-starter/Dockerfile'
    assert build[-1] == '.' and '--push' in build
    assert build[build.index('--tag') + 1] == tag
    # One signed index serves amd64 and arm64 boxes.
    assert build[build.index('--platform') + 1] == 'linux/amd64,linux/arm64'
    digest_file = tmp_path / 'dashboard-starter.digest'
    if fail:
        assert proc.returncode != 0
        assert actual[-1][1:3] == fail.split() or actual[-1][1] == fail
        assert not digest_file.exists()
        return
    assert proc.returncode == 0, proc.stderr
    assert actual[-2] == ['cosign', 'sign', '--yes', f'{IMAGE}@{DIGEST}']
    _assert_release_identity(actual[-1], version, f'{IMAGE}@{DIGEST}', sha=True)
    assert digest_file.read_text() == DIGEST + '\n'


@pytest.mark.parametrize('version', ['0.13.0', '0.13.0-rc.1'])
def test_a_rerun_reuses_the_image_this_commit_already_signed(tmp_path, version):
    proc, actual, _ = _run(tmp_path, STAGE, version, existing='this-commit')
    assert proc.returncode == 0, proc.stderr
    assert f'Reusing {IMAGE}@{EXISTING_DIGEST}' in proc.stdout
    # Nothing is built, pushed or signed again.
    assert _cmds(actual) == [['docker', 'login'], ['curl', '-fsS'], ['curl', '-sS'], ['cosign', 'verify']]
    _assert_release_identity(actual[-1], version, f'{IMAGE}@{EXISTING_DIGEST}', sha=True)
    assert (tmp_path / 'dashboard-starter.digest').read_text() == EXISTING_DIGEST + '\n'


@pytest.mark.parametrize('version', ['0.13.0', '0.13.0-rc.1'])
def test_a_tag_signed_at_another_commit_is_refused(tmp_path, version):
    proc, actual, _ = _run(tmp_path, STAGE, version, existing='other-commit')
    assert proc.returncode != 0
    assert f'{IMAGE}:{version} is signed by this release\'s tag at another commit' in proc.stdout
    assert _cmds(actual)[-2:] == [['cosign', 'verify'], ['cosign', 'verify']]
    assert not any(c[:2] == ['docker', 'buildx'] for c in actual)
    assert not (tmp_path / 'dashboard-starter.digest').exists()


@pytest.mark.parametrize('existing', ['unsigned', 'other-commit', 'this-commit'])
@pytest.mark.parametrize('which', ['first', 'second'])
def test_a_cosign_error_stops_the_job_instead_of_reading_as_unsigned(tmp_path, existing, which):
    """A Rekor, TUF or registry error is not "unsigned": nothing is built,
    pushed, signed or replaced, whichever check it hits."""
    if existing == 'this-commit' and which == 'second':
        pytest.skip('a match on the first check needs no second')
    proc, actual, _ = _run(tmp_path, STAGE, existing=existing, verify_error=which)
    assert proc.returncode != 0
    assert 'Rekor public keys: 503' in proc.stderr
    assert f'could not check the signature of {IMAGE}@{EXISTING_DIGEST}' in proc.stdout
    assert 'is signed by this release' not in proc.stdout and 'Reusing' not in proc.stdout
    assert not any(c[:2] in (['docker', 'buildx'], ['cosign', 'sign']) for c in actual)
    assert len([c for c in actual if c[:2] == ['cosign', 'verify']]) == (1 if which == 'first' else 2)
    assert not (tmp_path / 'dashboard-starter.digest').exists()


@pytest.mark.parametrize('registry,message', [('error', 'answered HTTP 503'), ('denied-404', 'unexpected 404'),
                                              ('token-refused', 'refused or failed a pull token')])
def test_a_registry_error_resolving_the_tag_stops_the_job(tmp_path, registry, message):
    proc, actual, _ = _run(tmp_path, STAGE, registry=registry)
    assert proc.returncode != 0 and message in proc.stdout
    assert not any(c[0] == 'cosign' or c[:2] == ['docker', 'buildx'] for c in actual)
    if registry != 'denied-404':
        # A package that doesn't exist yet is created by hand first; never treated as absent.
        assert 'one-time package setup' in proc.stdout


@pytest.mark.parametrize('version', ['0.13.0', '0.13.0-rc.1'])
@pytest.mark.parametrize('anonymous', [True, False])
def test_the_starter_must_pull_and_verify_without_credentials(tmp_path, version, anonymous):
    assert _run(tmp_path, STAGE, version)[0].returncode == 0
    # The publish step logged in; the check must not see that config or the token.
    assert (tmp_path / 'starter-docker' / 'config.json').exists()
    proc, actual, seen = _run(tmp_path, ANONYMOUS, version, fail='' if anonymous else 'verify')
    assert len(actual) == (2 if anonymous else 1)
    _assert_release_identity(actual[0], version, f'{IMAGE}@{DIGEST}')
    config = seen[0]['DOCKER_CONFIG']
    assert config and config != str(tmp_path / 'starter-docker') and seen[0]['config_files'] == []
    assert seen[0]['REGISTRY_TOKEN'] is None
    if anonymous:
        assert proc.returncode == 0, proc.stderr
    else:
        assert proc.returncode != 0
        assert 'does not pull and verify anonymously' in proc.stdout
        assert 'Make the package public' in proc.stdout and 'reuses' in proc.stdout
        assert 'delete' not in proc.stdout


@pytest.mark.parametrize('existing,digest', [('', DIGEST), ('this-commit', EXISTING_DIGEST)])
@pytest.mark.parametrize('index,missing', [('both', None), ('amd64', 'linux/arm64'), ('arm64', 'linux/amd64'),
                                           ('single', 'single'), ('error', 'error')])
def test_the_published_index_serves_amd64_and_arm64(tmp_path, existing, digest, index, missing):
    """Built now or reused from an earlier run, the index the release names
    must list both box platforms, read anonymously; attestations don't count
    (the arm64-labelled attestation in the 'amd64' index must not satisfy it)."""
    assert _run(tmp_path, STAGE, existing=existing)[0].returncode == 0
    proc, actual, seen = _run(tmp_path, ANONYMOUS, existing=existing, index=index)
    inspect = actual[-1]
    assert inspect == ['docker', 'buildx', 'imagetools', 'inspect', '--raw', f'{IMAGE}@{digest}']
    assert seen[-1]['DOCKER_CONFIG'] == seen[0]['DOCKER_CONFIG'] and seen[-1]['config_files'] == []
    if missing is None:
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert f'{IMAGE}@{digest} serves linux/amd64, linux/arm64.' in proc.stdout
        return
    assert proc.returncode != 0
    out = proc.stdout + proc.stderr
    if missing == 'single':
        assert 'is a single image' in out
    elif missing == 'error':
        assert 'could not read the index' in out
    else:
        assert f'{IMAGE}@{digest} has no {missing} image' in out and 'tag a new release candidate' in out


def test_the_anonymous_check_refuses_without_a_recorded_digest(tmp_path):
    proc, actual, _ = _run(tmp_path, ANONYMOUS)
    assert proc.returncode != 0 and actual == []


def test_the_starter_builds_for_arm64_without_emulation() -> None:
    """The release builds the arm64 image on an amd64 runner with no QEMU:
    that holds only while no build step executes inside the image. The base
    is pinned by its index digest, so each platform resolves its own base."""
    lines = [line.split(None, 1) for line in
             (REPO / 'plugins/dashboard-starter/Dockerfile').read_text().splitlines()
             if line.strip() and not line.lstrip().startswith('#')]
    instructions = {words[0].upper() for words in lines}
    assert 'RUN' not in instructions, ('a RUN step needs arm64 emulation in the release '
                                       '(docker/setup-qemu-action, pinned) before it can ship')
    assert instructions <= {'FROM', 'WORKDIR', 'COPY', 'LABEL', 'ENV', 'USER', 'EXPOSE', 'ENTRYPOINT'}
    (base,) = [words[1] for words in lines if words[0].upper() == 'FROM']
    assert '@sha256:' in base


def test_ci_builds_the_starter_like_the_release_without_credentials() -> None:
    ci = yaml.safe_load((REPO / '.github/workflows/ci.yml').read_text())
    job = ci['jobs']['starter-image']
    assert job['permissions'] == {'contents': 'read'} and 'if' not in job
    assert 'secrets' not in job and 'env' not in job
    checkout, build = job['steps']
    assert checkout['uses'].startswith('actions/checkout@')
    assert checkout['with'] == {'persist-credentials': False}
    assert 'env' not in build and 'secrets.' not in build['run']
    args = build['run'].split()
    assert args[:3] == ['docker', 'buildx', 'build']
    for forbidden in ('--push', 'login', '--output', '--load', '--tag'):
        assert forbidden not in args
    # The same Dockerfile and context as the release's publish step.
    release = ' '.join(STAGE['run'].replace('\\\n', ' ').split())
    assert 'docker buildx build --file plugins/dashboard-starter/Dockerfile ' in release
    assert release.split('--metadata-file')[1].split()[1] == '.'
    assert args[3:] == ['--file', 'plugins/dashboard-starter/Dockerfile', '.']
