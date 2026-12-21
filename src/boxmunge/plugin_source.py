# SPDX-License-Identifier: Apache-2.0
"""Deploy fetches source; root snapshots it before the isolated plugin build."""
from __future__ import annotations

import fcntl
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from typing import TypedDict
from urllib.parse import unquote, urlsplit

import yaml

from boxmunge.as_deploy import deploy_account, run_as_deploy
from boxmunge.docker_run import DockerError, run
from boxmunge.fileutil import atomic_write_bytes, project_lock, registry_lock
from boxmunge.fs_nofollow import open_regular_nofollow, read_text_nofollow, unlink_nofollow
from boxmunge.fs_tree import rmtree_nofollow
from boxmunge.fs_walk import open_dir_path
from boxmunge.lock_file import open_root_lock
from boxmunge.paths import validate_project_name
from boxmunge.platform_names import plugin_builder_name, plugin_image_tag, plugin_retention_name
from boxmunge.plugin_artifact import ImageResources, runtime_image
from boxmunge.plugin_manifest import release_manifest
from boxmunge.redeploy_hint import NAME, IdentityRefusal
from boxmunge.release_target import DeployRefused
from boxmunge.safe_text import line

MAX_TREE_BYTES = 512 * 1024**2
MAX_TREE_FILES = 20_000
MAX_DEPTH = 64
BUILD_TIMEOUT = 1800
MIN_BUILD_GAP = 60
STAGING_ROOT = Path('/var/tmp')
_IMAGE_ID = re.compile(r'sha256:[0-9a-f]{64}')


class BundleSource(TypedDict):
    bundle: str


class GitSource(TypedDict):
    git_url: str
    ref: str
    path: str


SourceSpec = BundleSource | GitSource


@dataclass(frozen=True)
class SourceArtifact:
    manifest: dict
    image_id: str
    source: str
    ref: str
    commit_or_sha256: str
    version: str
    resources: ImageResources | None = field(default=None, compare=False, repr=False)


def validate_git_url(value: str) -> None:
    """Refuse URL credentials and option-like hosts or repository paths."""
    message = ('Plugin git source requires an SSH or HTTPS URL without secrets; git://, file: and '
               'hosts or repository paths starting with - are refused. Use the deploy user\'s SSH key '
               'and known_hosts for private repositories.')
    try:
        if any(ord(c) <= 32 or ord(c) == 127 for c in value):
            raise ValueError
        if value.startswith('git@') and '://' not in value:
            host, path = value[4:].split(':', 1)
            if '@' in host:
                raise ValueError
        else:
            parsed = urlsplit(value)
            if parsed.scheme not in ('ssh', 'https') or parsed.query or parsed.fragment:
                raise ValueError
            host, path = parsed.hostname or '', parsed.path
            if (parsed.scheme == 'https' and '@' in parsed.netloc) or parsed.password is not None:
                raise ValueError
            if parsed.username is not None and ':' in unquote(parsed.username):
                raise ValueError
            parsed.port  # validate the port before Git can log the URL
        if not host or not path or unquote(host).startswith('-') or unquote(path).lstrip('/').startswith('-'):
            raise ValueError
    except (ValueError, TypeError):
        raise ValueError(message) from None


def validate_source(spec: SourceSpec) -> None:
    if 'git_url' in spec:
        validate_git_url(spec['git_url'])
    elif isinstance(spec.get('bundle'), str) and (re.match(r'^[A-Za-z][A-Za-z0-9+.-]*:', spec['bundle']) or spec['bundle'].startswith('git@')):
        validate_git_url(spec['bundle'])


def source_spec(value: str, ref: str | None = None, path: str | None = None) -> SourceSpec:
    if re.match(r'^[A-Za-z][A-Za-z0-9+.-]*:', value) or value.startswith('git@'):
        validate_git_url(value)
        return {'git_url': value, 'ref': ref or '', 'path': path or '.'}
    if ref is not None or path is not None:
        raise ValueError('--ref and --path require a git --source URL.')
    return {'bundle': value}


def _relative(value: str) -> str:
    path = PurePosixPath(value)
    if (not value or '\x00' in value or '\\' in value or path.is_absolute()
            or '..' in path.parts):
        raise ValueError('Plugin source path must stay inside the source tree.')
    return str(path)


def check_dockerfile(tree: Path, value: str) -> None:
    """The Dockerfile is a regular file reached through real directories only:
    each path component is opened relative to its parent with no link following."""
    parts = PurePosixPath(_relative(value)).parts
    if not parts or '' in value.split('/'):
        raise ValueError('Plugin source Dockerfile path must name a file inside the source tree.')
    flags = os.O_RDONLY | getattr(os, 'O_CLOEXEC', 0)
    fd = open_dir_path(tree)
    try:
        for part in parts[:-1]:
            nxt = os.open(part, flags | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
        leaf = os.open(parts[-1], flags | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            if not stat.S_ISREG(os.fstat(leaf).st_mode):
                raise ValueError('Plugin source Dockerfile must be a regular file.')
        finally:
            os.close(leaf)
    except OSError as exc:
        raise ValueError(f'Plugin source Dockerfile {value!r} is not a regular file reachable without links: {exc.strerror}.') from exc
    finally:
        os.close(fd)


@contextmanager
def _staging():
    # The walk opens each parent for reading. Only the private child is
    # deploy-owned; deploy cannot replace it in the root-owned parent.
    parent = Path(tempfile.mkdtemp(prefix='boxmunge-plugin-fetch-', dir=STAGING_ROOT))
    try:
        fd = open_dir_path(parent)
        stage = parent / 'stage'
        try:
            os.fchmod(fd, 0o755)
            os.mkdir('stage', mode=0o700, dir_fd=fd)
            child = os.open('stage', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            try:
                if os.geteuid() == 0:
                    account = deploy_account()
                    os.fchown(child, account.pw_uid, account.pw_gid)
            finally:
                os.close(child)
        finally:
            os.close(fd)
        yield stage
    finally:
        rmtree_nofollow(parent)


_BUNDLE_SCRIPT = '''
import hashlib, json, os, sys
from pathlib import Path
from boxmunge.bundle import extract_bundle
from boxmunge.fs_nofollow import open_regular_nofollow
source, stage = Path(sys.argv[1]), Path(sys.argv[2])
archive = stage / 'source.tar.gz'
hash = hashlib.sha256()
with os.fdopen(open_regular_nofollow(source, os.O_RDONLY), 'rb') as src, archive.open('xb') as dst:
    total = 0
    while chunk := src.read(1024 * 1024):
        total += len(chunk)
        if total > 512 * 1024**2:
            raise ValueError('Plugin bundle exceeds 512 MiB')
        hash.update(chunk)
        dst.write(chunk)
tree = extract_bundle(archive, stage)
print(json.dumps({'top': tree.name, 'sha256': hash.hexdigest()}))
'''


def _fetch(paths, spec: SourceSpec, staging: Path):
    if 'bundle' in spec:
        if set(spec) != {'bundle'}:
            raise ValueError('A bundle source accepts only bundle; ref and path require git.')
        bundle = Path(spec['bundle'])
        if not bundle.is_absolute():
            bundle = paths.inbox / bundle
        try:
            result = run_as_deploy([sys.executable, '-I', '-c', _BUNDLE_SCRIPT, str(bundle), str(staging)],
                                   STAGING_ROOT, supplementary_groups=False, timeout=300)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
            if isinstance(exc, subprocess.CalledProcessError):
                stderr = exc.stderr or ''
                if isinstance(stderr, bytes):
                    stderr = stderr.decode(errors='replace')
                reasons = stderr.strip().splitlines()
                reason = reasons[-1] if reasons else f'helper exited with status {exc.returncode}'
            elif isinstance(exc, subprocess.TimeoutExpired):
                reason = f'helper timed out after {exc.timeout} seconds'
            else:
                reason = str(exc)
            raise ValueError(f'Plugin source fetch failed: {line(reason, limit=1000)}. '
                             'Check that the bundle is valid and readable by the deploy user, '
                             'then retry plugin install --source.') from exc
        found = json.loads(result.stdout)
        top = found['top']
        if not isinstance(top, str) or '/' in top or top in ('', '.', '..'):
            raise ValueError('Bundle extraction did not return a tree root.')
        if not re.fullmatch('[0-9a-f]{64}', found['sha256']):
            raise ValueError('Bundle extraction did not return a SHA256.')
        return staging / top, spec['bundle'], '', found['sha256']
    if set(spec) - {'git_url', 'ref', 'path'} or not isinstance(spec.get('git_url'), str):
        raise ValueError('Source must specify bundle or git_url, ref and path.')
    from boxmunge import git_slot
    url = spec['git_url']
    validate_git_url(url)
    path = _relative(spec.get('path', '.'))
    repo = staging / 'repo'
    with git_slot.source_fetch():
        git_slot.clone(url, repo)
        git_slot.fetch(repo)
        ref = spec.get('ref') or ''
        commit = git_slot.resolve_ref(repo, ref) if ref else git_slot.head_sha(repo)
        git_slot.checkout_detached(repo, commit)
    return repo / path, url, ref, commit


def _copy_tree(source: Path, dest: Path):
    """Copy regular, single-link files through held directory descriptors."""
    count, total = 0, 0
    def walk(src, dst, depth):
        nonlocal count, total
        if depth > MAX_DEPTH:
            raise ValueError('Plugin source tree is too deep (maximum 64 directories).')
        with os.scandir(src) as entries:
            for entry in entries:
                if entry.name == '.git':
                    continue
                count += 1
                if count > MAX_TREE_FILES:
                    raise ValueError(f'Plugin source tree exceeds {MAX_TREE_FILES} files and directories.')
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    child = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=src)
                    try:
                        os.mkdir(entry.name, 0o755, dir_fd=dst)
                        out = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dst)
                        try:
                            os.fchmod(out, 0o755)
                            walk(child, out, depth + 1)
                        finally:
                            os.close(out)
                    finally:
                        os.close(child)
                elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                    fd = open_regular_nofollow(Path(entry.name), os.O_RDONLY, dir_fd=src)
                    with os.fdopen(fd, 'rb') as inp:
                        held = os.fstat(inp.fileno())
                        if held.st_nlink != 1:
                            raise ValueError('Plugin source files must have exactly one link.')
                        if total + held.st_size > MAX_TREE_BYTES:
                            raise ValueError(f'Plugin source tree exceeds {MAX_TREE_BYTES} bytes.')
                        mode = 0o755 if held.st_mode & 0o111 else 0o644
                        out = os.open(entry.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=dst)
                        with os.fdopen(out, 'wb') as target:
                            os.fchmod(target.fileno(), mode)
                            while chunk := inp.read(1024 * 1024):
                                total += len(chunk)
                                if total > MAX_TREE_BYTES:
                                    raise ValueError(f'Plugin source tree exceeds {MAX_TREE_BYTES} bytes.')
                                target.write(chunk)
                else:
                    raise ValueError('Plugin source refuses symlinks, hardlinks and special files.')
    src, dst = open_dir_path(source), open_dir_path(dest)
    try:
        walk(src, dst, 0)
    finally:
        os.close(src)
        os.close(dst)


def _manifest(tree: Path, plugin_name):
    for directory, dirs, files in os.walk(tree):
        if 'compose.yml' in files or 'compose.yml' in dirs:
            raise ValueError('Plugin source refuses compose.yml; the platform generates its runtime template.')
    try:
        manifest = yaml.safe_load(read_text_nofollow(tree / 'manifest.yml', limit=65536))
    except (yaml.YAMLError, UnicodeError) as exc:
        raise ValueError(f'Plugin source manifest.yml is invalid: {exc}') from exc
    if not isinstance(manifest, dict) or manifest.get('schema_version') != 4:
        raise ValueError('Plugin source manifest.yml requires schema_version 4.')
    if 'admin' in manifest:
        raise ValueError('Plugin source refuses admin:; app endpoints belong to ordinary projects.')
    block = release_manifest(manifest)
    if plugin_name is not None and block['name'] != plugin_name:
        raise IdentityRefusal('Plugin source manifest name differs from the installed plugin name.', NAME)
    check_dockerfile(tree, block.get('source', {}).get('dockerfile', 'Dockerfile'))
    return manifest, block


@contextmanager
def _build_lock(paths):
    fd = open_root_lock(paths, paths.upgrade_root / 'plugin-build.lock')
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('There is another plugin build running; wait for it to finish and retry.') from None
        yield
    finally:
        os.close(fd)


def build_source(paths, plugin_name: str | None, spec: SourceSpec, before_build=None, *, lock_during_build=True) -> SourceArtifact:
    validate_source(spec)
    if plugin_name is not None:
        validate_project_name(plugin_name)
    with ExitStack() as cleanup:
        with _build_lock(paths), _staging() as staging:
            try:
                fetched, source, ref, revision = _fetch(paths, spec, staging)
            except (subprocess.SubprocessError, RuntimeError) as exc:
                raise ValueError(f'Plugin source fetch failed: {exc}') from exc
            if 'git_url' in spec:
                validate_git_url(source)
            tree = Path(tempfile.mkdtemp(prefix='plugin-source-', dir=paths.upgrade_root))
            try:
                _copy_tree(fetched, tree)
                manifest, block = _manifest(tree, plugin_name)
                name = block['name']
                prepared = SourceArtifact(manifest, '', source, ref, revision,
                                          block.get('version', '0.0.0+' + revision[:12]))
                from boxmunge.platform_names import require_plugin_names
                from boxmunge.plugin_store import installed
                with project_lock(name, paths):
                    with registry_lock(paths):
                        require_plugin_names(paths, name, installed_plugins=installed(paths))
                # Installs retain their existing lock contract. Redeploy admission is
                # short; its root registration is checked again after the build.
                with project_lock(name, paths) if lock_during_build else nullcontext():
                    if before_build is not None:
                        before_build(prepared)
                    stamp = paths.upgrade_root / f'plugin-build-{name}.time'
                    if stamp.exists():
                        last = float(read_text_nofollow(stamp, limit=128))
                        if time.time() - last < MIN_BUILD_GAP:
                            raise ValueError(f'Wait at least {MIN_BUILD_GAP} seconds between builds of plugin {name}.')
                    atomic_write_bytes(stamp, str(time.time()).encode(), mode=0o600, refuse_link=True)
                    try:
                        resources = ImageResources(run)
                        cleanup.callback(resources.cleanup)
                        image_id = _build(paths, name, tree, manifest, resources=resources)
                    except (DockerError, DeployRefused) as exc:
                        raise ValueError(f'Plugin source build failed: {exc}') from exc
                    artifact = SourceArtifact(manifest, image_id, source, ref, revision,
                                              prepared.version, resources)
            finally:
                rmtree_nofollow(tree)
        cleanup.pop_all()
    return artifact


def _pinned_contexts(paths, name, tree, build):
    from boxmunge.supply_chain.ledger import read_ledger
    from boxmunge.supply_chain.release_digests import resolve_release_digests, record_release, dockerfile_text
    from boxmunge.supply_chain.build_bases import dockerfile_bases
    from boxmunge.compose_images import is_platform_image
    from boxmunge.supply_chain.refs import context_name, is_frontend
    text, _ = dockerfile_text('ui', build, tree)
    for base in dockerfile_bases(text or '', {}, {}, include_platform=True):
        if base.ref and is_platform_image(base.ref):
            raise ValueError('Plugin bases must be pinned through the registry ledger; local project images are refused.')
    target = SimpleNamespace(project=name, compose=SimpleNamespace(cwd=tree, project_directory=tree))
    digests = resolve_release_digests(target, {'ui': {'build': build}}, pull=True,
                                      ledger=read_ledger(paths, name), rerun='plugin install --source')
    if digests.unresolved_bases or digests.unpinned:
        raise ValueError('Plugin build cannot pin every base: ' + '; '.join(digests.unresolved_bases))
    record_release(paths, name, digests, 'deploy', datetime.now(timezone.utc))
    contexts, args = [], {}
    for key, reference in digests.overlay()['bases'].get('ui', {}).items():
        if is_frontend(key):
            args['BUILDKIT_SYNTAX'] = reference
        else:
            contexts.extend(['--build-context', f'{context_name(key)}=docker-image://{reference}'])
    return contexts, args


def _record_runtime_base(paths, name, tree, build, image):
    """Remember which bases reach the image (its last stage's base and what that
    stage copies from): only those gate an install; build-stage bases alert (plugin_runtime_base)."""
    from boxmunge.supply_chain.release_digests import dockerfile_text
    from boxmunge.supply_chain.build_bases import runtime_base_refs
    from boxmunge.plugin_runtime_base import record
    text, why = dockerfile_text('ui', build, tree)
    if text is None:
        raise ValueError(f'Plugin Dockerfile cannot be read to find its runtime base: {why}')
    try:
        runtime = sorted(runtime_base_refs(text, {}, {}))
    except ValueError as exc:
        raise ValueError(f'Plugin Dockerfile: {exc}') from exc
    record(paths, name, image, runtime)


def _build(paths, name, tree, manifest, *, resources=None):
    dockerfile = manifest['plugin'].get('source', {}).get('dockerfile', 'Dockerfile')
    check_dockerfile(tree, dockerfile)
    build = {'context': '.', 'dockerfile': dockerfile}
    network = manifest.get('build', {}).get('network', 'default')
    contexts, args = _pinned_contexts(paths, name, tree, build)
    iidfile = tree.parent / (tree.name + '.iid')
    resources = resources or ImageResources(run)
    try:
        with resources.on_failure():
            image = _build_image(name, tree, dockerfile, network, contexts, args, iidfile, resources)
            from boxmunge.plugin_images import record_image
            record_image(paths, name, image)
            _record_runtime_base(paths, name, tree, build, image)
            return image
    finally:
        unlink_nofollow(iidfile, missing_ok=True)


def _build_image(name, tree, dockerfile, network, contexts, args, iidfile, resources):
    from boxmunge import project_builder
    from boxmunge.compose_guard import create_plugin_retention_checked
    with project_builder.session(name, builder=plugin_builder_name(name)) as builder:
        command = ['docker', 'buildx', 'build', '--builder', builder, '--load',
                   '--network', network, '--file', str(tree / dockerfile), '--iidfile', str(iidfile),
                   '--label', f'boxmunge.plugin={name}', *contexts]
        for key, value in args.items():
            command.extend(['--build-arg', f'{key}={value}'])
        try:
            try:
                run([*command, str(tree)], cwd=tree, timeout=BUILD_TIMEOUT, builder=builder)
            finally:
                if iidfile.exists():
                    loaded = read_text_nofollow(iidfile, limit=128).strip()
                    if _IMAGE_ID.fullmatch(loaded):
                        resources.images.add(loaded)
            image = read_text_nofollow(iidfile, limit=128).strip()
            if not _IMAGE_ID.fullmatch(image):
                raise ValueError('Plugin build did not return a local sha256 image ID.')
            resources.images.add(image)
            image = runtime_image(image, tree.parent / (tree.name + '-image'), resources=resources)
            resources.images.add(image)
            tag = plugin_image_tag(name, image)
            present = run(['docker', 'image', 'inspect', '--format', '{{.Id}}', tag], capture=True, check=False)
            if present.returncode:
                resources.tags.add(tag)
                run(['docker', 'image', 'tag', image, tag], capture=True)
            elif present.stdout.strip() != image:
                raise ValueError('Plugin image tag already names a different image; refusing to replace it.')
            # A stopped, never executed container keeps even image prune -a off this image.
            keep = plugin_retention_name(name, image)
            present = run(['docker', 'container', 'inspect', keep], capture=True, check=False)
            if present.returncode:
                resources.containers.add(keep)
                create_plugin_retention_checked(name, image, runner=run)
            for temporary in list(resources.tags):
                if temporary.startswith('boxmunge-plugin-runtime:'):
                    run(['docker', 'image', 'rm', temporary], capture=True)
                    resources.tags.remove(temporary)
            return image
        except DockerError as exc:
            raise ValueError(f'Plugin source build failed: {exc}') from exc
