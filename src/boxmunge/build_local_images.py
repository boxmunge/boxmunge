# SPDX-License-Identifier: Apache-2.0
"""Transfer exact local bases to a project's isolated builder as OCI contexts.

The temporary directory is private to this process. Archive member names are
never extracted; only the requested regular member's bytes are copied to a
fresh content-addressed file. No registry or listening port is needed.
"""
import hashlib
import json
import os
import pwd
import re
import tarfile
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

import yaml

from boxmunge.base_pulls import note_pull, note_use
from boxmunge.docker_containers import local_image
from boxmunge.docker_run import DockerError, run
from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import open_regular_nofollow, unlink_nofollow
from boxmunge.fs_tree import (
    mkdir_nofollow, open_dir_beneath_nofollow, rename_nofollow, rmtree_nofollow,
)
from boxmunge.fs_walk import open_dir_path

_CONFIG = 'application/vnd.oci.image.config.v1+json'
_LAYER = 'application/vnd.oci.image.layer.v1.tar'
_MANIFEST = 'application/vnd.oci.image.manifest.v1+json'
_MANIFESTS = {_MANIFEST, 'application/vnd.docker.distribution.manifest.v2+json'}
_INDEXES = {'application/vnd.oci.image.index.v1+json',
            'application/vnd.docker.distribution.manifest.list.v2+json'}
_HEX = re.compile(r'[0-9a-f]{64}')
_JSON_LIMIT = 4 * 1024 * 1024
_REFERENCE_TYPE = 'vnd.docker.reference.type'


def _json(path, value):
    atomic_write_bytes(path, json.dumps(value, separators=(',', ':')).encode(), mode=0o600)


def _member(archive, name):
    member = archive.getmember(name)
    if not member.isfile():
        raise DockerError('Docker image export contains a non-regular required member. Inspect the base image and retry.')
    return archive.extractfile(member)


def _copy(archive, name, blobs, expected=None):
    """Copy one archive member to blobs/sha256/<its own digest>; (digest, size)."""
    digest, size = hashlib.sha256(), 0
    staging = blobs / 'copy'
    with _member(archive, name) as source, os.fdopen(open_regular_nofollow(
            staging, os.O_WRONLY | os.O_CREAT | os.O_EXCL), 'wb') as target:
        while chunk := source.read(1024 * 1024):
            target.write(chunk)
            digest.update(chunk)
            size += len(chunk)
    found = f'sha256:{digest.hexdigest()}'
    if expected is not None and found != expected:
        unlink_nofollow(staging)
        raise DockerError(f'Docker image export member {name} does not match its digest. Inspect the base image and retry.')
    rename_nofollow(staging, blobs / digest.hexdigest())
    return found, size


def _blob_name(digest):
    hexdigest = digest.removeprefix('sha256:') if isinstance(digest, str) else ''
    if not digest.startswith('sha256:') or not _HEX.fullmatch(hexdigest):
        raise DockerError(f'Docker image export names an invalid digest {digest!r}. Inspect the base image and retry.')
    return f'blobs/sha256/{hexdigest}'


def _json_blob(archive, digest, blobs):
    _, size = _copy(archive, _blob_name(digest), blobs, digest)
    if size > _JSON_LIMIT:
        raise DockerError('Docker image export has an oversized index or manifest. Inspect the base image and retry.')
    return json.loads((blobs / digest.removeprefix('sha256:')).read_bytes()), size


def _manifests_for(archive, blobs, digest, config, depth=0):
    """Descriptors of manifests reachable from `digest` whose config is `config`.

    The containerd image store names an image by its index (or manifest), not
    its config. Walking from that ID, with every blob checked against its
    digest, binds the export to exactly the inspected image. Index entries the
    export does not carry (other platforms) are skipped."""
    if depth > 4:
        raise DockerError('Docker image export nests indexes too deeply. Inspect the base image and retry.')
    doc, size = _json_blob(archive, digest, blobs)
    media = doc.get('mediaType')
    if media in _MANIFESTS or (media is None and 'config' in doc):
        if doc['config']['digest'] != config:
            return []
        return [{'mediaType': media or _MANIFEST, 'digest': digest, 'size': size, 'doc': doc}]
    if media in _INDEXES or (media is None and 'manifests' in doc):
        names = set(archive.getnames())
        return [found for child in doc['manifests'] if _blob_name(child['digest']) in names
                and (child.get('annotations') or {}).get(_REFERENCE_TYPE) != 'attestation-manifest'
                for found in _manifests_for(archive, blobs, child['digest'], config, depth + 1)]
    return []


def export(ref: str, root: Path) -> str:
    """An OCI layout for exactly the locally inspected image ID."""
    image = local_image(ref)
    if image is None:
        raise DockerError(f'Local base {ref} disappeared. Pull or rebuild it over SSH and retry.')
    mkdir_nofollow(root, 0o700)
    blobs = root / 'blobs' / 'sha256'
    mkdir_nofollow(root / 'blobs', 0o700)
    mkdir_nofollow(blobs, 0o700)
    archive_path = root / 'export.tar'
    # Docker writes only in this process's new 0700 temporary directory.
    try:
        run(['docker', 'image', 'save', '--output', str(archive_path), image.image_id], capture=True, timeout=300)
        with os.fdopen(open_regular_nofollow(archive_path, os.O_RDONLY), 'rb') as stream, tarfile.open(fileobj=stream) as archive:
            with _member(archive, 'manifest.json') as manifest_file:
                raw = manifest_file.read(1024 * 1024 + 1)
            entries = json.loads(raw)
            if len(raw) > 1024 * 1024 or len(entries) != 1:
                raise DockerError('Docker image export has an unexpected manifest. Inspect the base image and retry.')
            entry = entries[0]
            config, config_size = _copy(archive, entry['Config'], blobs)
            if config == image.image_id:
                # Classic image store: the image ID is its config digest.
                layers = [_copy(archive, name, blobs) for name in entry['Layers']]
                manifest = {'schemaVersion': 2, 'mediaType': _MANIFEST,
                            'config': {'mediaType': _CONFIG, 'digest': config, 'size': config_size},
                            'layers': [{'mediaType': _LAYER, 'digest': d, 'size': n} for d, n in layers]}
                body = json.dumps(manifest, separators=(',', ':')).encode()
                descriptor = {'mediaType': _MANIFEST, 'digest': 'sha256:' + hashlib.sha256(body).hexdigest(),
                              'size': len(body)}
                atomic_write_bytes(blobs / descriptor['digest'].removeprefix('sha256:'), body, mode=0o600)
            else:
                if _blob_name(image.image_id) not in archive.getnames():
                    raise DockerError(f'Exported config differs from local base {ref}. Retry after inspecting the image.')
                found = {m['digest']: m for m in _manifests_for(archive, blobs, image.image_id, config)}
                if len(found) != 1:
                    raise DockerError(f'Exported config differs from local base {ref}. Retry after inspecting the image.')
                (match,) = found.values()
                for layer in match['doc']['layers']:
                    _copy(archive, _blob_name(layer['digest']), blobs, layer['digest'])
                descriptor = {key: match[key] for key in ('mediaType', 'digest', 'size')}
        _json(root / 'oci-layout', {'imageLayoutVersion': '1.0.0'})
        _json(root / 'index.json', {'schemaVersion': 2, 'manifests': [descriptor]})
        return f"oci-layout://{root}@{descriptor['digest']}"
    except (OSError, KeyError, ValueError, TypeError, tarfile.TarError) as exc:
        raise DockerError(f"Cannot export local base {ref}: {exc}. Check free temporary disk space and docker image inspect, then retry.") from exc
    finally:
        unlink_nofollow(archive_path, missing_ok=True)


# As long as a build may take: the pull used to happen inside it.
PULL_TIMEOUT = 1800
# An export directory older than this belongs to no running build.
STALE_SECONDS = 6 * 3600


def _home() -> Path:
    """The caller's home from the user database, never $HOME (sudo may keep deploy's)."""
    return Path(pwd.getpwuid(os.geteuid()).pw_dir)


def _export_parent() -> Path:
    """~/.cache/boxmunge-build of the account running the build: on disk, not
    /tmp (RAM on Debian 13), and private to that account. Root's is under
    /root, so root never writes in a tree deploy can change; each component
    is checked to belong to the caller and be writable by no one else."""
    home = _home()
    path, fd = home, open_dir_path(home)
    try:
        for name in ('.cache', 'boxmunge-build'):
            _check_private(fd, path, strict=False)
            try:
                os.mkdir(name, 0o700, dir_fd=fd)
            except FileExistsError:
                pass
            path, child = path / name, open_dir_beneath_nofollow(fd, name, path / name)
            os.close(fd)
            fd = child
        _check_private(fd, path, strict=True)
    finally:
        os.close(fd)
    return path


def _sweep_stale(parent: Path) -> None:
    """Remove exports a killed build left behind. Builds of other projects may
    run at the same time as this account, so only exports far older than any
    build (STALE_SECONDS) go."""
    cutoff = time.time() - STALE_SECONDS
    for entry in os.scandir(parent):
        if (entry.name.startswith('build-exports-') and entry.is_dir(follow_symlinks=False)
                and entry.stat(follow_symlinks=False).st_mtime < cutoff):
            rmtree_nofollow(Path(entry.path))


def _check_private(fd: int, path: Path, *, strict: bool) -> None:
    st = os.fstat(fd)
    if st.st_uid != os.geteuid() or st.st_mode & (0o077 if strict else 0o022):
        raise DockerError(f"Build export directory {path} must be owned by the account running the build "
                          f"and {'mode 0700' if strict else 'not writable by other users'}. Fix its "
                          f"owner and mode, then retry.")


@contextmanager
def contexts(refs: dict[str, str]):
    """One disk-backed, caller-private export of each distinct local image."""
    parent = _export_parent()
    _sweep_stale(parent)
    root = Path(tempfile.mkdtemp(prefix='build-exports-', dir=parent))
    try:
        exported, result = {}, {}
        for name, ref in refs.items():
            image = local_image(ref)
            if image is None:
                raise DockerError(f'Local base {ref} disappeared. Pull or rebuild it over SSH and retry.')
            if image.image_id not in exported:
                exported[image.image_id] = export(ref, root / str(len(exported)))
            result[name] = exported[image.image_id]
        yield root, result
    finally:
        rmtree_nofollow(root)


def _hand_over(paths, ref: str, local_build: bool) -> bool:
    """Whether the build gets `ref` from this box's image store rather than
    resolving it in the worker. A digest-pinned base comes from the host, pulled
    by digest first if missing, so every registry fetch goes through the
    daemon's own registry settings (mirrors, proxies, credentials); a pull
    moves no existing tag. This project's platform images and, for a build
    that does not pull, any base the box has, are local by nature. A tag a
    pulling build names is resolved by the worker against its registry. The
    use and the pull are recorded (base_pulls), so unused ones can go."""
    from boxmunge.compose_images import is_platform_image
    if is_platform_image(ref) or (local_build and '@sha256:' not in ref):
        return local_image(ref) is not None
    if '@sha256:' not in ref:
        return False
    if paths is not None:
        note_use(paths, ref)
    if local_image(ref) is None:
        try:
            run(['docker', 'pull', '--', ref], capture=True, timeout=PULL_TIMEOUT)
        except DockerError as e:
            raise DockerError(
                f"Base {ref} is pinned by digest and not on this box, and pulling it from its "
                f"registry failed (unreachable, rate-limited, credentials refused, or no such "
                f"image):\n{e}\nRestore access or wait out the rate limit and run the command "
                f"again, or pull it by hand (docker pull {ref}) and retry.") from e
        if local_image(ref) is None:
            raise DockerError(f"Pulled base {ref} is not in the local image store. "
                              f"Check docker image ls and retry.")
        if paths is not None:
            note_pull(paths, ref)
    return True


EXPORTS_CONTEXT = 'boxmunge-exports'
# Any mention: a stage of that name, FROM or COPY --from= it, a mount from it,
# whatever line continuations split it across.
_RESERVED_NAME = re.compile(r'(?<![\w.-])' + re.escape(EXPORTS_CONTEXT) + r'(?![\w.-])', re.I)


@contextmanager
def compose_contexts(target, *, paths, pull: bool, builder: str,
                     services: list[str] | None = None):
    """Replace only exact image contexts already present in the resolved model.
    Without `paths` no pulled base is recorded, so none is ever removed."""
    model = json.loads(run([*target.command(), 'config', '--format', 'json'],
                           cwd=target.compose.cwd, capture=True).stdout)
    selected = json.loads(run([*target.command(), 'config', '--format', 'json'],
                              cwd=target.compose.cwd, capture=True, builder=builder).stdout)
    if model != selected:
        raise DockerError('The Compose model changes when BUILDX_BUILDER is set. Remove references to that reserved build variable and retry.')
    from boxmunge.supply_chain.build_bases import dockerfile_bases
    from boxmunge.supply_chain.release_digests import dockerfile_text
    from boxmunge.supply_chain.refs import context_name
    from boxmunge.compose_build_specs import service_contexts
    specs = model.get('services', {})
    chosen = set(specs) if services is None else set(services)
    while True:
        dependencies = {dependency for name in chosen
                        for dependency in service_contexts(specs.get(name, {}).get('build') or {})}
        if dependencies <= chosen:
            break
        chosen.update(dependencies)
    refs, changes = {}, {}
    for service, spec in specs.items():
        if service not in chosen:
            continue
        build = spec.get('build') or {}
        if not isinstance(build, dict):
            continue
        local_build = not pull or build.get('pull') is False
        if EXPORTS_CONTEXT in (build.get('additional_contexts') or {}):
            raise DockerError(f"Service {service} names a build context {EXPORTS_CONTEXT!r}, a name "
                              f"boxmunge reserves for the base images it hands to the build. "
                              f"Rename that context and retry.")
        text, _ = dockerfile_text(service, build, target.compose.project_directory or target.compose.cwd)
        if text is not None:
            if _RESERVED_NAME.search(text):
                raise DockerError(f"Service {service}'s Dockerfile names {EXPORTS_CONTEXT!r}, a name "
                                  f"boxmunge reserves for the base images it hands to the build. "
                                  f"Rename that stage or reference and retry.")
            for base in dockerfile_bases(text, build.get("args") or {},
                                         build.get("additional_contexts") or {}, include_platform=True):
                if (base.ref and not base.frontend and base.context is None
                        and _hand_over(paths, base.ref, local_build)):
                    key = str(len(refs))
                    refs[key] = base.ref
                    changes.setdefault(service, {})[context_name(base.ref, allow_platform=True)] = key
        # Include service-context dependencies as well as explicitly selected builds.
        for name, ref in (build.get('additional_contexts') or {}).items():
            if isinstance(ref, str) and ref.startswith('docker-image://'):
                image = ref.removeprefix('docker-image://')
                if _hand_over(paths, image, local_build):
                    key = str(len(refs))
                    refs[key] = image
                    changes.setdefault(service, {})[name] = key
    if not changes:
        yield target.command()
        return
    with contexts(refs) as (root, exported):
        override = root / 'local-images.yml'
        # The plain-path context is never read by the build; it makes Compose
        # grant bake read access to this build's exports, and nothing else
        # outside the project (bake refuses other local paths outside its
        # working directory, and Compose grants only plain-path contexts).
        atomic_write_bytes(override, yaml.safe_dump({'services': {
            svc: {'build': {'additional_contexts': {
                **{name: exported[key] for name, key in names.items()}, EXPORTS_CONTEXT: str(root)}}}
            for svc, names in changes.items()}}).encode(), mode=0o600)
        # Compose's global options precede the build subcommand.
        yield [*target.command(), '-f', str(override)]
