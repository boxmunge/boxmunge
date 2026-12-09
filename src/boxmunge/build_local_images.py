# SPDX-License-Identifier: Apache-2.0
"""Transfer exact local bases to a project's isolated builder as OCI contexts.

The temporary directory is private to this process. Archive member names are
never extracted; only the requested regular member's bytes are copied to a
fresh content-addressed file. No registry or listening port is needed.
"""
import hashlib
import json
import os
import re
import tarfile
import tempfile
from contextlib import contextmanager
from pathlib import Path

import yaml

from boxmunge.docker_containers import local_image
from boxmunge.docker_run import DockerError, run
from boxmunge.fileutil import atomic_write_bytes
from boxmunge.fs_nofollow import open_regular_nofollow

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
        staging.unlink()
        raise DockerError(f'Docker image export member {name} does not match its digest. Inspect the base image and retry.')
    os.rename(staging, blobs / digest.hexdigest())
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
    root.mkdir(mode=0o700)
    blobs = root / 'blobs' / 'sha256'
    blobs.mkdir(parents=True, mode=0o700)
    archive_path = root / 'export.tar'
    # Docker writes only in this process's new 0700 temporary directory.
    run(['docker', 'image', 'save', '--output', str(archive_path), image.image_id], capture=True, timeout=300)
    try:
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
        archive_path.unlink(missing_ok=True)


@contextmanager
def contexts(refs: dict[str, str]):
    with tempfile.TemporaryDirectory(prefix='boxmunge-build-') as temporary:
        root = Path(temporary)
        result = {name: export(ref, root / str(i)) for i, (name, ref) in enumerate(refs.items())}
        yield root, result


@contextmanager
def compose_contexts(target, *, pull: bool, builder: str):
    """Replace only exact image contexts already present in the resolved model."""
    model = json.loads(run([*target.command(), 'config', '--format', 'json'],
                           cwd=target.compose.cwd, capture=True).stdout)
    selected = json.loads(run([*target.command(), 'config', '--format', 'json'],
                              cwd=target.compose.cwd, capture=True, builder=builder).stdout)
    if model != selected:
        raise DockerError('The Compose model changes when BUILDX_BUILDER is set. Remove references to that reserved build variable and retry.')
    from boxmunge.supply_chain.build_bases import dockerfile_bases
    from boxmunge.supply_chain.release_digests import _dockerfile_text
    from boxmunge.supply_chain.refs import context_name
    from boxmunge.compose_images import is_platform_image
    refs, changes = {}, {}
    for service, spec in model.get('services', {}).items():
        build = spec.get('build') or {}
        if not isinstance(build, dict):
            continue
        text, _ = _dockerfile_text(service, build, target.compose.project_directory or target.compose.cwd)
        if text is not None:
            for base in dockerfile_bases(text, build.get("args") or {},
                                         build.get("additional_contexts") or {}, include_platform=True):
                if (base.ref and not base.frontend and base.context is None
                        and (not pull or is_platform_image(base.ref)) and local_image(base.ref) is not None):
                    key = str(len(refs))
                    refs[key] = base.ref
                    changes.setdefault(service, {})[context_name(base.ref, allow_platform=True)] = key
        # Include service-context dependencies as well as explicitly selected builds.
        for name, ref in (build.get('additional_contexts') or {}).items():
            if isinstance(ref, str) and ref.startswith('docker-image://'):
                image = ref.removeprefix('docker-image://')
                if local_image(image) is None and '@sha256:' in image:
                    # Pull an immutable reference, preserving every existing tag.
                    run(['docker', 'pull', image], capture=True, timeout=300)
                if local_image(image) is not None:
                    key = str(len(refs))
                    refs[key] = image
                    changes.setdefault(service, {})[name] = key
    with contexts(refs) as (root, exported):
        if not changes:
            yield target.command()
            return
        override = root / 'local-images.yml'
        atomic_write_bytes(override, yaml.safe_dump({'services': {
            svc: {'build': {'additional_contexts': {name: exported[key] for name, key in names.items()}}}
            for svc, names in changes.items()}}).encode(), mode=0o600)
        # Compose's global options precede the build subcommand.
        yield [*target.command(), '-f', str(override)]
