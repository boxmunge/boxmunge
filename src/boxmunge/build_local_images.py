# SPDX-License-Identifier: Apache-2.0
"""Transfer exact local bases to a project's isolated builder as OCI contexts.

The temporary directory is private to this process. Archive member names are
never extracted; only the requested regular member's bytes are copied to a
fresh content-addressed file. No registry or listening port is needed.
"""
import hashlib
import json
import os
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


def _json(path, value):
    atomic_write_bytes(path, json.dumps(value, separators=(',', ':')).encode(), mode=0o600)


def _member(archive, name):
    member = archive.getmember(name)
    if not member.isfile():
        raise DockerError('Docker image export contains a non-regular required member. Inspect the base image and retry.')
    return archive.extractfile(member)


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
            descriptors = []
            for name, media in [(entry['Config'], _CONFIG), *[(name, _LAYER) for name in entry['Layers']]]:
                digest, size = hashlib.sha256(), 0
                staging = blobs / 'copy'
                with _member(archive, name) as source, os.fdopen(open_regular_nofollow(
                        staging, os.O_WRONLY | os.O_CREAT | os.O_EXCL), 'wb') as target:
                    while chunk := source.read(1024 * 1024):
                        target.write(chunk)
                        digest.update(chunk)
                        size += len(chunk)
                if media == _CONFIG and f'sha256:{digest.hexdigest()}' != image.image_id:
                    raise DockerError(f'Exported config differs from local base {ref}. Retry after inspecting the image.')
                os.rename(staging, blobs / digest.hexdigest())
                descriptors.append({'mediaType': media, 'digest': 'sha256:' + digest.hexdigest(), 'size': size})
        manifest = {'schemaVersion': 2, 'mediaType': _MANIFEST,
                    'config': descriptors[0], 'layers': descriptors[1:]}
        body = json.dumps(manifest, separators=(',', ':')).encode()
        digest = hashlib.sha256(body).hexdigest()
        atomic_write_bytes(blobs / digest, body, mode=0o600)
        _json(root / 'oci-layout', {'imageLayoutVersion': '1.0.0'})
        _json(root / 'index.json', {'schemaVersion': 2, 'manifests': [
            {'mediaType': _MANIFEST, 'digest': 'sha256:' + digest, 'size': len(body)}]})
        return f'oci-layout://{root}@sha256:{digest}'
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
